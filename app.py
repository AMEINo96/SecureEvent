"""SecureEvent: event registration and flight-bound rotating tickets."""
import base64
import io
import secrets
import time
from datetime import datetime

import psycopg2
import qrcode
import qrcode.image.svg
from flask import (Flask, abort, flash, jsonify, redirect, render_template, request,
                   send_from_directory, session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

import config
from db import db_cursor
from flights import fetch_flight
from security import (check_password, hash_password, login_required, make_ticket,
                      parse_payload, role_required, rotating_code, validate_event,
                      validate_registration, verify_payload, verify_ticket)

app = Flask(__name__)
app.secret_key = config.SECRET_KEY
# Signed cookies are readable by the client: keep secrets/passwords out of them.
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=config.SESSION_COOKIE_SECURE,
                  PERMANENT_SESSION_LIFETIME=config.SESSION_LIFETIME,
                  MAX_CONTENT_LENGTH=16 * 1024)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per hour"],
                  storage_uri="memory://")


@app.context_processor
def mode_context():
    return {"secure": config.SECURE_MODE}


# Prevent sensitive ticket pages and rotating payloads being cached by browsers.
@app.after_request
def private_responses(response):
    if request.path.startswith(("/tickets/", "/my-tickets", "/organizer/")):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(403)
def forbidden(error):
    return render_template("403.html"), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("404.html"), 404


@app.errorhandler(429)
def rate_limit_handler(error):
    return render_template("429.html"), 429


@app.route("/")
def index():
    return redirect(url_for("events" if "uid" in session else "login"))


@app.get("/workflow")
def workflow():
    return send_from_directory(app.root_path, "workflow.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    pw = request.form.get("password", "")
    error = validate_registration(name, email, pw)
    if error:
        return render_template("register.html", error=error)
    # Both modes hash passwords and ignore client-supplied roles.
    hashed = hash_password(pw)
    try:
        with db_cursor() as cur:
            cur.execute("INSERT INTO users (name,email,password_hash,role) VALUES (%s,%s,%s,'student')",
                        (name, email, hashed))
    except psycopg2.errors.UniqueViolation:
        return render_template("register.html", error="Email already registered.")
    flash("Account created! Please log in.", "success")
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"], override_defaults=False)
def login():
    if request.method == "GET":
        return render_template("login.html")
    email = request.form.get("email", "").strip().lower()
    pw = request.form.get("password", "")
    user = None
    try:
        with db_cursor() as cur:
            if config.SECURE_MODE:
                # Parameters keep attacker input separate from executable SQL.
                cur.execute("SELECT * FROM users WHERE email=%s", (email,))
            else:
                # DEMO ONLY: the OR in the injected email bypasses both predicates.
                # This route is SELECT-only even in the deliberately unsafe mode.
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute(f"SELECT * FROM users WHERE email='{email}' AND password_hash='{pw}'")
            user = cur.fetchone()
            if user and config.SECURE_MODE and not check_password(pw, user["password_hash"]):
                user = None
            elif not user and not config.SECURE_MODE:
                # Normal logins still use bcrypt, so students can run all demos.
                cur.execute("SELECT * FROM users WHERE email=%s", (email,))
                user = cur.fetchone()
                if user and not check_password(pw, user["password_hash"]):
                    user = None
    except psycopg2.Error:
        # Malformed demo SQL does not expose queries or database diagnostics.
        user = None
    if not user:
        return render_template("login.html", error="Invalid email or password.")
    session.clear()  # Discard any pre-login state to prevent session fixation.
    session.permanent = True
    session.update(uid=user["id"], role=user["role"], name=user["name"])
    return redirect(url_for("events"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/events")
@login_required
def events():
    with db_cursor() as cur:
        cur.execute("""
            SELECT e.*, u.name AS organizer_name,
              (SELECT COUNT(*) FROM registrations r
               WHERE r.event_id=e.id AND r.status='active') AS registered_count
            FROM events e JOIN users u ON u.id=e.organizer_id
            WHERE e.event_date > NOW() ORDER BY e.event_date
        """)
        rows = cur.fetchall()
    return render_template("events.html", events=rows, now=datetime.now())


@app.route("/organizer/events/new", methods=["GET", "POST"])
@login_required
@role_required("organizer", "admin")
def new_event():
    if request.method == "GET":
        return render_template("new_event.html")
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    capacity = request.form.get("capacity", "")
    date = request.form.get("event_date", "")
    deadline = request.form.get("reg_deadline", "")
    error = validate_event(title, capacity, date, deadline)
    if len(description) > 4000:
        error = "Description must be at most 4000 characters."
    if error:
        return render_template("new_event.html", error=error)
    with db_cursor() as cur:
        cur.execute("""INSERT INTO events
            (organizer_id,title,description,event_date,capacity,reg_deadline)
            VALUES (%s,%s,%s,%s,%s,%s)""",
                    (session["uid"], title, description, date, int(capacity), deadline))
    flash("Event created successfully!", "success")
    return redirect(url_for("events"))


@app.route("/events/<int:event_id>/register", methods=["POST"])
@login_required
@role_required("student")
@limiter.limit("20 per minute", override_defaults=False)
def register_event(event_id):
    # Do network work before holding database locks.
    callsign, icao24 = fetch_flight()
    code = make_ticket(event_id, session["uid"], callsign, icao24)
    tsecret = secrets.token_bytes(16)
    with db_cursor() as cur:
        # Serialize capacity checks for this event to prevent overbooking.
        cur.execute("SELECT * FROM events WHERE id=%s FOR UPDATE", (event_id,))
        event = cur.fetchone()
        if not event or event["reg_deadline"] <= datetime.now():
            flash("Registration is closed for this event.", "error")
            return redirect(url_for("events"))
        cur.execute("SELECT * FROM registrations WHERE event_id=%s AND user_id=%s",
                    (event_id, session["uid"]))
        old = cur.fetchone()
        if old and (old["status"] == "active" or old["checked_in"]):
            flash("You are already registered for this event.", "info")
            return redirect(url_for("my_tickets"))
        cur.execute("SELECT COUNT(*) AS n FROM registrations WHERE event_id=%s AND status='active'",
                    (event_id,))
        if cur.fetchone()["n"] >= event["capacity"]:
            flash("Event is full.", "error")
            return redirect(url_for("events"))
        # Re-registering a cancelled ticket issues fresh secrets and a fresh signature.
        cur.execute("""INSERT INTO registrations
            (event_id,user_id,ticket_code,callsign,icao24,tsecret) VALUES (%s,%s,%s,%s,%s,%s)
            ON CONFLICT (event_id,user_id) DO UPDATE SET
            ticket_code=EXCLUDED.ticket_code, callsign=EXCLUDED.callsign,
            icao24=EXCLUDED.icao24, tsecret=EXCLUDED.tsecret, last_window=0,
            status='active', checked_in=FALSE, checked_in_at=NULL""",
                    (event_id, session["uid"], code, callsign, icao24, tsecret))
    flash("Registered! Your ticket is ready.", "success")
    return redirect(url_for("my_tickets"))


@app.route("/my-tickets")
@login_required
@role_required("student")
def my_tickets():
    with db_cursor() as cur:
        cur.execute("""SELECT r.*,e.title,e.event_date FROM registrations r
            JOIN events e ON e.id=r.event_id WHERE r.user_id=%s ORDER BY e.event_date""",
                    (session["uid"],))
        rows = cur.fetchall()
    return render_template("my_tickets.html", tickets=rows)


# Ownership is mandatory for the code endpoint, even in the IDOR demo mode.
def load_ticket(reg_id, require_owner=True):
    with db_cursor() as cur:
        query = """SELECT r.*,e.title,e.event_date FROM registrations r
                   JOIN events e ON e.id=r.event_id WHERE r.id=%s"""
        params = (reg_id,)
        if require_owner:
            query += " AND r.user_id=%s"
            params += (session["uid"],)
        cur.execute(query, params)
        reg = cur.fetchone()
    if not reg:
        abort(404)
    return reg


@app.route("/tickets/<int:reg_id>")
@login_required
@role_required("student")
def view_ticket(reg_id):
    # The sole IDOR demo branch deliberately omits ownership on the HTML view.
    reg = load_ticket(reg_id, require_owner=config.SECURE_MODE)
    return render_template("ticket.html", reg=reg)


@app.route("/tickets/<int:reg_id>/code")
@login_required
@role_required("student")
@limiter.limit("900 per hour")
def ticket_code(reg_id):
    reg = load_ticket(reg_id)
    if reg["status"] != "active" or reg["checked_in"]:
        return jsonify(error="Ticket is cancelled or already used."), 409
    if not config.SECURE_MODE:
        return jsonify(payload=str(reg["event_id"] * 1000 + reg["user_id"]), expires_in=None)
    if not reg["tsecret"] or not verify_ticket(reg["ticket_code"], reg["event_id"],
                                             reg["user_id"], reg["callsign"], reg["icao24"]):
        return jsonify(error="Ticket needs reissuing after migration or mode change."), 409
    now = time.time()
    window = int(now // 30)
    tid = reg["ticket_code"].split(".")[0]
    payload = f"{tid}.{window}.{rotating_code(reg['tsecret'], tid, window)}"
    # Generate SVG locally: QR generation works without a CDN or external service.
    qr = qrcode.make(payload, image_factory=qrcode.image.svg.SvgPathImage)
    output = io.BytesIO()
    qr.save(output)
    image = "data:image/svg+xml;base64," + base64.b64encode(output.getvalue()).decode()
    return jsonify(payload=payload, expires_in=30 - now % 30, qr=image)


@app.route("/tickets/<int:reg_id>/cancel", methods=["POST"])
@login_required
@role_required("student")
def cancel_ticket(reg_id):
    with db_cursor() as cur:
        cur.execute("""UPDATE registrations SET status='cancelled'
            WHERE id=%s AND user_id=%s AND checked_in=FALSE""", (reg_id, session["uid"]))
    flash("Registration cancelled if it was unused and belonged to you.", "info")
    return redirect(url_for("my_tickets"))


# Organizer ownership is enforced in BOTH modes; admins can manage every event.
def owned_event(cur, event_id):
    cur.execute("SELECT * FROM events WHERE id=%s", (event_id,))
    event = cur.fetchone()
    if not event:
        abort(404)
    if session["role"] != "admin" and event["organizer_id"] != session["uid"]:
        abort(403)
    return event


@app.route("/organizer/events/<int:event_id>/attendees")
@login_required
@role_required("organizer", "admin")
def attendees(event_id):
    with db_cursor() as cur:
        event = owned_event(cur, event_id)
        cur.execute("""SELECT r.id,r.status,r.checked_in,r.checked_in_at,u.name,u.email
            FROM registrations r JOIN users u ON u.id=r.user_id
            WHERE r.event_id=%s ORDER BY r.id""", (event_id,))
        rows = cur.fetchall()
    return render_template("attendees.html", event=event, registrations=rows)


@app.route("/organizer/events/<int:event_id>/checkin", methods=["GET", "POST"])
@login_required
@role_required("organizer", "admin")
@limiter.limit("60 per minute", override_defaults=False)
def checkin(event_id):
    result = None
    with db_cursor() as cur:
        event = owned_event(cur, event_id)
        if request.method == "POST":
            payload = request.form.get("code", "").strip()
            if not config.SECURE_MODE:
                # DEMO: missing verification admits any string, including guessed codes.
                # Update a matching registration for the attendee view if one exists.
                cur.execute("""UPDATE registrations SET checked_in=TRUE, checked_in_at=NOW()
                    WHERE event_id=%s AND status='active'
                    AND (event_id::bigint*1000+user_id)::text=%s""", (event_id, payload))
                result = "WELCOME"
            else:
                parts = parse_payload(payload)
                reg = None
                if parts:
                    cur.execute("""SELECT * FROM registrations WHERE event_id=%s
                        AND split_part(ticket_code,'.',1)=%s AND status='active'""",
                                (event_id, parts[0]))
                    reg = cur.fetchone()
                result = verify_payload(reg, payload)
                if result == "WELCOME":
                    # Concurrent scans compete for a single conditional write.
                    # Recheck status too, so concurrent cancellation cannot be admitted.
                    cur.execute("""UPDATE registrations SET checked_in=TRUE,
                        checked_in_at=NOW(),last_window=%s WHERE id=%s
                        AND checked_in=FALSE AND status='active' AND last_window<%s
                        AND ticket_code=%s""",
                                (parts[1], reg["id"], parts[1], reg["ticket_code"]))
                    if cur.rowcount == 0:
                        result = "ALREADY USED"
    return render_template("checkin.html", event=event, result=result)


if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
