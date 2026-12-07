"""Security primitives shared by Flask, seeding and the viva tests."""
import hashlib
import hmac
import re
import secrets
import time
from datetime import datetime
from functools import wraps

import bcrypt
from flask import abort, redirect, session
import config


# Slow salted hashing protects passwords if the database is copied.
def hash_password(pw):
    if len(pw.encode()) > 72:
        raise ValueError("Password must be at most 72 UTF-8 bytes.")
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()


# Fail closed for malformed/legacy hashes and bcrypt's 72-byte limit.
def check_password(pw, hashed):
    try:
        return len(pw.encode()) <= 72 and bcrypt.checkpw(pw.encode(), hashed.encode())
    except (ValueError, TypeError, AttributeError):
        return False


# Bind a random ticket ID to its owner, event and stored public flight fields.
def make_ticket(event_id, user_id, callsign, icao24):
    if not config.SECURE_MODE:
        return str(event_id * 1000 + user_id)
    tid = secrets.token_hex(8)
    return f"{tid}.{ticket_signature(tid, event_id, user_id, callsign, icao24)}"


# Only the server's key authenticates flight data; flight data is not a secret.
def ticket_signature(tid, event_id, user_id, callsign, icao24):
    message = f"{tid}|{event_id}|{user_id}|{callsign}|{icao24}".encode()
    return hmac.new(config.TICKET_KEY, message, hashlib.sha256).hexdigest()[:24]


# Reject edited ticket fields using a timing-safe signature comparison.
def verify_ticket(code, event_id, user_id, callsign, icao24):
    if not config.SECURE_MODE:
        return True  # Deliberately missing verification: classroom demo only.
    if not isinstance(code, str) or not re.fullmatch(r"[0-9a-f]{16}\.[0-9a-f]{24}", code):
        return False
    tid, signature = code.split(".")
    expected = ticket_signature(tid, event_id, user_id, callsign, icao24)
    return hmac.compare_digest(signature, expected)


# A per-ticket secret generates short-lived codes without exposing that secret.
def rotating_code(tsecret, tid, window):
    return hmac.new(bytes(tsecret), f"{tid}|{window}".encode(), hashlib.sha256).hexdigest()[:8]


# Parse before database lookup; fixed formats reject malformed/unbounded input.
def parse_payload(payload):
    if not re.fullmatch(r"[0-9a-f]{16}\.[0-9]{1,12}\.[0-9a-f]{8}", payload):
        return None
    tid, window, code = payload.split(".")
    if str(int(window)) != window:
        return None
    return tid, int(window), code


# Check authenticity, freshness and replay; the route also performs an atomic UPDATE.
def verify_payload(reg, payload, now=None):
    parts = parse_payload(payload)
    if not parts or not reg or reg["status"] != "active":
        return "INVALID TICKET"
    tid, window, code = parts
    if not verify_ticket(reg["ticket_code"], reg["event_id"], reg["user_id"],
                         reg["callsign"], reg["icao24"]):
        return "INVALID TICKET"
    if tid != reg["ticket_code"].split(".")[0] or not reg["tsecret"]:
        return "INVALID TICKET"
    current = int((time.time() if now is None else now) // 30)
    if abs(window - current) > 1:
        return "EXPIRED CODE"
    expected = rotating_code(reg["tsecret"], tid, window)
    if not hmac.compare_digest(code, expected):
        return "INVALID TICKET"
    if reg["checked_in"] or window <= reg["last_window"]:
        return "ALREADY USED"
    return "WELCOME"


# Enforce database sizes and bcrypt's byte limit before inserting a user.
def validate_registration(name, email, pw):
    if not 2 <= len(name.strip()) <= 80:
        return "Name must be 2–80 characters."
    if len(email) > 120 or not re.fullmatch(r"[^@\s]{1,64}@[^@\s]+", email):
        return "Invalid email address."
    if len(pw) < 8 or len(pw.encode()) > 72:
        return "Password must be at least 8 characters and at most 72 UTF-8 bytes."
    if not any(c.isupper() for c in pw) or not any(c.isdigit() for c in pw):
        return "Password must contain an uppercase letter and a digit."
    return None


# Bound capacity and dates; SQL parameters, not validation, stop SQL injection.
def validate_event(title, capacity, date_str, deadline_str):
    if not 3 <= len(title.strip()) <= 120:
        return "Title must be 3–120 characters."
    try:
        if not 1 <= int(capacity) <= 5000:
            return "Capacity must be between 1 and 5000."
    except (ValueError, TypeError):
        return "Capacity must be a whole number."
    try:
        event = datetime.fromisoformat(date_str)
        deadline = datetime.fromisoformat(deadline_str)
        if event.tzinfo or deadline.tzinfo:
            return "Use local dates without a timezone suffix."
        if deadline >= event:
            return "Registration deadline must be before the event date."
        if event <= datetime.now():
            return "Event date must be in the future."
    except (ValueError, TypeError):
        return "Invalid date format."
    return None


# Require an authenticated, signed Flask session before private routes.
def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "uid" not in session:
            return redirect("/login")
        return function(*args, **kwargs)
    return wrapper


# Flask stores this session in a signed cookie, not a server-side session store.
# Roles originate from the database at login, never from a submitted form role.
def role_required(*roles):
    def decorator(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            if session.get("role") not in roles:
                abort(403)
            return function(*args, **kwargs)
        return wrapper
    return decorator
