"""Opt-in PostgreSQL + real HTTP tests. Only a generated temporary schema is changed."""
import os
import secrets
import threading
import uuid
from pathlib import Path

import pytest
from psycopg2 import sql
from werkzeug.serving import WSGIRequestHandler, make_server

import app as web
import config
import db
from demo_attacks import run_demo
from seed import seed_users

pytestmark = pytest.mark.skipif(os.getenv("RUN_DB_TESTS") != "true",
                               reason="Set RUN_DB_TESTS=true for isolated PostgreSQL/HTTP tests")


class QuietHandler(WSGIRequestHandler):
    def log(self, *args, **kwargs):
        pass


@pytest.fixture
def database(monkeypatch):
    schema = "secureevent_test_" + uuid.uuid4().hex
    connect = db.get_db
    conn = connect()
    with conn:
        with conn.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
            cur.execute(Path("schema.sql").read_text(encoding="utf-8-sig"))
    # Sequential HTTP tests reuse one connection. Closing is owned by this fixture.
    class SharedConnection:
        def cursor(self):
            return conn.cursor()
        def __enter__(self):
            conn.__enter__()
            return self
        def __exit__(self, *args):
            return conn.__exit__(*args)
        def close(self):
            pass
    monkeypatch.setattr(db, "get_db", lambda: SharedConnection())
    try:
        yield conn, connect, schema
    finally:
        conn.rollback()
        with conn:
            with conn.cursor() as cur:
                cur.execute("SET search_path TO public")
                cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
        conn.close()


@pytest.mark.parametrize("secure", [False, True])
def test_live_http_both_modes(database, monkeypatch, secure):
    monkeypatch.setattr(config, "SECURE_MODE", secure)
    web.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
    web.limiter.reset()
    password = secrets.token_hex(12) + "Aa1"
    seed_users(password)
    server = make_server("127.0.0.1", 0, web.app, request_handler=QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        results = run_demo(f"http://127.0.0.1:{server.server_port}", password, secure,
                           wait_seconds=61)
        assert all(ok for _, ok in results), results
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_migration_and_reissue(database, monkeypatch):
    import reissue_tickets
    import security
    monkeypatch.setattr(config, "SECURE_MODE", True)
    conn, _, _ = database
    seed_users("MigrationTest1!")
    with conn, conn.cursor() as cur:
        cur.execute("ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0")
        cur.execute("ALTER TABLE users ADD COLUMN locked_until TIMESTAMP")
        cur.execute("CREATE TABLE audit_log (id SERIAL PRIMARY KEY, detail TEXT)")
        cur.execute("ALTER TABLE registrations DROP COLUMN callsign, DROP COLUMN icao24, DROP COLUMN tsecret, DROP COLUMN last_window")
        cur.execute("""INSERT INTO events (organizer_id,title,event_date,reg_deadline,capacity)
            VALUES (2,'Legacy','2099-01-03','2099-01-02',10) RETURNING id""")
        event_id = cur.fetchone()["id"]
        cur.execute("""INSERT INTO registrations (event_id,user_id,ticket_code,status,checked_in)
            VALUES (%s,3,'legacy-code','cancelled',TRUE)""", (event_id,))
    # migrate.sql owns a transaction, as it does in the SQL editor.
    with conn.cursor() as cur:
        cur.execute(Path("migrate.sql").read_text(encoding="utf-8-sig"))
        cur.execute(Path("migrate.sql").read_text(encoding="utf-8-sig"))
    reissue_tickets.main()
    reissue_tickets.main()  # Idempotent: no second secret/signature rotation.
    with conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM registrations")
        reg = cur.fetchone()
        assert reg["status"] == "cancelled" and reg["checked_in"]
        assert len(reg["tsecret"]) == 16
        assert security.verify_ticket(reg["ticket_code"], reg["event_id"], reg["user_id"],
                                      reg["callsign"], reg["icao24"])
        cur.execute("SELECT * FROM users LIMIT 1")
        assert "failed_attempts" not in cur.fetchone()
        cur.execute("SELECT to_regclass('audit_log') AS name")
        assert cur.fetchone()["name"] is None
        cur.execute("SELECT relrowsecurity FROM pg_class WHERE oid='registrations'::regclass")
        assert cur.fetchone()["relrowsecurity"]


def test_concurrent_checkin(database, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import time
    import security
    monkeypatch.setattr(config, "SECURE_MODE", True)
    conn, connect, schema = database
    seed_users("ConcurrencyTest1!")
    code = security.make_ticket(1, 3, "QG123", "abcdef")
    secret = secrets.token_bytes(16)
    with conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO events (organizer_id,title,event_date,reg_deadline,capacity)
            VALUES (2,'Concurrency','2099-01-03','2099-01-02',10) RETURNING id""")
        event_id = cur.fetchone()["id"]
        code = security.make_ticket(event_id, 3, "QG123", "abcdef")
        cur.execute("""INSERT INTO registrations
            (event_id,user_id,ticket_code,callsign,icao24,tsecret)
            VALUES (%s,3,%s,'QG123','abcdef',%s)""", (event_id, code, secret))

    def independent_connection():
        connection = connect()
        with connection, connection.cursor() as cur:
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
        return connection

    monkeypatch.setattr(db, "get_db", independent_connection)
    barrier = threading.Barrier(2)
    original_verify = web.verify_payload

    def synchronized_verify(*args, **kwargs):
        result = original_verify(*args, **kwargs)
        assert result == "WELCOME"
        barrier.wait(timeout=20)  # Both read unused state before either updates.
        return result

    monkeypatch.setattr(web, "verify_payload", synchronized_verify)
    window = int(time.time() // 30)
    tid = code.split(".")[0]
    payload = f"{tid}.{window}.{security.rotating_code(secret, tid, window)}"
    web.limiter.reset()

    def scan():
        client = web.app.test_client()
        with client.session_transaction() as session:
            session.update(uid=2, role="organizer", name="Organizer")
        return client.post(f"/organizer/events/{event_id}/checkin",
                           data={"code": payload}).get_data(as_text=True)

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: scan(), range(2)))
    assert sum(">\n      WELCOME\n" in body for body in responses) == 1
    assert sum(">\n      ALREADY USED\n" in body for body in responses) == 1
    with conn, conn.cursor() as cur:
        cur.execute("SELECT checked_in,last_window FROM registrations")
        reg = cur.fetchone()
        assert reg["checked_in"] and reg["last_window"] == window


def test_registration_capacity_cancel_and_reissue(database, client, monkeypatch):
    import security
    monkeypatch.setattr(config, "SECURE_MODE", True)
    conn, _, _ = database
    seed_users("CoreWorkflow1!")
    with conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO events (organizer_id,title,event_date,reg_deadline,capacity)
            VALUES (2,'One seat','2099-01-03','2099-01-02',1) RETURNING id""")
        event_id = cur.fetchone()["id"]
    def student(uid):
        with client.session_transaction() as session:
            session.update(uid=uid, role="student", name="Student")
    student(3)
    assert client.post(f"/events/{event_id}/register").status_code == 302
    with conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM registrations")
        original = cur.fetchone()
    assert client.get(f"/tickets/{original['id']}").status_code == 200
    student(4)
    client.post(f"/events/{event_id}/register")
    with conn, conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM registrations")
        assert cur.fetchone()["n"] == 1
    # Another student cannot cancel the reservation.
    client.post(f"/tickets/{original['id']}/cancel")
    with conn, conn.cursor() as cur:
        cur.execute("SELECT status FROM registrations")
        assert cur.fetchone()["status"] == "active"
    student(3)
    client.post(f"/tickets/{original['id']}/cancel")
    assert client.get(f"/tickets/{original['id']}/code").status_code == 409
    client.post(f"/events/{event_id}/register")
    with conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM registrations")
        new = cur.fetchone()
        assert new["id"] == original["id"] and new["status"] == "active"
        assert new["ticket_code"] != original["ticket_code"]
        assert bytes(new["tsecret"]) != bytes(original["tsecret"])
        cur.execute("UPDATE events SET reg_deadline='2000-01-01' WHERE id=%s", (event_id,))
    student(4)
    client.post(f"/events/{event_id}/register")
    with conn, conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM registrations")
        assert cur.fetchone()["n"] == 1
    with client.session_transaction() as session:
        session.update(uid=1, role="admin")
    assert client.get(f"/organizer/events/{event_id}/attendees").status_code == 200
