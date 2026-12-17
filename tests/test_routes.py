from contextlib import contextmanager
from datetime import datetime
from unittest.mock import Mock
import pytest
import app as web
import config


@pytest.fixture
def cursor(monkeypatch):
    cur = Mock()
    @contextmanager
    def fake_db():
        yield cur
    monkeypatch.setattr(web, "db_cursor", fake_db)
    return cur


@pytest.mark.parametrize("secure", [False, True])
def test_ownership(signed_in, cursor, monkeypatch, secure):
    monkeypatch.setattr(config, "SECURE_MODE", secure)
    cursor.fetchone.return_value = None
    assert signed_in.get("/tickets/99").status_code == 404
    sql, args = cursor.execute.call_args.args
    assert ("r.user_id=%s" in sql) == secure
    assert args == ((99, 2) if secure else (99,))
    assert signed_in.get("/tickets/99/code").status_code == 404
    assert cursor.execute.call_args.args[1] == (99, 2)


@pytest.mark.parametrize("secure", [False, True])
def test_role_checks(signed_in, monkeypatch, secure):
    monkeypatch.setattr(config, "SECURE_MODE", secure)
    for path in ["/organizer/events/new", "/organizer/events/1/attendees",
                 "/organizer/events/1/checkin"]:
        assert signed_in.get(path).status_code == 403


def test_anonymous(client):
    assert client.get("/tickets/1/code").status_code == 302


@pytest.mark.parametrize("secure", [False, True])
def test_organizer_ownership(client, cursor, monkeypatch, secure):
    monkeypatch.setattr(config, "SECURE_MODE", secure)
    with client.session_transaction() as session:
        session.update(uid=9, role="organizer")
    cursor.fetchone.return_value = {"id": 1, "organizer_id": 8}
    assert client.get("/organizer/events/1/attendees").status_code == 403
    assert client.post("/organizer/events/1/checkin", data={"code": "1"}).status_code == 403


def test_signup_cannot_choose_role(client, cursor):
    response = client.post("/register", data=dict(name="Alice", email="alice@example.com",
                           password="Password1", role="admin"))
    assert response.status_code == 302
    sql, args = cursor.execute.call_args.args
    assert "'student'" in sql
    assert args[2].startswith("$2b$")


def test_login_parameters_and_session(client, cursor, monkeypatch):
    monkeypatch.setattr(config, "SECURE_MODE", True)
    cursor.fetchone.return_value = None
    injection = "' OR '1'='1' --"
    assert client.post("/login", data=dict(email=injection, password="bad")).status_code == 200
    assert cursor.execute.call_args.args == ("SELECT * FROM users WHERE email=%s", (injection.lower(),))


def test_rate_limit(client, cursor):
    cursor.fetchone.return_value = None
    responses = [client.post("/login", data={"email": "x", "password": "x"}) for _ in range(11)]
    assert responses[-1].status_code == 429


def test_deleted_routes(client):
    assert client.get("/admin/users").status_code == 404


def test_workflow_navigation(client, signed_in):
    with client.get("/workflow") as page:
        assert page.status_code == 200
        assert page.mimetype == "text/html"
        assert b"Back to SecureEvent" in page.data
    assert b'href="/workflow"' in signed_in.get("/missing").data
    client.get("/logout")
    for path in ("/login", "/register"):
        assert b'href="/workflow"' in client.get(path).data
    assert client.get("/workflow").status_code == 200


@pytest.mark.parametrize("secure", [False, True])
def test_passwords_always_hashed(client, cursor, monkeypatch, secure):
    import security
    monkeypatch.setattr(config, "SECURE_MODE", secure)
    response = client.post("/register", data=dict(name="Alice", email="alice@example.com",
                                                 password="Password1", role="organizer"))
    assert response.status_code == 302
    assert security.check_password("Password1", cursor.execute.call_args.args[1][2])


def test_owned_qr_contains_no_secret(signed_in, cursor, monkeypatch):
    import base64
    import secrets
    import security
    from xml.etree import ElementTree
    monkeypatch.setattr(config, "SECURE_MODE", True)
    secret = secrets.token_bytes(16)
    cursor.fetchone.return_value = {
        "id": 1, "user_id": 2, "event_id": 3, "status": "active",
        "checked_in": False, "callsign": "QG123", "icao24": "abcdef",
        "tsecret": memoryview(secret), "ticket_code": security.make_ticket(3, 2, "QG123", "abcdef")}
    response = signed_in.get("/tickets/1/code")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    data = response.json
    assert set(data) == {"payload", "expires_in", "qr"}
    assert 0 < data["expires_in"] <= 30
    assert security.parse_payload(data["payload"])
    assert secret.hex() not in response.get_data(as_text=True)
    svg = base64.b64decode(data["qr"].split(",", 1)[1])
    assert ElementTree.fromstring(svg).tag.endswith("svg")


def test_login_clears_session_and_sets_cookie(client, cursor, monkeypatch):
    import security
    monkeypatch.setattr(config, "SECURE_MODE", True)
    cursor.fetchone.return_value = {"id": 2, "name": "Student", "role": "student",
                                   "password_hash": security.hash_password("Password1")}
    with client.session_transaction() as session:
        session["old_state"] = "remove me"
    response = client.post("/login", data=dict(email="s@example.com", password="Password1"))
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert "old_state" not in session
        assert session["uid"] == 2 and session.permanent
    assert "HttpOnly" in response.headers["Set-Cookie"]
    assert "SameSite=Lax" in response.headers["Set-Cookie"]


def test_atomic_admission_failure(client, cursor, monkeypatch):
    monkeypatch.setattr(config, "SECURE_MODE", True)
    with client.session_transaction() as session:
        session.update(uid=2, role="organizer")
    cursor.fetchone.side_effect = [{"id": 1, "title": "Test", "organizer_id": 2},
                                  {"id": 9, "ticket_code": "signed-code"}]
    monkeypatch.setattr(web, "verify_payload", lambda *args: "WELCOME")
    cursor.rowcount = 0
    response = client.post("/organizer/events/1/checkin",
                           data={"code": "a"*16 + ".12345678.12345678"})
    assert "ALREADY USED" in response.get_data(as_text=True)
    sql, args = cursor.execute.call_args.args
    assert "ticket_code=%s" in sql and args[-1] == "signed-code"
