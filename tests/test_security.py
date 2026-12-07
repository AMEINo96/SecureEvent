import secrets
import pytest
import config
import security as s


@pytest.fixture
def ticket(monkeypatch):
    monkeypatch.setattr(config, "SECURE_MODE", True)
    return dict(ticket_code=s.make_ticket(3, 2, "QG123", "abcdef"),
                event_id=3, user_id=2, callsign="QG123", icao24="abcdef",
                tsecret=secrets.token_bytes(16), last_window=0,
                checked_in=False, status="active")


def payload(ticket, window=100):
    tid = ticket["ticket_code"].split(".")[0]
    return f"{tid}.{window}.{s.rotating_code(ticket['tsecret'], tid, window)}"


def test_bcrypt():
    hashed = s.hash_password("Testing@123")
    assert hashed != "Testing@123"
    assert s.check_password("Testing@123", hashed)
    assert not s.check_password("wrong", hashed)
    assert not s.check_password("Testing@123", "legacy plaintext")
    assert not s.check_password("A" * 73, hashed)
    with pytest.raises(ValueError):
        s.hash_password("A" * 73)


@pytest.mark.parametrize("field,value", [("event_id", 4), ("user_id", 9),
    ("callsign", "QG999"), ("icao24", "111111")])
def test_static_tamper(ticket, field, value):
    assert s.verify_payload(ticket, payload(ticket), now=3000) == "WELCOME"
    changed = dict(ticket, **{field: value})
    assert s.verify_payload(changed, payload(ticket), now=3000) == "INVALID TICKET"


@pytest.mark.parametrize("offset,expected", [(-2, "EXPIRED CODE"), (-1, "WELCOME"),
    (0, "WELCOME"), (1, "WELCOME"), (2, "EXPIRED CODE")])
def test_window(ticket, offset, expected):
    assert s.verify_payload(ticket, payload(ticket, 100 + offset), now=3000) == expected


def test_replay_and_expiry(ticket):
    code = payload(ticket)
    ticket["last_window"] = 100
    assert s.verify_payload(ticket, code, now=3000) == "ALREADY USED"
    ticket["last_window"] = 0
    ticket["checked_in"] = True
    assert s.verify_payload(ticket, code, now=3000) == "ALREADY USED"
    assert s.verify_payload(ticket, code, now=3061) == "EXPIRED CODE"


@pytest.mark.parametrize("code", ["", "1234", "a.b.c", "a"*10000, "é.1.é",
    "a"*16 + ".-1.12345678", "a"*16 + ".0100.12345678"])
def test_malformed(ticket, code):
    assert s.verify_payload(ticket, code, now=3000) == "INVALID TICKET"


def test_forged_rotating_code(ticket):
    original = payload(ticket)
    changed = original[:-1] + ("0" if original[-1] != "0" else "1")
    assert s.verify_payload(ticket, changed, now=3000) == "INVALID TICKET"
    ticket["status"] = "cancelled"
    assert s.verify_payload(ticket, original, now=3000) == "INVALID TICKET"


def test_weak_mode(monkeypatch):
    monkeypatch.setattr(config, "SECURE_MODE", False)
    assert s.make_ticket(3, 2, "QG123", "abcdef") == "3002"
    assert s.verify_ticket("guessed", 3, 2, "edited", "000000")


@pytest.mark.parametrize("name,email,pw", [
    ("A", "a@b.com", "Password1"), ("Alice", "invalid", "Password1"),
    ("Alice", "x"*121 + "@a", "Password1"), ("Alice", "a@b.com", "short"),
    ("Alice", "a@b.com", "lowercase1"), ("Alice", "a@b.com", "Password"),
    ("Alice", "a@b.com", "É"*40 + "1")])
def test_registration_validation(name, email, pw):
    assert s.validate_registration(name, email, pw)


def test_valid_registration():
    assert s.validate_registration("Alice", "a@b.com", "Password1") is None


@pytest.mark.parametrize("capacity,date,deadline", [
    ("0", "2099-03-02T12:00", "2099-03-01T12:00"),
    ("5001", "2099-03-02T12:00", "2099-03-01T12:00"),
    ("1.5", "2099-03-02T12:00", "2099-03-01T12:00"),
    ("20", "invalid", "invalid"),
    ("20", "2099-03-02T12:00", "2099-03-03T12:00"),
    ("20", "2000-03-02T12:00", "2000-03-01T12:00"),
    ("20", "2099-03-02T12:00+00:00", "2099-03-01T12:00")])
def test_event_validation(capacity, date, deadline):
    assert s.validate_event("Workshop", capacity, date, deadline)


def test_valid_event():
    assert s.validate_event("Workshop", "20", "2099-03-02T12:00", "2099-03-01T12:00") is None
