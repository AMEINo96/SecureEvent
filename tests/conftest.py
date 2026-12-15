import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# Tests never use production signing keys.
os.environ["SECRET_KEY"] = "test-session-key-" * 4
os.environ["TICKET_KEY"] = "test-ticket-key-" * 4
os.environ["FLIGHT_API_ENABLED"] = "false"

import pytest
import app as web
import config


@pytest.fixture(autouse=True)
def no_flights(monkeypatch):
    monkeypatch.setattr(config, "FLIGHT_API_ENABLED", False)
    monkeypatch.setattr(config, "FLIGHT_API_PROVIDER", "opensky")
    monkeypatch.setattr(config, "FR24_API_TOKEN", "")
    monkeypatch.setattr(web, "fetch_flight", lambda: ("QG123", "abcdef"))


@pytest.fixture
def client():
    web.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
    web.limiter.reset()
    return web.app.test_client()


@pytest.fixture
def signed_in(client):
    with client.session_transaction() as session:
        session.update(uid=2, role="student", name="Student")
    return client
