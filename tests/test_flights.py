from unittest.mock import Mock
import re
import pytest
import requests
import config
import flights


def test_offline_never_calls_network(monkeypatch):
    def fail(*args, **kwargs):
        pytest.fail("Offline demo attempted network")
    monkeypatch.setattr(flights.requests, "get", fail)
    monkeypatch.setattr(flights.requests, "post", fail)
    callsign, icao = flights.fetch_flight()
    assert re.fullmatch(r"QG[0-9]{3}", callsign)
    assert re.fullmatch(r"[0-9a-f]{6}", icao)


@pytest.mark.parametrize("data", [{"states": None}, {"states": []}, {},
    {"states": [[None, None], ["invalid", "TEST"]]}, []])
def test_bad_response_fallback(monkeypatch, data):
    monkeypatch.setattr(config, "FLIGHT_API_ENABLED", True)
    monkeypatch.setattr(config, "OPENSKY_CLIENT_ID", "")
    response = Mock()
    response.json.return_value = data
    monkeypatch.setattr(flights.requests, "get", Mock(return_value=response))
    assert flights.fetch_flight()[0].startswith("QG")


def test_api_success(monkeypatch):
    monkeypatch.setattr(config, "FLIGHT_API_ENABLED", True)
    monkeypatch.setattr(config, "OPENSKY_ACCESS_TOKEN", "test-token")
    response = Mock()
    response.json.return_value = {"states": [["abcdef", " PK123  "]]}
    get = Mock(return_value=response)
    monkeypatch.setattr(flights.requests, "get", get)
    assert flights.fetch_flight() == ("PK123", "abcdef")
    assert 0 < get.call_args.kwargs["timeout"] <= 3
    assert get.call_args.kwargs["headers"] == {"Authorization": "Bearer test-token"}


def test_timeout_fallback(monkeypatch):
    monkeypatch.setattr(config, "FLIGHT_API_ENABLED", True)
    monkeypatch.setattr(config, "OPENSKY_CLIENT_ID", "")
    monkeypatch.setattr(flights.requests, "get", Mock(side_effect=requests.Timeout))
    assert flights.fetch_flight()[0].startswith("QG")
