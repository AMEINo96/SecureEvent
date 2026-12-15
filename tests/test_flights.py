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


def test_fr24_missing_token_never_calls_network(monkeypatch):
    get = Mock()
    monkeypatch.setattr(flights.requests, "get", get)
    with pytest.raises(flights.FlightAPIError, match="Missing FR24_API_TOKEN"):
        flights.fetch_flightradar24()
    get.assert_not_called()


def test_fr24_live_mapping_and_headers(monkeypatch):
    monkeypatch.setattr(config, "FLIGHT_API_ENABLED", True)
    monkeypatch.setattr(config, "FLIGHT_API_PROVIDER", "flightradar24")
    monkeypatch.setattr(config, "FR24_API_TOKEN", "private-test-token")
    response = Mock(status_code=200)
    response.json.return_value = {"data": [
        {"callsign": None, "hex": "abcdef"},
        {"callsign": " PIA301 ", "hex": "760ABC", "fr24_id": "not-icao24"},
    ]}
    get = Mock(return_value=response)
    monkeypatch.setattr(flights.requests, "get", get)
    assert flights.fetch_flight() == ("PIA301", "760abc")
    assert get.call_args.args == (flights.FR24_URL,)
    assert get.call_args.kwargs == {
        "headers": {"Authorization": "Bearer private-test-token",
                    "Accept": "application/json", "Accept-Version": "v1"},
        "params": {"limit": 10}, "timeout": 3,
    }


@pytest.mark.parametrize("status", [401, 403, 429])
def test_fr24_error_safe_and_registration_falls_back(monkeypatch, status):
    monkeypatch.setattr(config, "FLIGHT_API_ENABLED", True)
    monkeypatch.setattr(config, "FLIGHT_API_PROVIDER", "flightradar24")
    monkeypatch.setattr(config, "FR24_API_TOKEN", "private-test-token")
    monkeypatch.setattr(flights.requests, "get", Mock(return_value=Mock(status_code=status)))
    with pytest.raises(flights.FlightAPIError) as error:
        flights.fetch_flightradar24()
    assert str(status) in str(error.value)
    assert "private-test-token" not in str(error.value)
    assert flights.fetch_flight()[0].startswith("QG")


@pytest.mark.parametrize("data", [{}, [], {"data": None}, {"data": "invalid"},
    {"data": [{"callsign": "PIA301", "fr24_id": "760abc"}]},
    {"data": [None, {"callsign": "BAD|SIGN", "hex": "760abc"}]}])
def test_fr24_invalid_data_rejected(monkeypatch, data):
    monkeypatch.setattr(config, "FR24_API_TOKEN", "private-test-token")
    response = Mock(status_code=200)
    response.json.return_value = data
    monkeypatch.setattr(flights.requests, "get", Mock(return_value=response))
    with pytest.raises(flights.FlightAPIError, match="no usable"):
        flights.fetch_flightradar24()


def test_fr24_timeout(monkeypatch):
    monkeypatch.setattr(config, "FR24_API_TOKEN", "private-test-token")
    monkeypatch.setattr(flights.requests, "get", Mock(side_effect=requests.Timeout))
    with pytest.raises(flights.FlightAPIError, match="timed out"):
        flights.fetch_flightradar24()
