"""Optional public flight metadata. Failure must never prevent registration."""
import re
import secrets
import time
import requests
import config

STATES_URL = "https://opensky-network.org/api/states/all"
TOKEN_URL = "https://auth.opensky-network.org/auth/realms/opensky-network/protocol/openid-connect/token"
FR24_URL = "https://fr24api.flightradar24.com/api/live/flight-positions/full"


class FlightAPIError(Exception):
    """Safe diagnostic: never include headers, tokens or upstream bodies."""


def fetch_flightradar24():
    """Fetch actual FR24 aircraft metadata; never return a pseudo-flight here."""
    if not config.FR24_API_TOKEN:
        raise FlightAPIError("Missing FR24_API_TOKEN. Add an API token from your Flightradar24 API account to .env.")
    try:
        response = requests.get(FR24_URL, headers={
            "Authorization": f"Bearer {config.FR24_API_TOKEN}",
            "Accept": "application/json",
            "Accept-Version": "v1",
        }, params={"limit": 10}, timeout=3)
        if response.status_code == 401:
            raise FlightAPIError("Flightradar24 rejected the token (HTTP 401). Check or replace FR24_API_TOKEN.")
        if response.status_code == 403:
            raise FlightAPIError("Flightradar24 denied access (HTTP 403). Check the API subscription and endpoint permissions.")
        if response.status_code == 429:
            raise FlightAPIError("Flightradar24 request limit or API credits exhausted (HTTP 429).")
        response.raise_for_status()
        data = response.json()
        rows = data.get("data") if isinstance(data, dict) else None
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                callsign, aircraft_hex = row.get("callsign"), row.get("hex")
                # hex is the aircraft's ICAO24 address. fr24_id identifies a flight
                # and must NOT be substituted for the signed aircraft identifier.
                if (isinstance(callsign, str) and isinstance(aircraft_hex, str)
                        and re.fullmatch(r"[A-Z0-9 -]{1,8}", callsign.strip().upper())
                        and re.fullmatch(r"[0-9a-f]{6}", aircraft_hex.lower())):
                    return callsign.strip().upper(), aircraft_hex.lower()
    except requests.Timeout:
        raise FlightAPIError("Flightradar24 timed out after the short request timeout.") from None
    except (requests.RequestException, ValueError):
        raise FlightAPIError("Flightradar24 request failed or returned invalid JSON.") from None
    raise FlightAPIError("Flightradar24 returned no usable callsign/ICAO24 pair in the requested sample.")


def fallback_flight():
    return f"QG{secrets.randbelow(1000):03d}", secrets.token_hex(3)


def fetch_flight():
    if not config.FLIGHT_API_ENABLED:
        return fallback_flight()
    if config.FLIGHT_API_PROVIDER == "flightradar24":
        try:
            return fetch_flightradar24()
        except FlightAPIError:
            return fallback_flight()  # Keep registration available if FR24 fails.
    if config.FLIGHT_API_PROVIDER != "opensky":
        return fallback_flight()
    try:
        return fetch_opensky()
    except FlightAPIError:
        return fallback_flight()


def fetch_opensky():
    """Fetch live OpenSky metadata, including anonymous access; never fake success."""
    # Share a short timeout budget across authentication and the flight request.
    deadline = time.monotonic() + 3
    try:
        token = config.OPENSKY_ACCESS_TOKEN
        if not token and config.OPENSKY_CLIENT_ID and config.OPENSKY_CLIENT_SECRET:
            response = requests.post(TOKEN_URL, data={
                "grant_type": "client_credentials",
                "client_id": config.OPENSKY_CLIENT_ID,
                "client_secret": config.OPENSKY_CLIENT_SECRET,
            }, timeout=3)
            response.raise_for_status()
            token = response.json()["access_token"]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FlightAPIError("OpenSky authentication exceeded the request timeout budget.")
        response = requests.get(STATES_URL,
                                headers={"Authorization": f"Bearer {token}"} if token else {},
                                timeout=remaining)
        response.raise_for_status()
        for state in response.json().get("states") or []:
            if not isinstance(state, list) or len(state) < 2:
                continue
            icao24, callsign = state[:2]
            if (isinstance(callsign, str) and isinstance(icao24, str)
                    and re.fullmatch(r"[A-Z0-9 -]{1,8}", callsign.strip().upper())
                    and re.fullmatch(r"[0-9a-f]{6}", icao24.lower())):
                return callsign.strip().upper(), icao24.lower()
    except (requests.RequestException, ValueError, TypeError, KeyError, AttributeError):
        raise FlightAPIError("OpenSky request failed, timed out, or returned invalid data.") from None
    raise FlightAPIError("OpenSky returned no usable callsign/ICAO24 pair.")
