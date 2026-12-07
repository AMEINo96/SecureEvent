"""Optional public flight metadata. Failure must never prevent registration."""
import re
import secrets
import time
import requests
import config

STATES_URL = "https://opensky-network.org/api/states/all"
TOKEN_URL = "https://auth.opensky-network.org/auth/realms/opensky-network/protocol/openid-connect/token"


def fallback_flight():
    return f"QG{secrets.randbelow(1000):03d}", secrets.token_hex(3)


def fetch_flight():
    if not config.FLIGHT_API_ENABLED:
        return fallback_flight()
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
            return fallback_flight()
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
        pass  # Never log credentials, response bodies, or bearer tokens.
    return fallback_flight()
