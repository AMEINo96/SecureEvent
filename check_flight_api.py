"""Check the selected flight provider without hiding failures behind fake data.

Run: python check_flight_api.py
Makes one live API request when configured, consuming the provider's API credits.
"""
import sys
import config
from flights import FlightAPIError, fetch_flightradar24, fetch_opensky


def main():
    if not config.FLIGHT_API_ENABLED:
        print("OFFLINE: FLIGHT_API_ENABLED=false; registrations use generated pseudo-flights.")
        return 1
    providers = {"opensky": ("OpenSky", fetch_opensky),
                 "flightradar24": ("Flightradar24", fetch_flightradar24)}
    if config.FLIGHT_API_PROVIDER not in providers:
        print("Set FLIGHT_API_PROVIDER to opensky or flightradar24.")
        return 1
    name, fetch = providers[config.FLIGHT_API_PROVIDER]
    try:
        callsign, icao24 = fetch()
    except FlightAPIError as error:
        print(f"NOT CONNECTED: {error}")
        return 1
    print(f"CONNECTED to {name}: callsign={callsign}, ICAO24={icao24}")
    print("New registrations request live data; existing tickets retain their signed flight fields.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
