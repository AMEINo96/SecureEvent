"""Backfill legacy/mode-incompatible tickets using local fallback flights.
Run after migrate.sql while Flask is stopped. Does not reset one-time use.
"""
import secrets
import config
from db import db_cursor
from flights import fallback_flight
from security import make_ticket, verify_ticket


def main():
    if not config.SECURE_MODE:
        raise SystemExit("Reissue with SECURE_MODE=true.")
    changed = 0
    with db_cursor() as cur:
        cur.execute("SELECT * FROM registrations FOR UPDATE")
        for reg in cur.fetchall():
            if (reg["tsecret"] and reg["callsign"] and reg["icao24"]
                    and verify_ticket(reg["ticket_code"], reg["event_id"], reg["user_id"],
                                      reg["callsign"], reg["icao24"])):
                continue
            callsign, icao24 = fallback_flight()
            code = make_ticket(reg["event_id"], reg["user_id"], callsign, icao24)
            cur.execute("""UPDATE registrations SET ticket_code=%s,callsign=%s,
                icao24=%s,tsecret=%s,last_window=0 WHERE id=%s""",
                        (code, callsign, icao24, secrets.token_bytes(16), reg["id"]))
            changed += 1
    print(f"Reissued {changed} tickets; original status and check-in state preserved.")


if __name__ == "__main__":
    main()
