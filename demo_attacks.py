"""Executable before/after demos against a local running Flask server.
Creates its own events and registrations for the four seeded demo users.
The local DB_* settings MUST point to the same database/schema as the server.
"""
import argparse
import getpass
import os
import time
import uuid
from datetime import datetime, timedelta

import requests
from db import db_cursor
from seed import DEMO_USERS


def run_demo(base, password, secure, wait_seconds=61):
    outcomes = []

    def record(label, condition):
        outcomes.append((label, bool(condition)))
        print(f"{'PASS' if condition else 'FAIL'}: {label}", flush=True)

    def login(email):
        client = requests.Session()
        response = client.post(base + "/login", data={"email": email, "password": password},
                               allow_redirects=False, timeout=10)
        if response.status_code != 302:
            raise RuntimeError("Demo login failed. Seed users, check the password, or wait for the login rate limit.")
        return client

    def check(client, event_id, payload):
        response = client.post(f"{base}/organizer/events/{event_id}/checkin",
                               data={"code": payload}, timeout=10)
        if response.status_code != 200:
            raise RuntimeError(f"Check-in HTTP {response.status_code}")
        for result in ("WELCOME", "INVALID TICKET", "EXPIRED CODE", "ALREADY USED"):
            if f">\n      {result}\n" in response.text:
                return result
        raise RuntimeError("Check-in result missing from page")

    organizer = login(DEMO_USERS[1][1])
    one, two = login(DEMO_USERS[2][1]), login(DEMO_USERS[3][1])
    title = "Security demo " + uuid.uuid4().hex[:12]
    event_date = datetime.now() + timedelta(days=7)
    response = organizer.post(base + "/organizer/events/new", data={
        "title": title, "description": "Isolated before/after demo fixture",
        "capacity": 10, "event_date": event_date.isoformat(timespec="minutes"),
        "reg_deadline": (event_date - timedelta(days=1)).isoformat(timespec="minutes"),
    }, allow_redirects=False, timeout=10)
    if response.status_code != 302:
        raise RuntimeError("Could not create demo event.")
    with db_cursor() as cur:
        cur.execute("SELECT id FROM events WHERE title=%s", (title,))
        event = cur.fetchone()
        if not event:
            raise RuntimeError("Local DB settings do not match the server.")
        event_id = event["id"]
    for client in (one, two):
        response = client.post(f"{base}/events/{event_id}/register",
                               allow_redirects=False, timeout=10)
        if response.status_code != 302:
            raise RuntimeError("Demo registration failed.")
    with db_cursor() as cur:
        cur.execute("SELECT * FROM registrations WHERE event_id=%s ORDER BY id", (event_id,))
        regs = cur.fetchall()
    if len(regs) != 2:
        raise RuntimeError("Expected two fresh demo registrations.")
    first, second = regs

    response = requests.post(base + "/login", data={"email": "' OR '1'='1' --",
                             "password": "wrong"}, allow_redirects=False, timeout=10)
    record("SQL injection blocked" if secure else "SQL injection bypass demonstrated",
           response.status_code == (200 if secure else 302))
    response = one.get(f"{base}/tickets/{second['id']}", timeout=10)
    record("Ticket IDOR", response.status_code == (404 if secure else 200))
    record("Student role boundary", one.get(base + "/organizer/events/new", timeout=10).status_code == 403)
    guess = str(event_id * 1000 + first["user_id"])
    record("Guessed ticket code", check(organizer, event_id, guess) ==
           ("INVALID TICKET" if secure else "WELCOME"))

    response = two.get(f"{base}/tickets/{second['id']}/code", timeout=10)
    response.raise_for_status()
    payload = response.json()["payload"]
    record("Valid ticket", check(organizer, event_id, payload) == "WELCOME")
    record("Immediate replay", check(organizer, event_id, payload) ==
           ("ALREADY USED" if secure else "WELCOME"))
    if wait_seconds:
        print(f"Waiting {wait_seconds}s to replay an expired screenshot…", flush=True)
        time.sleep(wait_seconds)
        record("Old screenshot", check(organizer, event_id, payload) ==
               ("EXPIRED CODE" if secure else "WELCOME"))

    # Only edit this run's fresh fixture, and restore it even if a check fails.
    # Changing a field without re-signing must invalidate the stored signature.
    response = one.get(f"{base}/tickets/{first['id']}/code", timeout=10)
    tamper_payload = response.json().get("payload", guess)
    with db_cursor() as cur:
        cur.execute("UPDATE registrations SET callsign=%s WHERE id=%s", ("EDITED", first["id"]))
    try:
        record("Edited flight signature", check(organizer, event_id, tamper_payload) ==
               ("INVALID TICKET" if secure else "WELCOME"))
    finally:
        with db_cursor() as cur:
            cur.execute("UPDATE registrations SET callsign=%s WHERE id=%s",
                        (first["callsign"], first["id"]))
    # Reuse the payload at a different event: the event-bound lookup must reject it.
    other_title = title + " other"
    response = organizer.post(base + "/organizer/events/new", data={
        "title": other_title, "capacity": 10,
        "event_date": event_date.isoformat(timespec="minutes"),
        "reg_deadline": (event_date - timedelta(days=1)).isoformat(timespec="minutes"),
    }, allow_redirects=False, timeout=10)
    if response.status_code != 302:
        raise RuntimeError("Could not create second demo event.")
    with db_cursor() as cur:
        cur.execute("SELECT id FROM events WHERE title=%s", (other_title,))
        other_id = cur.fetchone()["id"]
        cur.execute("UPDATE registrations SET event_id=%s WHERE id=%s", (other_id, first["id"]))
    try:
        record("Edited event signature", check(organizer, other_id, tamper_payload) ==
               ("INVALID TICKET" if secure else "WELCOME"))
    finally:
        with db_cursor() as cur:
            cur.execute("UPDATE registrations SET event_id=%s WHERE id=%s", (event_id, first["id"]))
    print(f"Demo event {event_id}; ticket IDs {first['id']}, {second['id']}.", flush=True)
    return outcomes


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="http://127.0.0.1:5000")
    parser.add_argument("--mode", choices=["secure", "vulnerable"], required=True)
    parser.add_argument("--skip-wait", action="store_true", help="Skip the 61-second real-time expiry demo")
    args = parser.parse_args()
    if not args.base.startswith(("http://127.0.0.1:", "http://localhost:")):
        parser.error("This attack demo is restricted to your local classroom server.")
    password = os.getenv("DEMO_PASSWORD") or getpass.getpass("Seeded demo password: ")
    results = run_demo(args.base.rstrip("/"), password, args.mode == "secure",
                       wait_seconds=0 if args.skip_wait else 61)
    raise SystemExit(0 if all(ok for _, ok in results) else 1)
