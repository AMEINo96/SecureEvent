# SecureEvent / quadGuard
CS-353 Information Security · Flask + psycopg2 + PostgreSQL (Supabase).

Students register for events and show a flight-bound rotating QR at check-in. Organizers manage their own events; admins can manage all events. The three chosen categories use **OWASP Top 10:2021** terminology: A02 Cryptographic Failures (+ A04 Insecure Design), A01 Broken Access Control and A03 Injection.

## Setup
Use Python 3.11 or 3.12 for the pinned original psycopg2/bcrypt wheels.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_hex(32)); print(secrets.token_hex(32))"
```

Put the two independently generated values into SECRET_KEY and TICKET_KEY. Fill DB_HOST, DB_PORT, DB_USER, DB_PASSWORD and DB_NAME from Supabase's **Session Pooler** connection details. Keep the free IPv4 pooler, normally port 5432; no paid IPv4 add-on is needed.

| Variable | Purpose / default |
|---|---|
| DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME | PostgreSQL pooler connection; TLS required |
| SECRET_KEY | Flask signed-session key, required, random 32+ characters |
| TICKET_KEY | Independent HMAC key, required, random 32+ characters |
| SECURE_MODE | true by default; false enables only the three classroom weaknesses |
| FLIGHT_API_ENABLED | **false by default** for reliable offline demos |
| FLIGHT_API_PROVIDER | `flightradar24` for FR24; `opensky` retains the original source |
| FR24_API_TOKEN | Private bearer token from an active Flightradar24 **API** subscription |
| SESSION_COOKIE_SECURE | false for local HTTP; true when served over HTTPS |
| OPENSKY_CLIENT_ID, OPENSKY_CLIENT_SECRET | Optional OAuth2 client credentials |
| OPENSKY_ACCESS_TOKEN | Optional current bearer token instead of client credentials |
| DEMO_PASSWORD | Optional local seed/demo password; otherwise requested privately |

No OpenSky credentials are required with FLIGHT_API_ENABLED=false. It generates a QG + three-digit callsign and random six-hex ICAO24. With the flag true, optional OAuth2 credentials authenticate the API call; failures, malformed data, empty results and timeouts fall back automatically. Requests share a three-second timeout budget, though DNS/socket behaviour can exceed an exact wall-clock deadline. Check-in never calls OpenSky. See the [official OpenSky authentication documentation](https://openskynetwork.github.io/opensky-api/rest.html#authentication).

### Flightradar24 live connection
For the project's free live source, use OpenSky instead:
```ini
FLIGHT_API_ENABLED=true
FLIGHT_API_PROVIDER=opensky
```
No credentials are required for the anonymous current-aircraft endpoint while it is available and within its request allowance. This is the provider specified by the project brief. Run `python check_flight_api.py` to verify a real API response; it never treats a generated fallback as live data. Restart Flask, then register for a new event to obtain a live callsign/ICAO24. Existing tickets keep their signed fields. On API failure or exhausted allowance, registration retains the required offline fallback. The paid FR24 option below is optional.

Obtain a token in **Key management** at the [Flightradar24 API portal](https://fr24api.flightradar24.com). API access requires its own active subscription; a Flightradar24 website/app subscription is separate. See [authentication](https://fr24api.flightradar24.com/docs/authentication) and [getting started](https://fr24api.flightradar24.com/docs/getting-started).

Set these values privately in `.env`:
```ini
FLIGHT_API_ENABLED=true
FLIGHT_API_PROVIDER=flightradar24
FR24_API_TOKEN=YOUR_PRIVATE_API_TOKEN
```
Run `python check_flight_api.py`. It reports CONNECTED only after receiving a valid callsign/ICAO24 pair from the real FR24 endpoint. Missing tokens, denied permissions, exhausted credits, malformed data and timeouts produce an explicit failure with a nonzero exit code. It never reports a generated fallback as live data and never prints the token.

Restart Flask after configuring the token, then register for a new event. The server requests `/api/live/flight-positions/full` with a limited sample, using Bearer authentication and `Accept-Version: v1`. It stores the aircraft's `callsign` and `hex` (ICAO24), not the FR24 flight ID, in the existing signed ticket fields. No database migration is needed. Existing tickets retain their original signed flight fields; changing those fields manually invalidates their signatures.

Each new registration makes a provider request that can consume API credits. If FR24 fails, registration still uses the pseudo-flight fallback as required by the original prototype; use the diagnostic to distinguish real connectivity from fallback. This integrates flight metadata at registration, not a continuously updating radar map. Check-in never contacts either flight provider.

### Database
For a fresh database, run schema.sql in Supabase SQL Editor. For an existing database:
1. Back up the database and stop Flask.
2. Run migrate.sql. It removes audit_log and lockout columns and adds nullable flight fields for legacy rows.
3. Set SECURE_MODE=true and run `python reissue_tickets.py`. It fills missing/invalid fields locally without OpenSky and preserves cancelled/used state.
4. Run the final NOT NULL and secret-length constraint statements listed in migrate.sql after backfill.
5. Old plaintext demo passwords are not accepted as secure credentials. Reset those accounts to bcrypt hashes using the shared hash_password function if any remain.

The optional least-privilege role and backend-only RLS policies are commented in schema.sql, with pooler username instructions. It is not enabled automatically. Fresh tables use RLS without browser Data API policies; Flask uses a trusted direct SQL connection. See [Supabase RLS documentation](https://supabase.com/docs/guides/database/postgres/row-level-security).

### Seed and run
```powershell
python seed.py
python app.py
```
Open [SecureEvent](http://127.0.0.1:5000). seed.py creates four accounts with the password you supply; existing users are not overwritten:

| Email | Role |
|---|---|
| demo.admin@secureevent.local | admin |
| demo.organizer@secureevent.local | organizer |
| demo.student1@secureevent.local | student |
| demo.student2@secureevent.local | student |

Public signup always creates a student. There is no role-selection or role-changing UI.

## Before/after demonstrations
Edit SECURE_MODE in .env and **restart Flask**. Shell environment variables take precedence over .env. Keep FLIGHT_API_ENABLED=false. Run one mode at a time using the same DB settings as the server:

```powershell
# With SECURE_MODE=false and a restarted server:
python demo_attacks.py --mode vulnerable
# Then set SECURE_MODE=true, restart and run:
python demo_attacks.py --mode secure
```

The script uses the seeded organizer and two students, creates its own future events and registrations, and checks actual HTTP responses. It modifies only its newly created ticket's flight/event fields for tamper checks, restoring them in finally blocks. Demo events remain for inspection. It prints PASS/FAIL and exits nonzero if expectations fail. Wait 60 seconds or restart between repeated runs if the login limiter returns 429. --skip-wait omits the real-time expiry demonstration.

| Demo | Vulnerable mode | Secure mode |
|---|---|---|
| Login email `' OR '1'='1' --`, wrong password | Login bypass | Generic error |
| Student opens another student's /tickets/id | Ticket shown | 404 |
| Guessed event_id*1000+user_id at the door | WELCOME | INVALID TICKET |
| Immediate repeat of a valid code | WELCOME again | ALREADY USED |
| Same screenshot after 61 seconds | WELCOME | EXPIRED CODE |
| Stored flight or event edited without re-signing | WELCOME | INVALID TICKET |
| Student opens organizer page (supporting check) | 403 | 403 |

The insecure door admits any string by design. Code issuance remains student/owner-only even in vulnerable mode. Ticket formats differ between modes: use fresh demo registrations, or reissue legacy/vulnerable tickets with reissue_tickets.py before using them in secure mode.

For screenshots, use the printed event/ticket IDs to show the mode banner, IDOR response and door results. For a manual secure demonstration, log in as student two, open the ticket and copy its displayed payload into the organizer's check-in page in a separate browser session. Capture WELCOME, immediate ALREADY USED and EXPIRED CODE after 61 seconds. No camera scanner is bundled; a QR reader that pastes text or the plain input field works.

## Tests
Unit/route tests need neither PostgreSQL nor OpenSky. Flight calls are mocked or disabled.
```powershell
$env:SECURE_MODE='false'
python -m pytest -q
$env:SECURE_MODE='true'
python -m pytest -q
```
Both suites explicitly exercise secure and vulnerable boundaries.

Optional PostgreSQL + HTTP tests require the configured DB role to create schemas:
```powershell
$env:RUN_DB_TESTS='true'
python -m pytest tests/test_integration.py -q -s
$env:RUN_DB_TESTS='false'
```
These create randomly named test schemas, seed them, start a real loopback HTTP server in each mode, run the attack script (including each 61-second wait), then drop only those generated schemas. Public application rows are untouched.

## Security design and limitations
- Static signature: HMAC-SHA256(TICKET_KEY, tid|event_id|user_id|callsign|icao24), first 24 hex characters.
- Rotating code: HMAC-SHA256(tsecret, tid|window), first 8 hex characters. Payload is tid.window.code; tsecret never leaves the backend.
- Windows last 30 seconds, with current ±1 accepted. A captured current code can remain valid roughly 30–60 seconds, depending on capture time. The countdown shows rotation time, not the full skew allowance.
- One conditional PostgreSQL update consumes the ticket. Replaying the same window or racing scans cannot admit it twice.
- Flight fields are public metadata. Security comes from keys. Rotation does not prevent live sharing, relay or the wrong person redeeming a shared code first.
- Eight hex characters provide a 32-bit online guessing space; rate limiting supports this control.
- Limiter storage is single-process memory and resets on restart. Default 200/hour; login POST 10/min, registration 20/min, check-in 60/min. The owned code endpoint uses 900/hour instead of the default to allow 5-second polling.
- Flask sessions are signed client-side cookies, not encrypted or server-stored. Keys/tsecret are never placed in cookies. Sessions last 30 minutes with sliding renewal.
- No HTTPS locally, no MFA, no email verification, no account lockout, no audit log and no dedicated CSRF tokens. SameSite=Lax is partial CSRF mitigation. Logout remains GET.
- Event datetimes use the server's local time; run the classroom server in Asia/Karachi and keep its clock correct.
- Migration and the optional least-privilege role must be applied to an existing deployed database separately; changing files does not change that database.

## Course documents
- [Proposal](docs/proposal.md)
- [STRIDE threats and diagram](docs/threat_analysis.md)
- [CIA/OWASP mapping](docs/owasp_mapping.md)
- [Verification and course checklist](docs/verification.md)
- [Changed-file inventory](docs/changed_files.md)

<<<<<<< Updated upstream
Team: Muhammad Abdullah Rishi (core/DB), Muhammad Amein (authentication/access), Laiba Naeem (tickets/threats/tests). Security comments explain each check for the viva.
=======
**Honest limitations** (for report):
- No HTTPS in local demo (cookies need `Secure` flag in production)
- No email verification
- No CSRF tokens (add Flask-WTF as optional extra)
- Rate-limit counters held in memory (reset on restart)
- No MFA

**Optional extras if time allows:**
- CSRF protection with Flask-WTF
- Fernet encryption of attendee data
- HTTPS with a self-signed certificate

---

## 🔎 STRIDE Threat Table

| Asset | STRIDE | Attack | Defence | OWASP |
|---|---|---|---|---|
| Login | Spoofing | Repeated password guessing | Lockout + rate limiting | Authentication Failures |
| Session | Spoofing | Stolen/fixed session cookie | HttpOnly, SameSite, session.clear() on login | Authentication Failures |
| Tickets | Tampering | Edit or guess a ticket code | HMAC-signed codes, server-side verification | Cryptographic Failures |
| Event data | Tampering | SQL injection in form fields | Parameterized queries + validation | Injection |
| Audit log | Repudiation | User denies action | Insert-only log with user, action, time, IP | Logging & Monitoring Failures |
| Attendee data | Information disclosure | Change ticket ID in URL | Ownership check in query | Broken Access Control |
| Passwords | Information disclosure | Database leak | bcrypt hashing | Cryptographic Failures |
| Endpoints | Denial of service | Request flooding | Rate limiting, capacity cap | Insecure Design |
| Admin pages | Elevation of privilege | Student visits admin URL | Role decorators from server session | Broken Access Control |
>>>>>>> Stashed changes
