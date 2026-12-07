# SecureEvent threat analysis
Scope: the secure configuration. Deliberate demo weaknesses are enabled only by SECURE_MODE=false.

## System and trust boundaries
```mermaid
flowchart LR
  U["Student / organizer browser"]
  F["Flask application"]
  D[("PostgreSQL · Supabase")]
  O["OpenSky public API"]
  U -->|"Credentials, event requests, scanned payload"| F
  F -->|"Signed session cookie, owned ticket QR"| U
  F -->|"Parameterized SQL · TLS · psycopg2"| D
  D -->|"Users, events, ticket secrets and state"| F
  F -->|"Registration only · HTTPS · short timeout"| O
  O -->|"Public callsign and ICAO24 or local fallback"| F
```
The browser is untrusted. Flask alone holds the signing keys and accesses the database. OpenSky input is external and validated; it is not proof of attendee identity. Browser-to-Flask traffic is HTTP in the local demo; HTTPS is a deployment requirement. Database tables have RLS enabled without public Data API policies in schema.sql.

## Assets and attackers
Assets: bcrypt password hashes; attendee names/emails; event reservations; static ticket signatures; rotating payloads; per-ticket tsecret; SECRET_KEY and TICKET_KEY; one-time check-in state; service availability.

Attackers: an unauthenticated outsider, a malicious student, a malicious organizer seeking another organizer's attendee data, and a network sniffer. A stolen backend signing key or compromised backend database role is outside the protection offered by these application checks.

## Threats linked to implemented defences
OWASP labels below use the 2021 edition.

| Asset | STRIDE | How it could happen | Defence in project (file/function) | OWASP item |
|---|---|---|---|---|
| Ticket event, owner and flight binding | T | Attacker guesses a code or edits event, callsign or aircraft data | security.py: make_ticket, ticket_signature, verify_ticket; app.py: checkin verifies stored fields | A02 Cryptographic Failures |
| Rotating payload | S/T | Someone presents a saved screenshot as the attendee | security.py: rotating_code and verify_payload accept only current ±1 windows; app.py: ticket_code requires student ownership. Reduces stale sharing, does not prevent live sharing | A02 / A04 Insecure Design |
| Admission state | T | Same ticket is scanned twice or simultaneously | verify_payload rejects last_window replay; app.py: checkin uses conditional UPDATE on checked_in, status and last_window | A04 Insecure Design |
| Ticket and attendee PII | I | Student changes ticket ID, or organizer requests another event's attendees | app.py: load_ticket ownership query; owned_event validates organizer ownership; code endpoint always enforces ownership | A01 Broken Access Control |
| Privileged operations | E | Student calls organizer routes or submits role=admin at signup | security.py: role_required; app.py: register hardcodes student. Admin has no separate role-editing routes | A01 Broken Access Control |
| Users and application data | T/I/E | Login SQL is altered by injected email text | app.py: login uses bound parameters in secure mode; all other queries remain parameterized in both modes | A03 Injection |
| Passwords | I | Attacker obtains the users table | security.py: hash_password uses bcrypt cost 12 and unique salts; check_password verifies hashes. Weak passwords remain susceptible to offline guessing | A02 Cryptographic Failures |
| Registration/check-in availability | D | Repeated requests consume workers and database connections | app.py: Limiter, login 10/min, event registration 20/min, check-in 60/min, default 200/hour; flights.py fallback prevents upstream failure from blocking registration | Supporting A04 Insecure Design |

Repudiation is not addressed: there is no audit log. A network sniffer can still observe local HTTP traffic. HttpOnly and SameSite do not encrypt that traffic; SESSION_COOKIE_SECURE is available for HTTPS deployment. Rate limiting is a partial defence, not protection against distributed denial of service.
