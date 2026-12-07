# Security measure → CIA → OWASP
Uses **OWASP Top 10:2021** names/IDs, matching the course's chosen categories. Supporting measures are not counted as additional before/after attack categories.

| Implemented measure | CIA goal | OWASP item | Where in code |
|---|---|---|---|
| Salted bcrypt, cost 12, all modes; reject passwords over 72 UTF-8 bytes | C | A02 Cryptographic Failures | security.py: hash_password, check_password; app.py: register/login; seed.py |
| HMAC-SHA256 binds ticket ID, event, owner, callsign and ICAO24 | I | A02 Cryptographic Failures | security.py: ticket_signature, make_ticket, verify_ticket |
| Random per-ticket 16-byte secret, never returned to browser | C/I | A02 Cryptographic Failures | app.py: register_event, ticket_code; registrations.tsecret |
| Rotating code, 30s windows, constant-time HMAC comparisons | I | A02 / A04 Insecure Design | security.py: rotating_code, verify_payload |
| Replay check and atomic one-time admission | I | A04 Insecure Design | security.py: verify_payload; app.py: checkin conditional UPDATE |
| Login and role decorators; signup always student | C/I | A01 Broken Access Control | security.py: login_required, role_required; app.py: register |
| Ticket view/code/cancellation ownership | C/I | A01 Broken Access Control | app.py: load_ticket, ticket_code, cancel_ticket |
| Organizer owns event; explicit admin override | C/I | A01 Broken Access Control | app.py: owned_event, attendees, checkin |
| Parameterized queries (unsafe login is the only SQL demo exception) | C/I | A03 Injection | app.py and seed.py: cursor.execute with parameters |
| Server-side bounds, date checks, strict payload parsing | I | A03 Injection / A04 Insecure Design | security.py: validate_registration, validate_event, parse_payload; app.py description limit |
| Jinja HTML escaping; QR payload assigned through textContent | C/I | A03 Injection, supporting | templates/*.html; templates/ticket.html |
| Event row lock, UNIQUE(event_id,user_id), capacity check | I/A | A04 Insecure Design | app.py: register_event; schema.sql |
| Endpoint request limits | A | Supporting A04; not a separate OWASP demo | app.py: Limiter and decorators; polling endpoint 900/hour |
| HttpOnly, SameSite=Lax, configurable Secure, 30-minute signed cookie | C/I | Supporting A01/A02 | app.py configuration; config.py |
| Clear session on successful login | C/I | Supporting A01 | app.py: login |
| No-store ticket responses | C | Supporting A01 | app.py: private_responses |
| Required env signing keys; no default keys in source | C/I | Supporting A02 | config.py; .gitignore |
| TLS to PostgreSQL, short connection timeout | C/A | Supporting A02/A04 | db.py: get_db |
| RLS enabled, no public API policies in fresh schema | C/I | Supporting A01 | schema.sql and migrate.sql; direct backend role handles Flask authorization |
| Optional flight API with offline fallback | A | Supporting A04 | flights.py: fetch_flight |

The least-privilege backend role is an **optional commented setup**, not an active protection until applied. Its table policies authorize the backend role, not individual Flask users. The default postgres connection is privileged. Existing databases must apply the migration to obtain the new schema/RLS settings.

SECURE_MODE=false disables only login query safety, HTML ticket ownership, and ticket authenticity/freshness/one-time verification. It does not disable bcrypt, role boundaries, organizer ownership, cancellation ownership or request limiting.
