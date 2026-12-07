# Verification and course checklist
Date: 7 December 2026 (Asia/Karachi).

## Environment
A local Python 3.11 virtual environment (.venv) was created and installed from requirements.txt, including Flask 3.0.3, Flask-Limiter 3.7.0, bcrypt 4.1.3 and psycopg2-binary 2.9.9. PostgreSQL tests use the configured Supabase session pooler and generated temporary schemas. OpenSky is disabled; local .env explicitly has FLIGHT_API_ENABLED=false. No OpenSky credentials were present.

## Test evidence
- Unit/route suite with SECURE_MODE=false: **60 passed**, five opt-in database tests skipped.
- Unit/route suite with SECURE_MODE=true: **60 passed**, five opt-in database tests skipped.
- Final pinned-environment PostgreSQL/HTTP run: **5 passed in 219.97 seconds**. Includes both modes, real 61-second expiry waits, migration/reissue, simultaneous scans and the registration/cancellation workflow.
- Dependency consistency, Python compilation, template compilation and Git whitespace checks passed. Local secret values were absent from repository files.
- Live flight fetching was not tested against OpenSky. Success, malformed data, offline behaviour and timeout fallback are covered with mocks.

The live HTTP cases start Flask behind a real loopback WSGI server and execute demo_attacks.py against it. Each mode includes a real 61-second pause, not a simulated clock. Tests use random test signing keys and disposable fixture passwords. Temporary schema cleanup is performed in finally blocks.

| Observation | Vulnerable mode | Secure mode |
|---|---|---|
| SQL-injection login payload | Redirected into application | Generic login error |
| Another student's ticket HTML | 200 | 404 |
| Student organizer access | 403 | 403 |
| Guessed numeric code | WELCOME | INVALID TICKET |
| Valid first scan | WELCOME | WELCOME |
| Immediate reuse | WELCOME | ALREADY USED |
| Same payload after 61 seconds | WELCOME | EXPIRED CODE |
| Flight field changed without re-signing | WELCOME | INVALID TICKET |
| Event field changed without re-signing | WELCOME | INVALID TICKET |

Additional tests cover bcrypt verification and byte limits; static HMAC tampering; current ±1 windows; malformed codes; SQL parameter binding; student-only signup; organizer ownership; sessions/cookies; request limits; SVG QR creation without secret disclosure; cancelled-ticket code refusal; capacity and deadline refusal; re-registration; admin event access; migration repeatability; and simultaneous door scans.

## Course requirement checklist
| Course requirement | Status | Implemented evidence |
|---|---|---|
| Working core feature beyond login | Met in isolated test deployment | app.py event creation/listing, registration, attendee list, cancellation and check-in; tests/test_integration.py |
| At least two CIA goals | Met | Confidentiality: bcrypt/ownership; Integrity: HMAC/atomic admission; Availability: supporting request limits/fallback |
| At least three security features, one beyond hashing | Met | security.py and app.py: bcrypt, HMAC/rotation, RBAC/ownership, parameterized queries, one-time admission |
| At least two OWASP items with before/after demonstrations | Met: three selected categories | demo_attacks.py; README demo table; tests/test_integration.py |
| STRIDE diagram, assets, attackers and 5–8 implemented threats | Met: eight threats | docs/threat_analysis.md, Mermaid diagram and defence-linked table |
| Security measure → CIA → OWASP table | Met | docs/owasp_mapping.md |
| Clear security comments for viva explanation | Met in code; student understanding needs viva preparation | security.py functions and app.py authorization/transaction comments; docs/proposal.md team roles |
| Stack stays Flask + psycopg2 + PostgreSQL | Met | requirements.txt, db.py and schema.sql |

## Deployment and submission boundary
On 7 December 2026, the public Supabase database was migrated after the user requested completion. A private SQL backup of the four application tables was saved outside the repository and verified by restoring into a temporary schema in a rolled-back transaction. The backup contains 19 users, 7 events, 22 registrations and 21 audit records. The migration removed the audit table and lockout columns, reissued all 22 original tickets, and applied NOT NULL and 16-byte secret constraints. Original cancellation status, check-in status and check-in timestamps were verified unchanged. Four demo accounts were seeded without overwriting existing users. No legacy non-bcrypt password records were found. The local application is configured for secure mode with offline flight fallback.

The optional least-privilege app role remains commented; it is not claimed as active. OpenSky OAuth credentials are optional, and none are needed for the configured offline demo. HTTPS, MFA, CSRF tokens, audit logging and lockout are outside this scope. Browser screenshot capture and the final PDF report remain submission tasks; the scripted evidence and source documents are ready.

## Review notes
- The code endpoint uses 900 requests/hour to permit polling every five seconds. Other endpoints retain the default 200/hour and the specified endpoint limits.
- Flight data is public; HMAC keys provide the protection. Live sharing within the accepted window remains possible.
- The conditional admission update checks ticket_code as well as status, last_window and checked_in, preventing a stale scan from consuming a newly reissued registration.
- .agents and skills-lock.json were removed from Git tracking and ignored, but retained locally.
- Full file inventory: docs/changed_files.md.

## Migrated database smoke test
The real HTTP secure-mode demo completed successfully against the migrated public database: SQL injection blocked, ticket IDOR 404, student organizer access 403, guessed code rejected, first admission accepted, immediate replay blocked, old payload expired after 61 seconds, edited flight rejected and edited event rejected. Demo event 8 and ticket IDs 23/24 remain for inspection. Original events and registrations were preserved.
