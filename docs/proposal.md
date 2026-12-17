# SecureEvent / quadGuard
**CS-353 Information Security — university event registration and check-in**

## Use case and core prototype
Students browse university events, reserve a place, display a ticket and cancel an unused reservation. Organizers create events, view their own attendee lists and admit a student at the door. Admins may manage any event. The backend is Flask with psycopg2 and PostgreSQL hosted on Supabase, accessed through the free IPv4 Session Pooler. Jinja templates provide the browser interface.

## Security goals and scope
Confidentiality: protect stored passwords with salted bcrypt and restrict tickets and attendee information to authorized users. Integrity: authenticate ticket ownership, event and flight fields; reject stale, modified or reused codes; validate input and use parameterized SQL. Availability: support the core flow with request limits, a capacity check under a database row lock and an offline flight fallback.

The three selected categories use **OWASP Top 10:2021** terminology: A02 Cryptographic Failures (with A04 Insecure Design for replay prevention), A01 Broken Access Control and A03 Injection. The application intentionally retains three before/after demonstrations controlled by SECURE_MODE: SQL injection at login, ticket-view IDOR, and missing ticket verification. Password hashing and role/organizer checks remain active in both modes.

## Innovation: flight-bound rotating tickets
Registration selects a public OpenSky callsign and ICAO24 identifier, or creates a local pseudo-flight if offline. A random ticket ID, event ID, user ID and the stored flight fields are signed with HMAC-SHA256. Each registration receives a separate 16-byte secret stored only in PostgreSQL. It generates a new eight-hex-character HMAC code each 30-second window. A server-generated QR encodes ticket ID, window and rotating code.

At the door, Flask verifies the stored signature, the rotating HMAC, a current ±1 window allowance and replay state. One conditional database UPDATE admits the ticket at most once. No flight lookup occurs during check-in. Flight data is public: cryptographic protection comes from server keys and ticket secrets, not aircraft identifiers. A live code can still be shared during its acceptance window.

## Features and responsibilities
| Member | Primary responsibility |
|---|---|
| Muhammad Abdullah Rishi [M1] | Core routes, PostgreSQL schema, event capacity, registration and cancellation |
| Muhammad Amein [M2] | bcrypt login, parameterized queries, roles, ownership, validation and supporting rate limits |
| Laiba Naeem [M3] | HMAC, rotating QR, flight binding, one-time check-in, STRIDE and demo evidence |

Every member studies security.py and the commented route checks, runs both demo modes and explains the security mapping. Deliverables include runnable code, migration and seed scripts, offline tests, real PostgreSQL/HTTP tests, threat analysis and before/after demo instructions. Account lockout, activity logging and role-changing UI are outside the final scope.
