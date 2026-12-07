-- Fresh database only. Existing installations use migrate.sql then reissue_tickets.py.
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    name VARCHAR(80) NOT NULL,
    email VARCHAR(120) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'student' CHECK (role IN ('student','organizer','admin'))
);
CREATE TABLE IF NOT EXISTS events (
    id SERIAL PRIMARY KEY,
    organizer_id INTEGER NOT NULL REFERENCES users(id),
    title VARCHAR(120) NOT NULL,
    description TEXT,
    event_date TIMESTAMP NOT NULL,
    capacity INTEGER NOT NULL CHECK (capacity BETWEEN 1 AND 5000),
    reg_deadline TIMESTAMP NOT NULL,
    CHECK (reg_deadline < event_date)
);
CREATE TABLE IF NOT EXISTS registrations (
    id SERIAL PRIMARY KEY,
    event_id INTEGER NOT NULL REFERENCES events(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    ticket_code VARCHAR(100) NOT NULL UNIQUE,
    callsign VARCHAR(8) NOT NULL,
    icao24 VARCHAR(6) NOT NULL,
    tsecret BYTEA NOT NULL CHECK (octet_length(tsecret)=16),
    last_window BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active','cancelled')),
    checked_in BOOLEAN NOT NULL DEFAULT FALSE,
    checked_in_at TIMESTAMP,
    UNIQUE (event_id,user_id)
);
CREATE INDEX IF NOT EXISTS registrations_user_idx ON registrations(user_id);
CREATE INDEX IF NOT EXISTS events_organizer_idx ON events(organizer_id);
CREATE INDEX IF NOT EXISTS registrations_ticket_lookup_idx
    ON registrations(event_id, (split_part(ticket_code,'.',1)));

-- Flask connects directly using psycopg2, not the Supabase browser Data API.
-- No public policies: anon/authenticated cannot read secrets through the API.
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE registrations ENABLE ROW LEVEL SECURITY;

-- Optional least-privilege setup: run as postgres in Supabase SQL Editor.
-- Replace the placeholder password privately; never commit the actual password.
-- CREATE ROLE secureevent_app LOGIN PASSWORD 'REPLACE_PRIVATELY';
-- GRANT USAGE ON SCHEMA public TO secureevent_app;
-- GRANT SELECT, INSERT ON users, events TO secureevent_app;
-- GRANT SELECT, INSERT, UPDATE ON registrations TO secureevent_app;
-- GRANT USAGE, SELECT ON SEQUENCE users_id_seq, events_id_seq, registrations_id_seq TO secureevent_app;
-- CREATE POLICY flask_users ON users FOR ALL TO secureevent_app USING (true) WITH CHECK (true);
-- CREATE POLICY flask_events ON events FOR ALL TO secureevent_app USING (true) WITH CHECK (true);
-- CREATE POLICY flask_registrations ON registrations FOR ALL TO secureevent_app USING (true) WITH CHECK (true);
-- These policies allow the trusted backend role; Flask enforces per-user permissions.
-- No DELETE, schema ownership, CREATE or DROP granted. Use postgres for migrations/seeding.
-- Then set DB_USER=secureevent_app.<project-ref> and DB_PASSWORD in .env; restart.
