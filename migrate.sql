-- Existing SecureEvent database: back up first; stop Flask during migration.
-- Removes the requested obsolete audit history and lockout state.
-- Run using the schema-owner connection in Supabase SQL Editor.
BEGIN;
DROP TABLE IF EXISTS audit_log;
ALTER TABLE users DROP COLUMN IF EXISTS failed_attempts;
ALTER TABLE users DROP COLUMN IF EXISTS locked_until;
-- Nullable during migration: SQL cannot sign old tickets without TICKET_KEY.
ALTER TABLE registrations ADD COLUMN IF NOT EXISTS callsign VARCHAR(8);
ALTER TABLE registrations ADD COLUMN IF NOT EXISTS icao24 VARCHAR(6);
ALTER TABLE registrations ADD COLUMN IF NOT EXISTS tsecret BYTEA;
ALTER TABLE registrations ADD COLUMN IF NOT EXISTS last_window BIGINT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS registrations_user_idx ON registrations(user_id);
CREATE INDEX IF NOT EXISTS events_organizer_idx ON events(organizer_id);
CREATE INDEX IF NOT EXISTS registrations_ticket_lookup_idx
    ON registrations(event_id, (split_part(ticket_code,'.',1)));
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE registrations ENABLE ROW LEVEL SECURITY;
COMMIT;
-- Required next: python reissue_tickets.py (SECURE_MODE=true, FLIGHT_API_ENABLED=false).
-- This signs legacy tickets and fills per-ticket secrets; old screenshots stop working.
-- It preserves cancellation and check-in state; it does not grant a second entry.
-- After backfill:
-- ALTER TABLE registrations ALTER COLUMN callsign SET NOT NULL;
-- ALTER TABLE registrations ALTER COLUMN icao24 SET NOT NULL;
-- ALTER TABLE registrations ALTER COLUMN tsecret SET NOT NULL;
-- ALTER TABLE registrations ADD CONSTRAINT registrations_secret_length CHECK (octet_length(tsecret)=16);
-- Use the optional least-privilege block in schema.sql if a backend role is desired.
