# Changed-file inventory

Relative paths are from the project root. Removed tooling files remain on disk but are ignored and removed from Git tracking.

## Added (14)

- `docs/changed_files.md`
- `docs/owasp_mapping.md`
- `docs/proposal.md`
- `docs/threat_analysis.md`
- `docs/verification.md`
- `flights.py`
- `migrate.sql`
- `reissue_tickets.py`
- `seed.py`
- `tests/conftest.py`
- `tests/test_flights.py`
- `tests/test_integration.py`
- `tests/test_routes.py`
- `tests/test_security.py`

## Changed (18)

- `.env.example`
- `.gitignore`
- `README.md`
- `app.py`
- `config.py`
- `db.py`
- `demo_attacks.py`
- `requirements.txt`
- `schema.sql`
- `security.py`
- `templates/403.html`
- `templates/404.html`
- `templates/429.html`
- `templates/base.html`
- `templates/checkin.html`
- `templates/events.html`
- `templates/register.html`
- `templates/ticket.html`

## Deleted from the repository (43)

- `.agents/skills/supabase-postgres-best-practices/CHANGELOG.md`
- `.agents/skills/supabase-postgres-best-practices/SKILL.md`
- `.agents/skills/supabase-postgres-best-practices/references/_contributing.md`
- `.agents/skills/supabase-postgres-best-practices/references/_sections.md`
- `.agents/skills/supabase-postgres-best-practices/references/_template.md`
- `.agents/skills/supabase-postgres-best-practices/references/advanced-full-text-search.md`
- `.agents/skills/supabase-postgres-best-practices/references/advanced-jsonb-indexing.md`
- `.agents/skills/supabase-postgres-best-practices/references/conn-idle-timeout.md`
- `.agents/skills/supabase-postgres-best-practices/references/conn-limits.md`
- `.agents/skills/supabase-postgres-best-practices/references/conn-pooling.md`
- `.agents/skills/supabase-postgres-best-practices/references/conn-prepared-statements.md`
- `.agents/skills/supabase-postgres-best-practices/references/data-batch-inserts.md`
- `.agents/skills/supabase-postgres-best-practices/references/data-n-plus-one.md`
- `.agents/skills/supabase-postgres-best-practices/references/data-pagination.md`
- `.agents/skills/supabase-postgres-best-practices/references/data-upsert.md`
- `.agents/skills/supabase-postgres-best-practices/references/lock-advisory.md`
- `.agents/skills/supabase-postgres-best-practices/references/lock-deadlock-prevention.md`
- `.agents/skills/supabase-postgres-best-practices/references/lock-short-transactions.md`
- `.agents/skills/supabase-postgres-best-practices/references/lock-skip-locked.md`
- `.agents/skills/supabase-postgres-best-practices/references/monitor-explain-analyze.md`
- `.agents/skills/supabase-postgres-best-practices/references/monitor-pg-stat-statements.md`
- `.agents/skills/supabase-postgres-best-practices/references/monitor-vacuum-analyze.md`
- `.agents/skills/supabase-postgres-best-practices/references/query-composite-indexes.md`
- `.agents/skills/supabase-postgres-best-practices/references/query-covering-indexes.md`
- `.agents/skills/supabase-postgres-best-practices/references/query-index-types.md`
- `.agents/skills/supabase-postgres-best-practices/references/query-missing-indexes.md`
- `.agents/skills/supabase-postgres-best-practices/references/query-partial-indexes.md`
- `.agents/skills/supabase-postgres-best-practices/references/schema-constraints.md`
- `.agents/skills/supabase-postgres-best-practices/references/schema-data-types.md`
- `.agents/skills/supabase-postgres-best-practices/references/schema-foreign-key-indexes.md`
- `.agents/skills/supabase-postgres-best-practices/references/schema-lowercase-identifiers.md`
- `.agents/skills/supabase-postgres-best-practices/references/schema-partitioning.md`
- `.agents/skills/supabase-postgres-best-practices/references/schema-primary-keys.md`
- `.agents/skills/supabase-postgres-best-practices/references/security-privileges.md`
- `.agents/skills/supabase-postgres-best-practices/references/security-rls-basics.md`
- `.agents/skills/supabase-postgres-best-practices/references/security-rls-performance.md`
- `.agents/skills/supabase/CHANGELOG.md`
- `.agents/skills/supabase/SKILL.md`
- `.agents/skills/supabase/assets/feedback-issue-template.md`
- `.agents/skills/supabase/references/skill-feedback.md`
- `skills-lock.json`
- `templates/admin_users.html`

## Local configuration and runtime

- `.env`: set `FLIGHT_API_ENABLED=true` for live provider integration, or `false` for offline demos, and set `SESSION_COOKIE_SECURE=false` for local HTTP.
- `.venv/`: Python 3.11 environment created and dependencies installed; ignored by Git.
