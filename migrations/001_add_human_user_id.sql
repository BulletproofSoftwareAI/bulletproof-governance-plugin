-- 001_add_human_user_id.sql
--
-- PRD 18 REQ-RCA-001/002/004: Human Attribution.
-- Every audit event must be traceable to an authenticated human identity.
--
-- Adds nullable `human_user_id TEXT` column to audit_events. The application
-- (audit_bus.py:_build_event) ALWAYS supplies a value, so the application
-- contract enforces non-null even though the schema is nullable. This avoids
-- a destructive table rebuild on hot governance audit DBs.
--
-- Reserved sentinel values:
--   'system'                   — background job, scheduler-fired, or agent
--                                autonomous action with no orchestrating human.
--   'legacy_pre_attribution'   — pre-migration row (gap auditable for
--                                regulator queries).
--   <any other string>         — authenticated principal (OIDC user.sub or
--                                similar stable identifier).
--
-- This file is documentation / manual-run companion. The same logic runs
-- automatically and idempotently in audit_bus.py:_apply_human_user_id_migration()
-- on every container start.
--
-- Idempotency note: SQLite does NOT support `ALTER TABLE ... ADD COLUMN IF
-- NOT EXISTS`. The application performs the equivalent check via
-- `PRAGMA table_info(audit_events)` before issuing the ALTER. To run this
-- script manually on a database that does NOT yet have the column:
--
--     PRAGMA table_info(audit_events);
--     -- if 'human_user_id' is missing:
--     ALTER TABLE audit_events ADD COLUMN human_user_id TEXT;
--     UPDATE audit_events SET human_user_id = 'legacy_pre_attribution'
--      WHERE human_user_id IS NULL;

BEGIN TRANSACTION;

ALTER TABLE audit_events ADD COLUMN human_user_id TEXT;

UPDATE audit_events
   SET human_user_id = 'legacy_pre_attribution'
 WHERE human_user_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_audit_human_user
    ON audit_events(human_user_id);

COMMIT;
