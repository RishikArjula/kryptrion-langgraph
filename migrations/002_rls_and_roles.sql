-- KRYPTRION LangGraph AI Engine — Migration 002: Row Level Security (RLS) & Runtime Role Grants (soc_engine)
-- Target: Supabase-hosted PostgreSQL (isolated `soc_engine` schema)
--
-- Required Roles & Provisioning (run out-of-band by DBA/Supabase admin; NEVER embed passwords here):
--   1. Migration / Table Owner role (e.g. `postgres` / `supabase_admin`):
--      Owns the `soc_engine` schema and tables and runs migrations. Never used by FastAPI at runtime.
--   2. Runtime role `kryptrion_engine_runtime`:
--      Must be created out-of-band BEFORE running this migration:
--        CREATE ROLE kryptrion_engine_runtime
--            WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION
--            PASSWORD '<provisioned-via-secret-manager>';
--      - Must NOT own `soc_engine` or any table in `soc_engine`.
--      - Must NOT have `SUPERUSER` or `BYPASSRLS`.
--      - FastAPI sets `SELECT set_config('app.current_tenant_id', '<verified_jwt_tenant_id>', true)`
--        inside each transaction before executing tenant-scoped queries.
--
-- Fail-closed behavior:
--   `NULLIF(btrim(current_setting('app.current_tenant_id', true)), '')` evaluates to NULL when
--   `app.current_tenant_id` is unset, empty, or whitespace-only. Because `tenant_id = NULL`
--   evaluates to UNKNOWN (false) in SQL, all SELECT/INSERT operations fail closed when tenant
--   context is absent.

BEGIN;

-- Preflight safety checks: verify owner execution, soc_engine tables, and least-privilege runtime role
DO $$
DECLARE
    v_table_count INTEGER;
    v_bad_owner_count INTEGER;
    v_membership_count INTEGER;
    v_role_flags RECORD;
BEGIN
    IF current_user IN ('kryptrion_engine_runtime', 'anon', 'authenticated') THEN
        RAISE EXCEPTION 'Migration 002 must not be executed as restricted role %.', current_user;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'soc_engine') THEN
        RAISE EXCEPTION 'Schema soc_engine does not exist. Run 001_initial_schema.sql first.';
    END IF;

    SELECT count(*)
      INTO v_table_count
      FROM pg_tables
     WHERE schemaname = 'soc_engine'
       AND tablename IN (
           'workflow_runs',
           'alerts',
           'investigation_results',
           'threat_intel_results',
           'incident_response_recommendations',
           'detection_recommendations',
           'governance_assessments',
           'audit_events'
       );

    IF v_table_count <> 8 THEN
        RAISE EXCEPTION 'Expected 8 tables in soc_engine, found %.', v_table_count;
    END IF;

    SELECT count(*)
      INTO v_bad_owner_count
      FROM pg_tables
     WHERE schemaname = 'soc_engine'
       AND tablename IN (
           'workflow_runs',
           'alerts',
           'investigation_results',
           'threat_intel_results',
           'incident_response_recommendations',
           'detection_recommendations',
           'governance_assessments',
           'audit_events'
       )
       AND tableowner <> current_user;

    IF v_bad_owner_count > 0 THEN
        RAISE EXCEPTION 'All soc_engine tables must be owned by %; found % with unexpected ownership.',
            current_user, v_bad_owner_count;
    END IF;

    SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication
      INTO v_role_flags
      FROM pg_roles
     WHERE rolname = 'kryptrion_engine_runtime';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Role kryptrion_engine_runtime does not exist. Create it out-of-band before running Migration 002.';
    END IF;

    IF v_role_flags.rolsuper
        OR v_role_flags.rolcreatedb
        OR v_role_flags.rolcreaterole
        OR v_role_flags.rolbypassrls
        OR v_role_flags.rolreplication THEN
        RAISE EXCEPTION 'Role kryptrion_engine_runtime has prohibited elevated privileges.';
    END IF;

    -- Reject any direct or inherited role membership (prevents both INHERIT and SET ROLE escalation)
    SELECT count(*)
      INTO v_membership_count
      FROM pg_auth_members m
      JOIN pg_roles member_role ON member_role.oid = m.member
     WHERE member_role.rolname = 'kryptrion_engine_runtime'
       AND m.roleid <> m.member;

    IF v_membership_count > 0 THEN
        RAISE EXCEPTION 'Role kryptrion_engine_runtime must not hold any direct or inherited role memberships (found %).',
            v_membership_count;
    END IF;
END
$$;

-- Revoke default PUBLIC privileges on soc_engine schema and tables (leaves `public` and `rag` untouched)
REVOKE ALL ON SCHEMA soc_engine FROM PUBLIC;
REVOKE ALL ON TABLE
    soc_engine.workflow_runs,
    soc_engine.alerts,
    soc_engine.investigation_results,
    soc_engine.threat_intel_results,
    soc_engine.incident_response_recommendations,
    soc_engine.detection_recommendations,
    soc_engine.governance_assessments,
    soc_engine.audit_events
FROM PUBLIC;

-- Explicitly deny Supabase `anon` and `authenticated` roles on soc_engine schema and tables
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON SCHEMA soc_engine FROM anon;
        REVOKE ALL ON TABLE
            soc_engine.workflow_runs,
            soc_engine.alerts,
            soc_engine.investigation_results,
            soc_engine.threat_intel_results,
            soc_engine.incident_response_recommendations,
            soc_engine.detection_recommendations,
            soc_engine.governance_assessments,
            soc_engine.audit_events
        FROM anon;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON SCHEMA soc_engine FROM authenticated;
        REVOKE ALL ON TABLE
            soc_engine.workflow_runs,
            soc_engine.alerts,
            soc_engine.investigation_results,
            soc_engine.threat_intel_results,
            soc_engine.incident_response_recommendations,
            soc_engine.detection_recommendations,
            soc_engine.governance_assessments,
            soc_engine.audit_events
        FROM authenticated;
    END IF;
END
$$;

-- Enable AND Force RLS on all eight tenant-owned tables in soc_engine
ALTER TABLE soc_engine.workflow_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_engine.workflow_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE soc_engine.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_engine.alerts FORCE ROW LEVEL SECURITY;

ALTER TABLE soc_engine.investigation_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_engine.investigation_results FORCE ROW LEVEL SECURITY;

ALTER TABLE soc_engine.threat_intel_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_engine.threat_intel_results FORCE ROW LEVEL SECURITY;

ALTER TABLE soc_engine.incident_response_recommendations ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_engine.incident_response_recommendations FORCE ROW LEVEL SECURITY;

ALTER TABLE soc_engine.detection_recommendations ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_engine.detection_recommendations FORCE ROW LEVEL SECURITY;

ALTER TABLE soc_engine.governance_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_engine.governance_assessments FORCE ROW LEVEL SECURITY;

ALTER TABLE soc_engine.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc_engine.audit_events FORCE ROW LEVEL SECURITY;

-- Tenant-isolation RLS policies (transaction-local `app.current_tenant_id`)
DROP POLICY IF EXISTS tenant_isolation_select ON soc_engine.workflow_runs;
CREATE POLICY tenant_isolation_select ON soc_engine.workflow_runs
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON soc_engine.workflow_runs;
CREATE POLICY tenant_isolation_insert ON soc_engine.workflow_runs
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON soc_engine.alerts;
CREATE POLICY tenant_isolation_select ON soc_engine.alerts
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON soc_engine.alerts;
CREATE POLICY tenant_isolation_insert ON soc_engine.alerts
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON soc_engine.investigation_results;
CREATE POLICY tenant_isolation_select ON soc_engine.investigation_results
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON soc_engine.investigation_results;
CREATE POLICY tenant_isolation_insert ON soc_engine.investigation_results
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON soc_engine.threat_intel_results;
CREATE POLICY tenant_isolation_select ON soc_engine.threat_intel_results
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON soc_engine.threat_intel_results;
CREATE POLICY tenant_isolation_insert ON soc_engine.threat_intel_results
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON soc_engine.incident_response_recommendations;
CREATE POLICY tenant_isolation_select ON soc_engine.incident_response_recommendations
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON soc_engine.incident_response_recommendations;
CREATE POLICY tenant_isolation_insert ON soc_engine.incident_response_recommendations
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON soc_engine.detection_recommendations;
CREATE POLICY tenant_isolation_select ON soc_engine.detection_recommendations
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON soc_engine.detection_recommendations;
CREATE POLICY tenant_isolation_insert ON soc_engine.detection_recommendations
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON soc_engine.governance_assessments;
CREATE POLICY tenant_isolation_select ON soc_engine.governance_assessments
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON soc_engine.governance_assessments;
CREATE POLICY tenant_isolation_insert ON soc_engine.governance_assessments
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

-- audit_events: append-only (SELECT + INSERT only; no UPDATE or DELETE policy)
DROP POLICY IF EXISTS tenant_isolation_select ON soc_engine.audit_events;
CREATE POLICY tenant_isolation_select ON soc_engine.audit_events
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON soc_engine.audit_events;
CREATE POLICY tenant_isolation_insert ON soc_engine.audit_events
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

-- Least-privilege grants for `kryptrion_engine_runtime` (SELECT and INSERT only; no UPDATE/DELETE/DDL).
GRANT USAGE ON SCHEMA soc_engine TO kryptrion_engine_runtime;
GRANT SELECT, INSERT ON TABLE
    soc_engine.workflow_runs,
    soc_engine.alerts,
    soc_engine.investigation_results,
    soc_engine.threat_intel_results,
    soc_engine.incident_response_recommendations,
    soc_engine.detection_recommendations,
    soc_engine.governance_assessments,
    soc_engine.audit_events
TO kryptrion_engine_runtime;

COMMIT;
