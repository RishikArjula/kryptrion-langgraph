-- KRYPTRION LangGraph AI Engine — Migration 002: Row Level Security (RLS) & Runtime Role Grants
-- Target: Supabase-hosted PostgreSQL
--
-- Required Roles & Provisioning (run out-of-band by DBA/Supabase admin; NEVER embed passwords here):
--   1. Migration / Table Owner role (e.g. `postgres` / `supabase_admin`):
--      Owns the schema and tables and runs migrations. Never used by the FastAPI runtime.
--   2. Runtime role `kryptrion_engine_runtime`:
--      Must be created out-of-band with:
--        CREATE ROLE kryptrion_engine_runtime
--            WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION
--            PASSWORD '<provisioned-via-secret-manager>';
--      - Must NOT own any table in `public`.
--      - Must NOT have `SUPERUSER` or `BYPASSRLS`.
--      - FastAPI sets `SET LOCAL app.current_tenant_id = '<verified_jwt_tenant_id>'` inside
--        each transaction before executing tenant-scoped queries.
--
-- Fail-closed behavior:
--   `NULLIF(btrim(current_setting('app.current_tenant_id', true)), '')` evaluates to NULL when
--   `app.current_tenant_id` is unset, empty, or whitespace-only. Because `tenant_id = NULL`
--   evaluates to UNKNOWN (false) in SQL, all SELECT/INSERT operations fail closed when tenant
--   context is absent.

BEGIN;

-- Revoke default PUBLIC privileges on tenant-owned tables
REVOKE ALL ON TABLE
    public.workflow_runs,
    public.alerts,
    public.investigation_results,
    public.threat_intel_results,
    public.incident_response_recommendations,
    public.detection_recommendations,
    public.governance_assessments,
    public.audit_events
FROM PUBLIC;

-- Enable AND Force RLS on all eight tenant-owned tables
ALTER TABLE public.workflow_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workflow_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE public.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.alerts FORCE ROW LEVEL SECURITY;

ALTER TABLE public.investigation_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.investigation_results FORCE ROW LEVEL SECURITY;

ALTER TABLE public.threat_intel_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_intel_results FORCE ROW LEVEL SECURITY;

ALTER TABLE public.incident_response_recommendations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_response_recommendations FORCE ROW LEVEL SECURITY;

ALTER TABLE public.detection_recommendations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.detection_recommendations FORCE ROW LEVEL SECURITY;

ALTER TABLE public.governance_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.governance_assessments FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_events FORCE ROW LEVEL SECURITY;

-- Tenant-isolation RLS policies (transaction-local `app.current_tenant_id`)
DROP POLICY IF EXISTS tenant_isolation_select ON public.workflow_runs;
CREATE POLICY tenant_isolation_select ON public.workflow_runs
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON public.workflow_runs;
CREATE POLICY tenant_isolation_insert ON public.workflow_runs
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON public.alerts;
CREATE POLICY tenant_isolation_select ON public.alerts
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON public.alerts;
CREATE POLICY tenant_isolation_insert ON public.alerts
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON public.investigation_results;
CREATE POLICY tenant_isolation_select ON public.investigation_results
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON public.investigation_results;
CREATE POLICY tenant_isolation_insert ON public.investigation_results
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON public.threat_intel_results;
CREATE POLICY tenant_isolation_select ON public.threat_intel_results
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON public.threat_intel_results;
CREATE POLICY tenant_isolation_insert ON public.threat_intel_results
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON public.incident_response_recommendations;
CREATE POLICY tenant_isolation_select ON public.incident_response_recommendations
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON public.incident_response_recommendations;
CREATE POLICY tenant_isolation_insert ON public.incident_response_recommendations
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON public.detection_recommendations;
CREATE POLICY tenant_isolation_select ON public.detection_recommendations
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON public.detection_recommendations;
CREATE POLICY tenant_isolation_insert ON public.detection_recommendations
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_select ON public.governance_assessments;
CREATE POLICY tenant_isolation_select ON public.governance_assessments
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON public.governance_assessments;
CREATE POLICY tenant_isolation_insert ON public.governance_assessments
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

-- audit_events: append-only (SELECT + INSERT only; no UPDATE or DELETE policy)
DROP POLICY IF EXISTS tenant_isolation_select ON public.audit_events;
CREATE POLICY tenant_isolation_select ON public.audit_events
    FOR SELECT
    USING (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

DROP POLICY IF EXISTS tenant_isolation_insert ON public.audit_events;
CREATE POLICY tenant_isolation_insert ON public.audit_events
    FOR INSERT
    WITH CHECK (tenant_id = NULLIF(btrim(current_setting('app.current_tenant_id', true)), ''));

-- Least-privilege grants for `kryptrion_engine_runtime` (when role exists).
-- Note: Runtime role receives SELECT and INSERT only (no UPDATE/DELETE/TRUNCATE/DDL),
-- preserving audit integrity and preventing table ownership or BYPASSRLS escalation.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kryptrion_engine_runtime') THEN
        GRANT USAGE ON SCHEMA public TO kryptrion_engine_runtime;
        GRANT SELECT, INSERT ON TABLE
            public.workflow_runs,
            public.alerts,
            public.investigation_results,
            public.threat_intel_results,
            public.incident_response_recommendations,
            public.detection_recommendations,
            public.governance_assessments,
            public.audit_events
        TO kryptrion_engine_runtime;
    END IF;
END
$$;

COMMIT;
