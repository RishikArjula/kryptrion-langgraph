-- KRYPTRION LangGraph AI Engine — Migration 001: Initial Persistence Schema
-- Target: Supabase-hosted PostgreSQL
--
-- Security & Integrity Notes:
--   - Execute this migration using a privileged migration/owner role, NEVER the runtime role.
--   - Never embed credentials in migration files.
--   - Every tenant-owned table includes `tenant_id TEXT NOT NULL` and UTC `TIMESTAMPTZ`.
--   - Approval-gated recommendation tables enforce `requires_human_approval = TRUE` and
--     `execution_status = 'recommended'` at the database layer via CHECK constraints.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. workflow_runs
CREATE TABLE IF NOT EXISTS public.workflow_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id TEXT NOT NULL CHECK (length(btrim(request_id)) BETWEEN 1 AND 128),
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) BETWEEN 1 AND 256),
    user_id TEXT NOT NULL CHECK (length(btrim(user_id)) BETWEEN 1 AND 256),
    user_role TEXT NOT NULL CHECK (
        user_role IN ('soc_analyst', 'it_operations', 'security_engineer', 'super_admin')
    ),
    status TEXT NOT NULL CHECK (
        status IN ('pending', 'in_progress', 'completed', 'partial', 'failed', 'rejected')
    ),
    requested_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    selected_agents JSONB NOT NULL DEFAULT '[]'::jsonb,
    executed_agents JSONB NOT NULL DEFAULT '[]'::jsonb,
    requires_human_approval BOOLEAN NOT NULL DEFAULT FALSE,
    warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
    errors JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT uq_workflow_runs_tenant_request UNIQUE (tenant_id, request_id),
    CONSTRAINT uq_workflow_runs_tenant_id UNIQUE (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_workflow_runs_tenant_created
    ON public.workflow_runs (tenant_id, created_at DESC);

-- 2. alerts (validated untrusted alert snapshots)
CREATE TABLE IF NOT EXISTS public.alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) BETWEEN 1 AND 256),
    workflow_run_id UUID NOT NULL,
    external_alert_id TEXT NOT NULL CHECK (length(btrim(external_alert_id)) BETWEEN 1 AND 128),
    title TEXT NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 300),
    original_severity TEXT NOT NULL CHECK (
        original_severity IN ('info', 'low', 'medium', 'high', 'critical')
    ),
    source TEXT,
    alert_timestamp TIMESTAMPTZ,
    payload JSONB NOT NULL,
    evidence_items JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT uq_alerts_workflow_run UNIQUE (workflow_run_id),
    CONSTRAINT fk_alerts_workflow_run_tenant
        FOREIGN KEY (tenant_id, workflow_run_id)
        REFERENCES public.workflow_runs(tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alerts_tenant_ext_alert_created
    ON public.alerts (tenant_id, external_alert_id, created_at DESC);

-- 3. investigation_results
CREATE TABLE IF NOT EXISTS public.investigation_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) BETWEEN 1 AND 256),
    workflow_run_id UUID NOT NULL,
    external_alert_id TEXT NOT NULL CHECK (length(btrim(external_alert_id)) BETWEEN 1 AND 128),
    original_severity TEXT NOT NULL CHECK (
        original_severity IN ('info', 'low', 'medium', 'high', 'critical')
    ),
    recommended_severity TEXT NOT NULL CHECK (
        recommended_severity IN ('info', 'low', 'medium', 'high', 'critical')
    ),
    recommended_priority TEXT NOT NULL CHECK (recommended_priority IN ('P1', 'P2', 'P3', 'P4')),
    confidence TEXT NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    summary TEXT NOT NULL CHECK (length(btrim(summary)) >= 1),
    evidence_references JSONB NOT NULL DEFAULT '[]'::jsonb,
    result JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT uq_investigation_results_workflow_run UNIQUE (workflow_run_id),
    CONSTRAINT fk_investigation_workflow_run_tenant
        FOREIGN KEY (tenant_id, workflow_run_id)
        REFERENCES public.workflow_runs(tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_investigation_results_tenant_created
    ON public.investigation_results (tenant_id, created_at DESC);

-- 4. threat_intel_results (internal-only analysis snapshots)
CREATE TABLE IF NOT EXISTS public.threat_intel_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) BETWEEN 1 AND 256),
    workflow_run_id UUID NOT NULL,
    sources JSONB NOT NULL DEFAULT '[]'::jsonb,
    unavailable_sources JSONB NOT NULL DEFAULT '[]'::jsonb,
    result JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT uq_threat_intel_results_workflow_run UNIQUE (workflow_run_id),
    CONSTRAINT fk_threat_intel_workflow_run_tenant
        FOREIGN KEY (tenant_id, workflow_run_id)
        REFERENCES public.workflow_runs(tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_threat_intel_results_tenant_created
    ON public.threat_intel_results (tenant_id, created_at DESC);

-- 5. incident_response_recommendations (human approval & recommendation-only enforced)
CREATE TABLE IF NOT EXISTS public.incident_response_recommendations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) BETWEEN 1 AND 256),
    workflow_run_id UUID NOT NULL,
    related_alert_id TEXT NOT NULL CHECK (length(btrim(related_alert_id)) BETWEEN 1 AND 128),
    requires_human_approval BOOLEAN NOT NULL DEFAULT TRUE,
    execution_status TEXT NOT NULL DEFAULT 'recommended',
    tasks JSONB NOT NULL DEFAULT '[]'::jsonb,
    result JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT uq_ir_recommendations_workflow_run UNIQUE (workflow_run_id),
    CONSTRAINT chk_ir_requires_human_approval CHECK (requires_human_approval = TRUE),
    CONSTRAINT chk_ir_execution_status_recommended CHECK (execution_status = 'recommended'),
    CONSTRAINT fk_ir_workflow_run_tenant
        FOREIGN KEY (tenant_id, workflow_run_id)
        REFERENCES public.workflow_runs(tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ir_recommendations_tenant_created
    ON public.incident_response_recommendations (tenant_id, created_at DESC);

-- 6. detection_recommendations (human approval & recommendation-only enforced)
CREATE TABLE IF NOT EXISTS public.detection_recommendations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) BETWEEN 1 AND 256),
    workflow_run_id UUID NOT NULL,
    related_alert_id TEXT,
    requires_human_approval BOOLEAN NOT NULL DEFAULT TRUE,
    execution_status TEXT NOT NULL DEFAULT 'recommended',
    result JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT uq_detection_recommendations_workflow_run UNIQUE (workflow_run_id),
    CONSTRAINT chk_detection_requires_human_approval CHECK (requires_human_approval = TRUE),
    CONSTRAINT chk_detection_execution_status_recommended CHECK (execution_status = 'recommended'),
    CONSTRAINT fk_detection_workflow_run_tenant
        FOREIGN KEY (tenant_id, workflow_run_id)
        REFERENCES public.workflow_runs(tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_detection_recommendations_tenant_created
    ON public.detection_recommendations (tenant_id, created_at DESC);

-- 7. governance_assessments (human approval & recommendation-only enforced)
CREATE TABLE IF NOT EXISTS public.governance_assessments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) BETWEEN 1 AND 256),
    workflow_run_id UUID NOT NULL,
    assessment_scope TEXT NOT NULL DEFAULT '',
    requires_human_approval BOOLEAN NOT NULL DEFAULT TRUE,
    execution_status TEXT NOT NULL DEFAULT 'recommended',
    result JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    CONSTRAINT uq_governance_assessments_workflow_run UNIQUE (workflow_run_id),
    CONSTRAINT chk_governance_requires_human_approval CHECK (requires_human_approval = TRUE),
    CONSTRAINT chk_governance_execution_status_recommended CHECK (execution_status = 'recommended'),
    CONSTRAINT fk_governance_workflow_run_tenant
        FOREIGN KEY (tenant_id, workflow_run_id)
        REFERENCES public.workflow_runs(tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_governance_assessments_tenant_created
    ON public.governance_assessments (tenant_id, created_at DESC);

-- 8. audit_events (append-only security and workflow audit trail)
CREATE TABLE IF NOT EXISTS public.audit_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) BETWEEN 1 AND 256),
    request_id TEXT NOT NULL CHECK (length(btrim(request_id)) BETWEEN 1 AND 128),
    user_id TEXT NOT NULL CHECK (length(btrim(user_id)) BETWEEN 1 AND 256),
    user_role TEXT NOT NULL CHECK (
        user_role IN ('soc_analyst', 'it_operations', 'security_engineer', 'super_admin')
    ),
    jti TEXT,
    event_type TEXT NOT NULL CHECK (length(btrim(event_type)) BETWEEN 1 AND 64),
    outcome TEXT NOT NULL CHECK (length(btrim(outcome)) BETWEEN 1 AND 64),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_created
    ON public.audit_events (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_request_id
    ON public.audit_events (request_id);

COMMIT;
