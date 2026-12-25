r"""Opt-in live PostgreSQL / Supabase persistence and RLS validation tests (Phase 6, Step 2).

Skipped automatically during ordinary offline pytest runs. Enable explicitly only
against a dedicated NON-PRODUCTION database where migrations 001 and 002 have been
applied out-of-band by a privileged owner role:

    $env:RUN_LIVE_DB_TESTS="1"
    $env:LIVE_DB_TEST_NON_PRODUCTION="1"
    .\.venv\Scripts\pytest.exe tests/test_live_persistence.py -v
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import uuid4

import psycopg
import pytest
from psycopg_pool import AsyncConnectionPool

from app.config import get_settings
from app.persistence import DuplicateRequestError, PostgresWorkflowRepository
from app.schemas.alert import AlertPayload, EvidenceItem
from app.schemas.api import WorkflowExecutionRequest, WorkflowExecutionResponse
from app.schemas.common import (
    SeverityLevel,
    TrustedUserContext,
    UserRole,
    WorkflowAction,
    WorkflowStatus,
)
from app.schemas.detection import DetectionEngineeringResult
from app.schemas.governance import SecurityGovernanceResult
from app.schemas.incident_response import IncidentResponseResult
from app.schemas.investigation import InvestigationResult
from app.schemas.threat_intel import ThreatIntelResult

pytestmark = [
    pytest.mark.skipif(
        os.getenv("RUN_LIVE_DB_TESTS") != "1",
        reason="Live DB tests skipped unless RUN_LIVE_DB_TESTS=1 is set.",
    ),
]

ENGINE_TABLES = (
    "workflow_runs",
    "alerts",
    "investigation_results",
    "threat_intel_results",
    "incident_response_recommendations",
    "detection_recommendations",
    "governance_assessments",
    "audit_events",
)


def _require_safe_non_production_db_env():
    """Fail closed unless running against an explicitly confirmed non-production database."""
    if os.getenv("LIVE_DB_TEST_NON_PRODUCTION") != "1":
        pytest.fail(
            "LIVE_DB_TEST_NON_PRODUCTION=1 is required to run live database validation tests."
        )
    settings = get_settings()
    if settings.app_env == "production":
        pytest.fail("Live database validation tests must never run with APP_ENV=production.")
    if settings.database_url is None or not settings.database_url.get_secret_value().strip():
        pytest.fail("DATABASE_URL must be configured when RUN_LIVE_DB_TESTS=1.")
    return settings


@asynccontextmanager
async def _open_live_pool() -> AsyncIterator[AsyncConnectionPool]:
    """Open an AsyncConnectionPool with prepare_threshold=None without logging DSNs."""
    settings = _require_safe_non_production_db_env()
    assert settings.database_url is not None
    pool = AsyncConnectionPool(
        conninfo=settings.database_url.get_secret_value(),
        min_size=1,
        max_size=2,
        open=False,
        kwargs={
            "sslmode": settings.database_ssl_mode,
            "connect_timeout": settings.database_connect_timeout_seconds,
            "prepare_threshold": None,
        },
    )
    await pool.open(wait=True, timeout=float(settings.database_connect_timeout_seconds))
    try:
        yield pool
    finally:
        await pool.close()


def _synthetic_user(tenant_id: str, suffix: str) -> TrustedUserContext:
    return TrustedUserContext(
        user_id=f"live-test-user-{suffix}",
        role=UserRole.SUPER_ADMIN,
        tenant_id=tenant_id,
        permissions=[
            WorkflowAction.INVESTIGATE.value,
            WorkflowAction.THREAT_INTELLIGENCE.value,
            WorkflowAction.RESPONSE_RECOMMENDATIONS.value,
            WorkflowAction.DETECT.value,
            WorkflowAction.GOVERNANCE.value,
        ],
    )


def _synthetic_full_workflow(request_id: str) -> tuple[WorkflowExecutionRequest, WorkflowExecutionResponse]:
    alert_id = f"ALT-LIVE-{request_id}"
    request = WorkflowExecutionRequest(
        request_id=request_id,
        requested_actions=[
            WorkflowAction.INVESTIGATE,
            WorkflowAction.THREAT_INTELLIGENCE,
            WorkflowAction.RESPONSE_RECOMMENDATIONS,
            WorkflowAction.DETECT,
            WorkflowAction.GOVERNANCE,
        ],
        alert=AlertPayload(
            alert_id=alert_id,
            title="Synthetic Live DB Validation Alert",
            description="Synthetic alert for non-production RLS and persistence verification.",
            severity=SeverityLevel.HIGH,
            source="synthetic_edr",
            evidence=[
                EvidenceItem(
                    evidence_id="ev-live-1",
                    source="synthetic_edr",
                    summary="Synthetic command line artifact",
                )
            ],
        ),
        detection_input={"platform": "sigma"},
        governance_input={"framework": "NIST_CSF"},
    )
    response = WorkflowExecutionResponse(
        request_id=request_id,
        status=WorkflowStatus.COMPLETED,
        selected_agents=[
            "soc_investigation",
            "threat_intelligence",
            "incident_response",
            "detection_engineering",
            "security_governance",
        ],
        executed_agents=[
            "soc_investigation",
            "threat_intelligence",
            "incident_response",
            "detection_engineering",
            "security_governance",
        ],
        investigation=InvestigationResult(
            alert_id=alert_id,
            summary="Synthetic investigation summary.",
            original_severity=SeverityLevel.HIGH,
            recommended_severity=SeverityLevel.HIGH,
            evidence_references=["ev-live-1"],
        ),
        threat_intelligence=ThreatIntelResult(
            summary="Synthetic internal-only TI summary.",
            sources=["internal_alert_evidence"],
            unavailable_sources=["external_feeds_disabled"],
        ),
        incident_response=IncidentResponseResult(
            related_alert_id=alert_id,
            summary="Synthetic advisory containment plan.",
            recommendations=["Require human approval before containment."],
            requires_human_approval=True,
        ),
        detection_engineering=DetectionEngineeringResult(
            related_alert_id=alert_id,
            summary="Synthetic Sigma proposal.",
            requires_human_approval=True,
        ),
        security_governance=SecurityGovernanceResult(
            summary="Synthetic governance review.",
            assessment_scope="synthetic_scope",
            requires_human_approval=True,
        ),
        requires_human_approval=True,
    )
    return request, response


@pytest.mark.asyncio
async def test_live_db_runtime_role_least_privilege_and_non_ownership() -> None:
    """Verify runtime role flags, non-ownership, forced RLS, and least-privilege grants."""
    async with _open_live_pool() as pool:
        async with pool.connection() as conn:
            cur = await conn.execute(
                """
                SELECT
                    current_user,
                    r.rolsuper,
                    r.rolcreatedb,
                    r.rolcreaterole,
                    r.rolreplication,
                    r.rolbypassrls
                FROM pg_roles r
                WHERE r.rolname = current_user
                """
            )
            role_row = await cur.fetchone()
            assert role_row is not None
            current_user, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls = role_row
            assert current_user == "kryptrion_engine_runtime"
            assert rolsuper is False
            assert rolcreatedb is False
            assert rolcreaterole is False
            assert rolreplication is False
            assert rolbypassrls is False

            cur = await conn.execute(
                """
                SELECT count(*)
                FROM pg_auth_members m
                JOIN pg_roles member_role ON member_role.oid = m.member
                WHERE member_role.rolname = 'kryptrion_engine_runtime'
                  AND m.roleid <> m.member
                """
            )
            assert await cur.fetchone() == (0,)

            cur = await conn.execute(
                "SELECT has_schema_privilege('kryptrion_engine_runtime', 'soc_engine', 'USAGE')"
            )
            schema_priv = await cur.fetchone()
            assert schema_priv == (True,)

            for table_name in ENGINE_TABLES:
                fq_table = f"soc_engine.{table_name}"
                cur = await conn.execute(
                    """
                    SELECT t.tableowner, t.rowsecurity, c.relforcerowsecurity
                    FROM pg_tables t
                    JOIN pg_class c ON c.relname = t.tablename
                    JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = t.schemaname
                    WHERE t.schemaname = 'soc_engine' AND t.tablename = %s
                    """,
                    (table_name,),
                )
                tbl_row = await cur.fetchone()
                assert tbl_row is not None, f"Missing table {fq_table}"
                owner, rls_enabled, force_rls = tbl_row
                assert owner != "kryptrion_engine_runtime"
                assert rls_enabled is True
                assert force_rls is True

                for priv, expected in (
                    ("SELECT", True),
                    ("INSERT", True),
                    ("UPDATE", False),
                    ("DELETE", False),
                    ("TRUNCATE", False),
                    ("REFERENCES", False),
                    ("TRIGGER", False),
                ):
                    cur = await conn.execute(
                        "SELECT has_table_privilege('kryptrion_engine_runtime', %s, %s)",
                        (fq_table, priv),
                    )
                    assert await cur.fetchone() == (expected,), f"{fq_table} {priv} != {expected}"

            for supabase_role in ("anon", "authenticated"):
                cur = await conn.execute(
                    "SELECT 1 FROM pg_roles WHERE rolname = %s",
                    (supabase_role,),
                )
                if await cur.fetchone() is not None:
                    cur = await conn.execute(
                        "SELECT has_schema_privilege(%s, 'soc_engine', 'USAGE')",
                        (supabase_role,),
                    )
                    assert await cur.fetchone() == (False,), (
                        f"{supabase_role} unexpectedly has USAGE on soc_engine"
                    )
                    for table_name in ENGINE_TABLES:
                        fq_table = f"soc_engine.{table_name}"
                        for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                            cur = await conn.execute(
                                "SELECT has_table_privilege(%s, %s, %s)",
                                (supabase_role, fq_table, priv),
                            )
                            assert await cur.fetchone() == (False,), (
                                f"{supabase_role} unexpectedly has {priv} on {fq_table}"
                            )


@pytest.mark.asyncio
async def test_live_db_rls_missing_empty_and_whitespace_tenant_context_fails_closed() -> None:
    """Missing, empty, or whitespace-only app.current_tenant_id must fail closed on SELECT and INSERT."""
    async with _open_live_pool() as pool:
        for bad_tenant in (None, "", "   "):
            async with pool.connection() as conn:
                async with conn.transaction():
                    if bad_tenant is not None:
                        await conn.execute(
                            "SELECT set_config('app.current_tenant_id', %s, true)",
                            (bad_tenant,),
                        )
                    for table_name in ENGINE_TABLES:
                        cur = await conn.execute(f"SELECT count(*) FROM soc_engine.{table_name}")
                        assert await cur.fetchone() == (0,)

                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        await conn.execute(
                            """
                            INSERT INTO soc_engine.workflow_runs (
                                request_id, tenant_id, user_id, user_role, status
                            )
                            VALUES (%s, %s, %s, %s, %s)
                            """,
                            (
                                f"req-fail-closed-{uuid4().hex[:8]}",
                                "tenant-fail-closed",
                                "user-1",
                                "soc_analyst",
                                "completed",
                            ),
                        )


@pytest.mark.asyncio
async def test_live_db_cross_tenant_isolation_and_pool_reset_across_all_tables() -> None:
    """Verify two-tenant read/write isolation across all 8 tables and pooled connection reset."""
    run_suffix = uuid4().hex[:12]
    tenant_a = f"tenant-live-a-{run_suffix}"
    tenant_b = f"tenant-live-b-{run_suffix}"
    request_id = f"req-live-{run_suffix}"
    user_a = _synthetic_user(tenant_a, f"a-{run_suffix}")
    user_b = _synthetic_user(tenant_b, f"b-{run_suffix}")
    request, response = _synthetic_full_workflow(request_id)

    async with _open_live_pool() as pool:
        repo = PostgresWorkflowRepository(pool)
        workflow_run_id = await repo.save_workflow_execution(
            user_context=user_a,
            request=request,
            response=response,
            jti=f"jti-live-{run_suffix}",
        )

        # Tenant A reads its own workflow run and all 8 tables
        own_run = await repo.get_workflow_run(user_context=user_a, request_id=request_id)
        assert own_run is not None
        assert own_run["id"] == workflow_run_id
        assert own_run["tenant_id"] == tenant_a
        assert await repo.workflow_run_exists(user_context=user_a, request_id=request_id) is True

        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_a,))
                for table_name in ENGINE_TABLES:
                    cur = await conn.execute(
                        f"SELECT count(*) FROM soc_engine.{table_name} WHERE tenant_id = %s",
                        (tenant_a,),
                    )
                    row = await cur.fetchone()
                    assert row is not None and row[0] >= 1

        # Tenant B cannot see Tenant A via repository or direct SELECT on any table
        assert await repo.get_workflow_run(user_context=user_b, request_id=request_id) is None
        assert await repo.workflow_run_exists(user_context=user_b, request_id=request_id) is False

        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_b,))
                for table_name in ENGINE_TABLES:
                    cur = await conn.execute(
                        f"SELECT count(*) FROM soc_engine.{table_name} WHERE tenant_id = %s",
                        (tenant_a,),
                    )
                    assert await cur.fetchone() == (0,)

        # Cross-tenant INSERT (context=tenant_a, row.tenant_id=tenant_b) is rejected by RLS
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_a,))
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    await conn.execute(
                        """
                        INSERT INTO soc_engine.workflow_runs (
                            request_id, tenant_id, user_id, user_role, status
                        )
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        (
                            f"req-cross-{run_suffix}",
                            tenant_b,
                            user_a.user_id,
                            user_a.role.value,
                            "completed",
                        ),
                    )

        # Pooled connection returned to pool does NOT retain tenant_a context
        async with pool.connection() as conn:
            async with conn.transaction():
                cur = await conn.execute("SELECT NULLIF(btrim(current_setting('app.current_tenant_id', true)), '')")
                assert await cur.fetchone() == (None,)
                cur = await conn.execute(
                    "SELECT count(*) FROM soc_engine.workflow_runs WHERE tenant_id = %s",
                    (tenant_a,),
                )
                assert await cur.fetchone() == (0,)


@pytest.mark.asyncio
async def test_live_db_audit_append_only_composite_fks_and_check_constraints() -> None:
    """Verify append-only audit_events, composite tenant FKs, and approval/status CHECK constraints."""
    run_suffix = uuid4().hex[:12]
    tenant_a = f"tenant-live-fk-a-{run_suffix}"
    tenant_b = f"tenant-live-fk-b-{run_suffix}"
    user_a = _synthetic_user(tenant_a, f"fka-{run_suffix}")
    request_id = f"req-fk-{run_suffix}"
    request = WorkflowExecutionRequest(
        request_id=request_id,
        requested_actions=[WorkflowAction.GOVERNANCE],
        alert=None,
        governance_input={"framework": "NIST_CSF"},
    )
    response = WorkflowExecutionResponse(
        request_id=request_id,
        status=WorkflowStatus.COMPLETED,
        selected_agents=["security_governance"],
        executed_agents=["security_governance"],
        security_governance=SecurityGovernanceResult(
            summary="Synthetic governance review.",
            assessment_scope="synthetic_scope",
            requires_human_approval=True,
        ),
        requires_human_approval=True,
    )

    async with _open_live_pool() as pool:
        repo = PostgresWorkflowRepository(pool)
        workflow_run_id = await repo.save_workflow_execution(
            user_context=user_a,
            request=request,
            response=response,
        )

        # audit_events cannot be updated or deleted by runtime role
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_a,))
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    await conn.execute(
                        "UPDATE soc_engine.audit_events SET outcome = 'tampered' WHERE tenant_id = %s",
                        (tenant_a,),
                    )
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_a,))
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    await conn.execute(
                        "DELETE FROM soc_engine.audit_events WHERE tenant_id = %s",
                        (tenant_a,),
                    )

        # Composite tenant FK rejects tenant_b referencing tenant_a's workflow_run_id
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_b,))
                with pytest.raises(psycopg.errors.ForeignKeyViolation):
                    await conn.execute(
                        """
                        INSERT INTO soc_engine.alerts (
                            tenant_id, workflow_run_id, external_alert_id, title, original_severity, payload
                        )
                        VALUES (%s, %s, %s, %s, %s, %s::jsonb)
                        """,
                        (tenant_b, workflow_run_id, "ALT-CROSS", "Cross-tenant FK", "high", "{}"),
                    )

        # Approval & recommendation-only CHECK constraints enforced
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_a,))
                with pytest.raises(psycopg.errors.CheckViolation):
                    await conn.execute(
                        """
                        INSERT INTO soc_engine.incident_response_recommendations (
                            tenant_id, workflow_run_id, related_alert_id, requires_human_approval, execution_status, result
                        )
                        VALUES (%s, %s, %s, %s, %s, %s::jsonb)
                        """,
                        (tenant_a, workflow_run_id, "ALT-1", False, "recommended", "{}"),
                    )
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_a,))
                with pytest.raises(psycopg.errors.CheckViolation):
                    await conn.execute(
                        """
                        INSERT INTO soc_engine.detection_recommendations (
                            tenant_id, workflow_run_id, requires_human_approval, execution_status, result
                        )
                        VALUES (%s, %s, %s, %s, %s::jsonb)
                        """,
                        (tenant_a, workflow_run_id, True, "executed", "{}"),
                    )


@pytest.mark.asyncio
async def test_live_db_duplicate_request_and_transaction_rollback() -> None:
    """Verify (tenant_id, request_id) uniqueness and full transaction rollback on failure."""
    run_suffix = uuid4().hex[:12]
    tenant_id = f"tenant-live-dup-{run_suffix}"
    user = _synthetic_user(tenant_id, f"dup-{run_suffix}")
    request_id = f"req-dup-{run_suffix}"
    request, response = _synthetic_full_workflow(request_id)

    async with _open_live_pool() as pool:
        repo = PostgresWorkflowRepository(pool)
        await repo.save_workflow_execution(user_context=user, request=request, response=response)

        with pytest.raises(DuplicateRequestError):
            await repo.save_workflow_execution(user_context=user, request=request, response=response)

        # Mid-transaction failure rolls back workflow_runs insert cleanly
        rollback_req_id = f"req-rb-{run_suffix}"
        async with pool.connection() as conn:
            with pytest.raises(psycopg.errors.CheckViolation):
                async with conn.transaction():
                    await conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_id,))
                    cur = await conn.execute(
                        """
                        INSERT INTO soc_engine.workflow_runs (
                            request_id, tenant_id, user_id, user_role, status
                        )
                        VALUES (%s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (rollback_req_id, tenant_id, user.user_id, user.role.value, "completed"),
                    )
                    row = await cur.fetchone()
                    assert row is not None
                    await conn.execute(
                        """
                        INSERT INTO soc_engine.governance_assessments (
                            tenant_id, workflow_run_id, requires_human_approval, execution_status, result
                        )
                        VALUES (%s, %s, %s, %s, %s::jsonb)
                        """,
                        (tenant_id, row[0], True, "executed", "{}"),
                    )

        assert await repo.workflow_run_exists(user_context=user, request_id=rollback_req_id) is False


@pytest.mark.asyncio
async def test_live_db_pool_prepare_threshold_none_and_health_check() -> None:
    """Verify repeated pooled SELECT 1 readiness checks succeed with prepare_threshold=None."""
    async with _open_live_pool() as pool:
        repo = PostgresWorkflowRepository(pool)
        for _ in range(5):
            await repo.check_connectivity()
