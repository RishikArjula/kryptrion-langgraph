"""Async PostgreSQL persistence repository for KRYPTRION workflow runs and audit events."""

import json
from typing import Any, Protocol
from uuid import UUID

import psycopg
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from app.logging_config import get_logger
from app.schemas.api import WorkflowExecutionRequest, WorkflowExecutionResponse
from app.schemas.common import TrustedUserContext

logger = get_logger(__name__)


class PersistenceError(Exception):
    """Raised when a database persistence operation fails safely."""


class DuplicateRequestError(PersistenceError):
    """Raised when (tenant_id, request_id) already exists in workflow_runs."""


class WorkflowRepository(Protocol):
    """Protocol for tenant-scoped workflow and audit persistence."""

    async def save_workflow_execution(
        self,
        *,
        user_context: TrustedUserContext,
        request: WorkflowExecutionRequest,
        response: WorkflowExecutionResponse,
        jti: str | None = None,
    ) -> UUID:
        """Persist a completed workflow execution and audit event atomically."""

    async def record_audit_event(
        self,
        *,
        user_context: TrustedUserContext,
        request_id: str,
        event_type: str,
        outcome: str,
        metadata: dict[str, Any],
        jti: str | None = None,
    ) -> UUID:
        """Record an append-only tenant-scoped audit event."""

    async def workflow_run_exists(
        self,
        *,
        user_context: TrustedUserContext,
        request_id: str,
    ) -> bool:
        """Check whether (tenant_id, request_id) already exists for the verified tenant."""

    async def check_connectivity(self) -> None:
        """Verify lightweight read-only database connectivity."""

    async def get_workflow_run(
        self,
        *,
        user_context: TrustedUserContext,
        request_id: str,
    ) -> dict[str, Any] | None:
        """Fetch a workflow_runs summary scoped strictly to verified user_context.tenant_id."""


def _jsonb(value: Any) -> Jsonb:
    """Wrap a JSON-serializable object for parameterized psycopg JSONB binding."""
    normalized = json.loads(json.dumps(value, default=str))
    return Jsonb(normalized)


class PostgresWorkflowRepository:
    """Async psycopg-pool repository enforcing transaction-local tenant RLS context."""

    def __init__(self, pool: AsyncConnectionPool) -> None:
        self._pool = pool

    @staticmethod
    async def _set_tenant_context(conn: Any, tenant_id: str) -> None:
        """Set transaction-local app.current_tenant_id via parameterized set_config."""
        await conn.execute(
            "SELECT set_config('app.current_tenant_id', %s, true)",
            (tenant_id,),
        )

    async def save_workflow_execution(
        self,
        *,
        user_context: TrustedUserContext,
        request: WorkflowExecutionRequest,
        response: WorkflowExecutionResponse,
        jti: str | None = None,
    ) -> UUID:
        """Persist workflow_runs, alert, specialist outputs, and audit_events in one transaction."""
        tenant_id = user_context.tenant_id
        request_id = response.request_id

        try:
            async with self._pool.connection() as conn:
                async with conn.transaction():
                    await self._set_tenant_context(conn, tenant_id)

                    cursor = await conn.execute(
                        """
                        INSERT INTO soc_engine.workflow_runs (
                            request_id,
                            tenant_id,
                            user_id,
                            user_role,
                            status,
                            requested_actions,
                            selected_agents,
                            executed_agents,
                            requires_human_approval,
                            warnings,
                            errors
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (
                            request_id,
                            tenant_id,
                            user_context.user_id,
                            user_context.role.value,
                            response.status.value,
                            _jsonb([a.value for a in request.requested_actions]),
                            _jsonb(response.selected_agents),
                            _jsonb(response.executed_agents),
                            response.requires_human_approval,
                            _jsonb(response.warnings),
                            _jsonb([e.model_dump(mode="json") for e in response.errors]),
                        ),
                    )
                    row = await cursor.fetchone()
                    if row is None:
                        raise PersistenceError("Failed to persist workflow run record.")
                    workflow_run_id = row[0]

                    if request.alert is not None:
                        alert = request.alert
                        await conn.execute(
                            """
                            INSERT INTO soc_engine.alerts (
                                tenant_id,
                                workflow_run_id,
                                external_alert_id,
                                title,
                                original_severity,
                                source,
                                alert_timestamp,
                                payload,
                                evidence_items
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                tenant_id,
                                workflow_run_id,
                                alert.alert_id,
                                alert.title,
                                alert.severity.value,
                                alert.source,
                                alert.timestamp,
                                _jsonb(alert.model_dump(mode="json")),
                                _jsonb([item.model_dump(mode="json") for item in alert.evidence]),
                            ),
                        )

                    if response.investigation is not None:
                        inv = response.investigation
                        await conn.execute(
                            """
                            INSERT INTO soc_engine.investigation_results (
                                tenant_id,
                                workflow_run_id,
                                external_alert_id,
                                original_severity,
                                recommended_severity,
                                recommended_priority,
                                confidence,
                                summary,
                                evidence_references,
                                result
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                tenant_id,
                                workflow_run_id,
                                inv.alert_id,
                                inv.original_severity.value,
                                inv.recommended_severity.value,
                                inv.recommended_priority,
                                inv.confidence.value,
                                inv.summary,
                                _jsonb(inv.evidence_references),
                                _jsonb(inv.model_dump(mode="json")),
                            ),
                        )

                    if response.threat_intelligence is not None:
                        ti = response.threat_intelligence
                        await conn.execute(
                            """
                            INSERT INTO soc_engine.threat_intel_results (
                                tenant_id,
                                workflow_run_id,
                                sources,
                                unavailable_sources,
                                result
                            )
                            VALUES (%s, %s, %s, %s, %s)
                            """,
                            (
                                tenant_id,
                                workflow_run_id,
                                _jsonb(ti.sources),
                                _jsonb(ti.unavailable_sources),
                                _jsonb(ti.model_dump(mode="json")),
                            ),
                        )

                    if response.incident_response is not None:
                        ir = response.incident_response
                        await conn.execute(
                            """
                            INSERT INTO soc_engine.incident_response_recommendations (
                                tenant_id,
                                workflow_run_id,
                                related_alert_id,
                                requires_human_approval,
                                execution_status,
                                tasks,
                                result
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                tenant_id,
                                workflow_run_id,
                                ir.related_alert_id,
                                True,
                                "recommended",
                                _jsonb([t.model_dump(mode="json") for t in ir.tasks]),
                                _jsonb(ir.model_dump(mode="json")),
                            ),
                        )

                    if response.detection_engineering is not None:
                        det = response.detection_engineering
                        await conn.execute(
                            """
                            INSERT INTO soc_engine.detection_recommendations (
                                tenant_id,
                                workflow_run_id,
                                related_alert_id,
                                requires_human_approval,
                                execution_status,
                                result
                            )
                            VALUES (%s, %s, %s, %s, %s, %s)
                            """,
                            (
                                tenant_id,
                                workflow_run_id,
                                det.related_alert_id,
                                True,
                                "recommended",
                                _jsonb(det.model_dump(mode="json")),
                            ),
                        )

                    if response.security_governance is not None:
                        gov = response.security_governance
                        await conn.execute(
                            """
                            INSERT INTO soc_engine.governance_assessments (
                                tenant_id,
                                workflow_run_id,
                                assessment_scope,
                                requires_human_approval,
                                execution_status,
                                result
                            )
                            VALUES (%s, %s, %s, %s, %s, %s)
                            """,
                            (
                                tenant_id,
                                workflow_run_id,
                                gov.assessment_scope,
                                True,
                                "recommended",
                                _jsonb(gov.model_dump(mode="json")),
                            ),
                        )

                    audit_meta = {
                        "status": response.status.value,
                        "selected_agents": response.selected_agents,
                        "executed_agents": response.executed_agents,
                        "requires_human_approval": response.requires_human_approval,
                        "warning_count": len(response.warnings),
                        "error_count": len(response.errors),
                    }
                    await conn.execute(
                        """
                        INSERT INTO soc_engine.audit_events (
                            tenant_id,
                            request_id,
                            user_id,
                            user_role,
                            jti,
                            event_type,
                            outcome,
                            metadata
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            tenant_id,
                            request_id,
                            user_context.user_id,
                            user_context.role.value,
                            jti,
                            "workflow_executed",
                            response.status.value,
                            _jsonb(audit_meta),
                        ),
                    )
                    return workflow_run_id
        except UniqueViolation as exc:
            logger.warning(
                "Duplicate workflow request_id conflict | request_id=%s sqlstate=%s",
                request_id,
                getattr(exc, "sqlstate", None),
            )
            raise DuplicateRequestError(
                "A workflow with this request_id already exists."
            ) from None
        except PersistenceError:
            raise
        except psycopg.Error as exc:
            logger.error(
                "Database persistence failed | request_id=%s error_type=%s sqlstate=%s",
                request_id,
                type(exc).__name__,
                getattr(exc, "sqlstate", None),
            )
            raise PersistenceError("Database persistence failed.") from None
        except Exception as exc:
            logger.error(
                "Unexpected persistence failure | request_id=%s error_type=%s",
                request_id,
                type(exc).__name__,
            )
            raise PersistenceError("Database persistence failed.") from None

    async def record_audit_event(
        self,
        *,
        user_context: TrustedUserContext,
        request_id: str,
        event_type: str,
        outcome: str,
        metadata: dict[str, Any],
        jti: str | None = None,
    ) -> UUID:
        """Record an append-only tenant-scoped audit event."""
        tenant_id = user_context.tenant_id
        try:
            async with self._pool.connection() as conn:
                async with conn.transaction():
                    await self._set_tenant_context(conn, tenant_id)
                    cursor = await conn.execute(
                        """
                        INSERT INTO soc_engine.audit_events (
                            tenant_id,
                            request_id,
                            user_id,
                            user_role,
                            jti,
                            event_type,
                            outcome,
                            metadata
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (
                            tenant_id,
                            request_id,
                            user_context.user_id,
                            user_context.role.value,
                            jti,
                            event_type,
                            outcome,
                            _jsonb(metadata),
                        ),
                    )
                    row = await cursor.fetchone()
                    if row is None:
                        raise PersistenceError("Failed to persist audit event.")
                    return row[0]
        except PersistenceError:
            raise
        except psycopg.Error as exc:
            logger.error(
                "Audit event persistence failed | request_id=%s error_type=%s sqlstate=%s",
                request_id,
                type(exc).__name__,
                getattr(exc, "sqlstate", None),
            )
            raise PersistenceError("Audit event persistence failed.") from None
        except Exception as exc:
            logger.error(
                "Unexpected audit event persistence failure | request_id=%s error_type=%s",
                request_id,
                type(exc).__name__,
            )
            raise PersistenceError("Audit event persistence failed.") from None

    async def get_workflow_run(
        self,
        *,
        user_context: TrustedUserContext,
        request_id: str,
    ) -> dict[str, Any] | None:
        """Fetch a workflow_runs summary scoped strictly to verified user_context.tenant_id."""
        tenant_id = user_context.tenant_id
        try:
            async with self._pool.connection() as conn:
                async with conn.transaction():
                    await self._set_tenant_context(conn, tenant_id)
                    cursor = await conn.execute(
                        """
                        SELECT
                            id,
                            request_id,
                            tenant_id,
                            user_id,
                            user_role,
                            status,
                            requested_actions,
                            selected_agents,
                            executed_agents,
                            requires_human_approval,
                            warnings,
                            errors,
                            created_at,
                            updated_at
                        FROM soc_engine.workflow_runs
                        WHERE tenant_id = %s AND request_id = %s
                        """,
                        (tenant_id, request_id),
                    )
                    row = await cursor.fetchone()
                    if row is None:
                        return None
                    columns = [desc[0] for desc in cursor.description]
                    return dict(zip(columns, row))
        except PersistenceError:
            raise
        except psycopg.Error as exc:
            logger.error(
                "Workflow lookup failed | request_id=%s error_type=%s sqlstate=%s",
                request_id,
                type(exc).__name__,
                getattr(exc, "sqlstate", None),
            )
            raise PersistenceError("Database query failed.") from None
        except Exception as exc:
            logger.error(
                "Unexpected workflow lookup failure | request_id=%s error_type=%s",
                request_id,
                type(exc).__name__,
            )
            raise PersistenceError("Database query failed.") from None

    async def workflow_run_exists(
        self,
        *,
        user_context: TrustedUserContext,
        request_id: str,
    ) -> bool:
        """Check whether (tenant_id, request_id) already exists for the verified tenant."""
        tenant_id = user_context.tenant_id
        try:
            async with self._pool.connection() as conn:
                async with conn.transaction():
                    await self._set_tenant_context(conn, tenant_id)
                    cursor = await conn.execute(
                        """
                        SELECT 1
                        FROM soc_engine.workflow_runs
                        WHERE tenant_id = %s AND request_id = %s
                        LIMIT 1
                        """,
                        (tenant_id, request_id),
                    )
                    row = await cursor.fetchone()
                    return row is not None
        except PersistenceError:
            raise
        except psycopg.Error as exc:
            logger.error(
                "Duplicate request precheck failed | request_id=%s error_type=%s sqlstate=%s",
                request_id,
                type(exc).__name__,
                getattr(exc, "sqlstate", None),
            )
            raise PersistenceError("Database query failed.") from None
        except Exception as exc:
            logger.error(
                "Unexpected duplicate request precheck failure | request_id=%s error_type=%s",
                request_id,
                type(exc).__name__,
            )
            raise PersistenceError("Database query failed.") from None

    async def check_connectivity(self) -> None:
        """Execute a lightweight read-only connectivity check against the pool."""
        try:
            async with self._pool.connection() as conn:
                await conn.execute("SELECT 1")
        except PersistenceError:
            raise
        except psycopg.Error as exc:
            logger.error(
                "Database readiness check failed | error_type=%s sqlstate=%s",
                type(exc).__name__,
                getattr(exc, "sqlstate", None),
            )
            raise PersistenceError("Database connectivity check failed.") from None
        except Exception as exc:
            logger.error(
                "Unexpected database readiness check failure | error_type=%s",
                type(exc).__name__,
            )
            raise PersistenceError("Database connectivity check failed.") from None
