"""Offline tests for the PostgreSQL persistence layer and API integration."""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4
import time

import jwt
import psycopg
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings, get_settings
from app.main import create_app
from app.persistence import (
    DuplicateRequestError,
    PersistenceError,
    PostgresWorkflowRepository,
)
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


@pytest.fixture(autouse=True)
def _isolate_offline_persistence_settings(monkeypatch: pytest.MonkeyPatch):
    """Ensure offline persistence tests never load a live DATABASE_URL from .env."""
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()
    try:
        yield
    finally:
        get_settings.cache_clear()


class _FakeCursor:
    """Minimal async cursor recording executed SQL statements and parameters."""

    def __init__(self, conn: _FakeConnection) -> None:
        self._conn = conn
        self._next_row: tuple[Any, ...] | None = None
        self.description: list[tuple[str]] = []

    async def __aenter__(self) -> _FakeCursor:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    async def execute(self, sql: str, params: Any = None) -> None:
        normalized = " ".join(sql.split())
        self._conn.executed.append((normalized, params))
        if self._conn.fail_on_substring and self._conn.fail_on_substring in normalized:
            assert self._conn.fail_exception is not None
            raise self._conn.fail_exception

        if "INSERT INTO soc_engine.workflow_runs" in normalized:
            self._next_row = (self._conn.workflow_run_id,)
        elif "INSERT INTO soc_engine.audit_events" in normalized:
            self._next_row = (self._conn.audit_event_id,)
        elif "FROM soc_engine.workflow_runs WHERE tenant_id" in normalized:
            if self._conn.select_row is not None:
                self.description = [(k,) for k in self._conn.select_row.keys()]
                self._next_row = tuple(self._conn.select_row.values())
            else:
                self._next_row = None
        else:
            self._next_row = None

    async def fetchone(self) -> tuple[Any, ...] | None:
        return self._next_row


class _FakeTransaction:
    """Minimal async transaction context tracking commit/rollback outcomes."""

    def __init__(self, conn: _FakeConnection) -> None:
        self._conn = conn

    async def __aenter__(self) -> _FakeTransaction:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self._conn.rolled_back = True
        else:
            self._conn.committed = True


class _FakeConnection:
    """Minimal async psycopg connection mock."""

    def __init__(
        self,
        *,
        fail_on_substring: str | None = None,
        fail_exception: Exception | None = None,
        select_row: dict[str, Any] | None = None,
    ) -> None:
        self.executed: list[tuple[str, Any]] = []
        self.committed = False
        self.rolled_back = False
        self.fail_on_substring = fail_on_substring
        self.fail_exception = fail_exception
        self.select_row = select_row
        self.workflow_run_id = uuid4()
        self.audit_event_id = uuid4()

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction(self)

    def cursor(self, **kwargs: Any) -> _FakeCursor:
        return _FakeCursor(self)

    async def execute(self, sql: str, params: Any = None) -> _FakeCursor:
        cursor = _FakeCursor(self)
        await cursor.execute(sql, params)
        return cursor


class _FakeConnectionCM:
    def __init__(self, conn: _FakeConnection) -> None:
        self._conn = conn

    async def __aenter__(self) -> _FakeConnection:
        return self._conn

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


class _FakePool:
    def __init__(self, conn: _FakeConnection) -> None:
        self._conn = conn

    def connection(self) -> _FakeConnectionCM:
        return _FakeConnectionCM(self._conn)


def _sample_user_context(tenant_id: str = "tenant-alpha") -> TrustedUserContext:
    return TrustedUserContext(
        user_id="analyst-1",
        role=UserRole.SOC_ANALYST,
        tenant_id=tenant_id,
        permissions=["soc_investigation", "threat_intel"],
    )


def _sample_request(request_id: str = "req-persist-001") -> WorkflowExecutionRequest:
    return WorkflowExecutionRequest(
        request_id=request_id,
        requested_actions=[WorkflowAction.INVESTIGATE],
        alert=AlertPayload(
            alert_id="alert-101",
            title="Suspicious PowerShell execution",
            description="Encoded command observed on host",
            severity=SeverityLevel.HIGH,
            source_ip="203.0.113.10",
            raw_event={"secret_token": "should-not-leak-into-audit-metadata"},
            evidence=[
                EvidenceItem(
                    evidence_id="ev-1",
                    source="edr",
                    summary="powershell.exe -enc ...",
                )
            ],
        ),
    )


def _sample_response(request_id: str = "req-persist-001") -> WorkflowExecutionResponse:
    return WorkflowExecutionResponse(
        request_id=request_id,
        status=WorkflowStatus.COMPLETED,
        selected_agents=["soc_investigation"],
        executed_agents=["soc_investigation"],
        investigation=InvestigationResult(
            alert_id="alert-101",
            summary="Analyst-ready summary of PowerShell activity.",
            original_severity=SeverityLevel.HIGH,
            recommended_severity=SeverityLevel.HIGH,
            findings=[],
            mitre_attack=[],
            evidence_references=["ev-1"],
            recommended_next_steps=["Review host process tree"],
        ),
        requires_human_approval=False,
    )


def test_production_requires_database_url() -> None:
    """Production settings must fail closed when database_url is missing."""
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="production",
            api_secret="prod-secret-value-at-least-32-bytes",
            database_url=None,
        )


@pytest.mark.asyncio
async def test_repository_save_sets_tenant_context_and_persists_atomically() -> None:
    """save_workflow_execution sets transaction-local tenant context first and writes all expected tables."""
    conn = _FakeConnection()
    repo = PostgresWorkflowRepository(_FakePool(conn))  # type: ignore[arg-type]
    user_context = _sample_user_context("tenant-alpha")
    request = _sample_request("req-atomic-1")
    response = _sample_response("req-atomic-1")

    run_id = await repo.save_workflow_execution(
        user_context=user_context,
        request=request,
        response=response,
        jti="jwt-jti-123",
    )

    assert isinstance(run_id, UUID)
    assert conn.committed is True
    assert conn.rolled_back is False

    # First statement must establish transaction-local tenant context
    first_sql, first_params = conn.executed[0]
    assert first_sql == "SELECT set_config('app.current_tenant_id', %s, true)"
    assert first_params == ("tenant-alpha",)

    sql_statements = [stmt for stmt, _ in conn.executed]
    assert any("INSERT INTO soc_engine.workflow_runs" in s for s in sql_statements)
    assert any("INSERT INTO soc_engine.alerts" in s for s in sql_statements)
    assert any("INSERT INTO soc_engine.investigation_results" in s for s in sql_statements)
    assert any("INSERT INTO soc_engine.audit_events" in s for s in sql_statements)

    # Audit event metadata must not contain raw alert payload or secrets
    audit_calls = [params for stmt, params in conn.executed if "INSERT INTO soc_engine.audit_events" in stmt]
    assert len(audit_calls) == 1
    audit_params = audit_calls[0]
    audit_metadata_jsonb = audit_params[-1]
    assert "should-not-leak-into-audit-metadata" not in str(audit_metadata_jsonb.obj)


@pytest.mark.asyncio
async def test_repository_rolls_back_and_sanitizes_psycopg_error() -> None:
    """A mid-transaction psycopg error rolls back and raises sanitized PersistenceError."""
    conn = _FakeConnection(
        fail_on_substring="INSERT INTO soc_engine.investigation_results",
        fail_exception=psycopg.OperationalError("postgresql://user:secret@host/db connection lost"),
    )
    repo = PostgresWorkflowRepository(_FakePool(conn))  # type: ignore[arg-type]

    with pytest.raises(PersistenceError) as exc_info:
        await repo.save_workflow_execution(
            user_context=_sample_user_context(),
            request=_sample_request("req-rollback-1"),
            response=_sample_response("req-rollback-1"),
        )

    assert conn.rolled_back is True
    assert conn.committed is False
    assert exc_info.value.__cause__ is None
    assert "secret" not in str(exc_info.value)
    assert "postgresql://" not in str(exc_info.value)


@pytest.mark.asyncio
async def test_repository_maps_unique_violation_to_duplicate_request_error() -> None:
    """UniqueViolation on (tenant_id, request_id) raises DuplicateRequestError."""
    conn = _FakeConnection(
        fail_on_substring="INSERT INTO soc_engine.workflow_runs",
        fail_exception=psycopg.errors.UniqueViolation("duplicate key value violates unique constraint"),
    )
    repo = PostgresWorkflowRepository(_FakePool(conn))  # type: ignore[arg-type]

    with pytest.raises(DuplicateRequestError) as exc_info:
        await repo.save_workflow_execution(
            user_context=_sample_user_context(),
            request=_sample_request("req-dup-1"),
            response=_sample_response("req-dup-1"),
        )

    assert conn.rolled_back is True
    assert exc_info.value.__cause__ is None


@pytest.mark.asyncio
async def test_repository_get_workflow_run_scopes_by_tenant() -> None:
    """get_workflow_run sets transaction-local tenant context and filters by tenant_id and request_id."""
    expected_row = {
        "id": uuid4(),
        "tenant_id": "tenant-alpha",
        "request_id": "req-lookup-1",
        "status": "completed",
    }
    conn = _FakeConnection(select_row=expected_row)
    repo = PostgresWorkflowRepository(_FakePool(conn))  # type: ignore[arg-type]

    row = await repo.get_workflow_run(user_context=_sample_user_context("tenant-alpha"), request_id="req-lookup-1")

    assert row == expected_row
    assert conn.executed[0] == ("SELECT set_config('app.current_tenant_id', %s, true)", ("tenant-alpha",))
    assert conn.executed[1][1] == ("tenant-alpha", "req-lookup-1")


@pytest.mark.asyncio
async def test_repository_save_all_five_specialists_and_approval_constraints() -> None:
    """save_workflow_execution persists all five specialist outputs and enforces recommendation-only fields."""
    conn = _FakeConnection()
    repo = PostgresWorkflowRepository(_FakePool(conn))  # type: ignore[arg-type]
    user_context = TrustedUserContext(
        user_id="admin-1",
        role=UserRole.SUPER_ADMIN,
        tenant_id="tenant-all-5",
        permissions=["soc_investigation", "threat_intel", "incident_response", "detection_engineering", "security_governance"],
    )
    request = WorkflowExecutionRequest(
        request_id="req-all-5-1",
        requested_actions=[
            WorkflowAction.INVESTIGATE,
            WorkflowAction.THREAT_INTELLIGENCE,
            WorkflowAction.RESPONSE_RECOMMENDATIONS,
            WorkflowAction.DETECT,
            WorkflowAction.GOVERNANCE,
        ],
        alert=_sample_request("req-all-5-1").alert,
        detection_input={"platform": "sigma"},
        governance_input={"framework": "NIST_CSF"},
    )
    response = WorkflowExecutionResponse(
        request_id="req-all-5-1",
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
            alert_id="alert-101",
            summary="Investigation summary.",
            original_severity=SeverityLevel.HIGH,
            recommended_severity=SeverityLevel.HIGH,
            evidence_references=["ev-1"],
        ),
        threat_intelligence=ThreatIntelResult(
            summary="Internal-only TI summary.",
            sources=["internal_alert_evidence"],
            unavailable_sources=["virustotal"],
        ),
        incident_response=IncidentResponseResult(
            related_alert_id="alert-101",
            summary="Containment recommendation.",
            recommendations=["Isolate host after analyst approval."],
            requires_human_approval=True,
        ),
        detection_engineering=DetectionEngineeringResult(
            related_alert_id="alert-101",
            summary="Sigma rule proposal.",
            requires_human_approval=True,
        ),
        security_governance=SecurityGovernanceResult(
            summary="Governance posture review.",
            assessment_scope="endpoint_controls",
            requires_human_approval=True,
        ),
        requires_human_approval=True,
    )

    run_id = await repo.save_workflow_execution(
        user_context=user_context,
        request=request,
        response=response,
        jti="jwt-jti-all5",
    )

    assert isinstance(run_id, UUID)
    assert conn.committed is True
    sql_statements = [stmt for stmt, _ in conn.executed]
    expected_tables = [
        "INSERT INTO soc_engine.workflow_runs",
        "INSERT INTO soc_engine.alerts",
        "INSERT INTO soc_engine.investigation_results",
        "INSERT INTO soc_engine.threat_intel_results",
        "INSERT INTO soc_engine.incident_response_recommendations",
        "INSERT INTO soc_engine.detection_recommendations",
        "INSERT INTO soc_engine.governance_assessments",
        "INSERT INTO soc_engine.audit_events",
    ]
    for table_stmt in expected_tables:
        assert any(table_stmt in s for s in sql_statements), f"Missing insert for {table_stmt}"

    for approval_table in (
        "INSERT INTO soc_engine.incident_response_recommendations",
        "INSERT INTO soc_engine.detection_recommendations",
        "INSERT INTO soc_engine.governance_assessments",
    ):
        matching = [params for stmt, params in conn.executed if approval_table in stmt]
        assert len(matching) == 1
        params = matching[0]
        assert True in params
        assert "recommended" in params


@pytest.mark.asyncio
async def test_record_audit_event_sets_tenant_context_returns_id_and_sanitizes_errors() -> None:
    """record_audit_event sets tenant context first, returns UUID, and sanitizes DB/unexpected errors."""
    conn = _FakeConnection()
    repo = PostgresWorkflowRepository(_FakePool(conn))  # type: ignore[arg-type]
    user_context = _sample_user_context("tenant-audit-1")

    event_id = await repo.record_audit_event(
        user_context=user_context,
        request_id="req-audit-1",
        event_type="auth_verified",
        outcome="allowed",
        metadata={"action": "investigate"},
        jti="jti-audit-99",
    )

    assert event_id == conn.audit_event_id
    assert conn.committed is True
    assert conn.executed[0] == (
        "SELECT set_config('app.current_tenant_id', %s, true)",
        ("tenant-audit-1",),
    )
    assert "INSERT INTO soc_engine.audit_events" in conn.executed[1][0]

    # psycopg.Error -> sanitized PersistenceError
    err_conn = _FakeConnection(
        fail_on_substring="INSERT INTO soc_engine.audit_events",
        fail_exception=psycopg.OperationalError("postgresql://user:secret-pw@host/db down"),
    )
    err_repo = PostgresWorkflowRepository(_FakePool(err_conn))  # type: ignore[arg-type]
    with pytest.raises(PersistenceError) as exc_info:
        await err_repo.record_audit_event(
            user_context=user_context,
            request_id="req-audit-2",
            event_type="auth_verified",
            outcome="allowed",
            metadata={},
        )
    assert err_conn.rolled_back is True
    assert exc_info.value.__cause__ is None
    assert "secret-pw" not in str(exc_info.value)

    # Unexpected Exception -> sanitized PersistenceError
    unexpected_conn = _FakeConnection(
        fail_on_substring="INSERT INTO soc_engine.audit_events",
        fail_exception=RuntimeError("internal secret detail"),
    )
    unexpected_repo = PostgresWorkflowRepository(_FakePool(unexpected_conn))  # type: ignore[arg-type]
    with pytest.raises(PersistenceError) as exc_info2:
        await unexpected_repo.record_audit_event(
            user_context=user_context,
            request_id="req-audit-3",
            event_type="auth_verified",
            outcome="allowed",
            metadata={},
        )
    assert unexpected_conn.rolled_back is True
    assert exc_info2.value.__cause__ is None
    assert "internal secret detail" not in str(exc_info2.value)


@pytest.mark.asyncio
async def test_get_workflow_run_sanitizes_psycopg_and_unexpected_errors() -> None:
    """get_workflow_run sanitizes both psycopg.Error and unexpected exceptions."""
    user_context = _sample_user_context("tenant-lookup-err")

    db_err_conn = _FakeConnection(
        fail_on_substring="FROM soc_engine.workflow_runs",
        fail_exception=psycopg.OperationalError("postgresql://user:secret-pw@host/db timeout"),
    )
    with pytest.raises(PersistenceError) as exc_info:
        await PostgresWorkflowRepository(_FakePool(db_err_conn)).get_workflow_run(  # type: ignore[arg-type]
            user_context=user_context,
            request_id="req-err-1",
        )
    assert exc_info.value.__cause__ is None
    assert "secret-pw" not in str(exc_info.value)

    unexpected_conn = _FakeConnection(
        fail_on_substring="FROM soc_engine.workflow_runs",
        fail_exception=RuntimeError("unexpected internal secret"),
    )
    with pytest.raises(PersistenceError) as exc_info2:
        await PostgresWorkflowRepository(_FakePool(unexpected_conn)).get_workflow_run(  # type: ignore[arg-type]
            user_context=user_context,
            request_id="req-err-2",
        )
    assert exc_info2.value.__cause__ is None
    assert "unexpected internal secret" not in str(exc_info2.value)


def test_lifespan_configures_pool_with_prepare_threshold_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Lifespan initializes AsyncConnectionPool with prepare_threshold=None when database_url is set."""
    captured: dict[str, Any] = {}

    class _MockAsyncPool:
        def __init__(self, conninfo: str, **kwargs: Any) -> None:
            captured["conninfo"] = conninfo
            captured["kwargs"] = kwargs
            captured["opened"] = False
            captured["closed"] = False

        async def open(self, wait: bool = True, timeout: float = 30.0) -> None:
            captured["opened"] = True
            captured["open_wait"] = wait

        async def close(self) -> None:
            captured["closed"] = True

        def connection(self) -> _FakeConnectionCM:
            return _FakeConnectionCM(_FakeConnection())

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "postgresql://kryptrion:test-pw@db.example.local:5432/postgres")
    get_settings.cache_clear()
    monkeypatch.setattr("app.main.AsyncConnectionPool", _MockAsyncPool)

    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
            assert test_app.state.repository is not None
            assert captured["opened"] is True
            assert captured["kwargs"]["open"] is False
            assert captured["kwargs"]["kwargs"]["prepare_threshold"] is None
            assert captured["kwargs"]["kwargs"]["sslmode"] == "require"
        assert captured["closed"] is True
    finally:
        get_settings.cache_clear()


def test_lifespan_closes_pool_when_startup_open_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """If pool.open() fails during startup, lifespan closes the pool before failing."""
    state: dict[str, bool] = {"closed": False}

    class _FailingOpenPool:
        def __init__(self, conninfo: str, **kwargs: Any) -> None:
            pass

        async def open(self, wait: bool = True, timeout: float = 30.0) -> None:
            raise TimeoutError("pool open timed out")

        async def close(self) -> None:
            state["closed"] = True

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "postgresql://kryptrion:test-pw@db.example.local:5432/postgres")
    get_settings.cache_clear()
    monkeypatch.setattr("app.main.AsyncConnectionPool", _FailingOpenPool)

    try:
        test_app = create_app()
        with pytest.raises(TimeoutError):
            with TestClient(test_app):
                pass
        assert state["closed"] is True
    finally:
        get_settings.cache_clear()


def test_lifespan_leaves_repository_none_without_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """In non-production environments without database_url, lifespan leaves repository=None."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()

    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
            assert test_app.state.repository is None
            assert test_app.state.db_pool is None
    finally:
        get_settings.cache_clear()


def _make_auth_headers(settings: Settings) -> dict[str, str]:
    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "analyst-1",
            "role": UserRole.SOC_ANALYST.value,
            "tenant_id": "tenant-alpha",
            "permissions": ["soc_investigation"],
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": now,
            "exp": now + 120,
            "jti": "jti-persist-001",
        },
        settings.api_secret.get_secret_value(),  # type: ignore[union-attr]
        algorithm="HS256",
    )
    return {"Authorization": f"Bearer {token}", "X-Request-ID": "req-api-persist-1"}


class _StubWorkflow:
    async def ainvoke(self, initial_state: dict[str, Any]) -> dict[str, Any]:
        return {
            "final_response": {
                "request_id": initial_state["request_id"],
                "status": WorkflowStatus.COMPLETED.value,
                "selected_agents": ["soc_investigation"],
                "executed_agents": ["soc_investigation"],
                "investigation": InvestigationResult(
                    alert_id="alert-101",
                    summary="Analyst-ready summary of PowerShell activity.",
                    original_severity=SeverityLevel.HIGH,
                    recommended_severity=SeverityLevel.HIGH,
                    findings=[],
                    mitre_attack=[],
                    evidence_references=["ev-1"],
                    recommended_next_steps=["Review host process tree"],
                ).model_dump(mode="json"),
                "requires_human_approval": False,
                "warnings": [],
                "errors": [],
            }
        }


def test_execute_workflow_maps_duplicate_request_to_409(monkeypatch: pytest.MonkeyPatch) -> None:
    """DuplicateRequestError from repository returns sanitized HTTP 409 Conflict."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()

    class _DuplicateRepo:
        async def save_workflow_execution(self, **kwargs: Any) -> UUID:
            raise DuplicateRequestError("A workflow with this request_id already exists.")

    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            test_app.state.workflow = _StubWorkflow()
            test_app.state.repository = _DuplicateRepo()
            settings = get_settings()
            headers = _make_auth_headers(settings)
            payload = _sample_request("req-api-persist-1").model_dump(mode="json")

            resp = client.post("/api/v1/workflows/execute", json=payload, headers=headers)
            assert resp.status_code == 409
            body = resp.json()
            assert body["error"] == "conflict"
            assert body["request_id"] == "req-api-persist-1"
    finally:
        get_settings.cache_clear()


def test_execute_workflow_maps_persistence_error_to_503(monkeypatch: pytest.MonkeyPatch) -> None:
    """PersistenceError from repository returns sanitized HTTP 503 Service Unavailable."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()

    class _FailingRepo:
        async def save_workflow_execution(self, **kwargs: Any) -> UUID:
            raise PersistenceError("Workflow persistence failed.")

    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            test_app.state.workflow = _StubWorkflow()
            test_app.state.repository = _FailingRepo()
            settings = get_settings()
            headers = _make_auth_headers(settings)
            payload = _sample_request("req-api-persist-1").model_dump(mode="json")

            resp = client.post("/api/v1/workflows/execute", json=payload, headers=headers)
            assert resp.status_code == 503
            body = resp.json()
            assert body["error"] == "service_unavailable"
            assert body["request_id"] == "req-api-persist-1"
    finally:
        get_settings.cache_clear()


def test_execute_workflow_persists_with_verified_tenant_and_jti(monkeypatch: pytest.MonkeyPatch) -> None:
    """Successful FastAPI workflow execution persists with verified JWT tenant_id and jti."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()

    recorded_calls: list[dict[str, Any]] = []

    class _RecordingRepo:
        async def save_workflow_execution(
            self,
            *,
            user_context: TrustedUserContext,
            request: WorkflowExecutionRequest,
            response: WorkflowExecutionResponse,
            jti: str | None = None,
        ) -> UUID:
            recorded_calls.append(
                {
                    "tenant_id": user_context.tenant_id,
                    "user_id": user_context.user_id,
                    "request_id": response.request_id,
                    "jti": jti,
                }
            )
            return uuid4()

    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            test_app.state.workflow = _StubWorkflow()
            test_app.state.repository = _RecordingRepo()
            settings = get_settings()
            headers = _make_auth_headers(settings)
            payload = _sample_request("req-api-persist-1").model_dump(mode="json")

            resp = client.post("/api/v1/workflows/execute", json=payload, headers=headers)
            assert resp.status_code == 200
            assert resp.headers["X-Request-ID"] == "req-api-persist-1"
            assert resp.json()["request_id"] == "req-api-persist-1"
            assert len(recorded_calls) == 1
            assert recorded_calls[0]["tenant_id"] == "tenant-alpha"
            assert recorded_calls[0]["user_id"] == "analyst-1"
            assert recorded_calls[0]["jti"] == "jti-persist-001"
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_repository_workflow_run_exists_tenant_scoped_and_sanitizes_errors() -> None:
    """workflow_run_exists sets transaction-local tenant context, checks tenant+request, and sanitizes errors."""
    user_context = _sample_user_context("tenant-alpha")

    hit_conn = _FakeConnection(select_row={"exists": 1})
    hit_repo = PostgresWorkflowRepository(_FakePool(hit_conn))  # type: ignore[arg-type]
    assert await hit_repo.workflow_run_exists(user_context=user_context, request_id="req-dup-check") is True
    assert hit_conn.executed[0] == ("SELECT set_config('app.current_tenant_id', %s, true)", ("tenant-alpha",))
    assert hit_conn.executed[1][1] == ("tenant-alpha", "req-dup-check")

    miss_conn = _FakeConnection(select_row=None)
    miss_repo = PostgresWorkflowRepository(_FakePool(miss_conn))  # type: ignore[arg-type]
    assert await miss_repo.workflow_run_exists(user_context=user_context, request_id="req-dup-check") is False

    err_conn = _FakeConnection(
        fail_on_substring="FROM soc_engine.workflow_runs",
        fail_exception=psycopg.OperationalError("postgresql://user:secret-pw@host/db down"),
    )
    with pytest.raises(PersistenceError) as exc_info:
        await PostgresWorkflowRepository(_FakePool(err_conn)).workflow_run_exists(  # type: ignore[arg-type]
            user_context=user_context,
            request_id="req-err",
        )
    assert exc_info.value.__cause__ is None
    assert "secret-pw" not in str(exc_info.value)


def test_execute_workflow_rejects_duplicate_before_workflow_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Precheck detects duplicate (tenant_id, request_id) and returns 409 without invoking workflow."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()

    class _TrackingWorkflow(_StubWorkflow):
        def __init__(self) -> None:
            self.called = False

        async def ainvoke(self, initial_state: dict[str, Any]) -> dict[str, Any]:
            self.called = True
            return await super().ainvoke(initial_state)

    class _PrecheckHitRepo:
        async def workflow_run_exists(
            self, *, user_context: TrustedUserContext, request_id: str
        ) -> bool:
            return True

        async def save_workflow_execution(self, **kwargs: Any) -> UUID:
            raise AssertionError("save_workflow_execution should not be called on precheck hit")

    workflow = _TrackingWorkflow()
    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            test_app.state.workflow = workflow
            test_app.state.repository = _PrecheckHitRepo()
            headers = _make_auth_headers(get_settings())
            payload = _sample_request("req-dup-precheck-1").model_dump(mode="json")

            resp = client.post("/api/v1/workflows/execute", json=payload, headers=headers)
            assert resp.status_code == 409
            assert resp.json()["error"] == "conflict"
            assert workflow.called is False
    finally:
        get_settings.cache_clear()


def test_execute_workflow_duplicate_precheck_isolates_tenants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An existing request_id in tenant-alpha does not block tenant-beta from using the same request_id."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()

    existing_keys = {("tenant-alpha", "shared-req-1")}

    class _TenantScopedRepo:
        async def workflow_run_exists(
            self, *, user_context: TrustedUserContext, request_id: str
        ) -> bool:
            return (user_context.tenant_id, request_id) in existing_keys

        async def save_workflow_execution(
            self,
            *,
            user_context: TrustedUserContext,
            request: WorkflowExecutionRequest,
            response: WorkflowExecutionResponse,
            jti: str | None = None,
        ) -> UUID:
            existing_keys.add((user_context.tenant_id, response.request_id))
            return uuid4()

    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            test_app.state.workflow = _StubWorkflow()
            test_app.state.repository = _TenantScopedRepo()
            settings = get_settings()
            now = int(time.time())
            beta_token = jwt.encode(
                {
                    "sub": "analyst-beta",
                    "role": UserRole.SOC_ANALYST.value,
                    "tenant_id": "tenant-beta",
                    "permissions": ["soc_investigation"],
                    "iss": settings.jwt_issuer,
                    "aud": settings.jwt_audience,
                    "iat": now,
                    "exp": now + 120,
                    "jti": "jti-beta-1",
                },
                settings.api_secret.get_secret_value(),  # type: ignore[union-attr]
                algorithm="HS256",
            )
            payload = _sample_request("shared-req-1").model_dump(mode="json")

            resp = client.post(
                "/api/v1/workflows/execute",
                json=payload,
                headers={"Authorization": f"Bearer {beta_token}", "X-Request-ID": "shared-req-1"},
            )
            assert resp.status_code == 200
            assert ("tenant-beta", "shared-req-1") in existing_keys
    finally:
        get_settings.cache_clear()


def test_execute_workflow_precheck_db_error_returns_safe_503_without_invoking_workflow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Database failure during precheck returns sanitized 503 and does not invoke workflow."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()

    class _TrackingWorkflow(_StubWorkflow):
        def __init__(self) -> None:
            self.called = False

        async def ainvoke(self, initial_state: dict[str, Any]) -> dict[str, Any]:
            self.called = True
            return await super().ainvoke(initial_state)

    class _PrecheckFailRepo:
        async def workflow_run_exists(
            self, *, user_context: TrustedUserContext, request_id: str
        ) -> bool:
            raise PersistenceError("Database query failed.")

    workflow = _TrackingWorkflow()
    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            test_app.state.workflow = workflow
            test_app.state.repository = _PrecheckFailRepo()
            headers = _make_auth_headers(get_settings())
            payload = _sample_request("req-precheck-err-1").model_dump(mode="json")

            resp = client.post("/api/v1/workflows/execute", json=payload, headers=headers)
            assert resp.status_code == 503
            body = resp.json()
            assert body["error"] == "service_unavailable"
            assert "postgresql://" not in resp.text
            assert workflow.called is False
    finally:
        get_settings.cache_clear()


def test_execute_workflow_concurrent_duplicate_protected_by_unique_constraint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If precheck misses due to a race, UniqueViolation during save still returns 409."""
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()

    class _RaceRepo:
        async def workflow_run_exists(
            self, *, user_context: TrustedUserContext, request_id: str
        ) -> bool:
            return False

        async def save_workflow_execution(self, **kwargs: Any) -> UUID:
            raise DuplicateRequestError("A workflow with this request_id already exists.")

    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            test_app.state.workflow = _StubWorkflow()
            test_app.state.repository = _RaceRepo()
            headers = _make_auth_headers(get_settings())
            payload = _sample_request("req-race-1").model_dump(mode="json")

            resp = client.post("/api/v1/workflows/execute", json=payload, headers=headers)
            assert resp.status_code == 409
            assert resp.json()["error"] == "conflict"
    finally:
        get_settings.cache_clear()


def test_health_with_healthy_database_pool_returns_200(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When persistence is configured and healthy, /health executes SELECT 1 and returns 200."""
    conn = _FakeConnection()

    class _HealthyPool:
        def __init__(self, conninfo: str, **kwargs: Any) -> None:
            pass

        async def open(self, wait: bool = True, timeout: float = 30.0) -> None:
            pass

        async def close(self) -> None:
            pass

        def connection(self) -> _FakeConnectionCM:
            return _FakeConnectionCM(conn)

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "postgresql://kryptrion:secret-db-pw@db.example.local:5432/postgres")
    get_settings.cache_clear()
    monkeypatch.setattr("app.main.AsyncConnectionPool", _HealthyPool)

    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
            assert resp.json()["status"] == "ok"
            assert "secret-db-pw" not in resp.text
            assert any(sql == "SELECT 1" for sql, _ in conn.executed)
    finally:
        get_settings.cache_clear()


def test_health_with_failing_or_missing_database_pool_returns_503_without_leaking_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When persistence is configured and DB connectivity fails, /health returns sanitized 503."""
    conn = _FakeConnection(
        fail_on_substring="SELECT 1",
        fail_exception=psycopg.OperationalError("postgresql://kryptrion:secret-db-pw@db.example.local/postgres down"),
    )

    class _FailingHealthPool:
        def __init__(self, conninfo: str, **kwargs: Any) -> None:
            pass

        async def open(self, wait: bool = True, timeout: float = 30.0) -> None:
            pass

        async def close(self) -> None:
            pass

        def connection(self) -> _FakeConnectionCM:
            return _FakeConnectionCM(conn)

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_SECRET", "test-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("DATABASE_URL", "postgresql://kryptrion:secret-db-pw@db.example.local:5432/postgres")
    get_settings.cache_clear()
    monkeypatch.setattr("app.main.AsyncConnectionPool", _FailingHealthPool)

    try:
        test_app = create_app()
        with TestClient(test_app) as client:
            resp = client.get("/health")
            assert resp.status_code == 503
            body = resp.json()
            assert body["error"] == "service_unavailable"
            assert "secret-db-pw" not in resp.text
            assert "db.example.local" not in resp.text

            # Also verify missing repository when persistence is configured returns 503
            test_app.state.repository = None
            resp2 = client.get("/health")
            assert resp2.status_code == 503
            assert resp2.json()["error"] == "service_unavailable"
    finally:
        get_settings.cache_clear()
