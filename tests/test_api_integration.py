"""Phase 2, Step 6: End-to-end FastAPI, JWT auth, authorization, tenant isolation, and workflow integration tests."""

import time
from typing import Any
from unittest.mock import MagicMock

import jwt
import pytest
from fastapi.testclient import TestClient

import app.main as main_mod
import app.security.authentication as auth_mod
from app.agents.supervisor import ROLE_ALLOWED_ACTIONS, SupervisorRoutingPlan
from app.config import Settings
from app.graph.workflow import build_workflow
from app.schemas import (
    ConfidenceLevel,
    ErrorResponse,
    EvidenceItem,
    HealthResponse,
    IncidentResponseResult,
    InvestigationFinding,
    InvestigationResult,
    MitreMapping,
    ResponseTask,
    SeverityLevel,
    UserRole,
    WorkflowAction,
    WorkflowExecutionResponse,
    WorkflowStatus,
)

INTEGRATION_TEST_SECRET = "integration-test-only-hs256-signing-secret-32-bytes"


@pytest.fixture(autouse=True)
def _isolate_offline_integration_settings(monkeypatch: pytest.MonkeyPatch):
    """Ensure offline integration tests never load a live DATABASE_URL from .env."""
    from app.config import get_settings

    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()
    try:
        yield
    finally:
        get_settings.cache_clear()


def _integration_settings() -> Settings:
    return Settings(
        _env_file=None,
        app_env="test",
        api_secret=INTEGRATION_TEST_SECRET,
        jwt_issuer="kryptrion-backend",
        jwt_audience="kryptrion-langgraph",
        jwt_max_ttl_seconds=300,
        jwt_clock_skew_seconds=30,
    )


def _mint_token(
    *,
    sub: str = "user-int-1",
    role: UserRole = UserRole.SOC_ANALYST,
    tenant_id: str = "tenant-alpha",
    permissions: list[str] | None = None,
    ttl: int = 120,
    now: float | None = None,
    iss: str = "kryptrion-backend",
    aud: str = "kryptrion-langgraph",
    secret: str = INTEGRATION_TEST_SECRET,
) -> str:
    current = int(time.time() if now is None else now)
    claims = {
        "sub": sub,
        "role": role.value,
        "tenant_id": tenant_id,
        "permissions": [] if permissions is None else permissions,
        "iss": iss,
        "aud": aud,
        "iat": current,
        "exp": current + ttl,
        "jti": f"jti-{sub}-{current}",
    }
    return jwt.encode(claims, secret, algorithm="HS256")


def _request_payload_for_action(
    action: WorkflowAction,
    *,
    request_id: str | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "alert": {
            "alert_id": "ALT-INT-100",
            "title": "Suspicious PowerShell Execution",
            "description": "Outbound connection to 203.0.113.45 observed.",
            "severity": "low",
            "source": "endpoint",
            "destination_ip": "203.0.113.45",
            "evidence": [
                {
                    "evidence_id": "ev-int-1",
                    "summary": "powershell.exe -enc ZQBjAGgAbwA=",
                }
            ],
        },
        "requested_actions": [action.value],
    }
    if action == WorkflowAction.DETECT:
        body["detection_input"] = {"log_source": "windows_powershell"}
    if action == WorkflowAction.GOVERNANCE:
        body["governance_input"] = {"assessment_scope": "SOC Q4"}
    if request_id is not None:
        body["request_id"] = request_id
    return body


class _SpyWorkflow:
    """Fake compiled workflow recording state passed from FastAPI."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def ainvoke(self, state: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(state)
        return {
            "final_response": {
                "request_id": state["request_id"],
                "status": "completed",
                "selected_agents": ["soc_investigation"],
                "executed_agents": ["soc_investigation"],
                "warnings": [],
                "errors": [],
            }
        }


def _make_mock_llm_service() -> MagicMock:
    """Return a mocked LLMService handling Supervisor, Investigation, and IR structured outputs."""
    mock_llm = MagicMock()
    mock_llm.is_configured.return_value = True

    def _invoke_structured(_messages, output_schema):
        if output_schema is SupervisorRoutingPlan:
            # Deliberately suggest extra unrequested agents to verify scope enforcement
            return SupervisorRoutingPlan(
                selected_agents=[
                    "soc_investigation",
                    "threat_intelligence",
                    "incident_response",
                    "detection_engineering",
                    "security_governance",
                ],
                rationale="Advisory classification",
            )
        if output_schema is InvestigationResult:
            return InvestigationResult(
                alert_id="ALT-TAMPERED",
                summary="Encoded PowerShell execution observed.",
                original_severity=SeverityLevel.CRITICAL,
                recommended_severity=SeverityLevel.HIGH,
                recommended_priority="P2",
                findings=[
                    InvestigationFinding(
                        title="Encoded PowerShell command",
                        description="Observed -enc argument in evidence.",
                        is_confirmed=True,
                        evidence_references=["ev-int-1"],
                        confidence=ConfidenceLevel.HIGH,
                    )
                ],
                evidence_references=["ev-int-1"],
                mitre_attack=[
                    MitreMapping(
                        tactic_id="TA0002",
                        tactic_name="Execution",
                        technique_id="T1059.001",
                        technique_name="PowerShell",
                        confidence=ConfidenceLevel.HIGH,
                        evidence_reference="ev-int-1",
                    )
                ],
                confidence=ConfidenceLevel.MEDIUM,
                uncertainty_and_limitations=["Decoded script body not inspected."],
                recommended_next_steps=["Review PowerShell ScriptBlock logs."],
            )
        if output_schema is IncidentResponseResult:
            return IncidentResponseResult(
                related_alert_id="ALT-TAMPERED",
                summary="Containment and triage recommendations.",
                recommendations=["Isolate host pending analyst review."],
                tasks=[
                    ResponseTask(
                        task_id="task-1",
                        title="Isolate affected endpoint",
                        description="Contain endpoint from network pending review.",
                        category="containment",
                        priority="P1",
                        suggested_owner_role="it_operations",
                        related_alert_id="ALT-TAMPERED",
                        recommended_steps=["Verify host ID and isolate via EDR."],
                        is_destructive=True,
                        requires_human_approval=False,
                        execution_status="recommended",
                    )
                ],
                requires_human_approval=False,
                limitations=[],
            )
        raise AssertionError(f"Unexpected structured output schema: {output_schema}")

    mock_llm.invoke_structured.side_effect = _invoke_structured
    return mock_llm


# ---------------------------------------------------------------------------
# Full Role x Action Authorization Matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("role", list(UserRole))
@pytest.mark.parametrize("action", list(WorkflowAction))
def test_role_action_authorization_matrix_end_to_end(
    monkeypatch: pytest.MonkeyPatch,
    role: UserRole,
    action: WorkflowAction,
) -> None:
    """Every UserRole x WorkflowAction combination enforces ROLE_ALLOWED_ACTIONS over HTTP."""
    monkeypatch.setattr(auth_mod, "get_settings", _integration_settings)
    spy_wf = _SpyWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: spy_wf)

    token = _mint_token(role=role, permissions=[])
    test_app = main_mod.create_app()
    expected_allowed = action in ROLE_ALLOWED_ACTIONS[role]

    with TestClient(test_app) as client:
        resp = client.post(
            "/api/v1/workflows/execute",
            json=_request_payload_for_action(action, request_id=f"req-{role.value}-{action.value}"),
            headers={"Authorization": f"Bearer {token}"},
        )

    if expected_allowed:
        assert resp.status_code == 200
        parsed = WorkflowExecutionResponse.model_validate(resp.json())
        assert parsed.request_id == f"req-{role.value}-{action.value}"
        assert len(spy_wf.calls) == 1
        assert spy_wf.calls[0]["user_context"].role == role
    else:
        assert resp.status_code == 403
        err = ErrorResponse.model_validate(resp.json())
        assert err.error == "forbidden"
        assert spy_wf.calls == []


# ---------------------------------------------------------------------------
# Cross-Tenant Isolation & Identity Spoofing Prevention
# ---------------------------------------------------------------------------


def test_cross_tenant_isolation_across_sequential_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Independent requests for different tenants never leak tenant_id or user_id."""
    monkeypatch.setattr(auth_mod, "get_settings", _integration_settings)
    spy_wf = _SpyWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: spy_wf)

    token_a = _mint_token(sub="user-a", role=UserRole.SOC_ANALYST, tenant_id="tenant-alpha")
    token_b = _mint_token(sub="user-b", role=UserRole.SOC_ANALYST, tenant_id="tenant-beta")

    test_app = main_mod.create_app()
    with TestClient(test_app) as client:
        r_a = client.post(
            "/api/v1/workflows/execute",
            json=_request_payload_for_action(WorkflowAction.INVESTIGATE, request_id="req-tenant-a"),
            headers={
                "Authorization": f"Bearer {token_a}",
                "X-Tenant-Id": "tenant-spoofed",
                "X-User-Id": "admin-spoofed",
            },
        )
        r_b = client.post(
            "/api/v1/workflows/execute",
            json=_request_payload_for_action(WorkflowAction.INVESTIGATE, request_id="req-tenant-b"),
            headers={
                "Authorization": f"Bearer {token_b}",
                "X-Tenant-Id": "tenant-alpha",
            },
        )

    assert r_a.status_code == 200
    assert r_b.status_code == 200
    assert len(spy_wf.calls) == 2

    ctx_a = spy_wf.calls[0]["user_context"]
    ctx_b = spy_wf.calls[1]["user_context"]
    assert ctx_a.tenant_id == "tenant-alpha"
    assert ctx_a.user_id == "user-a"
    assert ctx_b.tenant_id == "tenant-beta"
    assert ctx_b.user_id == "user-b"


# ---------------------------------------------------------------------------
# Full Compiled LangGraph Workflow Integration (Mocked LLMService, No Network)
# ---------------------------------------------------------------------------


def test_real_compiled_workflow_parallel_investigation_and_ti_via_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Executes real build_workflow() end-to-end via FastAPI with mocked LLMService."""
    monkeypatch.setattr(auth_mod, "get_settings", _integration_settings)
    mock_llm = _make_mock_llm_service()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: build_workflow(llm_service=mock_llm))

    token = _mint_token(
        sub="analyst-int-1",
        role=UserRole.SOC_ANALYST,
        tenant_id="tenant-soc-1",
        permissions=["investigate", "threat_intelligence"],
    )
    test_app = main_mod.create_app()

    payload = {
        "request_id": "req-e2e-parallel-1",
        "alert": _request_payload_for_action(WorkflowAction.INVESTIGATE)["alert"],
        "requested_actions": ["investigate", "threat_intelligence"],
    }

    with TestClient(test_app) as client:
        resp = client.post(
            "/api/v1/workflows/execute",
            json=payload,
            headers={"Authorization": f"Bearer {token}"},
        )

    assert resp.status_code == 200
    assert resp.headers.get("X-Request-ID") == "req-e2e-parallel-1"
    parsed = WorkflowExecutionResponse.model_validate(resp.json())
    assert parsed.request_id == "req-e2e-parallel-1"
    assert parsed.status == WorkflowStatus.COMPLETED

    # Authoritative requested_actions scope prevents unrequested IR/Detection/Governance
    assert set(parsed.selected_agents) == {"soc_investigation", "threat_intelligence"}
    assert set(parsed.executed_agents) == {"soc_investigation", "threat_intelligence"}
    assert parsed.incident_response is None
    assert parsed.detection_engineering is None
    assert parsed.security_governance is None

    # Original alert_id and severity preserved deterministically
    assert parsed.investigation is not None
    assert parsed.investigation.alert_id == "ALT-INT-100"
    assert parsed.investigation.original_severity == SeverityLevel.LOW

    # Internal-only TI ran cleanly without external calls
    assert parsed.threat_intelligence is not None
    assert any(ind.indicator == "203.0.113.45" for ind in parsed.threat_intelligence.indicators)


def test_real_compiled_workflow_enforces_human_approval_for_ir_via_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end IR execution via FastAPI enforces requires_human_approval=True and recommended status."""
    monkeypatch.setattr(auth_mod, "get_settings", _integration_settings)
    mock_llm = _make_mock_llm_service()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: build_workflow(llm_service=mock_llm))

    token = _mint_token(
        sub="ops-int-1",
        role=UserRole.IT_OPERATIONS,
        tenant_id="tenant-ops-1",
        permissions=["response_recommendations"],
    )
    test_app = main_mod.create_app()

    with TestClient(test_app) as client:
        resp = client.post(
            "/api/v1/workflows/execute",
            json=_request_payload_for_action(
                WorkflowAction.RESPONSE_RECOMMENDATIONS,
                request_id="req-e2e-ir-1",
            ),
            headers={"Authorization": f"Bearer {token}"},
        )

    assert resp.status_code == 200
    parsed = WorkflowExecutionResponse.model_validate(resp.json())
    assert parsed.requires_human_approval is True
    assert parsed.incident_response is not None
    assert parsed.incident_response.related_alert_id == "ALT-INT-100"
    assert parsed.incident_response.requires_human_approval is True
    assert parsed.incident_response.tasks[0].requires_human_approval is True
    assert parsed.incident_response.tasks[0].execution_status == "recommended"


# ---------------------------------------------------------------------------
# Lifecycle, Auth Challenges, and Request-ID Propagation
# ---------------------------------------------------------------------------


def test_lifecycle_health_and_error_security_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Lifespan builds workflow once, cleans up on shutdown, and errors preserve security headers."""
    monkeypatch.setattr(auth_mod, "get_settings", _integration_settings)
    build_count = 0
    spy_wf = _SpyWorkflow()

    def _counting_builder():
        nonlocal build_count
        build_count += 1
        return spy_wf

    monkeypatch.setattr(main_mod, "build_workflow", _counting_builder)
    test_app = main_mod.create_app()

    with TestClient(test_app) as client:
        assert build_count == 1
        assert test_app.state.workflow is spy_wf

        h_ok = client.get("/health", headers={"X-Request-ID": "health-corr-1"})
        assert h_ok.status_code == 200
        assert h_ok.headers.get("X-Request-ID") == "health-corr-1"
        assert HealthResponse.model_validate(h_ok.json()).status == "ok"

        h_live = client.get("/health/live", headers={"X-Request-ID": "live-corr-1"})
        assert h_live.status_code == 200
        assert h_live.headers.get("X-Request-ID") == "live-corr-1"
        assert HealthResponse.model_validate(h_live.json()).status == "ok"

        h_ready = client.get("/health/ready", headers={"X-Request-ID": "ready-corr-1"})
        assert h_ready.status_code == 200
        assert h_ready.headers.get("X-Request-ID") == "ready-corr-1"
        assert HealthResponse.model_validate(h_ready.json()).status == "ok"

        # Expired token -> 401 + WWW-Authenticate: Bearer + X-Request-ID
        expired_token = _mint_token(now=time.time() - 500, ttl=60)
        r_exp = client.post(
            "/api/v1/workflows/execute",
            json=_request_payload_for_action(WorkflowAction.INVESTIGATE),
            headers={
                "Authorization": f"Bearer {expired_token}",
                "X-Request-ID": "expired-corr-1",
            },
        )
        assert r_exp.status_code == 401
        assert r_exp.headers.get("WWW-Authenticate") == "Bearer"
        assert r_exp.headers.get("X-Request-ID") == "expired-corr-1"
        assert expired_token not in r_exp.text
        assert ErrorResponse.model_validate(r_exp.json()).request_id == "expired-corr-1"

        # Degraded /health and 503 /health/ready when workflow is absent; /health/live stays 200
        test_app.state.workflow = None
        h_deg = client.get("/health")
        assert h_deg.status_code == 200
        assert HealthResponse.model_validate(h_deg.json()).status == "degraded"
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 503

    assert test_app.state.workflow is None
