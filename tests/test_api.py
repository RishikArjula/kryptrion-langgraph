"""Tests for Phase 2, Step 2: FastAPI request and response contract schemas."""

import math

import pytest
from pydantic import ValidationError

from app.schemas import (
    AgentError,
    AlertPayload,
    ControlStatus,
    DetectionCategory,
    DetectionEngineeringResult,
    DetectionRecommendation,
    GovernanceFinding,
    HealthResponse,
    IncidentResponseResult,
    InvestigationResult,
    ResponseTask,
    SecurityGovernanceResult,
    SeverityLevel,
    ThreatIntelResult,
    WorkflowAction,
    WorkflowExecutionRequest,
    WorkflowExecutionResponse,
    WorkflowStatus,
)


@pytest.fixture(autouse=True)
def _isolate_offline_api_settings(monkeypatch: pytest.MonkeyPatch):
    """Ensure offline API tests never pick up a live DATABASE_URL from .env."""
    from app.config import get_settings

    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()
    try:
        yield
    finally:
        get_settings.cache_clear()


def _sample_alert() -> AlertPayload:
    return AlertPayload(
        alert_id="ALT-API-1",
        title="Suspicious PowerShell Execution",
        severity=SeverityLevel.HIGH,
        source="endpoint",
    )


def test_workflow_request_valid_variants_and_defensive_copy() -> None:
    """Accepts valid investigation, detection, and governance requests and copies nested dicts."""
    req_inv = WorkflowExecutionRequest(
        request_id="  req-api-1  ",
        alert=_sample_alert(),
        requested_actions=[
            WorkflowAction.INVESTIGATE,
            WorkflowAction.THREAT_INTELLIGENCE,
            WorkflowAction.RESPONSE_RECOMMENDATIONS,
        ],
    )
    assert req_inv.request_id == "req-api-1"

    det_dict = {"log_source": "windows_powershell", "nested": {"enabled": True}}
    req_det = WorkflowExecutionRequest(
        requested_actions=[WorkflowAction.DETECT],
        detection_input=det_dict,
    )
    assert req_det.request_id is None
    det_dict["nested"]["enabled"] = False
    assert req_det.detection_input["nested"]["enabled"] is True

    req_gov = WorkflowExecutionRequest(
        requested_actions=[WorkflowAction.GOVERNANCE],
        governance_input={"assessment_scope": "SOC Q4"},
    )
    assert req_gov.governance_input == {"assessment_scope": "SOC Q4"}


def test_workflow_request_rejects_client_identity_and_unknown_fields() -> None:
    """Rejects client-supplied identity/authorization claims and arbitrary extra fields."""
    base = {
        "alert": _sample_alert(),
        "requested_actions": [WorkflowAction.INVESTIGATE],
    }

    for forbidden_field in (
        {"user_id": "usr-spoof"},
        {"role": "super_admin"},
        {"tenant_id": "tenant-other"},
        {"permissions": ["admin:*"]},
        {"user_context": {"user_id": "u1", "role": "super_admin", "tenant_id": "t1"}},
        {"unexpected_extra": "value"},
    ):
        with pytest.raises(ValidationError):
            WorkflowExecutionRequest(**base, **forbidden_field)


def test_workflow_request_rejects_invalid_actions_and_missing_required_inputs() -> None:
    """Rejects empty/duplicate/invalid actions and mismatched action-input pairs."""
    alert = _sample_alert()

    for bad_actions in (
        [],
        ["not_an_action"],
        [WorkflowAction.INVESTIGATE, WorkflowAction.INVESTIGATE],
    ):
        with pytest.raises(ValidationError):
            WorkflowExecutionRequest(alert=alert, requested_actions=bad_actions)  # type: ignore[arg-type]

    # Missing alert for investigation/TI/IR
    for action in (
        WorkflowAction.INVESTIGATE,
        WorkflowAction.THREAT_INTELLIGENCE,
        WorkflowAction.RESPONSE_RECOMMENDATIONS,
    ):
        with pytest.raises(ValidationError):
            WorkflowExecutionRequest(requested_actions=[action])

    # Missing both detection_input and alert for detect
    with pytest.raises(ValidationError):
        WorkflowExecutionRequest(requested_actions=[WorkflowAction.DETECT])

    # Empty or missing governance_input for governance
    for bad_gov in (None, {}):
        with pytest.raises(ValidationError):
            WorkflowExecutionRequest(
                requested_actions=[WorkflowAction.GOVERNANCE],
                governance_input=bad_gov,
            )


def test_workflow_request_nested_size_key_and_float_bounds() -> None:
    """Rejects oversized, deeply nested, blank-key, non-string-key, and NaN/Inf nested inputs."""
    deep: dict = {"leaf": "ok"}
    for _ in range(7):
        deep = {"nest": deep}

    for bad_nested in (
        deep,
        {"   ": "blank-key"},
        {123: "non-string-key"},
        {"score": math.nan},
        {"score": math.inf},
        {"big": "x" * 5000},
    ):
        with pytest.raises(ValidationError):
            WorkflowExecutionRequest(
                requested_actions=[WorkflowAction.DETECT],
                detection_input=bad_nested,  # type: ignore[arg-type]
            )

    with pytest.raises(ValidationError):
        WorkflowExecutionRequest(
            request_id="   ",
            alert=_sample_alert(),
            requested_actions=[WorkflowAction.INVESTIGATE],
        )


def test_workflow_response_serialization_and_human_approval_invariants() -> None:
    """Serializes all specialist models cleanly and enforces requires_human_approval=True."""
    ir = IncidentResponseResult(
        related_alert_id="ALT-API-1",
        summary="Contain host pending approval.",
        tasks=[
            ResponseTask(
                task_id="IR-1",
                title="Isolate host",
                description="Isolate workstation WS-01",
                related_alert_id="ALT-API-1",
                is_destructive=True,
            )
        ],
    )
    det = DetectionEngineeringResult(
        related_alert_id="ALT-API-1",
        summary="Propose Sigma rule.",
        recommendations=[
            DetectionRecommendation(
                recommendation_id="DET-1",
                title="Encoded PowerShell",
                description="Detect -enc",
                category=DetectionCategory.NEW_RULE,
                rule_content="title: PS\ndetection:\n  condition: selection",
            )
        ],
    )
    gov = SecurityGovernanceResult(
        summary="Posture summary.",
        findings=[
            GovernanceFinding(
                finding_id="GOV-1",
                title="Telemetry gap",
                description="Insufficient data",
                control_status=ControlStatus.UNKNOWN,
            )
        ],
    )

    resp = WorkflowExecutionResponse(
        request_id="req-api-1",
        status=WorkflowStatus.PARTIAL,
        selected_agents=["soc_investigation", "threat_intelligence", "incident_response"],
        executed_agents=["soc_investigation", "threat_intelligence", "incident_response"],
        investigation=InvestigationResult(
            alert_id="ALT-API-1",
            summary="Encoded PowerShell observed.",
            original_severity=SeverityLevel.HIGH,
            recommended_severity=SeverityLevel.HIGH,
        ),
        threat_intelligence=ThreatIntelResult(summary="Internal analysis complete."),
        incident_response=ir,
        detection_engineering=det,
        security_governance=gov,
        warnings=["Telemetry limited"],
        errors=[
            AgentError(
                agent="threat_intelligence",
                error_type="Unavailable",
                message="External TI disabled",
            )
        ],
        requires_human_approval=False,  # Must be forced True by model validator
    )

    assert resp.requires_human_approval is True
    dumped = resp.model_dump(mode="json")
    assert dumped["request_id"] == "req-api-1"
    assert dumped["status"] == "partial"
    assert dumped["requires_human_approval"] is True
    assert dumped["incident_response"]["tasks"][0]["execution_status"] == "recommended"

    # Investigation-only response does not require human approval by default
    inv_only = WorkflowExecutionResponse(
        request_id="req-api-2",
        status=WorkflowStatus.COMPLETED,
        investigation=resp.investigation,
    )
    assert inv_only.requires_human_approval is False

    health = HealthResponse(service="KRYPTRION LangGraph AI Engine")
    assert health.status == "ok"


def test_workflow_request_rejects_identity_fields_inside_alert_envelope() -> None:
    """Identity/authorization keys inside raw alert dict must be rejected at API boundary."""
    for bad_key, bad_val in (
        ("user_id", "usr-spoof"),
        ("role", "super_admin"),
        ("tenant_id", "tenant-other"),
        ("permissions", ["admin:*"]),
        ("user_context", {"user_id": "u1", "role": "super_admin", "tenant_id": "t1"}),
    ):
        with pytest.raises(ValidationError):
            WorkflowExecutionRequest(
                alert={
                    "alert_id": "ALT-API-SPOOF",
                    "title": "Spoofed Alert",
                    "severity": "high",
                    bad_key: bad_val,
                },
                requested_actions=[WorkflowAction.INVESTIGATE],
            )


def test_workflow_request_aggregate_nested_input_budget() -> None:
    """Enforces shared MAX_API_AGGREGATE_NODES (500) across detection_input and governance_input."""
    # Exact boundary of 500 nodes (1 root + 4*(1 key + 1 list + 98 ints) + (1 key + 1 list + 97 ints) = 500)
    at_boundary = {f"k{i}": [0] * 98 for i in range(4)}
    at_boundary["last"] = [0] * 97
    ok_req = WorkflowExecutionRequest(
        requested_actions=[WorkflowAction.DETECT],
        detection_input=at_boundary,
    )
    assert len(ok_req.detection_input["last"]) == 97

    # 501 nodes (just 1 over boundary) rejected; also proves dict keys count toward budget
    over_by_one = {f"k{i}": [0] * 98 for i in range(5)}  # 1 + 5*(1+1+98) = 501
    with pytest.raises(ValidationError):
        WorkflowExecutionRequest(
            requested_actions=[WorkflowAction.DETECT],
            detection_input=over_by_one,
        )

    # Combined budget: each field individually < 500 (307 nodes each), combined = 614 > 500 -> rejected
    half_payload = {f"g{i}": {f"k{j}": "v" for j in range(50)} for i in range(3)}
    # Verify each passes individually
    WorkflowExecutionRequest(requested_actions=[WorkflowAction.DETECT], detection_input=half_payload)
    WorkflowExecutionRequest(requested_actions=[WorkflowAction.GOVERNANCE], governance_input=half_payload)
    # Combined must fail
    with pytest.raises(ValidationError):
        WorkflowExecutionRequest(
            requested_actions=[WorkflowAction.DETECT, WorkflowAction.GOVERNANCE],
            detection_input=half_payload,
            governance_input=half_payload,
        )


def test_workflow_response_enforces_approval_regardless_of_nested_flags() -> None:
    """Presence of IR, Detection, or Governance output forces requires_human_approval=True."""
    bypassed_ir = IncidentResponseResult.model_construct(
        related_alert_id="ALT-1",
        summary="Bypassed nested flag",
        recommendations=[],
        tasks=[],
        requires_human_approval=False,
        limitations=[],
    )
    resp_ir = WorkflowExecutionResponse(
        request_id="req-ir",
        status=WorkflowStatus.COMPLETED,
        incident_response=bypassed_ir,
        requires_human_approval=False,
    )
    assert resp_ir.requires_human_approval is True

    bypassed_det = DetectionEngineeringResult.model_construct(
        related_alert_id=None,
        summary="Bypassed nested flag",
        coverage_gaps=[],
        recommendations=[],
        requires_human_approval=False,
        execution_status="recommended",
        limitations=[],
    )
    resp_det = WorkflowExecutionResponse(
        request_id="req-det",
        status=WorkflowStatus.COMPLETED,
        detection_engineering=bypassed_det,
        requires_human_approval=False,
    )
    assert resp_det.requires_human_approval is True

    bypassed_gov = SecurityGovernanceResult.model_construct(
        summary="Bypassed nested flag",
        assessment_scope="",
        findings=[],
        recommendations=[],
        identified_control_gaps=[],
        limitations=[],
        requires_human_approval=False,
        execution_status="recommended",
    )
    resp_gov = WorkflowExecutionResponse(
        request_id="req-gov",
        status=WorkflowStatus.COMPLETED,
        security_governance=bypassed_gov,
        requires_human_approval=False,
    )
    assert resp_gov.requires_human_approval is True


# ---------------------------------------------------------------------------
# Phase 2, Step 3: FastAPI lifecycle, trusted dependency, and workflow route
# ---------------------------------------------------------------------------


def _valid_execute_body() -> dict:
    return {
        "request_id": "req-exec-1",
        "alert": {
            "alert_id": "ALT-API-EXEC-1",
            "title": "Suspicious PowerShell Execution",
            "severity": "high",
            "source": "endpoint",
        },
        "requested_actions": ["investigate"],
    }


def _sample_user_context():
    from app.schemas.common import TrustedUserContext, UserRole

    return TrustedUserContext(
        user_id="analyst-1",
        role=UserRole.SOC_ANALYST,
        tenant_id="tenant-alpha",
        permissions=("investigate",),
    )


class _FakeWorkflow:
    """Fake compiled workflow capturing ainvoke() calls without touching LLMs."""

    def __init__(self, response_factory=None, exc: Exception | None = None) -> None:
        self.calls: list[dict] = []
        self._response_factory = response_factory
        self._exc = exc

    async def ainvoke(self, state: dict) -> dict:
        self.calls.append(state)
        if self._exc is not None:
            raise self._exc
        if self._response_factory is not None:
            return self._response_factory(state)
        return {
            "final_response": {
                "request_id": state["request_id"],
                "status": "completed",
                "selected_agents": ["soc_investigation"],
                "executed_agents": ["soc_investigation"],
                "investigation": None,
                "threat_intelligence": None,
                "incident_response": None,
                "detection_engineering": None,
                "security_governance": None,
                "warnings": [],
                "errors": [],
            }
        }


def test_app_lifespan_compiles_workflow_once_and_reuses_it(monkeypatch) -> None:
    """FastAPI lifespan calls build_workflow() once at startup and reuses app.state.workflow."""
    from fastapi.testclient import TestClient

    import app.main as main_mod
    from app.api.dependencies import get_trusted_user_context

    fake_wf = _FakeWorkflow()
    build_calls = 0

    def _fake_build_workflow():
        nonlocal build_calls
        build_calls += 1
        return fake_wf

    monkeypatch.setattr(main_mod, "build_workflow", _fake_build_workflow)
    test_app = main_mod.create_app()
    test_app.dependency_overrides[get_trusted_user_context] = _sample_user_context

    with TestClient(test_app) as client:
        assert build_calls == 1
        assert test_app.state.workflow is fake_wf

        r1 = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        r2 = client.post("/api/v1/workflows/execute", json=_valid_execute_body())

        assert r1.status_code == 200
        assert r2.status_code == 200
        assert build_calls == 1
        assert len(fake_wf.calls) == 2

    assert test_app.state.workflow is None


def test_health_endpoint_returns_schema_without_secrets(monkeypatch) -> None:
    """GET /health returns HealthResponse without exposing secrets or config values."""
    from fastapi.testclient import TestClient

    import app.main as main_mod

    monkeypatch.setattr(main_mod, "build_workflow", lambda: _FakeWorkflow())
    test_app = main_mod.create_app()

    with TestClient(test_app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        parsed = HealthResponse.model_validate(resp.json())
        assert parsed.status == "ok"
        assert parsed.version == "0.1.0"
        body_text = resp.text.lower()
        assert "gemini_api_key" not in body_text
        assert "api_secret" not in body_text

        test_app.state.workflow = None
        degraded = client.get("/health")
        assert degraded.status_code == 200
        assert HealthResponse.model_validate(degraded.json()).status == "degraded"


def test_workflow_endpoint_rejects_missing_or_invalid_trusted_context(monkeypatch) -> None:
    """Fails closed with HTTP 401 when Authorization Bearer JWT is missing or invalid."""
    from fastapi.testclient import TestClient

    import app.main as main_mod
    import app.security.authentication as auth_mod
    from app.config import Settings
    from app.schemas.common import TrustedUserContext, UserRole

    monkeypatch.setattr(
        auth_mod,
        "get_settings",
        lambda: Settings(_env_file=None, api_secret="test-only-api-secret-32-bytes-long"),
    )
    fake_wf = _FakeWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)

    # 1. Missing Authorization header
    app_missing = main_mod.create_app()
    with TestClient(app_missing) as client:
        resp = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        assert resp.status_code == 401
        assert fake_wf.calls == []

    # 2. Manually injected request.state.trusted_user_context without Bearer JWT is rejected
    app_spoofed_state = main_mod.create_app()

    @app_spoofed_state.middleware("http")
    async def _inject_ctx(request, call_next):
        request.state.trusted_user_context = TrustedUserContext(
            user_id="spoof",
            role=UserRole.SUPER_ADMIN,
            tenant_id="tenant-spoof",
            permissions=(),
        )
        return await call_next(request)

    with TestClient(app_spoofed_state) as client:
        resp = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        assert resp.status_code == 401
        assert fake_wf.calls == []


def test_workflow_endpoint_accepts_verified_jwt_context(monkeypatch) -> None:
    """Accepts a verified Bearer JWT and constructs TrustedUserContext from its claims."""
    import time

    import jwt
    from fastapi.testclient import TestClient

    import app.main as main_mod
    import app.security.authentication as auth_mod
    from app.config import Settings
    from app.schemas.common import UserRole

    secret = "test-only-api-secret-32-bytes-long"
    monkeypatch.setattr(
        auth_mod,
        "get_settings",
        lambda: Settings(_env_file=None, api_secret=secret),
    )
    fake_wf = _FakeWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)
    test_app = main_mod.create_app()

    now = int(time.time())
    token = jwt.encode(
        {
            "sub": "analyst-1",
            "role": UserRole.SOC_ANALYST.value,
            "tenant_id": "tenant-alpha",
            "permissions": ["investigate"],
            "iss": "kryptrion-backend",
            "aud": "kryptrion-langgraph",
            "iat": now,
            "exp": now + 120,
            "jti": "jti-api-test-1",
        },
        secret,
        algorithm="HS256",
    )

    with TestClient(test_app) as client:
        resp = client.post(
            "/api/v1/workflows/execute",
            json=_valid_execute_body(),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        assert len(fake_wf.calls) == 1
        ctx = fake_wf.calls[0]["user_context"]
        assert ctx == _sample_user_context()


def test_workflow_endpoint_forwards_initial_state_and_validates_output(monkeypatch) -> None:
    """Uses create_initial_state(), calls ainvoke(), and returns validated WorkflowExecutionResponse."""
    from fastapi.testclient import TestClient

    import app.api.routes as routes_mod
    import app.main as main_mod
    from app.api.dependencies import get_trusted_user_context

    fake_wf = _FakeWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)

    captured_init_kwargs: list[dict] = []
    real_create_initial_state = routes_mod.create_initial_state

    def _spy_create_initial_state(**kwargs):
        captured_init_kwargs.append(kwargs)
        return real_create_initial_state(**kwargs)

    monkeypatch.setattr(routes_mod, "create_initial_state", _spy_create_initial_state)

    from app.schemas.common import TrustedUserContext, UserRole

    test_app = main_mod.create_app()
    ctx = TrustedUserContext(
        user_id="admin-1",
        role=UserRole.SUPER_ADMIN,
        tenant_id="tenant-alpha",
        permissions=(),
    )
    test_app.dependency_overrides[get_trusted_user_context] = lambda: ctx

    body = {
        "request_id": "  req-fwd-42  ",
        "alert": {
            "alert_id": "ALT-FWD-1",
            "title": "Suspicious Command",
            "severity": "medium",
            "source": "edr",
        },
        "requested_actions": ["investigate", "detect"],
        "detection_input": {"log_source": "sysmon"},
        "governance_input": {"scope": "soc"},
    }

    with TestClient(test_app) as client:
        resp = client.post("/api/v1/workflows/execute", json=body)
        assert resp.status_code == 200
        parsed = WorkflowExecutionResponse.model_validate(resp.json())
        assert parsed.request_id == "req-fwd-42"
        assert parsed.status == WorkflowStatus.COMPLETED

    assert len(captured_init_kwargs) == 1
    kw = captured_init_kwargs[0]
    assert kw["request_id"] == "req-fwd-42"
    assert kw["user_context"] == ctx
    assert kw["requested_actions"] == [WorkflowAction.INVESTIGATE, WorkflowAction.DETECT]
    assert kw["alert"].alert_id == "ALT-FWD-1"
    assert kw["detection_input"] == {"log_source": "sysmon"}
    assert kw["governance_input"] == {"scope": "soc"}


@pytest.mark.parametrize(
    ("exc_factory", "expected_status", "leaked_secret"),
    [
        (lambda: RuntimeError("secret-db-password-123"), 500, "secret-db-password-123"),
        (
            lambda: __import__(
                "app.services.llm_service", fromlist=["LLMConfigurationError"]
            ).LLMConfigurationError("AIzaSyFakeKeyLeak"),
            503,
            "AIzaSyFakeKeyLeak",
        ),
        (lambda: ValueError("internal-field-xyz"), 500, "internal-field-xyz"),
    ],
)
def test_workflow_endpoint_sanitizes_exceptions(
    monkeypatch, exc_factory, expected_status: int, leaked_secret: str
) -> None:
    """Workflow exceptions map to safe HTTP errors without leaking raw exception details."""
    from fastapi.testclient import TestClient

    import app.main as main_mod
    from app.api.dependencies import get_trusted_user_context

    fake_wf = _FakeWorkflow(exc=exc_factory())
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)

    test_app = main_mod.create_app()
    test_app.dependency_overrides[get_trusted_user_context] = _sample_user_context

    with TestClient(test_app) as client:
        resp = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        assert resp.status_code == expected_status
        assert leaked_secret not in resp.text


def test_workflow_endpoint_returns_400_on_initial_state_value_error(monkeypatch) -> None:
    """ValueError from create_initial_state() returns HTTP 400 without leaking raw message."""
    from fastapi.testclient import TestClient

    import app.api.routes as routes_mod
    import app.main as main_mod
    from app.api.dependencies import get_trusted_user_context

    fake_wf = _FakeWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)

    def _raise_state_error(**_kwargs):
        raise ValueError("sensitive-state-detail")

    monkeypatch.setattr(routes_mod, "create_initial_state", _raise_state_error)

    test_app = main_mod.create_app()
    test_app.dependency_overrides[get_trusted_user_context] = _sample_user_context

    with TestClient(test_app) as client:
        resp = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        assert resp.status_code == 400
        assert "sensitive-state-detail" not in resp.text
        assert fake_wf.calls == []


def test_workflow_endpoint_handles_rejected_and_unavailable_and_malformed_outputs(
    monkeypatch,
) -> None:
    """Rejected workflows return 403, missing workflow returns 503, malformed output returns 500."""
    from fastapi.testclient import TestClient

    import app.main as main_mod
    from app.api.dependencies import get_trusted_user_context

    # 1. Rejected workflow -> 403
    rejected_wf = _FakeWorkflow(
        response_factory=lambda st: {
            "final_response": {
                "request_id": st["request_id"],
                "status": "rejected",
                "selected_agents": [],
                "executed_agents": [],
                "warnings": [],
                "errors": [],
            }
        }
    )
    monkeypatch.setattr(main_mod, "build_workflow", lambda: rejected_wf)
    test_app = main_mod.create_app()
    test_app.dependency_overrides[get_trusted_user_context] = _sample_user_context

    with TestClient(test_app) as client:
        r_rej = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        assert r_rej.status_code == 403

        # 2. Unavailable workflow -> 503
        test_app.state.workflow = None
        r_unavail = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        assert r_unavail.status_code == 503

    # 3. Missing final_response -> 500
    malformed_wf = _FakeWorkflow(response_factory=lambda _st: {"unexpected": "shape"})
    monkeypatch.setattr(main_mod, "build_workflow", lambda: malformed_wf)
    test_app2 = main_mod.create_app()
    test_app2.dependency_overrides[get_trusted_user_context] = _sample_user_context

    with TestClient(test_app2) as client:
        r_bad = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        assert r_bad.status_code == 500


@pytest.mark.parametrize("output_key", ["incident_response", "detection_engineering", "security_governance"])
def test_workflow_endpoint_enforces_human_approval_in_http_response(
    monkeypatch, output_key: str
) -> None:
    """HTTP response enforces requires_human_approval=True for IR, Detection, and Governance outputs."""
    from fastapi.testclient import TestClient

    import app.main as main_mod
    from app.api.dependencies import get_trusted_user_context

    payload_by_key = {
        "incident_response": {
            "related_alert_id": "ALT-API-EXEC-1",
            "summary": "IR plan",
            "recommendations": [],
            "tasks": [],
            "requires_human_approval": False,
            "limitations": [],
        },
        "detection_engineering": {
            "related_alert_id": "ALT-API-EXEC-1",
            "summary": "Detection gap",
            "coverage_gaps": [],
            "recommendations": [],
            "requires_human_approval": False,
            "execution_status": "recommended",
            "limitations": [],
        },
        "security_governance": {
            "summary": "Governance review",
            "assessment_scope": "SOC",
            "findings": [],
            "recommendations": [],
            "identified_control_gaps": [],
            "limitations": [],
            "requires_human_approval": False,
            "execution_status": "recommended",
        },
    }

    fake_wf = _FakeWorkflow(
        response_factory=lambda st: {
            "final_response": {
                "request_id": st["request_id"],
                "status": "completed",
                "selected_agents": [output_key],
                "executed_agents": [output_key],
                output_key: payload_by_key[output_key],
                "warnings": [],
                "errors": [],
                "requires_human_approval": False,
            }
        }
    )
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)
    test_app = main_mod.create_app()
    test_app.dependency_overrides[get_trusted_user_context] = _sample_user_context

    with TestClient(test_app) as client:
        resp = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        assert resp.status_code == 200
        data = resp.json()
        assert data["requires_human_approval"] is True


# ---------------------------------------------------------------------------
# Phase 2, Step 5: Centralized error handling, correlation, and safe logging
# ---------------------------------------------------------------------------


def test_standardized_error_responses_and_x_request_id_header(monkeypatch) -> None:
    """401, 403, 404, 422, 500, and 503 return ErrorResponse + X-Request-ID header."""
    from fastapi.testclient import TestClient

    import app.main as main_mod
    from app.api.dependencies import get_trusted_user_context
    from app.schemas.api import ErrorResponse

    fake_wf = _FakeWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)

    # 401 preserves WWW-Authenticate: Bearer and X-Request-ID
    unauth_app = main_mod.create_app()
    with TestClient(unauth_app) as client:
        r401 = client.post(
            "/api/v1/workflows/execute",
            json=_valid_execute_body(),
            headers={"X-Request-ID": "corr-401-id"},
        )
        assert r401.status_code == 401
        assert r401.headers.get("WWW-Authenticate") == "Bearer"
        assert r401.headers.get("X-Request-ID") == "corr-401-id"
        err401 = ErrorResponse.model_validate(r401.json())
        assert err401.error == "authentication_required"
        assert err401.request_id == "corr-401-id"

        # 404 returns standardized ErrorResponse + generated X-Request-ID
        r404 = client.get("/api/v1/does-not-exist")
        assert r404.status_code == 404
        assert r404.headers.get("X-Request-ID", "").startswith("req-")
        err404 = ErrorResponse.model_validate(r404.json())
        assert err404.error == "not_found"
        assert err404.request_id == r404.headers["X-Request-ID"]

    # 422 validation error does not echo malicious/sensitive input
    auth_app = main_mod.create_app()
    auth_app.dependency_overrides[get_trusted_user_context] = _sample_user_context
    sensitive_secret = "super-secret-password-value-98765"
    with TestClient(auth_app) as client:
        r422 = client.post(
            "/api/v1/workflows/execute",
            json={"requested_actions": ["investigate"], "password": sensitive_secret},
        )
        assert r422.status_code == 422
        assert sensitive_secret not in r422.text
        err422 = ErrorResponse.model_validate(r422.json())
        assert err422.error == "validation_error"
        assert r422.headers.get("X-Request-ID") == err422.request_id

        # 403 unauthorized role/action
        r403 = client.post(
            "/api/v1/workflows/execute",
            json={
                "request_id": "req-403-check",
                "alert": _valid_execute_body()["alert"],
                "requested_actions": ["governance"],
                "governance_input": {"scope": "soc"},
            },
        )
        assert r403.status_code == 403
        err403 = ErrorResponse.model_validate(r403.json())
        assert err403.error == "forbidden"
        assert err403.request_id == "req-403-check"
        assert r403.headers.get("X-Request-ID") == "req-403-check"

        # 503 when workflow unavailable
        auth_app.state.workflow = None
        r503 = client.post("/api/v1/workflows/execute", json=_valid_execute_body())
        assert r503.status_code == 503
        err503 = ErrorResponse.model_validate(r503.json())
        assert err503.error == "service_unavailable"
        assert r503.headers.get("X-Request-ID") == err503.request_id


def test_request_id_validation_and_unhandled_exception_handler(monkeypatch) -> None:
    """Rejects invalid request_id formats and handles unexpected exceptions without leakage."""
    from fastapi.testclient import TestClient

    import app.main as main_mod
    from app.api.dependencies import get_trusted_user_context
    from app.schemas.api import ErrorResponse

    monkeypatch.setattr(main_mod, "build_workflow", lambda: _FakeWorkflow())
    test_app = main_mod.create_app()
    test_app.dependency_overrides[get_trusted_user_context] = _sample_user_context

    # Add a test-only route raising an unhandled exception directly
    @test_app.get("/test-boom")
    async def _boom():
        raise RuntimeError("raw-secret-exception-message")

    with TestClient(test_app, raise_server_exceptions=False) as client:
        # Invalid request_id with newline/spaces rejected (422)
        bad_body = _valid_execute_body()
        bad_body["request_id"] = "req-bad\r\ninjection"
        r_bad_id = client.post("/api/v1/workflows/execute", json=bad_body)
        assert r_bad_id.status_code == 422

        # Invalid X-Request-ID header is ignored and replaced with generated UUID
        r_ok = client.get("/health", headers={"X-Request-ID": "bad header\nvalue"})
        assert r_ok.status_code == 200
        assert r_ok.headers["X-Request-ID"].startswith("req-")

        # Unhandled exception returns standardized 500 ErrorResponse without raw message
        r_boom = client.get("/test-boom", headers={"X-Request-ID": "corr-boom-1"})
        assert r_boom.status_code == 500
        assert "raw-secret-exception-message" not in r_boom.text
        err500 = ErrorResponse.model_validate(r_boom.json())
        assert err500.error == "internal_server_error"
        assert err500.request_id == "corr-boom-1"
        assert r_boom.headers.get("X-Request-ID") == "corr-boom-1"

        # 405 Method Not Allowed returns standardized ErrorResponse
        r405 = client.delete("/health", headers={"X-Request-ID": "corr-405-1"})
        assert r405.status_code == 405
        err405 = ErrorResponse.model_validate(r405.json())
        assert err405.error == "method_not_allowed"
        assert err405.message == "Method not allowed."
        assert err405.request_id == "corr-405-1"
        assert r405.headers.get("X-Request-ID") == "corr-405-1"


def test_http_exception_never_exposes_arbitrary_detail(monkeypatch) -> None:
    """HTTPException with secret/internal detail always returns predefined safe message."""
    from fastapi import HTTPException
    from fastapi.testclient import TestClient

    import app.main as main_mod
    from app.schemas.api import ErrorResponse

    monkeypatch.setattr(main_mod, "build_workflow", lambda: _FakeWorkflow())
    test_app = main_mod.create_app()

    @test_app.get("/test-secret-400")
    async def _secret_400():
        raise HTTPException(status_code=400, detail="secret-db-token-leak")

    @test_app.get("/test-secret-418")
    async def _secret_418():
        raise HTTPException(
            status_code=418,
            detail="internal-teapot-secret",
            headers={"X-Custom": "kept"},
        )

    with TestClient(test_app) as client:
        r400 = client.get("/test-secret-400", headers={"X-Request-ID": "corr-sec-400"})
        assert r400.status_code == 400
        assert "secret-db-token-leak" not in r400.text
        err400 = ErrorResponse.model_validate(r400.json())
        assert err400.error == "bad_request"
        assert err400.message == "Invalid request."
        assert err400.request_id == "corr-sec-400"

        r418 = client.get("/test-secret-418", headers={"X-Request-ID": "corr-sec-418"})
        assert r418.status_code == 418
        assert "internal-teapot-secret" not in r418.text
        assert r418.headers.get("X-Custom") == "kept"
        err418 = ErrorResponse.model_validate(r418.json())
        assert err418.error == "http_418"
        assert err418.message == "Request could not be processed."
        assert err418.request_id == "corr-sec-418"


def test_production_disables_interactive_api_docs_while_development_keeps_them(monkeypatch) -> None:
    """Swagger UI, ReDoc, and OpenAPI schema are disabled in production and enabled in development."""
    from fastapi.testclient import TestClient

    import app.main as main_mod
    from app.config import get_settings

    class _NoopConn:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            return None

        async def execute(self, sql: str, params=None) -> None:
            return None

    class _NoopPool:
        def __init__(self, conninfo: str, **kwargs) -> None:
            pass

        async def open(self, wait: bool = True, timeout: float = 30.0) -> None:
            pass

        async def close(self) -> None:
            pass

        def connection(self):
            return _NoopConn()

    monkeypatch.setattr(main_mod, "build_workflow", lambda: _FakeWorkflow())
    monkeypatch.setattr(main_mod, "AsyncConnectionPool", _NoopPool)

    # Production: /docs, /redoc, /openapi.json disabled (404), /health still 200
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("API_SECRET", "prod-secret-value-at-least-32-bytes")
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_placeholder_groq_key_123")
    monkeypatch.setenv("DATABASE_URL", "postgresql://kryptrion:test-pw@db.example.local:5432/postgres")
    monkeypatch.setenv("DATABASE_SSL_MODE", "require")
    get_settings.cache_clear()

    try:
        prod_app = main_mod.create_app()
        with TestClient(prod_app) as client:
            assert client.get("/health").status_code == 200
            for doc_path in ("/docs", "/redoc", "/openapi.json"):
                assert client.get(doc_path).status_code == 404
    finally:
        get_settings.cache_clear()

    # Development: /docs, /redoc, /openapi.json remain available (200)
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()

    try:
        dev_app = main_mod.create_app()
        with TestClient(dev_app) as client:
            assert client.get("/health").status_code == 200
            for doc_path in ("/docs", "/redoc", "/openapi.json"):
                assert client.get(doc_path).status_code == 200
    finally:
        get_settings.cache_clear()


@pytest.mark.parametrize("platform_name,expect_selector", [("win32", True), ("linux", False)])
def test_main_entrypoint_selects_selector_loop_on_windows_only(
    monkeypatch,
    platform_name: str,
    expect_selector: bool,
) -> None:
    """main() uses asyncio.run(..., loop_factory=SelectorEventLoop) on win32 and server.run() otherwise."""
    import asyncio
    import sys
    import uvicorn

    import app.main as main_mod
    from app.config import get_settings

    recorded: dict[str, object] = {}

    class _FakeServer:
        def __init__(self, config) -> None:
            recorded["config"] = config

        async def serve(self) -> None:
            recorded["served_async"] = True

        def run(self) -> None:
            recorded["ran_sync"] = True

    def _fake_asyncio_run(coro, *, loop_factory=None) -> None:
        recorded["loop_factory"] = loop_factory
        coro.close()
        recorded["asyncio_run_called"] = True

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("API_HOST", "127.0.0.1")
    monkeypatch.setenv("API_PORT", "8123")
    get_settings.cache_clear()
    monkeypatch.setattr(sys, "platform", platform_name)
    monkeypatch.setattr(uvicorn, "Server", _FakeServer)
    monkeypatch.setattr(asyncio, "run", _fake_asyncio_run)

    try:
        main_mod.main()
        config = recorded["config"]
        assert config.app == "app.main:app"
        assert config.host == "127.0.0.1"
        assert config.port == 8123
        if expect_selector:
            assert recorded.get("asyncio_run_called") is True
            assert recorded.get("loop_factory") is asyncio.SelectorEventLoop
            assert "ran_sync" not in recorded
        else:
            assert recorded.get("ran_sync") is True
            assert "asyncio_run_called" not in recorded
    finally:
        get_settings.cache_clear()


def test_health_live_and_ready_separation(monkeypatch) -> None:
    """GET /health/live stays 200 without DB/workflow; GET /health/ready enforces workflow and DB."""
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.main import create_app
    from app.persistence.conversation_store import PersistenceError
    from app.schemas.api import ErrorResponse

    class _ReadyRepo:
        def __init__(self, should_fail: bool = False) -> None:
            self.should_fail = should_fail
            self.calls = 0

        async def check_connectivity(self) -> None:
            self.calls += 1
            if self.should_fail:
                raise PersistenceError("Database connectivity check failed.")

    test_app = create_app()
    with TestClient(test_app) as client:
        # Healthy without persistence configured, no JWT required
        live_ok = client.get("/health/live")
        assert live_ok.status_code == 200
        assert HealthResponse.model_validate(live_ok.json()).status == "ok"

        ready_ok = client.get("/health/ready")
        assert ready_ok.status_code == 200
        assert HealthResponse.model_validate(ready_ok.json()).status == "ok"

        # Uninitialized workflow -> /health/live still 200, /health/ready returns 503
        original_wf = test_app.state.workflow
        test_app.state.workflow = None
        assert client.get("/health/live").status_code == 200
        ready_no_wf = client.get("/health/ready")
        assert ready_no_wf.status_code == 503
        assert ErrorResponse.model_validate(ready_no_wf.json()).error == "service_unavailable"
        test_app.state.workflow = original_wf

        # Healthy DB -> /health/ready returns 200
        healthy_repo = _ReadyRepo(should_fail=False)
        test_app.state.repository = healthy_repo
        assert client.get("/health/ready").status_code == 200
        assert healthy_repo.calls == 1

        # Failing DB -> /health/live still 200 without touching DB, /health/ready returns safe 503
        failing_repo = _ReadyRepo(should_fail=True)
        test_app.state.repository = failing_repo
        monkeypatch.setenv("DATABASE_URL", "postgresql://kryptrion:secret-pw@db.example.local:5432/postgres")
        get_settings.cache_clear()
        try:
            assert client.get("/health/live").status_code == 200
            assert failing_repo.calls == 0

            ready_fail = client.get("/health/ready")
            assert ready_fail.status_code == 503
            err = ErrorResponse.model_validate(ready_fail.json())
            assert err.error == "service_unavailable"
            assert "secret-pw" not in ready_fail.text
            assert "db.example.local" not in ready_fail.text
            assert "postgresql://" not in ready_fail.text

            # Persistence configured but repository unavailable -> 503
            test_app.state.repository = None
            assert client.get("/health/ready").status_code == 503
            assert client.get("/health/live").status_code == 200
        finally:
            get_settings.cache_clear()
