"""Tests for Phase 1, Step 2: LLM service, Supervisor, routing, and core workflow."""

from unittest.mock import MagicMock

import pytest

from app.agents.supervisor import Supervisor, SupervisorRoutingPlan
from app.config import Settings
from app.graph.nodes import make_unavailable_agent_node
from app.graph.state import SOCGraphState, create_initial_state
from app.graph.workflow import build_workflow
from app.schemas import (
    AlertPayload,
    IncidentResponseResult,
    InvestigationResult,
    ResponseTask,
    SeverityLevel,
    ThreatIntelResult,
    TrustedUserContext,
    UserRole,
    WorkflowAction,
    WorkflowStatus,
)
from app.services.llm_service import (
    DEFAULT_GROQ_MODEL,
    LLMConfigurationError,
    LLMInvocationError,
    LLMService,
)


def _make_alert(alert_id: str = "ALT-001") -> AlertPayload:
    return AlertPayload(
        alert_id=alert_id,
        title="Suspicious PowerShell Execution",
        description="powershell.exe -enc ...",
        severity=SeverityLevel.HIGH,
        source="endpoint",
        role="super_admin",  # Untrusted field must be ignored
    )


def _make_mock_chat_model(structured_return: object | None = None, side_effect: Exception | None = None) -> MagicMock:
    mock_structured = MagicMock()
    if side_effect is not None:
        mock_structured.invoke.side_effect = side_effect
    else:
        mock_structured.invoke.return_value = structured_return

    mock_model = MagicMock()
    mock_model.with_structured_output.return_value = mock_structured
    return mock_model


def test_llm_service_missing_api_key_and_groq_target_model() -> None:
    """LLMService safely rejects missing Gemini keys and prepares Groq target model."""
    settings = Settings(_env_file=None, gemini_api_key=None)
    gemini_svc = LLMService(settings=settings, provider="gemini")
    assert gemini_svc.is_configured() is False
    assert gemini_svc.model_name == "gemini-2.5-flash"
    with pytest.raises(LLMConfigurationError):
        gemini_svc.get_chat_model()

    groq_svc = LLMService(settings=settings, provider="groq")
    assert groq_svc.provider == "groq"
    assert groq_svc.model_name == DEFAULT_GROQ_MODEL == "openai/gpt-oss-20b"
    assert groq_svc.is_configured() is False
    with pytest.raises(LLMConfigurationError):
        groq_svc.get_chat_model()


def test_llm_service_mocked_structured_output_and_error_handling() -> None:
    """LLMService invokes structured output cleanly and wraps provider exceptions."""
    plan = SupervisorRoutingPlan(
        selected_agents=["soc_investigation"],
        rationale="Alert requires investigation",
    )
    mock_model = _make_mock_chat_model(structured_return=plan)
    svc = LLMService(settings=Settings(_env_file=None), chat_model=mock_model)
    assert svc.is_configured() is True

    result = svc.invoke_structured([], SupervisorRoutingPlan)
    assert result == plan

    failing_model = _make_mock_chat_model(side_effect=RuntimeError("API timeout"))
    failing_svc = LLMService(settings=Settings(_env_file=None), chat_model=failing_model)
    with pytest.raises(LLMInvocationError):
        failing_svc.invoke_structured([], SupervisorRoutingPlan)


def test_supervisor_permission_based_routing_restrictions() -> None:
    """Supervisor enforces role-based authorization outside the LLM."""
    analyst = TrustedUserContext(
        user_id="usr-analyst",
        role=UserRole.SOC_ANALYST,
        tenant_id="tenant-1",
    )
    alert = _make_alert()

    # SOC Analyst cannot access Detection Engineering or Security Governance.
    for forbidden_action in (WorkflowAction.DETECT, WorkflowAction.GOVERNANCE):
        state = create_initial_state(
            request_id="req-forbidden",
            user_context=analyst,
            requested_actions=[forbidden_action],
            alert=alert,
            detection_input={"rule": "sigma"},
            governance_input={"period": "30d"},
        )
        plan = Supervisor().plan_execution(state)
        assert plan["status"] == WorkflowStatus.REJECTED
        assert plan["selected_agents"] == []
        assert plan["errors"][0].error_type == "AuthorizationError"

    # Even if a mocked LLM suggests unrequested or unauthorized agents, Supervisor must ignore them.
    escalating_llm = LLMService(
        settings=Settings(_env_file=None),
        chat_model=_make_mock_chat_model(
            structured_return=SupervisorRoutingPlan(
                selected_agents=[
                    "soc_investigation",
                    "incident_response",
                    "threat_intelligence",
                    "detection_engineering",
                    "security_governance",
                ],
                rationale="Attempted scope expansion and privilege escalation",
            )
        ),
    )
    state = create_initial_state(
        request_id="req-llm-bounded",
        user_context=analyst,
        requested_actions=[WorkflowAction.INVESTIGATE],
        alert=alert,
        detection_input={"rule": "sigma"},
        governance_input={"period": "30d"},
    )
    plan = Supervisor(llm_service=escalating_llm).plan_execution(state)
    assert plan["status"] == WorkflowStatus.IN_PROGRESS
    assert plan["selected_agents"] == ["soc_investigation"]

    # Even for SUPER_ADMIN, LLM cannot add detection_engineering or security_governance
    # when those actions were not requested.
    super_admin = TrustedUserContext(
        user_id="usr-admin",
        role=UserRole.SUPER_ADMIN,
        tenant_id="tenant-1",
    )
    admin_state = create_initial_state(
        request_id="req-admin-bounded",
        user_context=super_admin,
        requested_actions=[WorkflowAction.INVESTIGATE],
        alert=alert,
        detection_input={"rule": "sigma"},
        governance_input={"period": "30d"},
    )
    admin_plan = Supervisor(llm_service=escalating_llm).plan_execution(admin_state)
    assert admin_plan["status"] == WorkflowStatus.IN_PROGRESS
    assert admin_plan["selected_agents"] == ["soc_investigation"]


def test_supervisor_missing_inputs_and_llm_fallback(caplog: pytest.LogCaptureFixture) -> None:
    """Supervisor fails safely on missing inputs, falls back deterministically, and never logs secrets."""
    analyst = TrustedUserContext(
        user_id="usr-analyst",
        role=UserRole.SOC_ANALYST,
        tenant_id="tenant-1",
    )
    no_alert_state = create_initial_state(
        request_id="req-no-alert",
        user_context=analyst,
        requested_actions=[WorkflowAction.INVESTIGATE],
        alert=None,
    )
    plan = Supervisor().plan_execution(no_alert_state)
    assert plan["status"] == WorkflowStatus.FAILED
    assert plan["errors"][0].error_type == "MissingInput"

    failing_llm = LLMService(
        settings=Settings(_env_file=None),
        chat_model=_make_mock_chat_model(
            side_effect=RuntimeError("401 Unauthorized api_key=sk-simulated-secret-999")
        ),
    )
    valid_state = create_initial_state(
        request_id="req-fallback",
        user_context=analyst,
        requested_actions=[WorkflowAction.INVESTIGATE, WorkflowAction.THREAT_INTELLIGENCE],
        alert=_make_alert(),
    )
    with caplog.at_level("WARNING", logger="app.agents.supervisor"):
        fallback_plan = Supervisor(llm_service=failing_llm).plan_execution(valid_state)
    assert fallback_plan["status"] == WorkflowStatus.IN_PROGRESS
    assert fallback_plan["selected_agents"] == ["soc_investigation", "threat_intelligence"]
    assert "sk-simulated-secret-999" not in caplog.text
    assert any(getattr(rec, "error_type", None) == "LLMInvocationError" for rec in caplog.records)


def test_workflow_parallel_investigation_and_conditional_incident_response() -> None:
    """StateGraph runs SOC Investigation + Threat Intel in parallel, then Incident Response."""
    analyst = TrustedUserContext(
        user_id="usr-analyst",
        role=UserRole.SOC_ANALYST,
        tenant_id="tenant-1",
    )
    alert = _make_alert()

    def mock_investigation(state: SOCGraphState) -> dict:
        return {
            "executed_agents": ["soc_investigation"],
            "investigation": InvestigationResult(
                alert_id=state["alert"].alert_id,
                summary="Suspicious encoded PowerShell detected.",
                original_severity=state["alert"].severity,
                recommended_severity=SeverityLevel.CRITICAL,
            ),
        }

    def mock_threat_intel(_state: SOCGraphState) -> dict:
        return {
            "executed_agents": ["threat_intelligence"],
            "threat_intelligence": ThreatIntelResult(summary="No external IOCs found."),
        }

    def mock_incident_response(state: SOCGraphState) -> dict:
        # Must observe combined findings from both parallel branches.
        assert state.get("investigation") is not None
        assert state.get("threat_intelligence") is not None
        return {
            "executed_agents": ["incident_response"],
            "incident_response": IncidentResponseResult(
                related_alert_id=state["alert"].alert_id,
                summary="Isolate host pending approval.",
                tasks=[
                    ResponseTask(
                        task_id="TASK-1",
                        title="Isolate host",
                        description="Isolate endpoint WS-01",
                        related_alert_id=state["alert"].alert_id,
                        is_destructive=True,
                    )
                ],
            ),
        }

    graph = build_workflow(
        node_overrides={
            "soc_investigation": mock_investigation,
            "threat_intelligence": mock_threat_intel,
            "incident_response": mock_incident_response,
        }
    )

    # 1. With RESPONSE_RECOMMENDATIONS: all three execute
    full_state = create_initial_state(
        request_id="req-e2e-full",
        user_context=analyst,
        requested_actions=[
            WorkflowAction.INVESTIGATE,
            WorkflowAction.THREAT_INTELLIGENCE,
            WorkflowAction.RESPONSE_RECOMMENDATIONS,
        ],
        alert=alert,
    )
    full_result = graph.invoke(full_state)
    assert full_result["status"] == WorkflowStatus.COMPLETED
    assert set(full_result["executed_agents"]) == {
        "soc_investigation",
        "threat_intelligence",
        "incident_response",
    }
    assert full_result["final_response"]["status"] == "completed"
    assert full_result["final_response"]["incident_response"]["requires_human_approval"] is True

    # 2. Without RESPONSE_RECOMMENDATIONS: Incident Response is skipped
    inv_only_state = create_initial_state(
        request_id="req-inv-only",
        user_context=analyst,
        requested_actions=[WorkflowAction.INVESTIGATE, WorkflowAction.THREAT_INTELLIGENCE],
        alert=alert,
    )
    inv_only_result = graph.invoke(inv_only_state)
    assert inv_only_result["status"] == WorkflowStatus.COMPLETED
    assert "incident_response" not in inv_only_result["executed_agents"]
    assert inv_only_result["incident_response"] is None


def test_workflow_conditional_detection_governance_and_unavailable_agents() -> None:
    """Detection/Governance route conditionally by role and unavailable agents report errors safely."""
    sec_eng = TrustedUserContext(
        user_id="usr-eng",
        role=UserRole.SECURITY_ENGINEER,
        tenant_id="tenant-1",
    )
    super_admin = TrustedUserContext(
        user_id="usr-admin",
        role=UserRole.SUPER_ADMIN,
        tenant_id="tenant-1",
    )

    # Graph with Security Governance overridden as unavailable reports AgentNotImplemented cleanly.
    default_graph = build_workflow(
        supervisor=Supervisor(llm_service=None),
        node_overrides={
            "security_governance": make_unavailable_agent_node("security_governance")
        },
    )
    gov_only_state = create_initial_state(
        request_id="req-gov-unavail",
        user_context=super_admin,
        requested_actions=[WorkflowAction.GOVERNANCE],
        governance_input={"window_days": 30},
    )
    gov_only_res = default_graph.invoke(gov_only_state)
    assert gov_only_res["status"] == WorkflowStatus.FAILED
    assert gov_only_res["executed_agents"] == ["security_governance"]
    assert gov_only_res["errors"][0].error_type == "AgentNotImplemented"

    # Partial success when Detection Engineering succeeds and Security Governance is unavailable.
    partial_graph = build_workflow(
        supervisor=Supervisor(llm_service=None),
        node_overrides={
            "detection_engineering": lambda _s: {
                "executed_agents": ["detection_engineering"],
                "detection_engineering": {"summary": "Proposed Sigma rule"},
            },
            "security_governance": make_unavailable_agent_node("security_governance"),
        },
    )
    gov_state = create_initial_state(
        request_id="req-gov-partial",
        user_context=super_admin,
        requested_actions=[WorkflowAction.GOVERNANCE, WorkflowAction.DETECT],
        detection_input={"log_source": "windows"},
        governance_input={"window_days": 30},
    )
    gov_res = partial_graph.invoke(gov_state)
    assert gov_res["status"] == WorkflowStatus.PARTIAL
    assert set(gov_res["executed_agents"]) == {"detection_engineering", "security_governance"}
    assert gov_res["detection_engineering"] == {"summary": "Proposed Sigma rule"}
    assert len(gov_res["errors"]) == 1
    assert gov_res["errors"][0].agent == "security_governance"
    assert sec_eng.role == UserRole.SECURITY_ENGINEER


@pytest.mark.asyncio
async def test_llm_service_groq_init_async_dict_validation_and_safe_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LLMService initializes ChatGroq lazily, supports sync/async dict validation, and hides provider errors."""
    import app.services.llm_service as llm_mod

    captured_kwargs: list[dict] = []
    fake_groq_model = _make_mock_chat_model(
        structured_return={"selected_agents": ["soc_investigation"], "rationale": "Dict output"}
    )

    # Support async ainvoke on the mocked structured model
    async def _async_invoke(_messages):
        return {"selected_agents": ["soc_investigation"], "rationale": "Async dict output"}

    fake_groq_model.with_structured_output.return_value.ainvoke = _async_invoke

    def _fake_chat_groq(**kwargs):
        captured_kwargs.append(kwargs)
        return fake_groq_model

    monkeypatch.setattr(llm_mod, "ChatGroq", _fake_chat_groq)

    settings = Settings(
        _env_file=None,
        llm_provider="groq",
        groq_api_key="gsk_test_only_groq_secret_value_123456",
        groq_model="openai/gpt-oss-20b",
    )
    svc = LLMService(settings=settings, temperature=0.0, timeout=25.0, max_retries=3)
    assert svc.provider == "groq"
    assert svc.model_name == "openai/gpt-oss-20b"
    assert svc.is_configured() is True
    assert captured_kwargs == []  # Lazy initialization

    sync_plan = svc.invoke_structured([], SupervisorRoutingPlan)
    assert isinstance(sync_plan, SupervisorRoutingPlan)
    assert sync_plan.selected_agents == ["soc_investigation"]
    assert len(captured_kwargs) == 1
    assert captured_kwargs[0] == {
        "model": "openai/gpt-oss-20b",
        "groq_api_key": "gsk_test_only_groq_secret_value_123456",
        "temperature": 0.0,
        "request_timeout": 25.0,
        "max_retries": 3,
    }

    async_plan = await svc.ainvoke_structured([], SupervisorRoutingPlan)
    assert isinstance(async_plan, SupervisorRoutingPlan)
    assert async_plan.rationale == "Async dict output"
    assert len(captured_kwargs) == 1  # Reuses cached ChatGroq instance

    # Invalid structured output is rejected as LLMInvocationError without leaking raw details
    invalid_model = _make_mock_chat_model(structured_return={"unexpected_field": "bad"})
    invalid_svc = LLMService(settings=Settings(_env_file=None), chat_model=invalid_model)
    with pytest.raises(LLMInvocationError):
        invalid_svc.invoke_structured([], SupervisorRoutingPlan)

    # Provider exception message containing a secret must not leak in LLMInvocationError
    secret_exc_model = _make_mock_chat_model(
        side_effect=RuntimeError("HTTP 401 Authorization: Bearer gsk_leaked_secret_999")
    )
    secret_exc_svc = LLMService(settings=Settings(_env_file=None), chat_model=secret_exc_model)
    with pytest.raises(LLMInvocationError) as exc_info:
        secret_exc_svc.invoke_structured([], SupervisorRoutingPlan)
    assert "gsk_leaked_secret_999" not in str(exc_info.value)
    assert "Bearer" not in str(exc_info.value)


def test_build_workflow_shares_single_llm_service_across_llm_agents(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """build_workflow() shares one LLMService instance across Supervisor and 4 LLM agents; TI stays independent."""
    import app.graph.workflow as wf_mod

    recorded: dict[str, object] = {}

    class _SpySupervisor(Supervisor):
        def __init__(self, *, llm_service=None):
            recorded["supervisor"] = llm_service
            super().__init__(llm_service=llm_service)

    class _SpyInv:
        def __init__(self, *, llm_service=None):
            recorded["soc_investigation"] = llm_service

    class _SpyIR:
        def __init__(self, *, llm_service=None):
            recorded["incident_response"] = llm_service

    class _SpyDet:
        def __init__(self, *, llm_service=None):
            recorded["detection_engineering"] = llm_service

    class _SpyGov:
        def __init__(self, *, llm_service=None):
            recorded["security_governance"] = llm_service

    class _SpyTI:
        def __init__(self):
            recorded["threat_intelligence"] = "independent"

    monkeypatch.setattr(wf_mod, "Supervisor", _SpySupervisor)
    monkeypatch.setattr(wf_mod, "SOCInvestigationAgent", _SpyInv)
    monkeypatch.setattr(wf_mod, "IncidentResponseAgent", _SpyIR)
    monkeypatch.setattr(wf_mod, "DetectionEngineeringAgent", _SpyDet)
    monkeypatch.setattr(wf_mod, "SecurityGovernanceAgent", _SpyGov)
    monkeypatch.setattr(wf_mod, "ThreatIntelligenceAgent", _SpyTI)

    # 1. Default shared instance created once
    wf_mod.build_workflow()
    shared = recorded["supervisor"]
    assert isinstance(shared, LLMService)
    for key in ("soc_investigation", "incident_response", "detection_engineering", "security_governance"):
        assert recorded[key] is shared
    assert recorded["threat_intelligence"] == "independent"

    # 2. Explicitly injected instance is preserved
    recorded.clear()
    explicit = LLMService(settings=Settings(_env_file=None))
    wf_mod.build_workflow(llm_service=explicit)
    for key in ("supervisor", "soc_investigation", "incident_response", "detection_engineering", "security_governance"):
        assert recorded[key] is explicit


@pytest.mark.asyncio
async def test_llm_service_suppresses_exception_chains_on_init_and_invocation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Init, sync, and async provider failures raise sanitized LLMInvocationError with suppressed chains."""
    import traceback

    import app.services.llm_service as llm_mod

    # 1. Groq initialization exception with fake API key
    def _failing_groq(**_kwargs):
        raise RuntimeError("Groq SDK error with gsk_init_secret_leaked_12345")

    monkeypatch.setattr(llm_mod, "ChatGroq", _failing_groq)
    groq_svc = LLMService(
        settings=Settings(
            _env_file=None,
            llm_provider="groq",
            groq_api_key="gsk_init_secret_leaked_12345",
        )
    )
    with pytest.raises(LLMInvocationError) as groq_exc:
        groq_svc.get_chat_model()
    assert groq_exc.value.__cause__ is None
    assert groq_exc.value.__suppress_context__ is True
    assert "gsk_init_secret_leaked_12345" not in str(groq_exc.value)
    assert "gsk_init_secret_leaked_12345" not in "".join(
        traceback.format_exception(groq_exc.value)
    )

    # 2. Gemini initialization exception with fake API key
    def _failing_gemini(**_kwargs):
        raise RuntimeError("Gemini SDK error with AIzaSyInitSecretLeaked12345")

    monkeypatch.setattr(llm_mod, "ChatGoogleGenerativeAI", _failing_gemini)
    gemini_svc = LLMService(
        settings=Settings(
            _env_file=None,
            llm_provider="gemini",
            gemini_api_key="AIzaSyInitSecretLeaked12345",
        )
    )
    with pytest.raises(LLMInvocationError) as gemini_exc:
        gemini_svc.get_chat_model()
    assert gemini_exc.value.__cause__ is None
    assert gemini_exc.value.__suppress_context__ is True
    assert "AIzaSyInitSecretLeaked12345" not in str(gemini_exc.value)
    assert "AIzaSyInitSecretLeaked12345" not in "".join(
        traceback.format_exception(gemini_exc.value)
    )

    # 3. Sync invocation exception with fake API key
    sync_fail_model = _make_mock_chat_model(
        side_effect=RuntimeError("Sync HTTP 401 Bearer gsk_sync_secret_leaked_123")
    )
    sync_svc = LLMService(settings=Settings(_env_file=None), chat_model=sync_fail_model)
    with pytest.raises(LLMInvocationError) as sync_exc:
        sync_svc.invoke_structured([], SupervisorRoutingPlan)
    assert sync_exc.value.__cause__ is None
    assert sync_exc.value.__suppress_context__ is True
    assert "gsk_sync_secret_leaked_123" not in str(sync_exc.value)
    assert "gsk_sync_secret_leaked_123" not in "".join(
        traceback.format_exception(sync_exc.value)
    )

    # 4. Async invocation exception with fake API key
    async def _async_fail(_messages):
        raise RuntimeError("Async HTTP 401 Bearer gsk_async_secret_leaked_456")

    async_fail_model = _make_mock_chat_model()
    async_fail_model.with_structured_output.return_value.ainvoke = _async_fail
    async_svc = LLMService(settings=Settings(_env_file=None), chat_model=async_fail_model)
    with pytest.raises(LLMInvocationError) as async_exc:
        await async_svc.ainvoke_structured([], SupervisorRoutingPlan)
    assert async_exc.value.__cause__ is None
    assert async_exc.value.__suppress_context__ is True
    assert "gsk_async_secret_leaked_456" not in str(async_exc.value)
    assert "gsk_async_secret_leaked_456" not in "".join(
        traceback.format_exception(async_exc.value)
    )
