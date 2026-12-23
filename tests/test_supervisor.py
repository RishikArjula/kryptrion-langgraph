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
        "max_tokens": 8192,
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


@pytest.mark.asyncio
async def test_llm_service_groq_uses_json_mode_injects_instructions_and_gemini_unchanged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Groq uses method='json_mode' with non-mutating schema instructions; Gemini stays unchanged."""
    import logging

    from langchain_core.messages import HumanMessage, SystemMessage

    groq_mock = _make_mock_chat_model(
        structured_return={"selected_agents": ["soc_investigation"], "rationale": "OK"}
    )

    async def _async_ok(_messages):
        return {"selected_agents": ["soc_investigation"], "rationale": "Async OK"}

    groq_mock.with_structured_output.return_value.ainvoke = _async_ok

    groq_svc = LLMService(
        settings=Settings(_env_file=None, llm_provider="groq"),
        chat_model=groq_mock,
    )

    orig_sys = SystemMessage(content="System role")
    orig_human = HumanMessage(content="User alert")
    caller_messages = [orig_sys, orig_human]

    groq_svc.invoke_structured(caller_messages, SupervisorRoutingPlan)
    await groq_svc.ainvoke_structured([orig_human], SupervisorRoutingPlan)

    # Caller messages and SystemMessage were not mutated
    assert len(caller_messages) == 2
    assert orig_sys.content == "System role"

    assert groq_mock.with_structured_output.call_count == 2
    for call in groq_mock.with_structured_output.call_args_list:
        assert call.args == (SupervisorRoutingPlan,)
        assert call.kwargs == {"method": "json_mode"}

    # Schema format instructions injected into copied messages
    sync_sent_msgs = groq_mock.with_structured_output.return_value.invoke.call_args.args[0]
    assert isinstance(sync_sent_msgs[0], SystemMessage)
    assert "System role" in sync_sent_msgs[0].content
    assert "JSON" in sync_sent_msgs[0].content
    assert "selected_agents" in sync_sent_msgs[0].content

    gemini_mock = _make_mock_chat_model(
        structured_return={"selected_agents": ["soc_investigation"], "rationale": "Gemini OK"}
    )
    gemini_svc = LLMService(
        settings=Settings(_env_file=None),
        provider="gemini",
        chat_model=gemini_mock,
    )
    gemini_svc.invoke_structured(caller_messages, SupervisorRoutingPlan)
    gemini_mock.with_structured_output.assert_called_once_with(SupervisorRoutingPlan)
    gemini_sent_msgs = gemini_mock.with_structured_output.return_value.invoke.call_args.args[0]
    assert gemini_sent_msgs is caller_messages

    # Warning log records safe metadata (including status_code & provider_error_code) without raw message
    class _FakeAPIStatusError(Exception):
        def __init__(self) -> None:
            super().__init__("secret-provider-error-msg")
            self.status_code = 400
            self.body = {
                "error": {
                    "code": "json_validate_failed",
                    "message": "secret-provider-body-message",
                }
            }

    failing_mock = _make_mock_chat_model(side_effect=_FakeAPIStatusError())
    failing_svc = LLMService(
        settings=Settings(_env_file=None, llm_provider="groq"),
        chat_model=failing_mock,
    )
    with caplog.at_level(logging.WARNING):
        with pytest.raises(LLMInvocationError):
            failing_svc.invoke_structured([], SupervisorRoutingPlan)
    log_text = "\n".join(r.getMessage() for r in caplog.records)
    assert "provider=groq" in log_text
    assert "schema=SupervisorRoutingPlan" in log_text
    assert "error_type=_FakeAPIStatusError" in log_text
    assert "status_code=400" in log_text
    assert "provider_error_code=json_validate_failed" in log_text
    assert "secret-provider-error-msg" not in log_text
    assert "secret-provider-body-message" not in log_text


@pytest.mark.asyncio
async def test_groq_json_mode_rejects_malformed_json_and_extra_forbid() -> None:
    """Groq json_mode rejects malformed JSON output and extra='forbid' fields on sync and async paths."""
    from langchain_core.exceptions import OutputParserException

    # 1. Malformed JSON / OutputParserException
    malformed_mock = _make_mock_chat_model(
        side_effect=OutputParserException("Invalid json: {bad")
    )

    async def _async_malformed(_messages):
        raise OutputParserException("Invalid json: {bad")

    malformed_mock.with_structured_output.return_value.ainvoke = _async_malformed
    malformed_svc = LLMService(
        settings=Settings(_env_file=None, llm_provider="groq"),
        chat_model=malformed_mock,
    )
    with pytest.raises(LLMInvocationError) as sync_exc:
        malformed_svc.invoke_structured([], SupervisorRoutingPlan)
    assert sync_exc.value.__cause__ is None
    with pytest.raises(LLMInvocationError) as async_exc:
        await malformed_svc.ainvoke_structured([], SupervisorRoutingPlan)
    assert async_exc.value.__cause__ is None

    # 2. extra="forbid" violation rejected deterministically
    extra_payload = {
        "selected_agents": ["soc_investigation"],
        "rationale": "OK",
        "unexpected_extra": "forbidden",
    }
    extra_mock = _make_mock_chat_model(structured_return=extra_payload)

    async def _async_extra(_messages):
        return extra_payload

    extra_mock.with_structured_output.return_value.ainvoke = _async_extra
    extra_svc = LLMService(
        settings=Settings(_env_file=None, llm_provider="groq"),
        chat_model=extra_mock,
    )
    with pytest.raises(LLMInvocationError):
        extra_svc.invoke_structured([], SupervisorRoutingPlan)
    with pytest.raises(LLMInvocationError):
        await extra_svc.ainvoke_structured([], SupervisorRoutingPlan)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("schema_cls", "bad_payload"),
    [
        (
            IncidentResponseResult,
            {
                "related_alert_id": "ALT-1",
                "summary": "IR",
                "recommendations": [],
                "tasks": [
                    {
                        "task_id": "t1",
                        "title": "Isolate",
                        "description": "Isolate host",
                        "category": "containment",
                        "priority": "P1",
                        "suggested_owner_role": "it_operations",
                        "related_alert_id": "ALT-1",
                        "recommended_steps": ["Isolate"],
                        "suggested_sla_hours": 0,  # violates ge=1
                        "is_destructive": True,
                        "requires_human_approval": True,
                        "execution_status": "recommended",
                    }
                ],
                "requires_human_approval": True,
                "limitations": [],
            },
        ),
        (
            IncidentResponseResult,
            {
                "related_alert_id": "ALT-1",
                "summary": "IR",
                "recommendations": [],
                "tasks": [
                    {
                        "task_id": "t1",
                        "title": "Isolate",
                        "description": "Isolate host",
                        "category": "containment",
                        "priority": "P1",
                        "suggested_owner_role": "it_operations",
                        "related_alert_id": "ALT-1",
                        "recommended_steps": ["Isolate"],
                        "suggested_sla_hours": 9000,  # violates le=8760
                        "is_destructive": True,
                        "requires_human_approval": True,
                        "execution_status": "recommended",
                    }
                ],
                "requires_human_approval": True,
                "limitations": [],
            },
        ),
        (
            IncidentResponseResult,
            {
                "related_alert_id": "ALT-1",
                "summary": "IR",
                "recommendations": [],
                "tasks": [
                    {
                        "task_id": "t1",
                        "title": "Isolate",
                        "description": "Isolate host",
                        "category": "containment",
                        "priority": "P1",
                        "suggested_owner_role": "it_operations",
                        "related_alert_id": "ALT-1",
                        "recommended_steps": ["Isolate"],
                        "is_destructive": True,
                        "requires_human_approval": True,
                        "execution_status": "executed",  # violates Literal["recommended"]
                    }
                ],
                "requires_human_approval": True,
                "limitations": [],
            },
        ),
        (
            IncidentResponseResult,
            {
                "related_alert_id": "ALT-1",
                "summary": "",  # violates min_length=1
                "recommendations": [],
                "tasks": [],
                "requires_human_approval": True,
                "limitations": [],
            },
        ),
        (
            IncidentResponseResult,
            {
                "related_alert_id": "ALT-1",
                "summary": "x" * 4001,  # violates max_length=4000
                "recommendations": [],
                "tasks": [],
                "requires_human_approval": True,
                "limitations": [],
            },
        ),
        (
            IncidentResponseResult,
            {
                "related_alert_id": "ALT-1",
                "summary": "Valid summary",
                "recommendations": ["rec"] * 51,  # violates max_length=50 items
                "tasks": [],
                "requires_human_approval": True,
                "limitations": [],
            },
        ),
    ],
)
async def test_groq_deterministic_pydantic_validation_rejects_out_of_bounds_and_executed(
    schema_cls, bad_payload: dict
) -> None:
    """Both sync and async Groq paths deterministically reject ge/le and Literal violations."""
    mock_model = _make_mock_chat_model(structured_return=bad_payload)

    async def _async_bad(_messages):
        return bad_payload

    mock_model.with_structured_output.return_value.ainvoke = _async_bad
    svc = LLMService(
        settings=Settings(_env_file=None, llm_provider="groq"),
        chat_model=mock_model,
    )

    with pytest.raises(LLMInvocationError) as sync_exc:
        svc.invoke_structured([], schema_cls)
    assert sync_exc.value.__cause__ is None

    with pytest.raises(LLMInvocationError) as async_exc:
        await svc.ainvoke_structured([], schema_cls)
    assert async_exc.value.__cause__ is None


def test_safe_provider_error_code_allowlist() -> None:
    """Unsafe provider_error_code values are rejected by allowlist."""
    from app.services.llm_service import _extract_safe_provider_error_meta

    class _ExcWithCode(Exception):
        def __init__(self, code: str) -> None:
            self.status_code = 400
            self.body = {"error": {"code": code, "message": "raw-msg"}}

    assert _extract_safe_provider_error_meta(_ExcWithCode("json_validate-failed_1")) == (
        400,
        "json_validate-failed_1",
    )
    for unsafe_code in (
        "bad code with spaces",
        "bad\ncode",
        "secret=gsk_123",
        "a" * 65,
        "",
    ):
        assert _extract_safe_provider_error_meta(_ExcWithCode(unsafe_code)) == (400, None)


def _incident_response_payload_with_sla(sla_value: object) -> dict:
    return {
        "related_alert_id": "ALT-1",
        "summary": "IR plan",
        "recommendations": ["Review endpoint telemetry"],
        "tasks": [
            {
                "task_id": "t1",
                "title": "Inspect host",
                "description": "Inspect PowerShell logs on host.",
                "category": "investigation",
                "priority": "P2",
                "suggested_owner_role": "SOC Analyst",
                "related_alert_id": "ALT-1",
                "recommended_steps": ["Check EventID 4104"],
                "suggested_sla_hours": sla_value,
                "requires_human_approval": True,
                "is_destructive": False,
                "expected_outcome": "Confirm scope",
                "risk_and_impact": "None",
                "execution_status": "recommended",
            }
        ],
        "requires_human_approval": True,
        "limitations": [],
    }


@pytest.mark.asyncio
async def test_incident_response_strict_sla_validation() -> None:
    """IncidentResponseResult enforces strict int 1..8760 or null on dict and instance outputs."""
    # Valid integer (24) and null (None) accepted on sync and async paths
    for valid_sla in (24, None):
        payload = _incident_response_payload_with_sla(valid_sla)
        mock_model = _make_mock_chat_model(structured_return=payload)

        async def _async_ok(_messages, _p=payload):
            return _p

        mock_model.with_structured_output.return_value.ainvoke = _async_ok
        svc = LLMService(
            settings=Settings(_env_file=None, llm_provider="groq"),
            chat_model=mock_model,
        )
        sync_res = svc.invoke_structured([], IncidentResponseResult)
        async_res = await svc.ainvoke_structured([], IncidentResponseResult)
        assert sync_res.tasks[0].suggested_sla_hours == valid_sla
        assert async_res.tasks[0].suggested_sla_hours == valid_sla

    # Invalid SLA values (4.5, True, False, "24", 0, 9000) rejected on sync and async paths
    for bad_sla in (4.5, True, False, "24", 0, 9000):
        bad_payload = _incident_response_payload_with_sla(bad_sla)
        mock_model = _make_mock_chat_model(structured_return=bad_payload)

        async def _async_bad(_messages, _p=bad_payload):
            return _p

        mock_model.with_structured_output.return_value.ainvoke = _async_bad
        svc = LLMService(
            settings=Settings(_env_file=None, llm_provider="groq"),
            chat_model=mock_model,
        )
        with pytest.raises(LLMInvocationError) as sync_exc:
            svc.invoke_structured([], IncidentResponseResult)
        assert sync_exc.value.__cause__ is None
        with pytest.raises(LLMInvocationError) as async_exc:
            await svc.ainvoke_structured([], IncidentResponseResult)
        assert async_exc.value.__cause__ is None

    # Already-constructed IncidentResponseResult instances also enforce strict SLA validation
    for valid_sla in (1, 24, 8760, None):
        inst = IncidentResponseResult.model_validate(
            _incident_response_payload_with_sla(valid_sla)
        )
        mock_model = _make_mock_chat_model(structured_return=inst)

        async def _async_inst(_messages, _inst=inst):
            return _inst

        mock_model.with_structured_output.return_value.ainvoke = _async_inst
        svc = LLMService(
            settings=Settings(_env_file=None, llm_provider="groq"),
            chat_model=mock_model,
        )
        assert svc.invoke_structured([], IncidentResponseResult).tasks[0].suggested_sla_hours == valid_sla
        assert (await svc.ainvoke_structured([], IncidentResponseResult)).tasks[0].suggested_sla_hours == valid_sla

    for bad_sla in (4.5, True, False, "24", 0, 9000):
        bad_task = ResponseTask.model_construct(
            task_id="t1",
            title="Inspect host",
            description="Inspect PowerShell logs on host.",
            category="investigation",
            priority="P2",
            suggested_owner_role="SOC Analyst",
            related_alert_id="ALT-1",
            recommended_steps=["Check EventID 4104"],
            suggested_sla_hours=bad_sla,
            requires_human_approval=True,
            is_destructive=False,
            expected_outcome="Confirm scope",
            risk_and_impact="None",
            execution_status="recommended",
        )
        bad_inst = IncidentResponseResult.model_construct(
            related_alert_id="ALT-1",
            summary="IR plan",
            recommendations=["Review endpoint telemetry"],
            tasks=[bad_task],
            requires_human_approval=True,
            limitations=[],
        )
        mock_model = _make_mock_chat_model(structured_return=bad_inst)

        async def _async_bad_inst(_messages, _inst=bad_inst):
            return _inst

        mock_model.with_structured_output.return_value.ainvoke = _async_bad_inst
        svc = LLMService(
            settings=Settings(_env_file=None, llm_provider="groq"),
            chat_model=mock_model,
        )
        with pytest.raises(LLMInvocationError) as sync_exc:
            svc.invoke_structured([], IncidentResponseResult)
        assert sync_exc.value.__cause__ is None
        with pytest.raises(LLMInvocationError) as async_exc:
            await svc.ainvoke_structured([], IncidentResponseResult)
        assert async_exc.value.__cause__ is None


def test_detection_engineering_prompt_json_escaping_and_security_rules() -> None:
    """Detection prompt includes concise JSON escaping rules and preserves all security controls."""
    from app.prompts.detection_engineering_prompt import (
        DETECTION_ENGINEERING_SYSTEM_PROMPT,
    )

    assert "concise" in DETECTION_ENGINEERING_SYSTEM_PROMPT.lower()
    assert "rule_content" in DETECTION_ENGINEERING_SYSTEM_PROMPT
    assert "Markdown" in DETECTION_ENGINEERING_SYSTEM_PROMPT
    assert "<<<UNTRUSTED_DETECTION_DATA>>>" in DETECTION_ENGINEERING_SYSTEM_PROMPT
    assert "requires_human_approval=True" in DETECTION_ENGINEERING_SYSTEM_PROMPT
    assert 'execution_status="recommended"' in DETECTION_ENGINEERING_SYSTEM_PROMPT
