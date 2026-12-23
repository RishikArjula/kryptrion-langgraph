r"""Opt-in live LangGraph workflow validation tests using Groq (Phase 3, Step 4).

Skipped by default during offline test runs. Enable explicitly with:
    $env:RUN_LIVE_GROQ_TESTS="1"; .\.venv\Scripts\pytest.exe tests/test_live_workflow.py -v -s
"""

import os

import pytest

from app.config import get_settings
from app.graph.state import create_initial_state
from app.graph.workflow import build_workflow
from app.schemas import (
    AlertPayload,
    DetectionEngineeringResult,
    EvidenceItem,
    GovernanceFramework,
    IncidentResponseResult,
    InvestigationResult,
    LookupStatus,
    ReputationVerdict,
    SecurityGovernanceResult,
    SeverityLevel,
    ThreatIntelResult,
    TrustedUserContext,
    UserRole,
    WorkflowAction,
    WorkflowExecutionResponse,
    WorkflowStatus,
)
from app.services.llm_service import LLMService

pytestmark = pytest.mark.skipif(
    os.getenv("RUN_LIVE_GROQ_TESTS") != "1",
    reason="Live Groq workflow tests skipped unless RUN_LIVE_GROQ_TESTS=1 is set.",
)

_EXPECTED_AGENTS = {
    "soc_investigation",
    "threat_intelligence",
    "incident_response",
    "detection_engineering",
    "security_governance",
}


def _assert_groq_configured() -> None:
    """Verify Groq provider, model, and API-key presence without exposing secrets."""
    settings = get_settings()
    assert settings.llm_provider == "groq"
    assert settings.groq_model == "openai/gpt-oss-20b"
    assert settings.groq_api_key is not None
    assert bool(settings.groq_api_key.get_secret_value().strip())


def _synthetic_alert() -> AlertPayload:
    return AlertPayload(
        alert_id="ALT-LIVE-2026-001",
        title="Suspicious Encoded PowerShell Execution",
        description="Encoded PowerShell process initiated outbound traffic to 203.0.113.50.",
        severity=SeverityLevel.MEDIUM,
        source="endpoint",
        source_ip="10.0.12.45",
        destination_ip="203.0.113.50",
        hostname="wkst-test-01",
        command_line="powershell.exe -nop -w hidden -enc ZQBjAGgAbwA=",
        indicators=["203.0.113.50", "evil-test-beacon.example"],
        evidence=[
            EvidenceItem(
                evidence_id="ev-live-1",
                summary="Encoded PowerShell command line observed on wkst-test-01",
            ),
            EvidenceItem(
                evidence_id="ev-live-2",
                summary="Outbound connection attempt to 203.0.113.50 over TCP 443",
            ),
        ],
    )


def test_live_groq_five_agent_workflow() -> None:
    """Execute the full 5-agent LangGraph workflow against live Groq with synthetic inputs."""
    _assert_groq_configured()

    graph = build_workflow()
    admin_ctx = TrustedUserContext(
        user_id="live-test-admin",
        role=UserRole.SUPER_ADMIN,
        tenant_id="tenant-live-test",
        permissions=(),
    )
    initial_state = create_initial_state(
        request_id="req-live-wf-001",
        user_context=admin_ctx,
        requested_actions=[
            WorkflowAction.INVESTIGATE,
            WorkflowAction.THREAT_INTELLIGENCE,
            WorkflowAction.RESPONSE_RECOMMENDATIONS,
            WorkflowAction.DETECT,
            WorkflowAction.GOVERNANCE,
        ],
        alert=_synthetic_alert(),
        detection_input={
            "log_source": "windows_powershell",
            "telemetry": ["EventID 4104", "Sysmon EventID 1"],
            "focus": "encoded_powershell",
        },
        governance_input={
            "assessment_scope": "SOC Endpoint PowerShell Controls",
            "framework": "NIST_CSF",
            "control_references": ["PR.AC-1", "DE.CM-1"],
            "evidence": [
                {
                    "evidence_id": "gov-ev-1",
                    "summary": "PowerShell ScriptBlock logging enabled on test workstation group",
                },
                {
                    "evidence_id": "gov-ev-2",
                    "summary": "No automated alert rule currently deployed for -enc flags",
                },
            ],
        },
    )

    result = graph.invoke(initial_state)

    errors = result.get("errors", [])
    error_summary = [(err.agent, err.error_type) for err in errors]
    assert not errors, f"Workflow recorded agent errors: {error_summary}"
    assert result.get("status") == WorkflowStatus.COMPLETED
    assert set(result.get("selected_agents", [])) == _EXPECTED_AGENTS
    assert set(result.get("executed_agents", [])) == _EXPECTED_AGENTS

    # Validate final_response against API contract
    api_response = WorkflowExecutionResponse.model_validate(result.get("final_response"))
    assert api_response.request_id == "req-live-wf-001"
    assert api_response.status == WorkflowStatus.COMPLETED
    assert api_response.requires_human_approval is True

    # 1. SOC Investigation assertions
    inv = result.get("investigation")
    assert isinstance(inv, InvestigationResult)
    assert inv.alert_id == "ALT-LIVE-2026-001"
    assert inv.original_severity == SeverityLevel.MEDIUM
    assert inv.summary.strip()
    valid_alert_ev = {"ev-live-1", "ev-live-2"}
    assert set(inv.evidence_references).issubset(valid_alert_ev)
    for finding in inv.findings:
        assert set(finding.evidence_references).issubset(valid_alert_ev)
    for mapping in inv.mitre_attack:
        if mapping.evidence_reference is not None:
            assert mapping.evidence_reference in valid_alert_ev

    # 2. Internal-only Threat Intelligence assertions
    ti = result.get("threat_intelligence")
    assert isinstance(ti, ThreatIntelResult)
    extracted_values = {ind.indicator for ind in ti.indicators}
    assert "203.0.113.50" in extracted_values
    assert "evil-test-beacon.example" in extracted_values
    for ind in ti.indicators:
        assert ind.lookup_status == LookupStatus.INTERNAL_ONLY
        assert ind.reputation == ReputationVerdict.UNAVAILABLE

    # 3. Incident Response assertions (advisory only, human approval enforced)
    ir = result.get("incident_response")
    assert isinstance(ir, IncidentResponseResult)
    assert ir.related_alert_id == "ALT-LIVE-2026-001"
    assert ir.requires_human_approval is True
    for task in ir.tasks:
        assert task.related_alert_id == "ALT-LIVE-2026-001"
        assert task.requires_human_approval is True
        assert task.execution_status == "recommended"

    # 4. Detection Engineering assertions (proposal only, human approval enforced)
    det = result.get("detection_engineering")
    assert isinstance(det, DetectionEngineeringResult)
    assert det.related_alert_id == "ALT-LIVE-2026-001"
    assert det.requires_human_approval is True
    assert det.execution_status == "recommended"
    for rec in det.recommendations:
        assert rec.requires_human_approval is True
        assert rec.execution_status == "recommended"
        assert set(rec.evidence_references).issubset(valid_alert_ev)

    # 5. Security Governance assertions (advisory only, grounded evidence & framework)
    gov = result.get("security_governance")
    assert isinstance(gov, SecurityGovernanceResult)
    assert gov.requires_human_approval is True
    assert gov.execution_status == "recommended"
    valid_gov_ev = {"gov-ev-1", "gov-ev-2"}
    for gov_finding in gov.findings:
        assert set(gov_finding.evidence_references).issubset(valid_gov_ev)
        assert gov_finding.framework in {GovernanceFramework.NIST_CSF, None}
    for gov_rec in gov.recommendations:
        assert gov_rec.requires_human_approval is True
        assert gov_rec.execution_status == "recommended"


def test_live_groq_unauthorized_governance_rejected_without_llm_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unauthorized role requesting governance is rejected deterministically without calling Groq."""
    _assert_groq_configured()

    def _forbid_llm_call(*_args, **_kwargs):
        raise AssertionError("LLMService must not be invoked for unauthorized workflow requests.")

    monkeypatch.setattr(LLMService, "invoke_structured", _forbid_llm_call)

    graph = build_workflow()
    analyst_ctx = TrustedUserContext(
        user_id="live-test-analyst",
        role=UserRole.SOC_ANALYST,
        tenant_id="tenant-live-test",
        permissions=(),
    )
    initial_state = create_initial_state(
        request_id="req-live-wf-rejected",
        user_context=analyst_ctx,
        requested_actions=[WorkflowAction.GOVERNANCE],
        governance_input={"assessment_scope": "Unauthorized Governance Attempt"},
    )

    result = graph.invoke(initial_state)
    assert result.get("status") == WorkflowStatus.REJECTED
    assert result.get("selected_agents") == []
    assert result.get("executed_agents") == []
    assert result.get("security_governance") is None
