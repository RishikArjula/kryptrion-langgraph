"""Conditional routing functions for the KRYPTRION LangGraph StateGraph."""

from app.graph.state import SOCGraphState
from app.schemas.common import WorkflowStatus


def route_after_supervisor(state: SOCGraphState) -> list[str] | str:
    """Route from Supervisor to parallel investigation/TI branches or next permitted stage."""
    status = state.get("status")
    selected = state.get("selected_agents") or []

    if status in {WorkflowStatus.REJECTED, WorkflowStatus.FAILED} or not selected:
        return "aggregate"

    parallel_branches = [
        agent for agent in ("soc_investigation", "threat_intelligence") if agent in selected
    ]
    if parallel_branches:
        return parallel_branches

    if "incident_response" in selected:
        return "incident_response"
    if "detection_engineering" in selected:
        return "detection_engineering"
    if "security_governance" in selected:
        return "security_governance"
    return "aggregate"


def route_after_investigation(state: SOCGraphState) -> str:
    """Route after parallel investigation/TI join to Incident Response or later stages."""
    selected = state.get("selected_agents") or []
    if "incident_response" in selected:
        return "incident_response"
    if "detection_engineering" in selected:
        return "detection_engineering"
    if "security_governance" in selected:
        return "security_governance"
    return "aggregate"


def route_after_incident_response(state: SOCGraphState) -> str:
    """Route after Incident Response to Detection Engineering, Governance, or aggregation."""
    selected = state.get("selected_agents") or []
    if "detection_engineering" in selected:
        return "detection_engineering"
    if "security_governance" in selected:
        return "security_governance"
    return "aggregate"


def route_after_detection(state: SOCGraphState) -> str:
    """Route after Detection Engineering to Security Governance or aggregation."""
    selected = state.get("selected_agents") or []
    if "security_governance" in selected:
        return "security_governance"
    return "aggregate"
