"""LangGraph node factories and coordination helpers."""

from collections.abc import Callable
from typing import Any

from app.agents.detection_engineering import DetectionEngineeringAgent
from app.agents.incident_response import IncidentResponseAgent
from app.agents.security_governance import SecurityGovernanceAgent
from app.agents.soc_investigation import SOCInvestigationAgent
from app.agents.supervisor import Supervisor
from app.agents.threat_intelligence import ThreatIntelligenceAgent
from app.graph.state import SOCGraphState
from app.schemas.common import AgentError

GraphNode = Callable[[SOCGraphState], dict[str, Any]]


def make_supervisor_node(supervisor: Supervisor) -> GraphNode:
    """Create the Supervisor planning node."""

    def supervisor_node(state: SOCGraphState) -> dict[str, Any]:
        return supervisor.plan_execution(state)

    return supervisor_node


def join_investigation_node(_state: SOCGraphState) -> dict[str, Any]:
    """Synchronization barrier joining parallel SOC Investigation and Threat Intel branches."""
    return {}


def make_aggregate_node(supervisor: Supervisor) -> GraphNode:
    """Create the final result aggregation node."""

    def aggregate_node(state: SOCGraphState) -> dict[str, Any]:
        return supervisor.aggregate_results(state)

    return aggregate_node


def make_soc_investigation_node(agent: SOCInvestigationAgent) -> GraphNode:
    """Create the SOC Investigation specialist node."""

    def soc_investigation_node(state: SOCGraphState) -> dict[str, Any]:
        return agent.investigate(state)

    return soc_investigation_node


def make_threat_intelligence_node(agent: ThreatIntelligenceAgent) -> GraphNode:
    """Create the Threat Intelligence specialist node."""

    def threat_intelligence_node(state: SOCGraphState) -> dict[str, Any]:
        return agent.enrich(state)

    return threat_intelligence_node


def make_incident_response_node(agent: IncidentResponseAgent) -> GraphNode:
    """Create the Incident Response specialist node."""

    def incident_response_node(state: SOCGraphState) -> dict[str, Any]:
        return agent.recommend(state)

    return incident_response_node


def make_detection_engineering_node(agent: DetectionEngineeringAgent) -> GraphNode:
    """Create the Detection Engineering specialist node."""

    def detection_engineering_node(state: SOCGraphState) -> dict[str, Any]:
        return agent.analyze(state)

    return detection_engineering_node


def make_security_governance_node(agent: SecurityGovernanceAgent) -> GraphNode:
    """Create the Security Governance specialist node."""

    def security_governance_node(state: SOCGraphState) -> dict[str, Any]:
        return agent.analyze(state)

    return security_governance_node


def make_unavailable_agent_node(agent_name: str) -> GraphNode:
    """Create a safe fallback node for specialist agents not yet implemented.

    Explicitly records an AgentNotImplemented error rather than fabricating
    specialist analysis.
    """

    def unavailable_agent_node(_state: SOCGraphState) -> dict[str, Any]:
        return {
            "executed_agents": [agent_name],
            "errors": [
                AgentError(
                    agent=agent_name,
                    error_type="AgentNotImplemented",
                    message=f"Specialist agent '{agent_name}' is not yet implemented.",
                    recoverable=True,
                )
            ],
        }

    return unavailable_agent_node
