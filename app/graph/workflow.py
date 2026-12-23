"""Compiled LangGraph StateGraph workflow builder for KRYPTRION."""

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from app.agents.detection_engineering import DetectionEngineeringAgent
from app.agents.incident_response import IncidentResponseAgent
from app.agents.security_governance import SecurityGovernanceAgent
from app.agents.soc_investigation import SOCInvestigationAgent
from app.agents.supervisor import Supervisor
from app.agents.threat_intelligence import ThreatIntelligenceAgent
from app.graph.nodes import (
    GraphNode,
    join_investigation_node,
    make_aggregate_node,
    make_detection_engineering_node,
    make_incident_response_node,
    make_security_governance_node,
    make_soc_investigation_node,
    make_supervisor_node,
    make_threat_intelligence_node,
    make_unavailable_agent_node,
)
from app.graph.routing import (
    route_after_detection,
    route_after_incident_response,
    route_after_investigation,
    route_after_supervisor,
)
from app.graph.state import SOCGraphState
from app.services.llm_service import LLMService

SPECIALIST_AGENTS: tuple[str, ...] = (
    "soc_investigation",
    "threat_intelligence",
    "incident_response",
    "detection_engineering",
    "security_governance",
)


def build_workflow(
    *,
    llm_service: LLMService | None = None,
    supervisor: Supervisor | None = None,
    soc_investigation_agent: SOCInvestigationAgent | None = None,
    threat_intelligence_agent: ThreatIntelligenceAgent | None = None,
    incident_response_agent: IncidentResponseAgent | None = None,
    detection_engineering_agent: DetectionEngineeringAgent | None = None,
    security_governance_agent: SecurityGovernanceAgent | None = None,
    node_overrides: dict[str, GraphNode] | None = None,
) -> CompiledStateGraph:
    """Construct and compile the shared KRYPTRION LangGraph StateGraph.

    Args:
        llm_service: Optional LLMService passed to default Supervisor and agents.
        supervisor: Optional pre-configured Supervisor instance.
        soc_investigation_agent: Optional pre-configured SOCInvestigationAgent.
        threat_intelligence_agent: Optional pre-configured ThreatIntelligenceAgent.
        incident_response_agent: Optional pre-configured IncidentResponseAgent.
        detection_engineering_agent: Optional pre-configured DetectionEngineeringAgent.
        security_governance_agent: Optional pre-configured SecurityGovernanceAgent.
        node_overrides: Optional mapping of specialist agent names to node
            callables (used in tests and incrementally as agents are implemented).
    """
    shared_llm_service = llm_service or LLMService()
    active_supervisor = supervisor or Supervisor(llm_service=shared_llm_service)
    active_investigation_agent = soc_investigation_agent or SOCInvestigationAgent(
        llm_service=shared_llm_service
    )
    active_threat_intel_agent = threat_intelligence_agent or ThreatIntelligenceAgent()
    active_incident_response_agent = incident_response_agent or IncidentResponseAgent(
        llm_service=shared_llm_service
    )
    active_detection_agent = detection_engineering_agent or DetectionEngineeringAgent(
        llm_service=shared_llm_service
    )
    active_governance_agent = security_governance_agent or SecurityGovernanceAgent(
        llm_service=shared_llm_service
    )
    overrides = node_overrides or {}

    builder = StateGraph(SOCGraphState)

    builder.add_node("supervisor", make_supervisor_node(active_supervisor))
    builder.add_node("join_investigation", join_investigation_node)
    builder.add_node("aggregate", make_aggregate_node(active_supervisor))

    for agent_name in SPECIALIST_AGENTS:
        if agent_name in overrides:
            node_fn = overrides[agent_name]
        elif agent_name == "soc_investigation":
            node_fn = make_soc_investigation_node(active_investigation_agent)
        elif agent_name == "threat_intelligence":
            node_fn = make_threat_intelligence_node(active_threat_intel_agent)
        elif agent_name == "incident_response":
            node_fn = make_incident_response_node(active_incident_response_agent)
        elif agent_name == "detection_engineering":
            node_fn = make_detection_engineering_node(active_detection_agent)
        elif agent_name == "security_governance":
            node_fn = make_security_governance_node(active_governance_agent)
        else:
            node_fn = make_unavailable_agent_node(agent_name)
        builder.add_node(agent_name, node_fn)

    builder.add_edge(START, "supervisor")

    builder.add_conditional_edges(
        "supervisor",
        route_after_supervisor,
        {
            "soc_investigation": "soc_investigation",
            "threat_intelligence": "threat_intelligence",
            "incident_response": "incident_response",
            "detection_engineering": "detection_engineering",
            "security_governance": "security_governance",
            "aggregate": "aggregate",
        },
    )

    builder.add_edge("soc_investigation", "join_investigation")
    builder.add_edge("threat_intelligence", "join_investigation")

    builder.add_conditional_edges(
        "join_investigation",
        route_after_investigation,
        {
            "incident_response": "incident_response",
            "detection_engineering": "detection_engineering",
            "security_governance": "security_governance",
            "aggregate": "aggregate",
        },
    )

    builder.add_conditional_edges(
        "incident_response",
        route_after_incident_response,
        {
            "detection_engineering": "detection_engineering",
            "security_governance": "security_governance",
            "aggregate": "aggregate",
        },
    )

    builder.add_conditional_edges(
        "detection_engineering",
        route_after_detection,
        {
            "security_governance": "security_governance",
            "aggregate": "aggregate",
        },
    )

    builder.add_edge("security_governance", "aggregate")
    builder.add_edge("aggregate", END)

    return builder.compile()
