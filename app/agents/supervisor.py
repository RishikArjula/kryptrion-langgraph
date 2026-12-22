"""Internal Supervisor coordinating the five KRYPTRION specialist agents."""

from typing import Any, Literal

from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import BaseModel, ConfigDict, Field

from app.graph.state import SOCGraphState
from app.logging_config import get_logger
from app.prompts.supervisor_prompt import (
    SUPERVISOR_SYSTEM_PROMPT,
    build_supervisor_user_prompt,
)
from app.schemas.common import (
    AgentError,
    TrustedUserContext,
    UserRole,
    WorkflowAction,
    WorkflowStatus,
)
from app.services.llm_service import LLMService, LLMServiceError

logger = get_logger(__name__)

SpecialistAgentName = Literal[
    "soc_investigation",
    "threat_intelligence",
    "incident_response",
    "detection_engineering",
    "security_governance",
]

ACTION_TO_AGENT: dict[WorkflowAction, SpecialistAgentName] = {
    WorkflowAction.INVESTIGATE: "soc_investigation",
    WorkflowAction.THREAT_INTELLIGENCE: "threat_intelligence",
    WorkflowAction.RESPONSE_RECOMMENDATIONS: "incident_response",
    WorkflowAction.DETECT: "detection_engineering",
    WorkflowAction.GOVERNANCE: "security_governance",
}

ROLE_ALLOWED_ACTIONS: dict[UserRole, frozenset[WorkflowAction]] = {
    UserRole.SOC_ANALYST: frozenset(
        {
            WorkflowAction.INVESTIGATE,
            WorkflowAction.THREAT_INTELLIGENCE,
            WorkflowAction.RESPONSE_RECOMMENDATIONS,
        }
    ),
    UserRole.IT_OPERATIONS: frozenset(
        {
            WorkflowAction.INVESTIGATE,
            WorkflowAction.RESPONSE_RECOMMENDATIONS,
        }
    ),
    UserRole.SECURITY_ENGINEER: frozenset(
        {
            WorkflowAction.INVESTIGATE,
            WorkflowAction.THREAT_INTELLIGENCE,
            WorkflowAction.DETECT,
        }
    ),
    UserRole.SUPER_ADMIN: frozenset(WorkflowAction),
}


class SupervisorRoutingPlan(BaseModel):
    """Structured routing suggestion returned by optional LLM classification."""

    model_config = ConfigDict(extra="forbid")

    selected_agents: list[SpecialistAgentName] = Field(default_factory=list, max_length=5)
    rationale: str = Field(default="", max_length=1000)


class Supervisor:
    """Internal workflow coordinator enforcing authorization and agent routing."""

    def __init__(self, *, llm_service: LLMService | None = None) -> None:
        self._llm_service = llm_service

    @staticmethod
    def check_authorization(
        user_context: TrustedUserContext,
        requested_actions: list[WorkflowAction],
    ) -> list[WorkflowAction]:
        """Return list of requested actions that are NOT permitted for the trusted role."""
        allowed = ROLE_ALLOWED_ACTIONS.get(user_context.role, frozenset())
        return [action for action in requested_actions if action not in allowed]

    def plan_execution(self, state: SOCGraphState) -> dict[str, Any]:
        """Validate authorization/inputs and determine which specialist agents to run."""
        user_context = state.get("user_context")
        requested_actions = state.get("requested_actions") or []

        if not isinstance(user_context, TrustedUserContext):
            return {
                "selected_agents": [],
                "status": WorkflowStatus.REJECTED,
                "errors": [
                    AgentError(
                        agent="supervisor",
                        error_type="AuthenticationError",
                        message="Missing or invalid trusted user_context.",
                        recoverable=False,
                    )
                ],
            }

        if not requested_actions:
            return {
                "selected_agents": [],
                "status": WorkflowStatus.FAILED,
                "errors": [
                    AgentError(
                        agent="supervisor",
                        error_type="InvalidRequest",
                        message="No workflow actions were requested.",
                        recoverable=False,
                    )
                ],
            }

        unauthorized = self.check_authorization(user_context, requested_actions)
        if unauthorized:
            logger.warning(
                "Rejected unauthorized workflow actions",
                extra={
                    "request_id": state.get("request_id"),
                    "role": user_context.role.value,
                    "unauthorized_actions": [a.value for a in unauthorized],
                },
            )
            return {
                "selected_agents": [],
                "status": WorkflowStatus.REJECTED,
                "errors": [
                    AgentError(
                        agent="supervisor",
                        error_type="AuthorizationError",
                        message=(
                            f"Role '{user_context.role.value}' is not authorized for "
                            f"action(s): {', '.join(a.value for a in unauthorized)}."
                        ),
                        recoverable=False,
                    )
                ],
            }

        # Validate required workflow inputs deterministically.
        alert = state.get("alert")
        detection_input = state.get("detection_input")
        governance_input = state.get("governance_input")

        missing_inputs: list[str] = []
        if any(
            a in requested_actions
            for a in (
                WorkflowAction.INVESTIGATE,
                WorkflowAction.THREAT_INTELLIGENCE,
                WorkflowAction.RESPONSE_RECOMMENDATIONS,
            )
        ) and alert is None:
            missing_inputs.append("alert payload is required for investigation/TI/IR workflows")

        if WorkflowAction.DETECT in requested_actions and detection_input is None and alert is None:
            missing_inputs.append("detection_input or alert is required for detection engineering")

        if WorkflowAction.GOVERNANCE in requested_actions and governance_input is None:
            missing_inputs.append("governance_input is required for security governance")

        if missing_inputs:
            return {
                "selected_agents": [],
                "status": WorkflowStatus.FAILED,
                "errors": [
                    AgentError(
                        agent="supervisor",
                        error_type="MissingInput",
                        message="; ".join(missing_inputs),
                        recoverable=False,
                    )
                ],
            }

        # Deterministic baseline agent selection from authorized requested_actions.
        # requested_actions is the authoritative workflow scope; LLM output is
        # strictly advisory and must never expand this set.
        selected: list[str] = []
        for action in requested_actions:
            agent_name = ACTION_TO_AGENT[action]
            if agent_name not in selected:
                selected.append(agent_name)

        requested_scope = set(selected)
        warnings: list[str] = []
        if self._llm_service is not None and self._llm_service.is_configured():
            llm_agents = self._consult_llm_routing(state)
            unrequested = [
                candidate
                for candidate in llm_agents
                if candidate not in requested_scope
                or not self._is_agent_allowed(candidate, user_context, state)
            ]
            if unrequested:
                logger.info(
                    "Ignored out-of-scope or unauthorized LLM routing suggestions",
                    extra={
                        "request_id": state.get("request_id"),
                        "ignored_agents": unrequested,
                    },
                )

        return {
            "selected_agents": selected,
            "status": WorkflowStatus.IN_PROGRESS,
            "warnings": warnings,
        }

    def _consult_llm_routing(self, state: SOCGraphState) -> list[str]:
        """Optionally consult LLM for advisory routing hints; never fatal on failure."""
        if self._llm_service is None:
            return []
        alert = state.get("alert")
        prompt = build_supervisor_user_prompt(
            requested_actions=[a.value for a in state.get("requested_actions", [])],
            has_alert=alert is not None,
            alert_title=alert.title if alert is not None else None,
            has_detection_input=state.get("detection_input") is not None,
            has_governance_input=state.get("governance_input") is not None,
        )
        try:
            plan = self._llm_service.invoke_structured(
                [
                    SystemMessage(content=SUPERVISOR_SYSTEM_PROMPT),
                    HumanMessage(content=prompt),
                ],
                SupervisorRoutingPlan,
            )
            return list(plan.selected_agents)
        except LLMServiceError as exc:
            logger.warning(
                "Supervisor LLM routing hint failed; using deterministic routing",
                extra={
                    "request_id": state.get("request_id"),
                    "error_type": type(exc).__name__,
                },
            )
            return []

    @staticmethod
    def _is_agent_allowed(
        agent_name: str,
        user_context: TrustedUserContext,
        state: SOCGraphState,
    ) -> bool:
        """Enforce that an LLM-suggested agent is authorized and has required inputs."""
        allowed_actions = ROLE_ALLOWED_ACTIONS.get(user_context.role, frozenset())
        allowed_agents = {ACTION_TO_AGENT[a] for a in allowed_actions}
        if agent_name not in allowed_agents:
            return False
        if agent_name in {"soc_investigation", "threat_intelligence", "incident_response"}:
            return state.get("alert") is not None
        if agent_name == "detection_engineering":
            return state.get("detection_input") is not None or state.get("alert") is not None
        if agent_name == "security_governance":
            return state.get("governance_input") is not None
        return False

    @staticmethod
    def aggregate_results(state: SOCGraphState) -> dict[str, Any]:
        """Combine specialist outputs, errors, and status into the final workflow response."""
        current_status = state.get("status", WorkflowStatus.PENDING)
        errors = state.get("errors", [])
        warnings = state.get("warnings", [])

        investigation = state.get("investigation")
        threat_intel = state.get("threat_intelligence")
        incident_response = state.get("incident_response")
        detection_eng = state.get("detection_engineering")
        governance = state.get("security_governance")

        has_any_output = any(
            x is not None
            for x in (investigation, threat_intel, incident_response, detection_eng, governance)
        )

        if current_status == WorkflowStatus.REJECTED:
            final_status = WorkflowStatus.REJECTED
        elif current_status == WorkflowStatus.FAILED and not has_any_output:
            final_status = WorkflowStatus.FAILED
        elif errors and has_any_output:
            final_status = WorkflowStatus.PARTIAL
        elif errors and not has_any_output:
            final_status = WorkflowStatus.FAILED
        else:
            final_status = WorkflowStatus.COMPLETED

        final_response: dict[str, Any] = {
            "request_id": state.get("request_id", ""),
            "status": final_status.value,
            "selected_agents": list(state.get("selected_agents", [])),
            "executed_agents": list(state.get("executed_agents", [])),
            "investigation": investigation.model_dump(mode="json") if investigation else None,
            "threat_intelligence": threat_intel.model_dump(mode="json") if threat_intel else None,
            "incident_response": (
                incident_response.model_dump(mode="json") if incident_response else None
            ),
            "detection_engineering": (
                detection_eng.model_dump(mode="json")
                if isinstance(detection_eng, BaseModel)
                else detection_eng
            ),
            "security_governance": (
                governance.model_dump(mode="json")
                if isinstance(governance, BaseModel)
                else governance
            ),
            "warnings": list(warnings),
            "errors": [err.model_dump(mode="json") for err in errors],
        }

        return {
            "status": final_status,
            "final_response": final_response,
        }
