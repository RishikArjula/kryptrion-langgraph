"""Shared LangGraph workflow state definition."""

import copy
import math
import operator
from typing import Annotated, Any, TypedDict

from app.schemas.alert import AlertPayload
from app.schemas.common import (
    AgentError,
    TrustedUserContext,
    WorkflowAction,
    WorkflowStatus,
)
from app.schemas.detection import DetectionEngineeringResult
from app.schemas.governance import SecurityGovernanceResult
from app.schemas.incident_response import IncidentResponseResult
from app.schemas.investigation import InvestigationResult
from app.schemas.threat_intel import ThreatIntelResult

MAX_REQUEST_ID_LEN = 128
MAX_STATE_NESTED_DEPTH = 5
MAX_STATE_NESTED_ITEMS = 100
MAX_STATE_NESTED_STR_LEN = 4096
MAX_STATE_NESTED_KEY_LEN = 256


def _validate_bounded_nested_data(
    value: Any,
    *,
    field_name: str,
    depth: int = 0,
) -> None:
    """Validate nested depth, collection size, key format, string length, and finite floats."""
    if depth > MAX_STATE_NESTED_DEPTH:
        raise ValueError(
            f"{field_name} exceeds maximum nesting depth of {MAX_STATE_NESTED_DEPTH}."
        )

    if isinstance(value, str):
        if len(value) > MAX_STATE_NESTED_STR_LEN:
            raise ValueError(
                f"{field_name} string exceeds maximum length of {MAX_STATE_NESTED_STR_LEN}."
            )
        return

    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(
                f"{field_name} contains non-finite float (NaN/Infinity rejected)."
            )
        return

    if isinstance(value, dict):
        if len(value) > MAX_STATE_NESTED_ITEMS:
            raise ValueError(
                f"{field_name} dict exceeds maximum key count of {MAX_STATE_NESTED_ITEMS}."
            )
        for key, item in value.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError(
                    f"{field_name} contains an empty or whitespace-only dictionary key."
                )
            if len(key) > MAX_STATE_NESTED_KEY_LEN:
                raise ValueError(
                    f"{field_name} key exceeds maximum length of {MAX_STATE_NESTED_KEY_LEN}."
                )
            _validate_bounded_nested_data(item, field_name=field_name, depth=depth + 1)
        return

    if isinstance(value, list):
        if len(value) > MAX_STATE_NESTED_ITEMS:
            raise ValueError(
                f"{field_name} list exceeds maximum length of {MAX_STATE_NESTED_ITEMS}."
            )
        for item in value:
            _validate_bounded_nested_data(item, field_name=field_name, depth=depth + 1)
        return

    if value is None or isinstance(value, (bool, int)):
        return

    raise ValueError(
        f"{field_name} contains unsupported type '{type(value).__name__}'."
    )


class SOCGraphState(TypedDict, total=False):
    """Shared strongly-typed state passed across all nodes in the LangGraph StateGraph.

    Reducer semantics:
        - `executed_agents`: Appended via `operator.add` as each node completes,
          preserving execution order within a superstep and merging updates from
          parallel branches (e.g., SOC Investigation and Threat Intelligence)
          without overwriting each other.
        - `errors`: Appended via `operator.add` so partial failures from parallel
          or sequential nodes accumulate safely.
        - `warnings`: Appended via `operator.add` for non-fatal caveats across nodes.

    Security invariant:
        `user_context` is supplied exclusively by the trusted API/backend boundary
        at initialization. Specialist agent nodes must never overwrite `user_context`
        or derive authorization from LLM output or alert payloads.
    """

    # Request and trusted authorization context (backend-supplied, never agent-overwritten)
    request_id: str
    user_context: TrustedUserContext
    requested_actions: list[WorkflowAction]

    # Inputs
    alert: AlertPayload | None
    detection_input: dict[str, Any] | None
    governance_input: dict[str, Any] | None

    # Supervisor routing and execution tracking
    selected_agents: list[str]
    executed_agents: Annotated[list[str], operator.add]
    status: WorkflowStatus

    # Specialist agent outputs
    investigation: InvestigationResult | None
    threat_intelligence: ThreatIntelResult | None
    incident_response: IncidentResponseResult | None
    detection_engineering: DetectionEngineeringResult | None
    security_governance: SecurityGovernanceResult | None

    # Diagnostics and consolidated output
    errors: Annotated[list[AgentError], operator.add]
    warnings: Annotated[list[str], operator.add]
    final_response: dict[str, Any] | None


def create_initial_state(
    *,
    request_id: str,
    user_context: TrustedUserContext,
    requested_actions: list[WorkflowAction],
    alert: AlertPayload | None = None,
    detection_input: dict[str, Any] | None = None,
    governance_input: dict[str, Any] | None = None,
) -> SOCGraphState:
    """Create a validated, initialized SOCGraphState for a workflow run.

    Raises:
        ValueError: If `request_id`, `user_context`, `requested_actions`, or
            optional inputs fail validation.
    """
    if not isinstance(request_id, str) or not request_id.strip():
        raise ValueError("request_id must be a non-empty, non-whitespace string.")
    normalized_request_id = request_id.strip()
    if len(normalized_request_id) > MAX_REQUEST_ID_LEN:
        raise ValueError(
            f"request_id exceeds maximum length of {MAX_REQUEST_ID_LEN}."
        )

    if not isinstance(user_context, TrustedUserContext):
        raise ValueError("user_context must be a TrustedUserContext instance.")

    if not isinstance(requested_actions, list) or not requested_actions:
        raise ValueError("requested_actions must be a non-empty list of WorkflowAction.")
    for action in requested_actions:
        if not isinstance(action, WorkflowAction):
            raise ValueError(
                f"Invalid requested_action '{action!r}': expected WorkflowAction instance."
            )
    if len(set(requested_actions)) != len(requested_actions):
        raise ValueError("requested_actions must not contain duplicate WorkflowAction items.")

    if alert is not None and not isinstance(alert, AlertPayload):
        raise ValueError("alert must be an AlertPayload instance or None.")

    copied_detection: dict[str, Any] | None = None
    if detection_input is not None:
        if not isinstance(detection_input, dict):
            raise ValueError("detection_input must be a dict or None.")
        _validate_bounded_nested_data(detection_input, field_name="detection_input")
        copied_detection = copy.deepcopy(detection_input)

    copied_governance: dict[str, Any] | None = None
    if governance_input is not None:
        if not isinstance(governance_input, dict):
            raise ValueError("governance_input must be a dict or None.")
        _validate_bounded_nested_data(governance_input, field_name="governance_input")
        copied_governance = copy.deepcopy(governance_input)

    return SOCGraphState(
        request_id=normalized_request_id,
        user_context=user_context,
        requested_actions=list(requested_actions),
        alert=alert,
        detection_input=copied_detection,
        governance_input=copied_governance,
        selected_agents=[],
        executed_agents=[],
        status=WorkflowStatus.PENDING,
        investigation=None,
        threat_intelligence=None,
        incident_response=None,
        detection_engineering=None,
        security_governance=None,
        errors=[],
        warnings=[],
        final_response=None,
    )
