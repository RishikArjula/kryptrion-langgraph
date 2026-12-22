"""FastAPI request and response contract schemas for the KRYPTRION AI Engine.

Trusted user identity, role, tenant scope, and permissions are NEVER accepted
in the workflow request body. Those fields must come exclusively from the
authenticated Express-to-FastAPI service boundary.
"""

import copy
import math
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.alert import AlertPayload
from app.schemas.common import AgentError, WorkflowAction, WorkflowStatus
from app.schemas.detection import DetectionEngineeringResult
from app.schemas.governance import SecurityGovernanceResult
from app.schemas.incident_response import IncidentResponseResult
from app.schemas.investigation import InvestigationResult
from app.schemas.threat_intel import ThreatIntelResult

MAX_API_NESTED_DEPTH = 5
MAX_API_NESTED_ITEMS = 100
MAX_API_AGGREGATE_NODES = 500
MAX_API_NESTED_STR_LEN = 4096
MAX_API_NESTED_KEY_LEN = 256
MAX_ACTIONS_PER_REQUEST = 5

_FORBIDDEN_ALERT_IDENTITY_FIELDS = frozenset(
    {"user_id", "role", "tenant_id", "permissions", "user_context"}
)
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class _NestedInputBudget:
    """Tracks aggregate node count across a nested input payload."""

    def __init__(self, max_nodes: int = MAX_API_AGGREGATE_NODES) -> None:
        self.max_nodes = max_nodes
        self.nodes = 0

    def consume(self, field_name: str) -> None:
        self.nodes += 1
        if self.nodes > self.max_nodes:
            raise ValueError(
                f"{field_name} exceeds maximum aggregate element count of {self.max_nodes}."
            )


def _validate_bounded_nested_dict(
    value: Any,
    *,
    field_name: str,
    depth: int = 0,
    budget: _NestedInputBudget | None = None,
) -> None:
    """Validate bounds, aggregate node count, string keys, and finite floats on nested payloads."""
    active_budget = budget or _NestedInputBudget()
    active_budget.consume(field_name)

    if depth > MAX_API_NESTED_DEPTH:
        raise ValueError(
            f"{field_name} exceeds maximum nesting depth of {MAX_API_NESTED_DEPTH}."
        )
    if isinstance(value, str):
        if len(value) > MAX_API_NESTED_STR_LEN:
            raise ValueError(
                f"{field_name} string exceeds maximum length of {MAX_API_NESTED_STR_LEN}."
            )
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{field_name} contains non-finite float (NaN/Infinity rejected).")
        return
    if isinstance(value, dict):
        if len(value) > MAX_API_NESTED_ITEMS:
            raise ValueError(
                f"{field_name} dict exceeds maximum key count of {MAX_API_NESTED_ITEMS}."
            )
        for key, item in value.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError(
                    f"{field_name} contains an empty or whitespace-only dictionary key."
                )
            if len(key) > MAX_API_NESTED_KEY_LEN:
                raise ValueError(
                    f"{field_name} key exceeds maximum length of {MAX_API_NESTED_KEY_LEN}."
                )
            active_budget.consume(field_name)
            _validate_bounded_nested_dict(
                item, field_name=field_name, depth=depth + 1, budget=active_budget
            )
        return
    if isinstance(value, list):
        if len(value) > MAX_API_NESTED_ITEMS:
            raise ValueError(
                f"{field_name} list exceeds maximum length of {MAX_API_NESTED_ITEMS}."
            )
        for item in value:
            _validate_bounded_nested_dict(
                item, field_name=field_name, depth=depth + 1, budget=active_budget
            )
        return
    if value is None or isinstance(value, (bool, int)):
        return
    raise ValueError(f"{field_name} contains unsupported type '{type(value).__name__}'.")


class HealthResponse(BaseModel):
    """Service health response contract."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded"] = "ok"
    service: str = Field(..., min_length=1, max_length=128)
    version: str = Field(default="0.1.0", min_length=1, max_length=32)


class ErrorResponse(BaseModel):
    """Standardized, safe API error response contract."""

    model_config = ConfigDict(extra="forbid")

    error: str = Field(..., min_length=1, max_length=64)
    message: str = Field(..., min_length=1, max_length=512)
    request_id: str = Field(..., min_length=1, max_length=128)


class WorkflowExecutionRequest(BaseModel):
    """Strict workflow request envelope accepted from the trusted Express backend.

    Client-supplied identity, role, tenant_id, or permissions are forbidden by
    `extra="forbid"`.
    """

    model_config = ConfigDict(extra="forbid")

    request_id: str | None = Field(default=None, max_length=128)
    alert: AlertPayload | None = None
    requested_actions: list[WorkflowAction] = Field(
        ..., min_length=1, max_length=MAX_ACTIONS_PER_REQUEST
    )
    detection_input: dict[str, Any] | None = None
    governance_input: dict[str, Any] | None = None

    @model_validator(mode="before")
    @classmethod
    def validate_shared_nested_inputs(cls, data: Any) -> Any:
        """Validate detection_input and governance_input together under one shared budget."""
        if not isinstance(data, dict):
            return data
        updated = dict(data)
        shared_budget = _NestedInputBudget(MAX_API_AGGREGATE_NODES)
        for field_name in ("detection_input", "governance_input"):
            raw_val = updated.get(field_name)
            if raw_val is None:
                continue
            if not isinstance(raw_val, dict):
                raise ValueError(f"{field_name} must be a dict or None.")
            _validate_bounded_nested_dict(
                raw_val, field_name=field_name, budget=shared_budget
            )
            updated[field_name] = copy.deepcopy(raw_val)
        return updated

    @field_validator("alert", mode="before")
    @classmethod
    def reject_identity_fields_in_alert_envelope(cls, value: Any) -> Any:
        """Reject identity or authorization claims supplied inside the raw alert dict."""
        if isinstance(value, dict):
            forbidden = _FORBIDDEN_ALERT_IDENTITY_FIELDS.intersection(value.keys())
            if forbidden:
                raise ValueError(
                    "alert payload must not contain identity or authorization fields."
                )
        return value

    @field_validator("request_id", mode="before")
    @classmethod
    def normalize_request_id(cls, value: Any) -> str | None:
        """Strip whitespace and validate format/length of request_id when provided."""
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("request_id must be a string.")
        stripped = value.strip()
        if not stripped:
            raise ValueError("request_id must not be empty or whitespace-only.")
        if not _REQUEST_ID_RE.match(stripped):
            raise ValueError("request_id contains invalid characters or exceeds 128 chars.")
        return stripped

    @field_validator("requested_actions")
    @classmethod
    def reject_duplicate_actions(
        cls, value: list[WorkflowAction]
    ) -> list[WorkflowAction]:
        """Reject duplicate workflow actions in a single request."""
        if len(set(value)) != len(value):
            raise ValueError("requested_actions must not contain duplicate actions.")
        return value

    @model_validator(mode="after")
    def validate_action_input_requirements(self) -> "WorkflowExecutionRequest":
        """Ensure required inputs are present for the requested workflow actions."""
        if any(
            action in self.requested_actions
            for action in (
                WorkflowAction.INVESTIGATE,
                WorkflowAction.THREAT_INTELLIGENCE,
                WorkflowAction.RESPONSE_RECOMMENDATIONS,
            )
        ) and self.alert is None:
            raise ValueError(
                "alert is required when investigate, threat_intelligence, or "
                "response_recommendations is requested."
            )

        if (
            WorkflowAction.DETECT in self.requested_actions
            and self.detection_input is None
            and self.alert is None
        ):
            raise ValueError(
                "detection_input or alert is required when detect is requested."
            )

        if WorkflowAction.GOVERNANCE in self.requested_actions and (
            not isinstance(self.governance_input, dict) or not self.governance_input
        ):
            raise ValueError(
                "non-empty governance_input is required when governance is requested."
            )

        return self


class WorkflowExecutionResponse(BaseModel):
    """Structured workflow execution response returned to the Express backend."""

    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(..., min_length=1, max_length=128)
    status: WorkflowStatus
    selected_agents: list[str] = Field(default_factory=list, max_length=5)
    executed_agents: list[str] = Field(default_factory=list, max_length=5)
    investigation: InvestigationResult | None = None
    threat_intelligence: ThreatIntelResult | None = None
    incident_response: IncidentResponseResult | None = None
    detection_engineering: DetectionEngineeringResult | None = None
    security_governance: SecurityGovernanceResult | None = None
    warnings: list[str] = Field(default_factory=list, max_length=100)
    errors: list[AgentError] = Field(default_factory=list, max_length=100)
    requires_human_approval: bool = False

    @field_validator("request_id", mode="before")
    @classmethod
    def validate_request_id(cls, value: Any) -> str:
        """Strip whitespace and reject empty or whitespace-only request_id."""
        if not isinstance(value, str):
            raise ValueError("request_id must be a string.")
        stripped = value.strip()
        if not stripped:
            raise ValueError("request_id must not be empty or whitespace-only.")
        return stripped

    @model_validator(mode="after")
    def enforce_human_approval_invariant(self) -> "WorkflowExecutionResponse":
        """Ensure requires_human_approval=True whenever any approval-gated specialist output is present."""
        if (
            self.incident_response is not None
            or self.detection_engineering is not None
            or self.security_governance is not None
        ):
            self.requires_human_approval = True
        return self
