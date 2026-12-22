"""Structured schemas for the Incident Response Agent."""

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_TASKS = 50
MAX_RECOMMENDATIONS = 50
MAX_STEPS = 30
MAX_LIMITATIONS = 50

_ROLE_ALIASES: dict[str, str] = {
    "soc_analyst": "SOC Analyst",
    "soc analyst": "SOC Analyst",
    "it_operations": "IT Operations",
    "it operations": "IT Operations",
    "security_engineer": "Security Engineer",
    "security engineer": "Security Engineer",
    "super_admin": "Super Admin",
    "super admin": "Super Admin",
}


def _validate_string_list(
    value: Any, *, field_name: str, max_items: int, max_item_len: int = 1000
) -> list[str]:
    """Check collection size before iterating, then strip whitespace and validate entries."""
    if not isinstance(value, list):
        raise ValueError(f"{field_name} must be a list of strings.")
    if len(value) > max_items:
        raise ValueError(f"{field_name} exceeds maximum length of {max_items}.")
    cleaned: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"Each {field_name} entry must be a string.")
        stripped = item.strip()
        if not stripped:
            raise ValueError(f"{field_name} entries must not be empty or whitespace-only.")
        if len(stripped) > max_item_len:
            raise ValueError(
                f"{field_name} entry exceeds maximum length of {max_item_len}."
            )
        cleaned.append(stripped)
    return cleaned


class ActionCategory(str, Enum):
    """Categories of recommended incident response actions."""

    CONTAINMENT = "containment"
    REMEDIATION = "remediation"
    INVESTIGATION = "investigation"
    NOTIFICATION = "notification"
    HARDENING = "hardening"


class ResponseTask(BaseModel):
    """Actionable incident response task awaiting human review/approval."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=4000)
    category: ActionCategory = ActionCategory.CONTAINMENT
    priority: Literal["P1", "P2", "P3", "P4"] = "P2"
    suggested_owner_role: Literal[
        "SOC Analyst", "IT Operations", "Security Engineer", "Super Admin"
    ] = "IT Operations"
    related_alert_id: str = Field(..., min_length=1, max_length=128)
    recommended_steps: list[str] = Field(default_factory=list, max_length=MAX_STEPS)
    suggested_sla_hours: int | None = Field(default=None, ge=1, le=8760)
    requires_human_approval: bool = True
    is_destructive: bool = False
    expected_outcome: str = Field(default="", max_length=2000)
    risk_and_impact: str = Field(default="", max_length=2000)
    execution_status: Literal["recommended", "pending_approval", "simulated"] = "recommended"

    @field_validator("task_id", "title", "description", "related_alert_id", mode="before")
    @classmethod
    def strip_required_text(cls, value: str, info) -> str:
        """Strip whitespace and reject empty or whitespace-only required strings."""
        if not isinstance(value, str):
            raise ValueError(f"{info.field_name} must be a string.")
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{info.field_name} must not be empty or whitespace-only.")
        return stripped

    @field_validator("expected_outcome", "risk_and_impact", mode="before")
    @classmethod
    def normalize_optional_text(cls, value: str, info) -> str:
        """Strip surrounding whitespace from optional text fields while allowing empty strings."""
        if not isinstance(value, str):
            raise ValueError(f"{info.field_name} must be a string.")
        return value.strip()

    @field_validator("suggested_owner_role", mode="before")
    @classmethod
    def normalize_owner_role(cls, value: str) -> str:
        """Normalize and restrict suggested_owner_role to KRYPTRION roles."""
        if not isinstance(value, str):
            raise ValueError("suggested_owner_role must be a string.")
        canonical = _ROLE_ALIASES.get(value.strip().lower())
        if canonical is None:
            raise ValueError(
                f"Invalid suggested_owner_role '{value}'. "
                f"Must be one of {sorted(set(_ROLE_ALIASES.values()))}."
            )
        return canonical

    @field_validator("recommended_steps", mode="before")
    @classmethod
    def validate_steps(cls, value: Any) -> list[str]:
        """Reject oversized lists, non-string, blank, or oversized recommended_steps entries."""
        return _validate_string_list(
            value, field_name="recommended_steps", max_items=MAX_STEPS, max_item_len=1000
        )

    @model_validator(mode="after")
    def enforce_approval_for_destructive_actions(self) -> "ResponseTask":
        """Force requires_human_approval=True whenever is_destructive=True."""
        if self.is_destructive:
            self.requires_human_approval = True
        return self


class IncidentResponseResult(BaseModel):
    """Consolidated incident response plan produced by the Incident Response Agent."""

    model_config = ConfigDict(extra="forbid")

    related_alert_id: str = Field(..., min_length=1, max_length=128)
    summary: str = Field(..., min_length=1, max_length=4000)
    recommendations: list[str] = Field(default_factory=list, max_length=MAX_RECOMMENDATIONS)
    tasks: list[ResponseTask] = Field(default_factory=list, max_length=MAX_TASKS)
    requires_human_approval: bool = True
    limitations: list[str] = Field(default_factory=list, max_length=MAX_LIMITATIONS)

    @field_validator("related_alert_id", "summary", mode="before")
    @classmethod
    def strip_required_text(cls, value: str, info) -> str:
        """Strip whitespace and reject empty or whitespace-only required strings."""
        if not isinstance(value, str):
            raise ValueError(f"{info.field_name} must be a string.")
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{info.field_name} must not be empty or whitespace-only.")
        return stripped

    @field_validator("tasks", mode="before")
    @classmethod
    def validate_tasks_size(cls, value: Any) -> Any:
        """Reject oversized tasks lists before iterating."""
        if not isinstance(value, list):
            raise ValueError("tasks must be a list.")
        if len(value) > MAX_TASKS:
            raise ValueError(f"tasks exceeds maximum length of {MAX_TASKS}.")
        return value

    @field_validator("recommendations", "limitations", mode="before")
    @classmethod
    def validate_result_string_lists(cls, value: Any, info) -> list[str]:
        """Check size, strip whitespace, and reject non-string, blank, or oversized entries."""
        max_items = (
            MAX_RECOMMENDATIONS if info.field_name == "recommendations" else MAX_LIMITATIONS
        )
        return _validate_string_list(
            value, field_name=info.field_name, max_items=max_items, max_item_len=1000
        )

    @model_validator(mode="after")
    def enforce_plan_approval_if_task_requires_it(self) -> "IncidentResponseResult":
        """Force requires_human_approval=True if any task is destructive or needs approval."""
        if any(task.requires_human_approval or task.is_destructive for task in self.tasks):
            self.requires_human_approval = True
        return self
