"""Structured schemas for the Detection Engineering Specialist Agent."""

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.common import MitreMapping

MAX_RECOMMENDATIONS = 25
MAX_MITRE_MAPPINGS = 50
MAX_EVIDENCE_REFS = 100
MAX_LIST_ITEMS = 50


def _strip_required_text(value: Any, field_name: str) -> str:
    """Strip surrounding whitespace and reject non-string or blank values."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    return stripped


def _strip_optional_non_empty(value: Any, field_name: str) -> str | None:
    """Strip whitespace and reject non-string or blank values when provided."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only when provided.")
    return stripped


def _strip_optional_text(value: Any, field_name: str) -> str:
    """Strip whitespace from optional text fields while allowing empty strings."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    return value.strip()


def _validate_string_list(
    value: Any, *, field_name: str, max_items: int, max_item_len: int = 1000
) -> list[str]:
    """Check collection size before iterating, then strip whitespace and validate items."""
    if not isinstance(value, list):
        raise ValueError(f"{field_name} must be a list of strings.")
    if len(value) > max_items:
        raise ValueError(f"{field_name} exceeds maximum length of {max_items}.")
    cleaned: list[str] = []
    for item in value:
        stripped = _strip_required_text(item, f"{field_name} item")
        if len(stripped) > max_item_len:
            raise ValueError(
                f"{field_name} entry exceeds maximum length of {max_item_len}."
            )
        cleaned.append(stripped)
    return cleaned


class DetectionFormat(str, Enum):
    """Supported detection rule or query formats."""

    SIGMA = "sigma"
    KQL = "kql"
    SPL = "spl"
    YARA = "yara"
    GENERIC = "generic"


class DetectionCategory(str, Enum):
    """Categories of detection engineering recommendations."""

    NEW_RULE = "new_rule"
    TUNING_RECOMMENDATION = "tuning_recommendation"
    COVERAGE_GAP = "coverage_gap"


class DetectionRecommendation(BaseModel):
    """Single detection rule or tuning recommendation awaiting Security Engineer review."""

    model_config = ConfigDict(extra="forbid")

    recommendation_id: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=4000)
    category: DetectionCategory = DetectionCategory.NEW_RULE
    detection_format: DetectionFormat = DetectionFormat.SIGMA
    rule_content: str | None = Field(default=None, max_length=16000)
    mitre_attack: list[MitreMapping] = Field(default_factory=list, max_length=MAX_MITRE_MAPPINGS)
    log_sources: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    required_telemetry: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    detection_rationale: str = Field(default="", max_length=4000)
    coverage_explanation: str = Field(default="", max_length=4000)
    false_positive_risks: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    testing_guidance: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    evidence_references: list[str] = Field(default_factory=list, max_length=MAX_EVIDENCE_REFS)
    limitations: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    requires_human_approval: bool = True
    execution_status: Literal["recommended"] = "recommended"

    @field_validator("recommendation_id", "title", "description", mode="before")
    @classmethod
    def validate_required_fields(cls, value: Any, info) -> str:
        """Strip whitespace and reject empty or whitespace-only required strings."""
        return _strip_required_text(value, info.field_name)

    @field_validator("rule_content", mode="before")
    @classmethod
    def validate_rule_content(cls, value: Any) -> str | None:
        """Strip whitespace and reject blank rule_content when provided."""
        return _strip_optional_non_empty(value, "rule_content")

    @field_validator("detection_rationale", "coverage_explanation", mode="before")
    @classmethod
    def validate_optional_explanations(cls, value: Any, info) -> str:
        """Strip surrounding whitespace while allowing empty strings."""
        return _strip_optional_text(value, info.field_name)

    @field_validator("mitre_attack", mode="before")
    @classmethod
    def validate_mitre_list_size(cls, value: Any) -> Any:
        """Reject oversized mitre_attack lists before iterating."""
        if not isinstance(value, list):
            raise ValueError("mitre_attack must be a list.")
        if len(value) > MAX_MITRE_MAPPINGS:
            raise ValueError(f"mitre_attack exceeds maximum length of {MAX_MITRE_MAPPINGS}.")
        return value

    @field_validator(
        "log_sources",
        "required_telemetry",
        "false_positive_risks",
        "testing_guidance",
        "limitations",
        mode="before",
    )
    @classmethod
    def validate_string_lists(cls, value: Any, info) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized entries."""
        return _validate_string_list(value, field_name=info.field_name, max_items=MAX_LIST_ITEMS)

    @field_validator("evidence_references", mode="before")
    @classmethod
    def validate_evidence_refs(cls, value: Any) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized evidence references."""
        return _validate_string_list(
            value,
            field_name="evidence_references",
            max_items=MAX_EVIDENCE_REFS,
            max_item_len=500,
        )

    @model_validator(mode="after")
    def enforce_proposal_only_controls(self) -> "DetectionRecommendation":
        """Require rule_content for NEW_RULE and enforce human approval."""
        if self.category == DetectionCategory.NEW_RULE and not self.rule_content:
            raise ValueError("rule_content is required when category is 'new_rule'.")
        self.requires_human_approval = True
        return self


class DetectionEngineeringResult(BaseModel):
    """Consolidated detection engineering analysis and rule proposals."""

    model_config = ConfigDict(extra="forbid")

    related_alert_id: str | None = Field(default=None, max_length=128)
    summary: str = Field(..., min_length=1, max_length=4000)
    coverage_gaps: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    recommendations: list[DetectionRecommendation] = Field(
        default_factory=list, max_length=MAX_RECOMMENDATIONS
    )
    requires_human_approval: bool = True
    execution_status: Literal["recommended"] = "recommended"
    limitations: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)

    @field_validator("related_alert_id", mode="before")
    @classmethod
    def validate_related_alert_id(cls, value: Any) -> str | None:
        """Strip whitespace and reject blank related_alert_id when provided."""
        return _strip_optional_non_empty(value, "related_alert_id")

    @field_validator("summary", mode="before")
    @classmethod
    def validate_summary(cls, value: Any) -> str:
        """Strip whitespace and reject empty or whitespace-only summary."""
        return _strip_required_text(value, "summary")

    @field_validator("recommendations", mode="before")
    @classmethod
    def validate_recommendations_size(cls, value: Any) -> Any:
        """Reject oversized recommendations lists before iterating."""
        if not isinstance(value, list):
            raise ValueError("recommendations must be a list.")
        if len(value) > MAX_RECOMMENDATIONS:
            raise ValueError(f"recommendations exceeds maximum length of {MAX_RECOMMENDATIONS}.")
        return value

    @field_validator("coverage_gaps", "limitations", mode="before")
    @classmethod
    def validate_string_lists(cls, value: Any, info) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized entries."""
        return _validate_string_list(value, field_name=info.field_name, max_items=MAX_LIST_ITEMS)

    @model_validator(mode="after")
    def enforce_human_approval(self) -> "DetectionEngineeringResult":
        """Ensure DetectionEngineeringResult always requires Security Engineer approval."""
        self.requires_human_approval = True
        return self
