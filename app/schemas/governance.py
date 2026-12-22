"""Structured schemas for the Security Governance Specialist Agent."""

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.common import SeverityLevel

MAX_FINDINGS = 50
MAX_RECOMMENDATIONS = 25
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


class GovernanceFramework(str, Enum):
    """Supported governance frameworks."""

    NIST_CSF = "NIST CSF"
    ISO_27001 = "ISO 27001"
    OTHER = "Other"


class ControlStatus(str, Enum):
    """Assessment status for a governance or security control."""

    IMPLEMENTED = "implemented"
    PARTIALLY_IMPLEMENTED = "partially_implemented"
    NOT_IMPLEMENTED = "not_implemented"
    UNKNOWN = "unknown"
    NOT_ASSESSED = "not_assessed"


class GovernanceFinding(BaseModel):
    """Individual governance posture or control finding."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=4000)
    framework: GovernanceFramework | None = None
    custom_framework_name: str | None = Field(default=None, max_length=128)
    control_reference: str | None = Field(default=None, max_length=128)
    control_status: ControlStatus = ControlStatus.NOT_ASSESSED
    risk_level: SeverityLevel | None = None
    evidence_references: list[str] = Field(default_factory=list, max_length=MAX_EVIDENCE_REFS)
    rationale: str = Field(default="", max_length=4000)
    limitations: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)

    @field_validator("finding_id", "title", "description", mode="before")
    @classmethod
    def validate_required_fields(cls, value: Any, info) -> str:
        """Strip whitespace and reject empty or whitespace-only required strings."""
        return _strip_required_text(value, info.field_name)

    @field_validator("control_reference", "custom_framework_name", mode="before")
    @classmethod
    def validate_optional_identifiers(cls, value: Any, info) -> str | None:
        """Strip whitespace and reject blank optional strings when provided."""
        return _strip_optional_non_empty(value, info.field_name)

    @field_validator("rationale", mode="before")
    @classmethod
    def validate_rationale(cls, value: Any) -> str:
        """Strip surrounding whitespace while allowing empty strings."""
        return _strip_optional_text(value, "rationale")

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

    @field_validator("limitations", mode="before")
    @classmethod
    def validate_limitations(cls, value: Any) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized limitation entries."""
        return _validate_string_list(value, field_name="limitations", max_items=MAX_LIST_ITEMS)

    @model_validator(mode="after")
    def validate_evidence_and_framework_consistency(self) -> "GovernanceFinding":
        """Enforce evidence-backed control statuses and explicit custom framework names."""
        evidence_required_statuses = {
            ControlStatus.IMPLEMENTED,
            ControlStatus.PARTIALLY_IMPLEMENTED,
            ControlStatus.NOT_IMPLEMENTED,
        }
        if self.control_status in evidence_required_statuses and not self.evidence_references:
            raise ValueError(
                f"control_status '{self.control_status.value}' requires at least one "
                "supporting evidence reference."
            )
        if self.framework == GovernanceFramework.OTHER and not self.custom_framework_name:
            raise ValueError(
                "custom_framework_name is required when framework is 'Other'."
            )
        if self.custom_framework_name is not None and self.framework != GovernanceFramework.OTHER:
            raise ValueError(
                "custom_framework_name may only be provided when framework is 'Other'."
            )
        return self


class GovernanceRecommendation(BaseModel):
    """Advisory governance recommendation awaiting Super Admin review."""

    model_config = ConfigDict(extra="forbid")

    recommendation_id: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=4000)
    remediation_steps: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    priority: Literal["P1", "P2", "P3", "P4"] = "P2"
    related_finding_ids: list[str] = Field(default_factory=list, max_length=MAX_FINDINGS)
    requires_human_approval: bool = True
    execution_status: Literal["recommended"] = "recommended"

    @field_validator("recommendation_id", "title", "description", mode="before")
    @classmethod
    def validate_required_fields(cls, value: Any, info) -> str:
        """Strip whitespace and reject empty or whitespace-only required strings."""
        return _strip_required_text(value, info.field_name)

    @field_validator("remediation_steps", mode="before")
    @classmethod
    def validate_remediation_steps(cls, value: Any) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized remediation steps."""
        return _validate_string_list(
            value, field_name="remediation_steps", max_items=MAX_LIST_ITEMS
        )

    @field_validator("related_finding_ids", mode="before")
    @classmethod
    def validate_related_findings(cls, value: Any) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized finding IDs."""
        return _validate_string_list(
            value,
            field_name="related_finding_ids",
            max_items=MAX_FINDINGS,
            max_item_len=128,
        )

    @model_validator(mode="after")
    def enforce_human_approval(self) -> "GovernanceRecommendation":
        """Ensure governance recommendations always require human approval."""
        self.requires_human_approval = True
        return self


class SecurityGovernanceResult(BaseModel):
    """Consolidated advisory security governance and posture report."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(..., min_length=1, max_length=4000)
    assessment_scope: str = Field(default="", max_length=1000)
    findings: list[GovernanceFinding] = Field(default_factory=list, max_length=MAX_FINDINGS)
    recommendations: list[GovernanceRecommendation] = Field(
        default_factory=list, max_length=MAX_RECOMMENDATIONS
    )
    identified_control_gaps: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    limitations: list[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    requires_human_approval: bool = True
    execution_status: Literal["recommended"] = "recommended"

    @field_validator("summary", mode="before")
    @classmethod
    def validate_summary(cls, value: Any) -> str:
        """Strip whitespace and reject empty or whitespace-only summary."""
        return _strip_required_text(value, "summary")

    @field_validator("assessment_scope", mode="before")
    @classmethod
    def validate_scope(cls, value: Any) -> str:
        """Strip surrounding whitespace while allowing empty strings."""
        return _strip_optional_text(value, "assessment_scope")

    @field_validator("findings", mode="before")
    @classmethod
    def validate_findings_size(cls, value: Any) -> Any:
        """Reject oversized findings lists before iterating."""
        if not isinstance(value, list):
            raise ValueError("findings must be a list.")
        if len(value) > MAX_FINDINGS:
            raise ValueError(f"findings exceeds maximum length of {MAX_FINDINGS}.")
        return value

    @field_validator("recommendations", mode="before")
    @classmethod
    def validate_recommendations_size(cls, value: Any) -> Any:
        """Reject oversized recommendations lists before iterating."""
        if not isinstance(value, list):
            raise ValueError("recommendations must be a list.")
        if len(value) > MAX_RECOMMENDATIONS:
            raise ValueError(f"recommendations exceeds maximum length of {MAX_RECOMMENDATIONS}.")
        return value

    @field_validator("identified_control_gaps", "limitations", mode="before")
    @classmethod
    def validate_string_lists(cls, value: Any, info) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized entries."""
        return _validate_string_list(value, field_name=info.field_name, max_items=MAX_LIST_ITEMS)

    @model_validator(mode="after")
    def validate_integrity_and_human_approval(self) -> "SecurityGovernanceResult":
        """Enforce unique IDs, valid related_finding_ids, and mandatory human approval."""
        finding_ids: set[str] = set()
        for finding in self.findings:
            if finding.finding_id in finding_ids:
                raise ValueError(f"Duplicate finding_id '{finding.finding_id}' is not allowed.")
            finding_ids.add(finding.finding_id)

        rec_ids: set[str] = set()
        for rec in self.recommendations:
            if rec.recommendation_id in rec_ids:
                raise ValueError(
                    f"Duplicate recommendation_id '{rec.recommendation_id}' is not allowed."
                )
            rec_ids.add(rec.recommendation_id)
            for rel_id in rec.related_finding_ids:
                if rel_id not in finding_ids:
                    raise ValueError(
                        f"related_finding_id '{rel_id}' does not match any finding in this result."
                    )

        self.requires_human_approval = True
        return self
