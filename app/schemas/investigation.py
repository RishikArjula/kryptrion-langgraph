"""Structured output schemas for the SOC Investigation Agent."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common import ConfidenceLevel, MitreMapping, SeverityLevel

MAX_FINDINGS = 50
MAX_EVIDENCE_REFS = 100
MAX_MITRE_MAPPINGS = 50
MAX_NOTES_ITEMS = 50


def _strip_non_empty(value: str, field_name: str) -> str:
    """Strip surrounding whitespace and reject whitespace-only strings."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    return stripped


def _validate_string_list(
    value: Any, *, field_name: str, max_items: int, max_item_len: int = 1000
) -> list[str]:
    """Check collection size before iterating, then normalize and validate items."""
    if not isinstance(value, list):
        raise ValueError(f"{field_name} must be a list of strings.")
    if len(value) > max_items:
        raise ValueError(f"{field_name} exceeds maximum length of {max_items}.")
    cleaned: list[str] = []
    for item in value:
        stripped = _strip_non_empty(item, f"{field_name} item")
        if len(stripped) > max_item_len:
            raise ValueError(f"{field_name} item exceeds maximum length of {max_item_len}.")
        cleaned.append(stripped)
    return cleaned


class InvestigationFinding(BaseModel):
    """Single evidence-backed finding produced during alert investigation."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=4000)
    is_confirmed: bool = False
    evidence_references: list[str] = Field(default_factory=list, max_length=MAX_EVIDENCE_REFS)
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM

    @field_validator("title", "description", mode="before")
    @classmethod
    def validate_required_text(cls, value: str, info) -> str:
        """Reject whitespace-only titles and descriptions."""
        return _strip_non_empty(value, info.field_name)

    @field_validator("evidence_references", mode="before")
    @classmethod
    def validate_evidence_refs(cls, value: Any) -> list[str]:
        """Reject oversized, blank, or oversized-item evidence references."""
        return _validate_string_list(
            value,
            field_name="evidence_references",
            max_items=MAX_EVIDENCE_REFS,
            max_item_len=500,
        )


class InvestigationResult(BaseModel):
    """Structured investigation report produced by the SOC Investigation Agent."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(..., min_length=1, max_length=128)
    summary: str = Field(..., min_length=1, max_length=4000)
    original_severity: SeverityLevel
    recommended_severity: SeverityLevel
    recommended_priority: Literal["P1", "P2", "P3", "P4"] = "P3"
    findings: list[InvestigationFinding] = Field(default_factory=list, max_length=MAX_FINDINGS)
    evidence_references: list[str] = Field(default_factory=list, max_length=MAX_EVIDENCE_REFS)
    mitre_attack: list[MitreMapping] = Field(default_factory=list, max_length=MAX_MITRE_MAPPINGS)
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    uncertainty_and_limitations: list[str] = Field(
        default_factory=list, max_length=MAX_NOTES_ITEMS
    )
    missing_evidence: list[str] = Field(default_factory=list, max_length=MAX_NOTES_ITEMS)
    recommended_next_steps: list[str] = Field(default_factory=list, max_length=MAX_NOTES_ITEMS)

    @field_validator("alert_id", "summary", mode="before")
    @classmethod
    def validate_required_text(cls, value: str, info) -> str:
        """Reject whitespace-only alert_id and summary."""
        return _strip_non_empty(value, info.field_name)

    @field_validator("findings", mode="before")
    @classmethod
    def validate_findings_size(cls, value: Any) -> Any:
        """Reject oversized findings lists before iterating."""
        if not isinstance(value, list):
            raise ValueError("findings must be a list.")
        if len(value) > MAX_FINDINGS:
            raise ValueError(f"findings exceeds maximum length of {MAX_FINDINGS}.")
        return value

    @field_validator("mitre_attack", mode="before")
    @classmethod
    def validate_mitre_attack_size(cls, value: Any) -> Any:
        """Reject oversized mitre_attack lists before iterating."""
        if not isinstance(value, list):
            raise ValueError("mitre_attack must be a list.")
        if len(value) > MAX_MITRE_MAPPINGS:
            raise ValueError(f"mitre_attack exceeds maximum length of {MAX_MITRE_MAPPINGS}.")
        return value

    @field_validator(
        "evidence_references",
        "uncertainty_and_limitations",
        "missing_evidence",
        "recommended_next_steps",
        mode="before",
    )
    @classmethod
    def validate_list_fields(cls, value: Any, info) -> list[str]:
        """Reject oversized lists and blank or oversized entries in string lists."""
        max_items = (
            MAX_EVIDENCE_REFS if info.field_name == "evidence_references" else MAX_NOTES_ITEMS
        )
        return _validate_string_list(value, field_name=info.field_name, max_items=max_items)
