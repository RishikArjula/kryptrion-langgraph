"""Common Pydantic schemas, enums, and security context models."""

import re
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator

_MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_MITRE_TACTIC_RE = re.compile(r"^TA\d{4}$")


def _strip_non_empty(value: str, field_name: str) -> str:
    """Strip surrounding whitespace and reject non-string or blank values."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    return stripped


class SeverityLevel(str, Enum):
    """Standardized alert and incident severity levels."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ConfidenceLevel(str, Enum):
    """AI confidence levels for findings and enrichments."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class UserRole(str, Enum):
    """Authorized KRYPTRION user roles supplied by the trusted backend."""

    SOC_ANALYST = "soc_analyst"
    IT_OPERATIONS = "it_operations"
    SECURITY_ENGINEER = "security_engineer"
    SUPER_ADMIN = "super_admin"


class WorkflowAction(str, Enum):
    """Supported workflow actions requested by the backend."""

    INVESTIGATE = "investigate"
    THREAT_INTELLIGENCE = "threat_intelligence"
    RESPONSE_RECOMMENDATIONS = "response_recommendations"
    DETECT = "detect"
    GOVERNANCE = "governance"


class WorkflowStatus(str, Enum):
    """Overall execution status of a LangGraph workflow run."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    REJECTED = "rejected"


class TrustedUserContext(BaseModel):
    """Authenticated user and tenant context supplied by the Express backend.

    Never populated from untrusted alert or log payloads.
    Authorization is enforced outside the LLM; LLM outputs must never grant or
    modify user roles, tenant scope, or permissions.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str = Field(..., min_length=1, max_length=256)
    role: UserRole
    tenant_id: str = Field(..., min_length=1, max_length=256)
    permissions: tuple[str, ...] = Field(default_factory=tuple, max_length=100)

    @field_validator("user_id", "tenant_id", mode="before")
    @classmethod
    def strip_and_require_non_empty(cls, value: str, info) -> str:
        """Strip surrounding whitespace and reject whitespace-only identifiers."""
        return _strip_non_empty(value, info.field_name)

    @field_validator("permissions", mode="before")
    @classmethod
    def normalize_permissions(cls, value: list[str] | tuple[str, ...]) -> tuple[str, ...]:
        """Normalize permission strings, enforce item limits, and reject blanks/duplicates."""
        if not isinstance(value, (list, tuple)):
            raise ValueError("permissions must be a list or tuple of strings.")
        normalized: list[str] = []
        seen: set[str] = set()
        for item in value:
            stripped = _strip_non_empty(item, "permission")
            if len(stripped) > 128:
                raise ValueError("Permission entry exceeds maximum length of 128.")
            if stripped in seen:
                raise ValueError(f"Duplicate permission '{stripped}' is not allowed.")
            seen.add(stripped)
            normalized.append(stripped)
        return tuple(normalized)


class MitreMapping(BaseModel):
    """Structured MITRE ATT&CK technique reference."""

    model_config = ConfigDict(extra="forbid")

    tactic_id: str | None = Field(default=None, max_length=16)
    tactic_name: str | None = Field(default=None, max_length=128)
    technique_id: str = Field(..., min_length=1, max_length=16)
    technique_name: str = Field(..., min_length=1, max_length=256)
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    evidence_reference: str | None = Field(default=None, max_length=256)

    @field_validator("technique_id", "technique_name", mode="before")
    @classmethod
    def validate_required_mitre_text(cls, value: str, info) -> str:
        """Strip whitespace and reject blank required MITRE fields."""
        return _strip_non_empty(value, info.field_name)

    @field_validator("tactic_id", "tactic_name", "evidence_reference", mode="before")
    @classmethod
    def validate_optional_mitre_text(cls, value: str | None, info) -> str | None:
        """Strip whitespace and reject blank optional MITRE fields when provided."""
        if value is None:
            return None
        return _strip_non_empty(value, info.field_name)

    @field_validator("technique_id")
    @classmethod
    def validate_technique_id_format(cls, value: str) -> str:
        """Validate MITRE ATT&CK technique ID format (e.g., T1059 or T1059.001)."""
        if not _MITRE_TECHNIQUE_RE.match(value):
            raise ValueError(
                f"Invalid MITRE technique_id '{value}'. Expected format like T1059 or T1059.001."
            )
        return value

    @field_validator("tactic_id")
    @classmethod
    def validate_tactic_id_format(cls, value: str | None) -> str | None:
        """Validate MITRE ATT&CK tactic ID format (e.g., TA0002) when provided."""
        if value is not None and not _MITRE_TACTIC_RE.match(value):
            raise ValueError(
                f"Invalid MITRE tactic_id '{value}'. Expected format like TA0002."
            )
        return value


class AgentError(BaseModel):
    """Structured error or limitation recorded during workflow execution."""

    model_config = ConfigDict(extra="forbid")

    agent: str = Field(..., min_length=1, max_length=128)
    error_type: str = Field(..., min_length=1, max_length=128)
    message: str = Field(..., min_length=1, max_length=2000)
    recoverable: bool = True
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("agent", "error_type", "message", mode="before")
    @classmethod
    def validate_required_error_text(cls, value: str, info) -> str:
        """Strip whitespace and reject blank required error fields."""
        return _strip_non_empty(value, info.field_name)

    @field_validator("timestamp")
    @classmethod
    def require_timezone_aware_timestamp(cls, value: datetime) -> datetime:
        """Reject timezone-naive error timestamps."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("AgentError timestamp must be timezone-aware.")
        return value
