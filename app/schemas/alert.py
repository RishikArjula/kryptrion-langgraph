"""Alert and evidence schemas.

Alert payloads are treated as untrusted input. Schema validation enforces
size, type, and depth bounds and ignores unexpected top-level authorization
fields (such as `role`, `tenant_id`, or `permissions`). Schema validation alone
does not prevent prompt injection; downstream prompts and authorization checks
must still treat alert content as untrusted data.
"""

import ipaddress
import math
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common import SeverityLevel

MAX_INDICATORS = 100
MAX_EVIDENCE_ITEMS = 100
MAX_NESTED_DEPTH = 5
MAX_NESTED_ITEMS = 100
MAX_NESTED_STR_LEN = 4096
MAX_NESTED_KEY_LEN = 256


def _require_timezone_aware(value: datetime | None, field_name: str) -> datetime | None:
    """Reject timezone-naive timestamps when provided."""
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware.")
    return value


def _normalize_optional_non_empty(value: str | None, field_name: str) -> str | None:
    """Strip whitespace and reject whitespace-only optional text when provided."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only when provided.")
    return stripped


def _validate_nested_structure(
    value: Any,
    *,
    depth: int = 0,
    max_depth: int = MAX_NESTED_DEPTH,
    max_items: int = MAX_NESTED_ITEMS,
    max_str_len: int = MAX_NESTED_STR_LEN,
) -> Any:
    """Validate bounds, key types, and finite numbers on untrusted nested payloads."""
    if depth > max_depth:
        raise ValueError(f"Nested payload exceeds maximum depth of {max_depth}.")

    if isinstance(value, str):
        if len(value) > max_str_len:
            raise ValueError(f"Nested string exceeds maximum length of {max_str_len}.")
        return value

    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Nested float values must be finite (NaN/Infinity rejected).")
        return value

    if isinstance(value, dict):
        if len(value) > max_items:
            raise ValueError(f"Nested object exceeds maximum key count of {max_items}.")
        for k, v in value.items():
            if not isinstance(k, str) or not k.strip():
                raise ValueError("Nested object keys must be non-empty strings.")
            if len(k) > MAX_NESTED_KEY_LEN:
                raise ValueError(
                    f"Nested object key exceeds maximum length of {MAX_NESTED_KEY_LEN}."
                )
            _validate_nested_structure(
                v,
                depth=depth + 1,
                max_depth=max_depth,
                max_items=max_items,
                max_str_len=max_str_len,
            )
        return value

    if isinstance(value, list):
        if len(value) > max_items:
            raise ValueError(f"Nested list exceeds maximum length of {max_items}.")
        for item in value:
            _validate_nested_structure(
                item,
                depth=depth + 1,
                max_depth=max_depth,
                max_items=max_items,
                max_str_len=max_str_len,
            )
        return value

    if value is None or isinstance(value, (bool, int)):
        return value

    raise ValueError(f"Unsupported type '{type(value).__name__}' in nested payload.")


class EvidenceItem(BaseModel):
    """Single piece of supporting evidence attached to a security alert."""

    model_config = ConfigDict(extra="ignore")

    evidence_id: str | None = Field(default=None, max_length=128)
    source: str | None = Field(default=None, max_length=256)
    evidence_type: str = Field(default="log", min_length=1, max_length=64)
    timestamp: datetime | None = None
    summary: str | None = Field(default=None, max_length=4096)
    raw_data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence_type", mode="before")
    @classmethod
    def validate_evidence_type(cls, value: str) -> str:
        """Strip whitespace and reject blank evidence_type."""
        if not isinstance(value, str):
            raise ValueError("evidence_type must be a string.")
        stripped = value.strip()
        if not stripped:
            raise ValueError("evidence_type must not be empty or whitespace-only.")
        return stripped

    @field_validator("evidence_id", "source", "summary", mode="before")
    @classmethod
    def validate_optional_fields(cls, value: str | None, info) -> str | None:
        """Normalize optional text fields and reject whitespace-only strings."""
        return _normalize_optional_non_empty(value, info.field_name)

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, value: datetime | None) -> datetime | None:
        """Require timezone-aware evidence timestamps when provided."""
        return _require_timezone_aware(value, "evidence timestamp")

    @field_validator("raw_data", mode="before")
    @classmethod
    def validate_raw_data_bounds(cls, value: Any) -> dict[str, Any]:
        """Enforce depth, key, float, and string-length limits on raw_data before coercion."""
        if not isinstance(value, dict):
            raise ValueError("raw_data must be a dict.")
        return _validate_nested_structure(value)


class AlertPayload(BaseModel):
    """Normalized incoming security alert payload."""

    model_config = ConfigDict(extra="ignore")

    alert_id: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=500)
    description: str = Field(default="", max_length=10000)
    severity: SeverityLevel
    source: str = Field(default="unknown", min_length=1, max_length=256)
    timestamp: datetime | None = None
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    hostname: str | None = Field(default=None, max_length=256)
    username: str | None = Field(default=None, max_length=256)
    process_name: str | None = Field(default=None, max_length=256)
    command_line: str | None = Field(default=None, max_length=4096)
    indicators: list[str] = Field(default_factory=list, max_length=MAX_INDICATORS)
    evidence: list[EvidenceItem | dict[str, Any] | str] = Field(
        default_factory=list, max_length=MAX_EVIDENCE_ITEMS
    )
    raw_event: dict[str, Any] = Field(default_factory=dict)

    @field_validator("alert_id", "title", "source", mode="before")
    @classmethod
    def strip_and_require_non_empty(cls, value: str, info) -> str:
        """Strip surrounding whitespace and reject whitespace-only required fields."""
        if not isinstance(value, str):
            raise ValueError(f"{info.field_name} must be a string.")
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{info.field_name} must not be empty or whitespace-only.")
        return stripped

    @field_validator("description", mode="before")
    @classmethod
    def normalize_description(cls, value: str) -> str:
        """Strip surrounding whitespace from description while allowing empty string."""
        if not isinstance(value, str):
            raise ValueError("description must be a string.")
        return value.strip()

    @field_validator(
        "source_ip",
        "destination_ip",
        "hostname",
        "username",
        "process_name",
        "command_line",
        mode="before",
    )
    @classmethod
    def normalize_optional_text_fields(cls, value: str | None, info) -> str | None:
        """Normalize optional text fields and reject whitespace-only strings."""
        return _normalize_optional_non_empty(value, info.field_name)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_addresses(cls, value: str | None, info) -> str | None:
        """Validate optional source and destination IPv4/IPv6 addresses."""
        if value is None:
            return None
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address in {info.field_name}: '{value}'.") from exc
        return value

    @field_validator("timestamp")
    @classmethod
    def validate_alert_timestamp(cls, value: datetime | None) -> datetime | None:
        """Require timezone-aware alert timestamps when provided."""
        return _require_timezone_aware(value, "alert timestamp")

    @field_validator("indicators", mode="before")
    @classmethod
    def validate_indicators(cls, value: Any) -> list[str]:
        """Check collection size before iterating, then normalize and bound indicators."""
        if not isinstance(value, list):
            raise ValueError("indicators must be a list of strings.")
        if len(value) > MAX_INDICATORS:
            raise ValueError(f"indicators exceeds maximum length of {MAX_INDICATORS}.")
        cleaned: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError("Each indicator must be a string.")
            stripped = item.strip()
            if not stripped:
                raise ValueError("Indicator entries must not be empty or whitespace-only.")
            if len(stripped) > 2048:
                raise ValueError("Indicator exceeds maximum length of 2048.")
            cleaned.append(stripped)
        return cleaned

    @field_validator("evidence", mode="before")
    @classmethod
    def validate_evidence_items(cls, value: Any) -> Any:
        """Check collection size and validate bounds on evidence entries before union coercion."""
        if not isinstance(value, list):
            raise ValueError("evidence must be a list.")
        if len(value) > MAX_EVIDENCE_ITEMS:
            raise ValueError(f"evidence exceeds maximum length of {MAX_EVIDENCE_ITEMS}.")
        for item in value:
            if isinstance(item, EvidenceItem):
                # Re-validate in case the EvidenceItem instance was mutated after creation.
                _validate_nested_structure(item.raw_data)
                EvidenceItem.model_validate(item.model_dump())
                continue
            if isinstance(item, str):
                if not item.strip():
                    raise ValueError("String evidence item must not be empty or whitespace-only.")
                if len(item) > MAX_NESTED_STR_LEN:
                    raise ValueError(
                        f"String evidence item exceeds maximum length of {MAX_NESTED_STR_LEN}."
                    )
                continue
            if isinstance(item, dict):
                _validate_nested_structure(item)
                continue
            raise ValueError(
                f"Unsupported evidence item type '{type(item).__name__}'."
            )
        return value

    @field_validator("raw_event", mode="before")
    @classmethod
    def validate_raw_event_bounds(cls, value: Any) -> dict[str, Any]:
        """Enforce depth, key, float, and string-length limits on raw_event before coercion."""
        if not isinstance(value, dict):
            raise ValueError("raw_event must be a dict.")
        return _validate_nested_structure(value)
