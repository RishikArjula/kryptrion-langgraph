"""Structured schemas for the Threat Intelligence Agent."""

import ipaddress
import math
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.common import ConfidenceLevel

MAX_INDICATORS = 25
MAX_SOURCES = 50
MAX_NOTES = 50
MAX_SUPPORTING_DEPTH = 4
MAX_SUPPORTING_ITEMS = 50
MAX_SUPPORTING_STR_LEN = 2048

_HEX_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")


def _validate_domain_hostname(hostname: str, *, require_dot: bool = True) -> str:
    """Normalize and validate a domain hostname, returning lowercase without trailing root dot."""
    normalized = hostname.lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    if not normalized or len(normalized) > 253:
        raise ValueError("Invalid domain indicator format.")
    if require_dot and "." not in normalized:
        raise ValueError("Invalid domain indicator format.")
    labels = normalized.split(".")
    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        raise ValueError("Invalid domain indicator format.")
    return normalized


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


def _validate_supporting_details(value: Any, *, depth: int = 0) -> Any:
    """Enforce depth, key-type/non-blank, finite-float, and size limits on supporting_details."""
    if depth > MAX_SUPPORTING_DEPTH:
        raise ValueError(f"supporting_details exceeds maximum depth of {MAX_SUPPORTING_DEPTH}.")
    if isinstance(value, str):
        if len(value) > MAX_SUPPORTING_STR_LEN:
            raise ValueError(
                f"supporting_details string exceeds maximum length of {MAX_SUPPORTING_STR_LEN}."
            )
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("supporting_details float values must be finite (NaN/Infinity rejected).")
        return value
    if isinstance(value, dict):
        if len(value) > MAX_SUPPORTING_ITEMS:
            raise ValueError(
                f"supporting_details dict exceeds maximum key count of {MAX_SUPPORTING_ITEMS}."
            )
        for k, v in value.items():
            if not isinstance(k, str) or not k.strip():
                raise ValueError("supporting_details keys must be non-empty strings.")
            if len(k) > 256:
                raise ValueError("supporting_details key exceeds maximum length of 256.")
            _validate_supporting_details(v, depth=depth + 1)
        return value
    if isinstance(value, list):
        if len(value) > MAX_SUPPORTING_ITEMS:
            raise ValueError(
                f"supporting_details list exceeds maximum length of {MAX_SUPPORTING_ITEMS}."
            )
        for item in value:
            _validate_supporting_details(item, depth=depth + 1)
        return value
    if value is None or isinstance(value, (bool, int)):
        return value
    raise ValueError(f"Unsupported type '{type(value).__name__}' in supporting_details.")


class IndicatorType(str, Enum):
    """Supported indicator of compromise (IOC) types."""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH_MD5 = "hash_md5"
    HASH_SHA1 = "hash_sha1"
    HASH_SHA256 = "hash_sha256"
    UNKNOWN = "unknown"


class ReputationVerdict(str, Enum):
    """Reputation classification for an enriched indicator."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    INCONCLUSIVE = "inconclusive"
    UNAVAILABLE = "unavailable"


class LookupStatus(str, Enum):
    """Provenance status distinguishing internal analysis, real, simulated, and unavailable lookups."""

    INTERNAL_ONLY = "internal_only"
    REAL = "real"
    SIMULATED = "simulated"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"


class IndicatorEnrichment(BaseModel):
    """Enrichment result for a single indicator with source attribution."""

    model_config = ConfigDict(extra="forbid")

    indicator: str = Field(..., min_length=1, max_length=2048)
    indicator_type: IndicatorType
    reputation: ReputationVerdict = ReputationVerdict.UNAVAILABLE
    lookup_status: LookupStatus = LookupStatus.UNAVAILABLE
    threat_classification: str | None = Field(default=None, max_length=256)
    source: str = Field(..., min_length=1, max_length=256)
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    supporting_details: dict[str, Any] = Field(default_factory=dict)
    confidence: ConfidenceLevel = ConfidenceLevel.LOW
    limitations: list[str] = Field(default_factory=list, max_length=MAX_NOTES)
    recommended_actions: list[str] = Field(default_factory=list, max_length=MAX_NOTES)

    @field_validator("indicator", "source", mode="before")
    @classmethod
    def strip_non_empty(cls, value: str, info) -> str:
        """Strip whitespace and reject blank indicator or source values."""
        if not isinstance(value, str):
            raise ValueError(f"{info.field_name} must be a string.")
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{info.field_name} must not be empty or whitespace-only.")
        return stripped

    @field_validator("retrieved_at")
    @classmethod
    def require_timezone_aware_timestamp(cls, value: datetime) -> datetime:
        """Reject timezone-naive retrieved_at timestamps."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("retrieved_at must be timezone-aware.")
        return value

    @field_validator("limitations", "recommended_actions", mode="before")
    @classmethod
    def validate_note_lists(cls, value: Any, info) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized items in note lists."""
        return _validate_string_list(
            value, field_name=info.field_name, max_items=MAX_NOTES, max_item_len=1000
        )

    @field_validator("supporting_details", mode="before")
    @classmethod
    def validate_supporting_details_bounds(cls, value: Any) -> dict[str, Any]:
        """Enforce depth, key, float, and string-length limits on supporting_details before coercion."""
        if not isinstance(value, dict):
            raise ValueError("supporting_details must be a dict.")
        return _validate_supporting_details(value)

    @model_validator(mode="after")
    def validate_indicator_format(self) -> "IndicatorEnrichment":
        """Validate IOC format according to its declared indicator_type."""
        ind = self.indicator
        itype = self.indicator_type

        if itype == IndicatorType.IP:
            try:
                ipaddress.ip_address(ind)
            except ValueError as exc:
                raise ValueError("Invalid IP indicator format.") from exc
        elif itype == IndicatorType.HASH_MD5:
            if not _HEX_MD5_RE.match(ind):
                raise ValueError("Invalid MD5 hash: expected 32 hexadecimal characters.")
        elif itype == IndicatorType.HASH_SHA1:
            if not _HEX_SHA1_RE.match(ind):
                raise ValueError("Invalid SHA1 hash: expected 40 hexadecimal characters.")
        elif itype == IndicatorType.HASH_SHA256:
            if not _HEX_SHA256_RE.match(ind):
                raise ValueError("Invalid SHA256 hash: expected 64 hexadecimal characters.")
        elif itype == IndicatorType.DOMAIN:
            self.indicator = _validate_domain_hostname(ind, require_dot=True)
        elif itype == IndicatorType.URL:
            if any(c.isspace() for c in ind):
                raise ValueError("Invalid URL indicator: whitespace is not allowed.")
            parsed = urlparse(ind)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
                raise ValueError("Invalid URL indicator: expected http or https scheme with valid host.")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("Invalid URL indicator: embedded credentials are not allowed.")
            hostname = parsed.hostname
            if not hostname:
                raise ValueError("Invalid URL indicator: missing hostname.")
            # Reject empty port like 'https://example.com:/path'
            host_port_part = parsed.netloc.rsplit("@", 1)[-1]
            if host_port_part.endswith(":"):
                raise ValueError("Invalid URL indicator: empty port.")
            try:
                port = parsed.port
            except ValueError as exc:
                raise ValueError("Invalid URL indicator: malformed port.") from exc
            if port is not None and port == 0:
                raise ValueError("Invalid URL indicator: port 0 is invalid.")

            try:
                ipaddress.ip_address(hostname)
            except ValueError:
                _validate_domain_hostname(hostname, require_dot=False)

        return self


class ThreatIntelResult(BaseModel):
    """Aggregated threat intelligence output for an investigation."""

    model_config = ConfigDict(extra="forbid")

    indicators: list[IndicatorEnrichment] = Field(default_factory=list, max_length=MAX_INDICATORS)
    sources: list[str] = Field(default_factory=list, max_length=MAX_SOURCES)
    summary: str = Field(default="", max_length=4000)
    unavailable_sources: list[str] = Field(default_factory=list, max_length=MAX_SOURCES)
    limitations: list[str] = Field(default_factory=list, max_length=MAX_NOTES)

    @field_validator("indicators", mode="before")
    @classmethod
    def validate_indicators_size(cls, value: Any) -> Any:
        """Reject oversized indicator lists before iterating."""
        if not isinstance(value, list):
            raise ValueError("indicators must be a list.")
        if len(value) > MAX_INDICATORS:
            raise ValueError(f"indicators exceeds maximum length of {MAX_INDICATORS}.")
        return value

    @field_validator("sources", "unavailable_sources", mode="before")
    @classmethod
    def validate_source_lists(cls, value: Any, info) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized source names."""
        return _validate_string_list(
            value, field_name=info.field_name, max_items=MAX_SOURCES, max_item_len=256
        )

    @field_validator("limitations", mode="before")
    @classmethod
    def validate_limitations(cls, value: Any) -> list[str]:
        """Check size, strip whitespace, and reject blank or oversized limitation entries."""
        return _validate_string_list(
            value, field_name="limitations", max_items=MAX_NOTES, max_item_len=1000
        )
