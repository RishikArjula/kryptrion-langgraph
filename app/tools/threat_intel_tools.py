"""Internal-only indicator extraction, classification, and provenance tools."""

import ipaddress
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlparse, urlunparse

from app.schemas.alert import AlertPayload, EvidenceItem
from app.schemas.threat_intel import IndicatorType

MAX_ENRICHED_INDICATORS = 25
MAX_SCAN_TEXT_LEN = 10000
MAX_SCAN_DEPTH = 5
MAX_NESTED_ITEMS_VISITED = 500
MAX_STRINGS_EXAMINED = 200
MAX_AGGREGATE_TEXT_CHARS = 50000
MAX_CANDIDATES_COLLECTED = 200
MAX_EVIDENCE_ID_LEN = 128

_HEX_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")

_TEXT_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_TEXT_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TEXT_HASH_RE = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
_TEXT_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\.?\b"
)
_TEXT_IPV6_TOKEN_RE = re.compile(
    r"\[([0-9a-fA-F:]+)\]|(?<![A-Za-z0-9:])([0-9a-fA-F:]{2,39})(?![A-Za-z0-9:])"
)

_IGNORED_FILE_EXTENSIONS = frozenset(
    {
        "exe",
        "dll",
        "bin",
        "ps1",
        "bat",
        "cmd",
        "sh",
        "py",
        "txt",
        "log",
        "json",
        "xml",
        "yml",
        "yaml",
        "csv",
        "pdf",
        "doc",
        "docx",
        "zip",
        "tar",
        "gz",
    }
)


class _ScanBudget:
    """Tracks aggregate scanning bounds across an alert."""

    def __init__(self) -> None:
        self.items_visited = 0
        self.strings_examined = 0
        self.chars_scanned = 0
        self.candidates_collected = 0
        self.truncated = False

    def take_text(self, text: str) -> str | None:
        """Consume string/char budget and return bounded slice, or None if exhausted."""
        if self.truncated:
            return None
        if self.strings_examined >= MAX_STRINGS_EXAMINED:
            self.truncated = True
            return None
        remaining_chars = MAX_AGGREGATE_TEXT_CHARS - self.chars_scanned
        if remaining_chars <= 0:
            self.truncated = True
            return None
        self.strings_examined += 1
        chunk = text[: min(MAX_SCAN_TEXT_LEN, remaining_chars)]
        self.chars_scanned += len(chunk)
        if len(text) > len(chunk):
            self.truncated = True
        return chunk

    def take_candidate(self) -> bool:
        """Consume one candidate slot, marking truncated if the limit is reached."""
        if self.truncated or self.candidates_collected >= MAX_CANDIDATES_COLLECTED:
            self.truncated = True
            return False
        self.candidates_collected += 1
        return True


def extract_valid_evidence_id(item: Any) -> str | None:
    """Validate and return an explicit evidence_id from an EvidenceItem or dict, or None."""
    if isinstance(item, EvidenceItem):
        raw_id = item.evidence_id
    elif isinstance(item, dict):
        raw_id = item.get("evidence_id")
    else:
        return None

    if not isinstance(raw_id, str):
        return None
    stripped = raw_id.strip()
    if not stripped or len(stripped) > MAX_EVIDENCE_ID_LEN:
        return None
    return stripped


def _is_valid_domain(candidate: str, *, require_dot: bool = True) -> str | None:
    """Return normalized lowercase domain without trailing dot, or None if invalid."""
    normalized = candidate.lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    if not normalized or len(normalized) > 253:
        return None
    if require_dot and "." not in normalized:
        return None
    labels = normalized.split(".")
    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        return None
    return normalized


def _normalize_url_for_match(url_value: str) -> str:
    """Normalize URL scheme and hostname for provenance comparison."""
    try:
        parsed = urlparse(url_value)
    except ValueError:
        return url_value.lower()
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        port = None
    if hostname:
        if ":" in hostname:
            netloc = f"[{hostname}]"
        else:
            netloc = hostname
        if port is not None:
            netloc = f"{netloc}:{port}"
    else:
        netloc = parsed.netloc.lower()
    return urlunparse((scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))


def classify_indicator(raw_value: str) -> tuple[str, IndicatorType]:
    """Classify and normalize an indicator string into a supported IndicatorType."""
    if not isinstance(raw_value, str):
        return ("", IndicatorType.UNKNOWN)
    candidate = raw_value.strip()
    if not candidate or len(candidate) > 2048:
        return (candidate, IndicatorType.UNKNOWN)

    # 1. IPv4 / IPv6
    try:
        addr = ipaddress.ip_address(candidate)
        return (str(addr), IndicatorType.IP)
    except ValueError:
        pass

    # 2. HTTP / HTTPS URL (never with whitespace or embedded credentials)
    if candidate.lower().startswith(("http://", "https://")) and not any(
        c.isspace() for c in candidate
    ):
        try:
            parsed = urlparse(candidate)
        except ValueError:
            return (candidate, IndicatorType.UNKNOWN)
        if (
            parsed.scheme.lower() in {"http", "https"}
            and parsed.netloc
            and parsed.username is None
            and parsed.password is None
            and parsed.hostname
        ):
            host_port_part = parsed.netloc.rsplit("@", 1)[-1]
            if not host_port_part.endswith(":"):
                try:
                    port = parsed.port
                except ValueError:
                    port = 0
                if port is None or port != 0:
                    try:
                        ipaddress.ip_address(parsed.hostname)
                        return (candidate, IndicatorType.URL)
                    except ValueError:
                        if _is_valid_domain(parsed.hostname, require_dot=False) is not None:
                            return (candidate, IndicatorType.URL)
        return (candidate, IndicatorType.UNKNOWN)

    # 3. File hashes
    if _HEX_SHA256_RE.match(candidate):
        return (candidate.lower(), IndicatorType.HASH_SHA256)
    if _HEX_SHA1_RE.match(candidate):
        return (candidate.lower(), IndicatorType.HASH_SHA1)
    if _HEX_MD5_RE.match(candidate):
        return (candidate.lower(), IndicatorType.HASH_MD5)

    # 4. Domain
    normalized_domain = _is_valid_domain(candidate, require_dot=True)
    if normalized_domain is not None:
        return (normalized_domain, IndicatorType.DOMAIN)

    return (candidate, IndicatorType.UNKNOWN)


def classify_ip_scope(ip_value: str) -> str:
    """Return observed IP address scope using Python's ipaddress module."""
    addr = ipaddress.ip_address(ip_value)
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast:
        return "multicast"
    if addr.is_global:
        return "public_routable"
    if addr.is_private:
        return "private"
    return "reserved"


def _inside_spans(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < s_end and end > s_start for s_start, s_end in spans)


def _extract_candidates_from_text(
    text: str,
    budget: _ScanBudget | None = None,
) -> list[str]:
    """Extract bounded IOC candidates from free text, stopping early on budget limits."""
    if not isinstance(text, str) or not text:
        return []
    if budget is not None:
        bounded = budget.take_text(text)
        if bounded is None:
            return []
    else:
        bounded = text[:MAX_SCAN_TEXT_LEN]

    candidates: list[str] = []
    url_spans: list[tuple[int, int]] = []

    def _append(val: str) -> bool:
        if budget is not None and not budget.take_candidate():
            return False
        candidates.append(val)
        return True

    for match in _TEXT_URL_RE.finditer(bounded):
        url_spans.append((match.start(), match.end()))
        raw_url = match.group(0).rstrip(".,;:)")
        if not _append(raw_url):
            return candidates

    if budget is not None and budget.truncated:
        return candidates

    for match in _TEXT_IPV4_RE.finditer(bounded):
        if _inside_spans(match.start(), match.end(), url_spans):
            continue
        if not _append(match.group(0)):
            return candidates

    if budget is not None and budget.truncated:
        return candidates

    for match in _TEXT_IPV6_TOKEN_RE.finditer(bounded):
        if _inside_spans(match.start(), match.end(), url_spans):
            continue
        token = match.group(1) or match.group(2)
        if token and ":" in token:
            try:
                ipaddress.ip_address(token)
            except ValueError:
                continue
            if not _append(token):
                return candidates

    if budget is not None and budget.truncated:
        return candidates

    for match in _TEXT_HASH_RE.finditer(bounded):
        if _inside_spans(match.start(), match.end(), url_spans):
            continue
        if not _append(match.group(0)):
            return candidates

    if budget is not None and budget.truncated:
        return candidates

    for match in _TEXT_DOMAIN_RE.finditer(bounded):
        if _inside_spans(match.start(), match.end(), url_spans):
            continue
        domain_cand = match.group(0).rstrip(".")
        tld = domain_cand.rsplit(".", 1)[-1].lower()
        if tld not in _IGNORED_FILE_EXTENSIONS:
            if not _append(match.group(0)):
                return candidates

    return candidates


def _collect_nested_strings(
    value: Any,
    *,
    depth: int = 0,
    budget: _ScanBudget | None = None,
) -> Iterator[str]:
    """Yield string values incrementally from nested evidence dicts/lists under bounds."""
    if depth > MAX_SCAN_DEPTH:
        if budget is not None:
            budget.truncated = True
        return
    if budget is not None:
        if budget.truncated or budget.items_visited >= MAX_NESTED_ITEMS_VISITED:
            budget.truncated = True
            return
        budget.items_visited += 1

    if isinstance(value, str):
        yield value
        return
    if isinstance(value, dict):
        for val in value.values():
            if budget is not None and budget.truncated:
                return
            yield from _collect_nested_strings(val, depth=depth + 1, budget=budget)
        return
    if isinstance(value, list):
        for item in value:
            if budget is not None and budget.truncated:
                return
            yield from _collect_nested_strings(item, depth=depth + 1, budget=budget)


def _text_contains_indicator(
    text: str,
    indicator: str,
    indicator_type: IndicatorType,
    budget: _ScanBudget | None = None,
) -> bool:
    """Check whether text contains the indicator using bounded, normalized matching."""
    if not text:
        return False
    if budget is not None:
        bounded = budget.take_text(text)
        if bounded is None:
            return False
    else:
        bounded = text[:MAX_SCAN_TEXT_LEN]

    if indicator_type == IndicatorType.IP:
        target_ip = ipaddress.ip_address(indicator)
        for match in _TEXT_IPV4_RE.finditer(bounded):
            try:
                if ipaddress.ip_address(match.group(0)) == target_ip:
                    return True
            except ValueError:
                pass
        for match in _TEXT_IPV6_TOKEN_RE.finditer(bounded):
            token = match.group(1) or match.group(2)
            if token and ":" in token:
                try:
                    if ipaddress.ip_address(token) == target_ip:
                        return True
                except ValueError:
                    pass
        return False

    if indicator_type == IndicatorType.URL:
        target_url = _normalize_url_for_match(indicator)
        for match in _TEXT_URL_RE.finditer(bounded):
            raw_url = match.group(0).rstrip(".,;:)")
            if _normalize_url_for_match(raw_url) == target_url:
                return True
        return False

    if indicator_type == IndicatorType.DOMAIN:
        target_domain = indicator.lower().rstrip(".")
        for match in _TEXT_DOMAIN_RE.finditer(bounded):
            if match.group(0).lower().rstrip(".") == target_domain:
                return True
        for match in _TEXT_URL_RE.finditer(bounded):
            try:
                parsed = urlparse(match.group(0).rstrip(".,;:)"))
            except ValueError:
                continue
            if (parsed.hostname or "").lower().rstrip(".") == target_domain:
                return True
        return False

    return indicator.lower() in bounded.lower()


def find_indicator_provenance(
    indicator: str,
    indicator_type: IndicatorType,
    alert: AlertPayload,
    *,
    budget: _ScanBudget | None = None,
) -> tuple[list[str], list[str], bool]:
    """Return (observed_fields, validated_evidence_references, truncated) with bounded scanning."""
    active_budget = budget or _ScanBudget()
    observed_fields: list[str] = []
    evidence_refs: list[str] = []
    seen_refs: set[str] = set()

    def _matches_exact(raw_val: str | None) -> bool:
        if not raw_val:
            return False
        norm, itype = classify_indicator(raw_val)
        if itype != indicator_type:
            return False
        if itype == IndicatorType.URL:
            return _normalize_url_for_match(norm) == _normalize_url_for_match(indicator)
        return norm == indicator

    if _matches_exact(alert.source_ip):
        observed_fields.append("source_ip")
    if _matches_exact(alert.destination_ip):
        observed_fields.append("destination_ip")
    if any(_matches_exact(ind) for ind in alert.indicators):
        observed_fields.append("indicators")

    if alert.description and not active_budget.truncated:
        if _text_contains_indicator(
            alert.description, indicator, indicator_type, budget=active_budget
        ):
            observed_fields.append("description")
    if alert.command_line and not active_budget.truncated:
        if _text_contains_indicator(
            alert.command_line, indicator, indicator_type, budget=active_budget
        ):
            observed_fields.append("command_line")

    for item in alert.evidence:
        if active_budget.truncated:
            break
        matched = False
        ev_id = extract_valid_evidence_id(item)
        if isinstance(item, EvidenceItem):
            if item.summary and _text_contains_indicator(
                item.summary, indicator, indicator_type, budget=active_budget
            ):
                matched = True
            if not matched and not active_budget.truncated:
                for t in _collect_nested_strings(item.raw_data, budget=active_budget):
                    if active_budget.truncated:
                        break
                    if _text_contains_indicator(
                        t, indicator, indicator_type, budget=active_budget
                    ):
                        matched = True
                        break
        elif isinstance(item, dict):
            for t in _collect_nested_strings(item, budget=active_budget):
                if active_budget.truncated:
                    break
                if _text_contains_indicator(
                    t, indicator, indicator_type, budget=active_budget
                ):
                    matched = True
                    break
        elif isinstance(item, str):
            matched = _text_contains_indicator(
                item, indicator, indicator_type, budget=active_budget
            )

        if matched:
            if "evidence" not in observed_fields:
                observed_fields.append("evidence")
            if ev_id and ev_id not in seen_refs:
                seen_refs.add(ev_id)
                evidence_refs.append(ev_id)

    return observed_fields, evidence_refs, active_budget.truncated


def extract_indicators_from_alert(
    alert: AlertPayload,
    *,
    max_indicators: int = MAX_ENRICHED_INDICATORS,
    budget: _ScanBudget | None = None,
) -> tuple[list[tuple[str, IndicatorType]], list[str]]:
    """Extract, validate, and deduplicate indicators with hard aggregate bounds."""
    if isinstance(max_indicators, bool) or not isinstance(max_indicators, int) or max_indicators <= 0:
        return ([], ["Indicator extraction limit must be a positive integer; no indicators extracted."])

    effective_limit = min(max_indicators, MAX_ENRICHED_INDICATORS)
    active_budget = budget or _ScanBudget()

    valid: list[tuple[str, IndicatorType]] = []
    seen: set[tuple[str, IndicatorType]] = set()
    notes: list[str] = []
    invalid_explicit_count = 0
    limit_reached = False

    def _add_candidate(raw: str, *, is_explicit: bool) -> bool:
        nonlocal invalid_explicit_count, limit_reached
        normalized, itype = classify_indicator(raw)
        if itype == IndicatorType.UNKNOWN:
            if is_explicit:
                invalid_explicit_count += 1
            return True
        if itype == IndicatorType.URL:
            key = (_normalize_url_for_match(normalized), itype)
            stored = normalized
        else:
            key = (normalized, itype)
            stored = normalized
        if key in seen:
            return True
        if len(valid) >= effective_limit:
            limit_reached = True
            return False
        if is_explicit and not active_budget.take_candidate():
            return False
        seen.add(key)
        valid.append((stored, itype))
        return True

    # 1. Explicit indicators take priority and stop immediately once effective_limit is reached.
    if alert.source_ip:
        _add_candidate(alert.source_ip, is_explicit=True)
    if not limit_reached and not active_budget.truncated and alert.destination_ip:
        _add_candidate(alert.destination_ip, is_explicit=True)
    if not limit_reached and not active_budget.truncated:
        for raw in alert.indicators:
            if not _add_candidate(raw, is_explicit=True):
                break

    # 2. Scan free text and evidence only if capacity remains under effective_limit.
    if not limit_reached and not active_budget.truncated:
        text_sources: list[str] = []
        if alert.description:
            text_sources.append(alert.description)
        if alert.command_line:
            text_sources.append(alert.command_line)

        for src_text in text_sources:
            if limit_reached or active_budget.truncated:
                break
            for cand in _extract_candidates_from_text(src_text, budget=active_budget):
                if not _add_candidate(cand, is_explicit=False):
                    break

        for item in alert.evidence:
            if limit_reached or active_budget.truncated:
                break
            if isinstance(item, EvidenceItem):
                if item.summary:
                    for cand in _extract_candidates_from_text(item.summary, budget=active_budget):
                        if not _add_candidate(cand, is_explicit=False):
                            break
                if not limit_reached and not active_budget.truncated:
                    for txt in _collect_nested_strings(item.raw_data, budget=active_budget):
                        if limit_reached or active_budget.truncated:
                            break
                        for cand in _extract_candidates_from_text(txt, budget=active_budget):
                            if not _add_candidate(cand, is_explicit=False):
                                break
            elif isinstance(item, dict):
                for txt in _collect_nested_strings(item, budget=active_budget):
                    if limit_reached or active_budget.truncated:
                        break
                    for cand in _extract_candidates_from_text(txt, budget=active_budget):
                        if not _add_candidate(cand, is_explicit=False):
                            break
            elif isinstance(item, str):
                for cand in _extract_candidates_from_text(item, budget=active_budget):
                    if not _add_candidate(cand, is_explicit=False):
                        break

    if invalid_explicit_count:
        notes.append(
            f"Skipped {invalid_explicit_count} unsupported or invalid explicit indicator(s)."
        )
    if limit_reached:
        notes.append(
            f"Indicator analysis truncated at maximum of {effective_limit} unique indicators."
        )
    if active_budget.truncated:
        notes.append(
            "Alert text/evidence scanning was truncated at aggregate processing bounds; "
            "not all nested content was inspected."
        )

    return valid, notes
