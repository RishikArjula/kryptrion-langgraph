"""Internal-only threat intelligence context analysis service.

No external threat-intelligence providers (such as VirusTotal or AbuseIPDB) or
outbound HTTP calls are performed here. Internal analysis is marked with
`LookupStatus.INTERNAL_ONLY` while external reputation remains
`ReputationVerdict.UNAVAILABLE` (unknown / externally unverified).
"""

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from app.schemas.alert import AlertPayload
from app.schemas.common import ConfidenceLevel
from app.schemas.threat_intel import (
    IndicatorEnrichment,
    IndicatorType,
    LookupStatus,
    ReputationVerdict,
)
from app.tools.threat_intel_tools import (
    _ScanBudget,
    classify_ip_scope,
    find_indicator_provenance,
)


class InternalThreatContextService:
    """Analyzes validated alert indicators using only supplied internal alert context."""

    SOURCE_NAME = "internal_alert_context"

    def analyze_indicator(
        self,
        indicator: str,
        indicator_type: IndicatorType,
        alert: AlertPayload,
        *,
        all_indicators: list[tuple[str, IndicatorType]],
        provenance_budget: _ScanBudget | None = None,
    ) -> IndicatorEnrichment:
        """Build an evidence-backed internal analysis for a single indicator."""
        now_utc = datetime.now(timezone.utc)
        observed_fields, evidence_refs, provenance_truncated = find_indicator_provenance(
            indicator, indicator_type, alert, budget=provenance_budget
        )

        observations: list[str] = []
        details: dict[str, Any] = {
            "internal_analysis_completed": True,
            "external_reputation_status": "unavailable",
            "externally_verified": False,
            "observed_in_alert": bool(observed_fields),
            "observed_fields": observed_fields,
            "evidence_references": evidence_refs,
            "provenance_truncated": provenance_truncated,
        }

        if indicator_type == IndicatorType.IP:
            ip_scope = classify_ip_scope(indicator)
            details["ip_scope"] = ip_scope
            if ip_scope == "public_routable" and "destination_ip" in observed_fields:
                observations.append(
                    "Contextual observation: public routable IP appears as destination_ip in alert."
                )
        elif indicator_type == IndicatorType.URL:
            parsed = urlparse(indicator)
            url_host = (parsed.hostname or "").lower().rstrip(".")
            if url_host:
                details["url_host"] = url_host
                if any(
                    other_val == url_host and other_type == IndicatorType.DOMAIN
                    for other_val, other_type in all_indicators
                ):
                    observations.append(
                        f"Contextual observation: URL hostname '{url_host}' matches domain indicator in alert."
                    )
        elif indicator_type == IndicatorType.DOMAIN:
            if any(
                other_type == IndicatorType.URL
                and (urlparse(other_val).hostname or "").lower().rstrip(".") == indicator
                for other_val, other_type in all_indicators
            ):
                observations.append(
                    "Contextual observation: domain matches hostname of URL indicator in alert."
                )

        if "command_line" in observed_fields:
            observations.append(
                "Contextual observation: indicator appears in alert command_line."
            )
        if evidence_refs:
            observations.append(
                "Contextual observation: indicator is referenced in indexed alert evidence."
            )

        if observations:
            details["contextual_observations"] = observations

        recommended_actions = [
            "Correlate indicator against internal SIEM, EDR, and proxy logs.",
        ]
        if evidence_refs:
            recommended_actions.append(
                f"Review linked alert evidence: {', '.join(evidence_refs[:10])}."
            )

        limitations = [
            "Internal analysis completed; external threat-intelligence lookup is unavailable.",
            "Reputation is unknown and cannot be classified as malicious or benign from internal context alone.",
        ]
        if provenance_truncated:
            limitations.append(
                "Provenance scanning was truncated at aggregate processing bounds; "
                "observed_fields and evidence_references may be incomplete."
            )

        return IndicatorEnrichment(
            indicator=indicator,
            indicator_type=indicator_type,
            reputation=ReputationVerdict.UNAVAILABLE,
            lookup_status=LookupStatus.INTERNAL_ONLY,
            threat_classification=None,
            source=self.SOURCE_NAME,
            retrieved_at=now_utc,
            supporting_details=details,
            confidence=ConfidenceLevel.LOW,
            limitations=limitations,
            recommended_actions=recommended_actions,
        )
