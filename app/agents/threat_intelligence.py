"""Internal-only Threat Intelligence Specialist Agent."""

from typing import Any

from app.graph.state import SOCGraphState
from app.logging_config import get_logger
from app.schemas.alert import AlertPayload
from app.schemas.common import AgentError
from app.schemas.threat_intel import IndicatorEnrichment, ThreatIntelResult
from app.services.enrichment_service import InternalThreatContextService
from app.tools.threat_intel_tools import _ScanBudget, extract_indicators_from_alert

logger = get_logger(__name__)


class ThreatIntelligenceAgent:
    """Specialist agent that extracts, classifies, and correlates IOCs using internal alert context."""

    AGENT_NAME = "threat_intelligence"

    def __init__(
        self,
        *,
        context_service: InternalThreatContextService | None = None,
    ) -> None:
        self._context_service = context_service or InternalThreatContextService()

    def enrich(self, state: SOCGraphState) -> dict[str, Any]:
        """Extract indicators from state['alert'] and analyze using internal context only."""
        alert = state.get("alert")
        request_id = state.get("request_id")

        if not isinstance(alert, AlertPayload):
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type="MissingInput",
                        message="A valid AlertPayload is required for threat intelligence analysis.",
                        recoverable=False,
                    )
                ],
            }

        try:
            indicators, extraction_notes = extract_indicators_from_alert(alert)
            limitations: list[str] = [
                *extraction_notes,
                "External threat-intelligence providers are not enabled; indicators are externally unverified.",
            ]

            if not indicators:
                result = ThreatIntelResult(
                    indicators=[],
                    sources=[InternalThreatContextService.SOURCE_NAME],
                    unavailable_sources=["external_threat_intel_providers"],
                    summary="No valid indicators found in alert for internal threat intelligence analysis.",
                    limitations=limitations[:50],
                )
                return {
                    "executed_agents": [self.AGENT_NAME],
                    "threat_intelligence": result,
                    "warnings": extraction_notes,
                }

            provenance_budget = _ScanBudget()
            enrichments: list[IndicatorEnrichment] = [
                self._context_service.analyze_indicator(
                    value,
                    itype,
                    alert,
                    all_indicators=indicators,
                    provenance_budget=provenance_budget,
                )
                for value, itype in indicators
            ]

            warnings = list(extraction_notes)
            if provenance_budget.truncated:
                trunc_msg = (
                    "Provenance scanning across alert evidence was truncated at aggregate "
                    "processing bounds; provenance may be incomplete."
                )
                limitations.append(trunc_msg)
                warnings.append(trunc_msg)

            pattern_count = sum(
                len(item.supporting_details.get("contextual_observations", []))
                for item in enrichments
            )
            summary = (
                f"Completed internal analysis of {len(enrichments)} unique indicator(s) "
                f"({pattern_count} contextual observation(s); external reputation unavailable)."
            )

            result = ThreatIntelResult(
                indicators=enrichments[:25],
                sources=[InternalThreatContextService.SOURCE_NAME],
                unavailable_sources=["external_threat_intel_providers"],
                summary=summary,
                limitations=limitations[:50],
            )
            return {
                "executed_agents": [self.AGENT_NAME],
                "threat_intelligence": result,
                "warnings": warnings,
            }
        except Exception as exc:
            logger.error(
                "Unexpected error in Threat Intelligence agent",
                extra={
                    "request_id": request_id,
                    "alert_id": alert.alert_id,
                    "error_type": type(exc).__name__,
                },
            )
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type=type(exc).__name__,
                        message="Threat intelligence analysis encountered an unexpected internal error.",
                        recoverable=True,
                    )
                ],
            }
