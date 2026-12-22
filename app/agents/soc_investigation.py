"""SOC Investigation Specialist Agent."""

from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import ValidationError

from app.graph.state import SOCGraphState
from app.logging_config import get_logger
from app.prompts.investigation_prompt import (
    INVESTIGATION_SYSTEM_PROMPT,
    build_investigation_user_prompt,
)
from app.schemas.alert import AlertPayload, EvidenceItem
from app.schemas.common import AgentError
from app.schemas.investigation import InvestigationResult
from app.services.llm_service import LLMService, LLMServiceError

logger = get_logger(__name__)


def _extract_valid_evidence_ids(alert: AlertPayload) -> set[str]:
    """Collect explicit evidence_id values from the original alert's evidence items."""
    valid_ids: set[str] = set()
    for item in alert.evidence:
        if isinstance(item, EvidenceItem) and item.evidence_id:
            valid_ids.add(item.evidence_id)
        elif isinstance(item, dict):
            raw_id = item.get("evidence_id")
            if isinstance(raw_id, str) and raw_id.strip():
                valid_ids.add(raw_id.strip())
    return valid_ids


def _find_invalid_evidence_references(
    result: InvestigationResult, valid_ids: set[str]
) -> list[str]:
    """Return any evidence references in the result not present in valid_ids."""
    invalid: list[str] = []
    for ref in result.evidence_references:
        if ref not in valid_ids:
            invalid.append(ref)
    for finding in result.findings:
        for ref in finding.evidence_references:
            if ref not in valid_ids:
                invalid.append(ref)
    for mapping in result.mitre_attack:
        if mapping.evidence_reference is not None and mapping.evidence_reference not in valid_ids:
            invalid.append(mapping.evidence_reference)
    return invalid


class SOCInvestigationAgent:
    """Specialist agent that investigates security alerts using structured LLM output."""

    AGENT_NAME = "soc_investigation"

    def __init__(self, *, llm_service: LLMService | None = None) -> None:
        self._llm_service = llm_service or LLMService()

    def investigate(self, state: SOCGraphState) -> dict[str, Any]:
        """Run SOC investigation on state['alert'] and return state updates."""
        alert = state.get("alert")
        request_id = state.get("request_id")

        if not isinstance(alert, AlertPayload):
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type="MissingInput",
                        message="A valid AlertPayload is required for SOC investigation.",
                        recoverable=False,
                    )
                ],
            }

        if not self._llm_service.is_configured():
            logger.warning(
                "SOC investigation skipped because LLM service is not configured",
                extra={"request_id": request_id, "alert_id": alert.alert_id},
            )
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type="LLMConfigurationError",
                        message="LLM service is not configured for SOC investigation.",
                        recoverable=True,
                    )
                ],
            }

        user_prompt = build_investigation_user_prompt(alert)
        messages = [
            SystemMessage(content=INVESTIGATION_SYSTEM_PROMPT),
            HumanMessage(content=user_prompt),
        ]

        try:
            raw_result = self._llm_service.invoke_structured(messages, InvestigationResult)
            # Deterministically enforce original alert_id and original_severity preservation.
            validated = InvestigationResult.model_validate(
                {
                    **raw_result.model_dump(),
                    "alert_id": alert.alert_id,
                    "original_severity": alert.severity,
                }
            )
            valid_evidence_ids = _extract_valid_evidence_ids(alert)
            invalid_refs = _find_invalid_evidence_references(validated, valid_evidence_ids)
            if invalid_refs:
                logger.warning(
                    "SOC investigation output referenced unknown evidence IDs",
                    extra={
                        "request_id": request_id,
                        "alert_id": alert.alert_id,
                        "invalid_ref_count": len(invalid_refs),
                    },
                )
                return {
                    "executed_agents": [self.AGENT_NAME],
                    "errors": [
                        AgentError(
                            agent=self.AGENT_NAME,
                            error_type="ValidationError",
                            message="SOC investigation output referenced unknown or fabricated evidence IDs.",
                            recoverable=True,
                        )
                    ],
                }
        except (LLMServiceError, ValidationError) as exc:
            logger.warning(
                "SOC investigation failed during LLM invocation or output validation",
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
                        message="SOC investigation could not complete due to an LLM or validation error.",
                        recoverable=True,
                    )
                ],
            }
        except Exception as exc:
            logger.error(
                "Unexpected error in SOC investigation agent",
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
                        message="SOC investigation encountered an unexpected internal error.",
                        recoverable=True,
                    )
                ],
            }

        warnings: list[str] = []
        if not alert.evidence and not alert.raw_event and not alert.command_line and not alert.indicators:
            warnings.append(
                "Limited alert telemetry: no evidence, raw_event, command_line, or indicators were supplied."
            )

        return {
            "executed_agents": [self.AGENT_NAME],
            "investigation": validated,
            "warnings": warnings,
        }
