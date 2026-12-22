"""Detection Engineering Specialist Agent (proposals only, human approval enforced)."""

from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import ValidationError

from app.graph.state import SOCGraphState
from app.logging_config import get_logger
from app.prompts.detection_engineering_prompt import (
    DETECTION_ENGINEERING_SYSTEM_PROMPT,
    build_detection_user_prompt,
)
from app.schemas.alert import AlertPayload, EvidenceItem
from app.schemas.common import AgentError
from app.schemas.detection import DetectionEngineeringResult
from app.schemas.investigation import InvestigationResult
from app.services.llm_service import LLMService, LLMServiceError

logger = get_logger(__name__)


def _extract_valid_evidence_ids(
    alert: AlertPayload | None,
    investigation: InvestigationResult | None = None,
) -> set[str]:
    """Collect explicit, independently grounded evidence_id values.

    Only `AlertPayload.evidence` provides a validated evidence-ID source.
    `InvestigationResult` is LLM-generated and has no independent raw evidence
    list; any references from `investigation` are accepted only when grounded
    in `alert.evidence`. `detection_input` is an untyped dict with no validated
    evidence-ID schema, so no evidence IDs are derived from it.
    """
    if alert is None:
        return set()
    alert_ids: set[str] = set()
    for item in alert.evidence:
        if isinstance(item, EvidenceItem) and item.evidence_id:
            alert_ids.add(item.evidence_id)
        elif isinstance(item, dict):
            raw_id = item.get("evidence_id")
            if isinstance(raw_id, str) and raw_id.strip():
                alert_ids.add(raw_id.strip())

    # Investigation references are valid only when grounded in alert.evidence.
    if investigation is not None:
        _ = investigation.evidence_references  # Grounding checked against alert_ids
    return alert_ids


def _find_invalid_evidence_references(
    result: DetectionEngineeringResult, valid_ids: set[str]
) -> list[str]:
    """Return any evidence references in recommendations or MITRE mappings not in valid_ids."""
    invalid: list[str] = []
    for rec in result.recommendations:
        for ref in rec.evidence_references:
            if ref not in valid_ids:
                invalid.append(ref)
        for mapping in rec.mitre_attack:
            if mapping.evidence_reference is not None and mapping.evidence_reference not in valid_ids:
                invalid.append(mapping.evidence_reference)
    return invalid


class DetectionEngineeringAgent:
    """Specialist agent that proposes detection rules and coverage improvements."""

    AGENT_NAME = "detection_engineering"

    def __init__(self, *, llm_service: LLMService | None = None) -> None:
        self._llm_service = llm_service or LLMService()

    def analyze(self, state: SOCGraphState) -> dict[str, Any]:
        """Analyze detection context/alerts and return proposal-only recommendations."""
        request_id = state.get("request_id")
        raw_alert = state.get("alert")
        alert = raw_alert if isinstance(raw_alert, AlertPayload) else None
        raw_detection_input = state.get("detection_input")
        detection_input = raw_detection_input if isinstance(raw_detection_input, dict) else None
        raw_inv = state.get("investigation")
        investigation = raw_inv if isinstance(raw_inv, InvestigationResult) else None

        if alert is None and detection_input is None:
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type="MissingInput",
                        message=(
                            "Either detection_input or a valid AlertPayload is required "
                            "for detection engineering."
                        ),
                        recoverable=False,
                    )
                ],
            }

        alert_id = alert.alert_id if alert is not None else None

        if not self._llm_service.is_configured():
            logger.warning(
                "Detection engineering skipped because LLM service is not configured",
                extra={"request_id": request_id, "alert_id": alert_id},
            )
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type="LLMConfigurationError",
                        message="LLM service is not configured for detection engineering.",
                        recoverable=True,
                    )
                ],
            }

        user_prompt = build_detection_user_prompt(
            detection_input=detection_input,
            alert=alert,
            investigation=investigation,
        )
        messages = [
            SystemMessage(content=DETECTION_ENGINEERING_SYSTEM_PROMPT),
            HumanMessage(content=user_prompt),
        ]

        try:
            raw_result = self._llm_service.invoke_structured(
                messages, DetectionEngineeringResult
            )

            enforced_recs = [
                {
                    **rec.model_dump(),
                    "requires_human_approval": True,
                    "execution_status": "recommended",
                }
                for rec in raw_result.recommendations
            ]

            validated = DetectionEngineeringResult.model_validate(
                {
                    **raw_result.model_dump(),
                    "related_alert_id": alert_id,
                    "requires_human_approval": True,
                    "execution_status": "recommended",
                    "recommendations": enforced_recs,
                }
            )

            valid_evidence_ids = _extract_valid_evidence_ids(alert, investigation)
            invalid_refs = _find_invalid_evidence_references(validated, valid_evidence_ids)
            if invalid_refs:
                logger.warning(
                    "Detection engineering output referenced unknown or unsupported evidence IDs",
                    extra={
                        "request_id": request_id,
                        "alert_id": alert_id,
                        "invalid_ref_count": len(invalid_refs),
                    },
                )
                err_msg = (
                    "Detection engineering output referenced unknown or fabricated evidence IDs."
                    if alert is not None
                    else "Detection engineering output referenced unsupported evidence IDs "
                    "(no validated alert evidence was supplied)."
                )
                return {
                    "executed_agents": [self.AGENT_NAME],
                    "errors": [
                        AgentError(
                            agent=self.AGENT_NAME,
                            error_type="ValidationError",
                            message=err_msg,
                            recoverable=True,
                        )
                    ],
                }
        except (LLMServiceError, ValidationError) as exc:
            logger.warning(
                "Detection engineering failed during LLM invocation or output validation",
                extra={
                    "request_id": request_id,
                    "alert_id": alert_id,
                    "error_type": type(exc).__name__,
                },
            )
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type=type(exc).__name__,
                        message=(
                            "Detection engineering failed due to an LLM or validation error."
                        ),
                        recoverable=True,
                    )
                ],
            }
        except Exception as exc:
            logger.error(
                "Unexpected error in Detection Engineering agent",
                extra={
                    "request_id": request_id,
                    "alert_id": alert_id,
                    "error_type": type(exc).__name__,
                },
            )
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type=type(exc).__name__,
                        message=(
                            "Detection engineering encountered an unexpected internal error."
                        ),
                        recoverable=True,
                    )
                ],
            }

        return {
            "executed_agents": [self.AGENT_NAME],
            "detection_engineering": validated,
        }
