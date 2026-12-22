"""Security Governance Specialist Agent (advisory only, human approval enforced)."""

from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import ValidationError

from app.graph.state import SOCGraphState
from app.logging_config import get_logger
from app.prompts.governance_prompt import (
    GOVERNANCE_SYSTEM_PROMPT,
    build_governance_user_prompt,
)
from app.schemas.common import AgentError
from app.schemas.governance import (
    GovernanceFramework,
    SecurityGovernanceResult,
)
from app.services.llm_service import LLMService, LLMServiceError

logger = get_logger(__name__)

_MAX_EVIDENCE_ID_LEN = 128

_BUILTIN_FRAMEWORK_ALIASES: dict[str, GovernanceFramework] = {
    "nist csf": GovernanceFramework.NIST_CSF,
    "nist_csf": GovernanceFramework.NIST_CSF,
    "iso 27001": GovernanceFramework.ISO_27001,
    "iso_27001": GovernanceFramework.ISO_27001,
    "iso27001": GovernanceFramework.ISO_27001,
}


def _extract_valid_governance_evidence_ids(governance_input: dict[str, Any]) -> set[str]:
    """Collect explicit evidence IDs supplied in trusted governance_input."""
    valid_ids: set[str] = set()

    raw_evidence = governance_input.get("evidence")
    if isinstance(raw_evidence, list):
        for item in raw_evidence:
            if isinstance(item, dict):
                raw_id = item.get("evidence_id")
                if isinstance(raw_id, str):
                    stripped = raw_id.strip()
                    if stripped and len(stripped) <= _MAX_EVIDENCE_ID_LEN:
                        valid_ids.add(stripped)

    raw_ids = governance_input.get("evidence_ids")
    if isinstance(raw_ids, list):
        for raw_id in raw_ids:
            if isinstance(raw_id, str):
                stripped = raw_id.strip()
                if stripped and len(stripped) <= _MAX_EVIDENCE_ID_LEN:
                    valid_ids.add(stripped)

    return valid_ids


def _find_invalid_evidence_references(
    result: SecurityGovernanceResult, valid_ids: set[str]
) -> list[str]:
    """Return any evidence references in findings not present in valid_ids."""
    invalid: list[str] = []
    for finding in result.findings:
        for ref in finding.evidence_references:
            if ref not in valid_ids:
                invalid.append(ref)
    return invalid


def _extract_supplied_frameworks(
    governance_input: dict[str, Any],
) -> tuple[set[GovernanceFramework], set[str]]:
    """Return (supplied_builtin_frameworks, supplied_custom_framework_names_casefolded)."""
    builtins: set[GovernanceFramework] = set()
    customs: set[str] = set()

    def _classify_name(raw_name: str) -> None:
        stripped = raw_name.strip()
        if not stripped:
            return
        lowered = stripped.casefold()
        if lowered == "other":
            return
        if lowered in _BUILTIN_FRAMEWORK_ALIASES:
            builtins.add(_BUILTIN_FRAMEWORK_ALIASES[lowered])
        else:
            builtins.add(GovernanceFramework.OTHER)
            customs.add(lowered)

    for key in ("framework", "frameworks"):
        val = governance_input.get(key)
        if isinstance(val, str):
            _classify_name(val)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    _classify_name(item)

    for key in ("custom_framework", "custom_frameworks"):
        val = governance_input.get(key)
        if isinstance(val, str) and val.strip():
            lowered = val.strip().casefold()
            if lowered not in _BUILTIN_FRAMEWORK_ALIASES and lowered != "other":
                builtins.add(GovernanceFramework.OTHER)
                customs.add(lowered)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    lowered = item.strip().casefold()
                    if lowered not in _BUILTIN_FRAMEWORK_ALIASES and lowered != "other":
                        builtins.add(GovernanceFramework.OTHER)
                        customs.add(lowered)

    return builtins, customs


def _extract_supplied_control_references(governance_input: dict[str, Any]) -> set[str] | None:
    """Return normalized control references if structured control keys exist, else None."""
    has_structured_field = any(
        k in governance_input for k in ("control_references", "control_reference", "controls")
    )
    if not has_structured_field:
        return None

    refs: set[str] = set()
    single = governance_input.get("control_reference")
    if isinstance(single, str) and single.strip():
        refs.add(single.strip().casefold())

    raw_list = governance_input.get("control_references")
    if isinstance(raw_list, list):
        for item in raw_list:
            if isinstance(item, str) and item.strip():
                refs.add(item.strip().casefold())

    controls = governance_input.get("controls")
    if isinstance(controls, list):
        for item in controls:
            if isinstance(item, str) and item.strip():
                refs.add(item.strip().casefold())
            elif isinstance(item, dict):
                for key in ("control_reference", "control_id", "id"):
                    val = item.get(key)
                    if isinstance(val, str) and val.strip():
                        refs.add(val.strip().casefold())

    return refs


class SecurityGovernanceAgent:
    """Specialist agent that produces advisory governance and posture reports."""

    AGENT_NAME = "security_governance"

    def __init__(self, *, llm_service: LLMService | None = None) -> None:
        self._llm_service = llm_service or LLMService()

    def analyze(self, state: SOCGraphState) -> dict[str, Any]:
        """Analyze governance_input and return advisory SecurityGovernanceResult."""
        request_id = state.get("request_id")
        raw_gov = state.get("governance_input")
        governance_input = raw_gov if isinstance(raw_gov, dict) and raw_gov else None

        if governance_input is None:
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type="MissingInput",
                        message="A non-empty governance_input dict is required for security governance.",
                        recoverable=False,
                    )
                ],
            }

        if not self._llm_service.is_configured():
            logger.warning(
                "Security governance skipped because LLM service is not configured",
                extra={"request_id": request_id},
            )
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type="LLMConfigurationError",
                        message="LLM service is not configured for security governance.",
                        recoverable=True,
                    )
                ],
            }

        user_prompt = build_governance_user_prompt(governance_input)
        messages = [
            SystemMessage(content=GOVERNANCE_SYSTEM_PROMPT),
            HumanMessage(content=user_prompt),
        ]

        try:
            raw_result = self._llm_service.invoke_structured(
                messages, SecurityGovernanceResult
            )

            enforced_recs = [
                {
                    **rec.model_dump(),
                    "requires_human_approval": True,
                    "execution_status": "recommended",
                }
                for rec in raw_result.recommendations
            ]

            validated = SecurityGovernanceResult.model_validate(
                {
                    **raw_result.model_dump(),
                    "requires_human_approval": True,
                    "execution_status": "recommended",
                    "recommendations": enforced_recs,
                }
            )

            # Enforce framework selection against frameworks explicitly supplied in governance_input.
            supplied_builtins, supplied_customs = _extract_supplied_frameworks(governance_input)
            for finding in validated.findings:
                if finding.framework is not None:
                    if finding.framework not in supplied_builtins:
                        return {
                            "executed_agents": [self.AGENT_NAME],
                            "errors": [
                                AgentError(
                                    agent=self.AGENT_NAME,
                                    error_type="ValidationError",
                                    message=(
                                        "Governance output selected a framework not supplied "
                                        "or requested in governance_input."
                                    ),
                                    recoverable=True,
                                )
                            ],
                        }
                    if finding.framework == GovernanceFramework.OTHER:
                        custom_name = (finding.custom_framework_name or "").strip().casefold()
                        if not custom_name or custom_name not in supplied_customs:
                            return {
                                "executed_agents": [self.AGENT_NAME],
                                "errors": [
                                    AgentError(
                                        agent=self.AGENT_NAME,
                                        error_type="ValidationError",
                                        message=(
                                            "Governance output used a custom framework name "
                                            "not explicitly supplied in governance_input."
                                        ),
                                        recoverable=True,
                                    )
                                ],
                            }

            # Ground control references when structured control references are supplied.
            supplied_controls = _extract_supplied_control_references(governance_input)
            if supplied_controls is not None:
                for finding in validated.findings:
                    if (
                        finding.control_reference is not None
                        and finding.control_reference.strip().casefold() not in supplied_controls
                    ):
                        return {
                            "executed_agents": [self.AGENT_NAME],
                            "errors": [
                                AgentError(
                                    agent=self.AGENT_NAME,
                                    error_type="ValidationError",
                                    message=(
                                        "Governance output cited a control_reference not "
                                        "present in supplied governance_input controls."
                                    ),
                                    recoverable=True,
                                )
                            ],
                        }
            elif any(f.control_reference is not None for f in validated.findings):
                unverified_note = (
                    "One or more control_reference values were not validated against a "
                    "structured control list in governance_input."
                )
                if unverified_note not in validated.limitations:
                    if len(validated.limitations) >= 50:
                        updated_limitations = [*validated.limitations[:49], unverified_note]
                    else:
                        updated_limitations = [*validated.limitations, unverified_note]
                    validated = validated.model_copy(
                        update={"limitations": updated_limitations}
                    )

            # Verify evidence references against explicit governance_input evidence IDs.
            valid_evidence_ids = _extract_valid_governance_evidence_ids(governance_input)
            invalid_refs = _find_invalid_evidence_references(validated, valid_evidence_ids)
            if invalid_refs:
                logger.warning(
                    "Security governance output referenced unknown evidence IDs",
                    extra={
                        "request_id": request_id,
                        "invalid_ref_count": len(invalid_refs),
                    },
                )
                return {
                    "executed_agents": [self.AGENT_NAME],
                    "errors": [
                        AgentError(
                            agent=self.AGENT_NAME,
                            error_type="ValidationError",
                            message=(
                                "Security governance output referenced unknown or "
                                "fabricated evidence IDs."
                            ),
                            recoverable=True,
                        )
                    ],
                }
        except (LLMServiceError, ValidationError) as exc:
            logger.warning(
                "Security governance failed during LLM invocation or output validation",
                extra={
                    "request_id": request_id,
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
                            "Security governance failed due to an LLM or validation error."
                        ),
                        recoverable=True,
                    )
                ],
            }
        except Exception as exc:
            logger.error(
                "Unexpected error in Security Governance agent",
                extra={
                    "request_id": request_id,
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
                            "Security governance encountered an unexpected internal error."
                        ),
                        recoverable=True,
                    )
                ],
            }

        return {
            "executed_agents": [self.AGENT_NAME],
            "security_governance": validated,
        }
