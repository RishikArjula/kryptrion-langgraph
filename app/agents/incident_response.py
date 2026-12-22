"""Incident Response Specialist Agent (recommendations only, human approval enforced)."""

import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import ValidationError

from app.graph.state import SOCGraphState
from app.logging_config import get_logger
from app.prompts.response_prompt import (
    RESPONSE_SYSTEM_PROMPT,
    build_response_user_prompt,
)
from app.schemas.alert import AlertPayload
from app.schemas.common import AgentError
from app.schemas.incident_response import IncidentResponseResult, ResponseTask
from app.schemas.investigation import InvestigationResult
from app.schemas.threat_intel import ThreatIntelResult
from app.services.llm_service import LLMService, LLMServiceError

logger = get_logger(__name__)

_DESTRUCTIVE_ACTION_RE = re.compile(
    r"(?i)\b(?:"
    r"isolate|quarantine|"
    r"remove\s+(?:from\s+)?(?:the\s+)?network|disconnect\s+(?:host|endpoint|workstation|device|machine)|"
    r"(?:disable|lock|suspend)\s+(?:the\s+)?(?:user\s+|ad\s+|service\s+)?account|"
    r"revoke\s+(?:credentials?|tokens?|api\s+keys?|certificates?|access|sessions?)|"
    r"(?:reset|rotate|invalidate)\s+(?:user\s+)?(?:passwords?|credentials?|tokens?|sessions?)|"
    r"terminate\s+(?:active\s+)?sessions?|"
    r"(?:terminate|kill|stop)\s+(?:the\s+)?process(?:es)?|"
    r"delete|wipe|purge|"
    r"remove\s+(?:malicious\s+|suspicious\s+)?(?:file|files|binary|binaries|payload|executable|script|artifact|artifacts)|"
    r"(?:block|deny)\s+(?:ip|ips|domain|domains|url|urls|traffic|host|hosts|connection|connections)|"
    r"firewall\s+(?:block|rule|deny|drop)|drop\s+(?:network\s+)?traffic|"
    r"restrict\s+access|disable\s+(?:authentication|auth|mfa|sso|login)"
    r")\b"
)


def _is_task_destructive(task: ResponseTask) -> bool:
    """Return True if task is marked destructive or describes a destructive operation."""
    if task.is_destructive:
        return True
    return any(
        _DESTRUCTIVE_ACTION_RE.search(text)
        for text in (task.title, task.description, *task.recommended_steps)
    )


class IncidentResponseAgent:
    """Specialist agent that generates human-approved incident response recommendations."""

    AGENT_NAME = "incident_response"

    def __init__(self, *, llm_service: LLMService | None = None) -> None:
        self._llm_service = llm_service or LLMService()

    def recommend(self, state: SOCGraphState) -> dict[str, Any]:
        """Generate structured incident response recommendations without executing actions."""
        alert = state.get("alert")
        request_id = state.get("request_id")

        if not isinstance(alert, AlertPayload):
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type="MissingInput",
                        message="A valid AlertPayload is required for incident response planning.",
                        recoverable=False,
                    )
                ],
            }

        if not self._llm_service.is_configured():
            logger.warning(
                "Incident response skipped because LLM service is not configured",
                extra={"request_id": request_id, "alert_id": alert.alert_id},
            )
            return {
                "executed_agents": [self.AGENT_NAME],
                "errors": [
                    AgentError(
                        agent=self.AGENT_NAME,
                        error_type="LLMConfigurationError",
                        message="LLM service is not configured for incident response planning.",
                        recoverable=True,
                    )
                ],
            }

        raw_inv = state.get("investigation")
        investigation = raw_inv if isinstance(raw_inv, InvestigationResult) else None
        raw_ti = state.get("threat_intelligence")
        threat_intel = raw_ti if isinstance(raw_ti, ThreatIntelResult) else None

        user_prompt = build_response_user_prompt(
            alert,
            investigation=investigation,
            threat_intel=threat_intel,
        )
        messages = [
            SystemMessage(content=RESPONSE_SYSTEM_PROMPT),
            HumanMessage(content=user_prompt),
        ]

        try:
            raw_result = self._llm_service.invoke_structured(messages, IncidentResponseResult)

            enforced_tasks = [
                {
                    **task.model_dump(),
                    "related_alert_id": alert.alert_id,
                    "requires_human_approval": True,
                    "execution_status": "recommended",
                    "is_destructive": _is_task_destructive(task),
                }
                for task in raw_result.tasks
            ]

            validated = IncidentResponseResult.model_validate(
                {
                    **raw_result.model_dump(),
                    "related_alert_id": alert.alert_id,
                    "requires_human_approval": True,
                    "tasks": enforced_tasks,
                }
            )
        except (LLMServiceError, ValidationError) as exc:
            logger.warning(
                "Incident response failed during LLM invocation or output validation",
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
                        message="Incident response planning failed due to an LLM or validation error.",
                        recoverable=True,
                    )
                ],
            }
        except Exception as exc:
            logger.error(
                "Unexpected error in Incident Response agent",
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
                        message="Incident response planning encountered an unexpected internal error.",
                        recoverable=True,
                    )
                ],
            }

        return {
            "executed_agents": [self.AGENT_NAME],
            "incident_response": validated,
        }
