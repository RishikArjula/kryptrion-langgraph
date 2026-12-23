r"""Opt-in live integration test for Groq (Phase 3, Step 3).

Skipped by default during offline test runs. Enable explicitly with:
    $env:RUN_LIVE_GROQ_TESTS="1"; .\.venv\Scripts\pytest.exe tests/test_live_groq.py -v -s
"""

import os

import pytest
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_groq import ChatGroq
from pydantic import BaseModel, ConfigDict, Field

from app.config import get_settings
from app.services.llm_service import LLMService


class _LiveGroqPingResponse(BaseModel):
    """Minimal Pydantic schema for verifying live Groq structured output."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(..., min_length=1, max_length=32)
    summary: str = Field(..., min_length=1, max_length=200)


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_GROQ_TESTS") != "1",
    reason="Live Groq test skipped unless RUN_LIVE_GROQ_TESTS=1 is set.",
)
def test_live_groq_structured_output_connectivity() -> None:
    """Verify live Groq connectivity, ChatGroq init, and structured output validation."""
    settings = get_settings()

    assert settings.llm_provider == "groq"
    assert settings.groq_model == "openai/gpt-oss-20b"
    assert settings.groq_api_key is not None
    assert bool(settings.groq_api_key.get_secret_value().strip())

    service = LLMService(settings=settings)
    assert service.is_configured() is True

    chat_model = service.get_chat_model()
    assert isinstance(chat_model, ChatGroq)

    messages = [
        SystemMessage(content="Return only the requested structured response."),
        HumanMessage(
            content=(
                "Respond with status='ok' and a brief 1-sentence summary confirming "
                "the KRYPTRION SOC engine health check."
            )
        ),
    ]

    result = service.invoke_structured(messages, _LiveGroqPingResponse)
    assert isinstance(result, _LiveGroqPingResponse)
    assert result.status.strip().lower() == "ok"
    assert result.summary.strip()

    print(
        f"[LIVE GROQ OK] provider={service.provider} "
        f"model={service.model_name} status={result.status}"
    )
