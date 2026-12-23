"""Centralized LLM service for the KRYPTRION LangGraph AI Engine.

Defaults to Groq (`langchain-groq`, model `openai/gpt-oss-20b`) via `app/config.py`,
while preserving explicit Google Gemini (`langchain-google-genai`) support.
"""

import re
from typing import Any, Literal, TypeVar

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import BaseMessage, SystemMessage
from langchain_core.output_parsers import PydanticOutputParser
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_groq import ChatGroq
from pydantic import BaseModel

from app.config import Settings, get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)

LLMProvider = Literal["gemini", "groq"]
DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
DEFAULT_GROQ_MAX_TOKENS = 8192

T = TypeVar("T", bound=BaseModel)


class LLMServiceError(Exception):
    """Base exception for LLM service failures."""


class LLMConfigurationError(LLMServiceError):
    """Raised when required LLM provider configuration or API key is missing."""


class LLMInvocationError(LLMServiceError):
    """Raised when an LLM call or structured output parsing fails."""


_SAFE_PROVIDER_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _extract_safe_provider_error_meta(exc: Exception) -> tuple[int | None, str | None]:
    """Extract only safe numeric status_code and allowlisted provider error code."""
    raw_status = getattr(exc, "status_code", None)
    status_code = (
        raw_status
        if isinstance(raw_status, int) and not isinstance(raw_status, bool)
        else None
    )
    provider_error_code: str | None = None
    body = getattr(exc, "body", None)
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            raw_code = err.get("code")
            if isinstance(raw_code, str):
                candidate = raw_code.strip()
                if _SAFE_PROVIDER_ERROR_CODE_RE.match(candidate):
                    provider_error_code = candidate
    return status_code, provider_error_code


class LLMService:
    """Centralized wrapper for chat model creation and structured output invocation."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        provider: LLMProvider | None = None,
        model_name: str | None = None,
        temperature: float = 0.0,
        timeout: float = 30.0,
        max_retries: int = 2,
        chat_model: BaseChatModel | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._provider: LLMProvider = (
            provider if provider is not None else self._settings.llm_provider
        )
        self._temperature = temperature
        self._timeout = timeout
        self._max_retries = max_retries
        self._chat_model = chat_model

        if model_name is not None and model_name.strip():
            self._model_name = model_name.strip()
        elif self._provider == "groq":
            self._model_name = self._settings.groq_model
        else:
            self._model_name = self._settings.gemini_model

    @property
    def provider(self) -> LLMProvider:
        """Return the configured LLM provider name."""
        return self._provider

    @property
    def model_name(self) -> str:
        """Return the configured model identifier."""
        return self._model_name

    def is_configured(self) -> bool:
        """Return True if an injected chat model or required provider API key is present."""
        if self._chat_model is not None:
            return True
        if self._provider == "groq":
            key = self._settings.groq_api_key
            return key is not None and bool(key.get_secret_value().strip())
        if self._provider == "gemini":
            key = self._settings.gemini_api_key
            return key is not None and bool(key.get_secret_value().strip())
        return False

    def get_chat_model(self) -> BaseChatModel:
        """Return the configured LangChain chat model or raise LLMConfigurationError."""
        if self._chat_model is not None:
            return self._chat_model

        if self._provider == "groq":
            api_key = self._settings.groq_api_key
            if api_key is None or not api_key.get_secret_value().strip():
                raise LLMConfigurationError(
                    "GROQ_API_KEY is not configured. Set it in the environment before invoking the LLM."
                )
            logger.info(
                "Initializing ChatGroq",
                extra={"provider": "groq", "model": self._model_name},
            )
            try:
                self._chat_model = ChatGroq(
                    model=self._model_name,
                    groq_api_key=api_key.get_secret_value(),
                    temperature=self._temperature,
                    request_timeout=self._timeout,
                    max_retries=self._max_retries,
                    max_tokens=DEFAULT_GROQ_MAX_TOKENS,
                )
            except Exception as exc:
                logger.warning(
                    "Chat model initialization failed",
                    extra={
                        "provider": "groq",
                        "model": self._model_name,
                        "error_type": type(exc).__name__,
                    },
                )
                raise LLMInvocationError("Failed to initialize Groq chat model.") from None
            return self._chat_model

        if self._provider == "gemini":
            api_key = self._settings.gemini_api_key
            if api_key is None or not api_key.get_secret_value().strip():
                raise LLMConfigurationError(
                    "GEMINI_API_KEY is not configured. Set it in the environment before invoking the LLM."
                )
            logger.info(
                "Initializing ChatGoogleGenerativeAI",
                extra={"provider": "gemini", "model": self._model_name},
            )
            try:
                self._chat_model = ChatGoogleGenerativeAI(
                    model=self._model_name,
                    google_api_key=api_key.get_secret_value(),
                    temperature=self._temperature,
                    timeout=self._timeout,
                    max_retries=self._max_retries,
                )
            except Exception as exc:
                logger.warning(
                    "Chat model initialization failed",
                    extra={
                        "provider": "gemini",
                        "model": self._model_name,
                        "error_type": type(exc).__name__,
                    },
                )
                raise LLMInvocationError("Failed to initialize Gemini chat model.") from None
            return self._chat_model

        raise LLMConfigurationError(f"Unsupported LLM provider '{self._provider}'.")

    def _build_structured_model(self, model: BaseChatModel, schema: type[T]) -> Any:
        """Bind structured output schema using provider-appropriate options."""
        if self._provider == "groq":
            return model.with_structured_output(schema, method="json_mode")
        return model.with_structured_output(schema)

    def _prepare_messages(
        self, messages: list[BaseMessage], schema: type[T]
    ) -> list[BaseMessage]:
        """Inject JSON schema instructions for Groq json_mode without mutating caller messages."""
        if self._provider != "groq":
            return messages

        format_instructions = PydanticOutputParser(
            pydantic_object=schema
        ).get_format_instructions()
        copied_messages = list(messages)
        if copied_messages and isinstance(copied_messages[0], SystemMessage):
            existing_content = copied_messages[0].content
            merged_content = (
                f"{existing_content}\n\n{format_instructions}"
                if isinstance(existing_content, str) and existing_content.strip()
                else format_instructions
            )
            copied_messages[0] = SystemMessage(content=merged_content)
        else:
            copied_messages.insert(0, SystemMessage(content=format_instructions))
        return copied_messages

    def _validate_structured_result(self, result: Any, schema: type[T]) -> T:
        """Validate provider output deterministically against the Pydantic schema."""
        if schema.__name__ == "IncidentResponseResult":
            if isinstance(result, dict):
                tasks = result.get("tasks")
                if isinstance(tasks, list):
                    for task in tasks:
                        if isinstance(task, dict) and "suggested_sla_hours" in task:
                            sla = task["suggested_sla_hours"]
                            if sla is not None and (
                                isinstance(sla, bool) or not isinstance(sla, int)
                            ):
                                raise ValueError(
                                    "suggested_sla_hours must be an integer or null."
                                )
            elif isinstance(result, schema):
                for task in getattr(result, "tasks", []):
                    sla = getattr(task, "suggested_sla_hours", None)
                    if sla is not None and (
                        isinstance(sla, bool)
                        or not isinstance(sla, int)
                        or sla < 1
                        or sla > 8760
                    ):
                        raise ValueError(
                            "suggested_sla_hours must be an integer between 1 and 8760, or null."
                        )
                return schema.model_validate(result.model_dump())

        if isinstance(result, schema):
            return result
        return schema.model_validate(result)

    def invoke_structured(
        self,
        messages: list[BaseMessage],
        schema: type[T],
    ) -> T:
        """Invoke the chat model with structured Pydantic output validation."""
        model = self.get_chat_model()
        try:
            structured_model = self._build_structured_model(model, schema)
            prepared_messages = self._prepare_messages(messages, schema)
            result: Any = structured_model.invoke(prepared_messages)
            return self._validate_structured_result(result, schema)
        except LLMServiceError:
            raise
        except Exception as exc:
            status_code, provider_error_code = _extract_safe_provider_error_meta(exc)
            logger.warning(
                "Structured LLM invocation failed | provider=%s schema=%s error_type=%s status_code=%s provider_error_code=%s",
                self._provider,
                schema.__name__,
                type(exc).__name__,
                status_code,
                provider_error_code,
            )
            raise LLMInvocationError(
                f"Structured LLM invocation failed for {schema.__name__}."
            ) from None

    async def ainvoke_structured(
        self,
        messages: list[BaseMessage],
        schema: type[T],
    ) -> T:
        """Asynchronously invoke the chat model with structured Pydantic output validation."""
        model = self.get_chat_model()
        try:
            structured_model = self._build_structured_model(model, schema)
            prepared_messages = self._prepare_messages(messages, schema)
            result: Any = await structured_model.ainvoke(prepared_messages)
            return self._validate_structured_result(result, schema)
        except LLMServiceError:
            raise
        except Exception as exc:
            status_code, provider_error_code = _extract_safe_provider_error_meta(exc)
            logger.warning(
                "Async structured LLM invocation failed | provider=%s schema=%s error_type=%s status_code=%s provider_error_code=%s",
                self._provider,
                schema.__name__,
                type(exc).__name__,
                status_code,
                provider_error_code,
            )
            raise LLMInvocationError(
                f"Async structured LLM invocation failed for {schema.__name__}."
            ) from None
