"""Centralized LLM service for the KRYPTRION LangGraph AI Engine.

Currently uses Google Gemini (`langchain-google-genai`) via `app/config.py`.
Structured with a provider abstraction ready for future migration to Groq API
(`openai/gpt-oss-20b`) without modifying `app/config.py` in this phase.
"""

from typing import Any, Literal, TypeVar

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import BaseMessage
from langchain_google_genai import ChatGoogleGenerativeAI
from pydantic import BaseModel

from app.config import Settings, get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)

LLMProvider = Literal["gemini", "groq"]
DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"

T = TypeVar("T", bound=BaseModel)


class LLMServiceError(Exception):
    """Base exception for LLM service failures."""


class LLMConfigurationError(LLMServiceError):
    """Raised when required LLM provider configuration or API key is missing."""


class LLMInvocationError(LLMServiceError):
    """Raised when an LLM call or structured output parsing fails."""


class LLMService:
    """Centralized wrapper for chat model creation and structured output invocation."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        provider: LLMProvider = "gemini",
        model_name: str | None = None,
        temperature: float = 0.0,
        timeout: float = 30.0,
        max_retries: int = 2,
        chat_model: BaseChatModel | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._provider: LLMProvider = provider
        self._temperature = temperature
        self._timeout = timeout
        self._max_retries = max_retries
        self._chat_model = chat_model

        if model_name is not None and model_name.strip():
            self._model_name = model_name.strip()
        elif provider == "groq":
            self._model_name = DEFAULT_GROQ_MODEL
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
        if self._provider == "gemini":
            key = self._settings.gemini_api_key
            return key is not None and bool(key.get_secret_value().strip())
        return False

    def get_chat_model(self) -> BaseChatModel:
        """Return the configured LangChain chat model or raise LLMConfigurationError."""
        if self._chat_model is not None:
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
            self._chat_model = ChatGoogleGenerativeAI(
                model=self._model_name,
                google_api_key=api_key.get_secret_value(),
                temperature=self._temperature,
                timeout=self._timeout,
                max_retries=self._max_retries,
            )
            return self._chat_model

        if self._provider == "groq":
            raise LLMConfigurationError(
                f"Groq provider (target model '{DEFAULT_GROQ_MODEL}') is not yet enabled in configuration."
            )

        raise LLMConfigurationError(f"Unsupported LLM provider '{self._provider}'.")

    def invoke_structured(
        self,
        messages: list[BaseMessage],
        schema: type[T],
    ) -> T:
        """Invoke the chat model with structured Pydantic output validation."""
        model = self.get_chat_model()
        try:
            structured_model = model.with_structured_output(schema)
            result: Any = structured_model.invoke(messages)
            if isinstance(result, schema):
                return result
            return schema.model_validate(result)
        except LLMServiceError:
            raise
        except Exception as exc:
            logger.warning(
                "Structured LLM invocation failed",
                extra={"provider": self._provider, "schema": schema.__name__},
            )
            raise LLMInvocationError(
                f"Structured LLM invocation failed for {schema.__name__}: {exc}"
            ) from exc

    async def ainvoke_structured(
        self,
        messages: list[BaseMessage],
        schema: type[T],
    ) -> T:
        """Asynchronously invoke the chat model with structured Pydantic output validation."""
        model = self.get_chat_model()
        try:
            structured_model = model.with_structured_output(schema)
            result: Any = await structured_model.ainvoke(messages)
            if isinstance(result, schema):
                return result
            return schema.model_validate(result)
        except LLMServiceError:
            raise
        except Exception as exc:
            logger.warning(
                "Async structured LLM invocation failed",
                extra={"provider": self._provider, "schema": schema.__name__},
            )
            raise LLMInvocationError(
                f"Async structured LLM invocation failed for {schema.__name__}: {exc}"
            ) from exc
