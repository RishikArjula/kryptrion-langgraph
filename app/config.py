"""Centralized application configuration for the KRYPTRION LangGraph AI Engine."""

from functools import lru_cache
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        hide_input_in_errors=True,
    )

    # Application
    app_name: str = Field(default="KRYPTRION LangGraph AI Engine")
    app_env: Literal["development", "staging", "production", "test"] = Field(
        default="development"
    )
    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default=8000, ge=1, le=65535)

    # LLM Provider & Groq
    llm_provider: Literal["gemini", "groq"] = Field(default="groq")
    groq_api_key: SecretStr | None = Field(default=None)
    groq_model: str = Field(default="openai/gpt-oss-20b")

    # Google Gemini (backward-compatible)
    gemini_api_key: SecretStr | None = Field(default=None)
    gemini_model: str = Field(default="gemini-2.5-flash")

    # API Security
    api_secret: SecretStr | None = Field(default=None)
    jwt_issuer: str = Field(default="kryptrion-backend", min_length=1, max_length=256)
    jwt_audience: str = Field(default="kryptrion-langgraph", min_length=1, max_length=256)
    jwt_max_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    jwt_clock_skew_seconds: int = Field(default=30, ge=0, le=120)

    # Logging
    log_level: str = Field(default="INFO")

    # LangGraph Persistence
    checkpoint_db_path: str = Field(default="./checkpoints.db")

    # Threat Intelligence
    virustotal_api_key: SecretStr | None = Field(default=None)
    abuseipdb_api_key: SecretStr | None = Field(default=None)

    # Future KRYPTRION Integration
    kryptrion_backend_url: str | None = Field(default=None)

    # Supabase PostgreSQL Persistence (optional; server-side only)
    database_url: SecretStr | None = Field(default=None)
    database_pool_min_size: int = Field(default=1, ge=1, le=50)
    database_pool_max_size: int = Field(default=5, ge=1, le=100)
    database_connect_timeout_seconds: int = Field(default=10, ge=1, le=60)
    database_ssl_mode: Literal[
        "disable", "allow", "prefer", "require", "verify-ca", "verify-full"
    ] = Field(default="require")

    @field_validator("log_level", mode="before")
    @classmethod
    def normalize_log_level(cls, value: str) -> str:
        """Normalize and validate logging level names."""
        normalized = str(value).strip().upper()
        valid_levels = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"}
        if normalized not in valid_levels:
            raise ValueError(f"Invalid log_level '{value}'. Must be one of {sorted(valid_levels)}.")
        return normalized

    @field_validator("llm_provider", mode="before")
    @classmethod
    def normalize_llm_provider(cls, value: str | None) -> str:
        """Normalize LLM provider name before Literal validation."""
        if not isinstance(value, str):
            raise ValueError("llm_provider must be a string.")
        return value.strip().lower()

    @field_validator("groq_model", mode="before")
    @classmethod
    def default_groq_model_if_empty(cls, value: str | None) -> str:
        """Fall back to default Groq model when env var is blank."""
        if value is None or not str(value).strip():
            return "openai/gpt-oss-20b"
        return str(value).strip()

    @field_validator("gemini_model", mode="before")
    @classmethod
    def default_gemini_model_if_empty(cls, value: str | None) -> str:
        """Fall back to default Gemini model when env var is blank."""
        if value is None or not str(value).strip():
            return "gemini-2.5-flash"
        return str(value).strip()

    @field_validator("jwt_issuer", "jwt_audience", mode="before")
    @classmethod
    def strip_non_empty_jwt_setting(cls, value: str | None, info) -> str:
        """Strip whitespace and reject empty JWT issuer/audience values."""
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{info.field_name} must not be empty or whitespace-only.")
        return value.strip()

    @field_validator(
        "groq_api_key",
        "gemini_api_key",
        "api_secret",
        "virustotal_api_key",
        "abuseipdb_api_key",
        "kryptrion_backend_url",
        "database_url",
        mode="before",
    )
    @classmethod
    def empty_string_to_none(cls, value: str | SecretStr | None) -> str | SecretStr | None:
        """Treat empty or whitespace-only string environment variables as unset (None)."""
        if isinstance(value, str) and not value.strip():
            return None
        if isinstance(value, SecretStr) and not value.get_secret_value().strip():
            return None
        return value

    @field_validator("api_secret")
    @classmethod
    def validate_api_secret_length(cls, value: SecretStr | None) -> SecretStr | None:
        """Require any configured non-empty api_secret to be at least 32 UTF-8 bytes."""
        if value is None:
            return None
        if len(value.get_secret_value().encode("utf-8")) < 32:
            raise ValueError("api_secret must be at least 32 UTF-8 bytes.")
        return value

    @field_validator("kryptrion_backend_url")
    @classmethod
    def validate_backend_url(cls, value: str | None) -> str | None:
        """Validate KRYPTRION_BACKEND_URL when set (HTTP/HTTPS with valid hostname)."""
        if value is None:
            return None
        candidate = value.strip()
        if any(c.isspace() for c in candidate):
            raise ValueError("kryptrion_backend_url must not contain whitespace.")
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValueError("kryptrion_backend_url must use http or https with a valid host.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError(
                "kryptrion_backend_url must not contain embedded credentials."
            )
        if not parsed.hostname:
            raise ValueError("kryptrion_backend_url must include a valid hostname.")
        host_port_part = parsed.netloc.rsplit("@", 1)[-1]
        if host_port_part.endswith(":"):
            raise ValueError("kryptrion_backend_url must not end with an empty port.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("kryptrion_backend_url contains a malformed port.") from exc
        if port is not None and port == 0:
            raise ValueError("kryptrion_backend_url port 0 is invalid.")
        return candidate

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: SecretStr | None) -> SecretStr | None:
        """Validate DATABASE_URL scheme, host, and port without revealing credentials."""
        if value is None:
            return None
        candidate = value.get_secret_value().strip()
        if any(c.isspace() for c in candidate):
            raise ValueError("database_url must not contain whitespace.")
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in {"postgresql", "postgres"} or not parsed.netloc:
            raise ValueError("database_url must use postgresql or postgres scheme with a valid host.")
        if not parsed.hostname:
            raise ValueError("database_url must include a valid hostname.")
        host_port_part = parsed.netloc.rsplit("@", 1)[-1]
        if host_port_part.endswith(":"):
            raise ValueError("database_url must not end with an empty port.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("database_url contains a malformed port.") from exc
        if port is not None and port == 0:
            raise ValueError("database_url port 0 is invalid.")
        return SecretStr(candidate)

    @model_validator(mode="after")
    def validate_database_pool_bounds(self) -> "Settings":
        """Ensure database_pool_max_size is greater than or equal to min_size."""
        if self.database_pool_max_size < self.database_pool_min_size:
            raise ValueError("database_pool_max_size must be >= database_pool_min_size.")
        return self

    @model_validator(mode="after")
    def require_api_secret_in_production(self) -> "Settings":
        """Require API_SECRET, DATABASE_URL, secure DB TLS, and active LLM key in production."""
        if self.app_env == "production":
            if self.api_secret is None or not self.api_secret.get_secret_value().strip():
                raise ValueError("api_secret must be set when app_env is 'production'.")
            if self.database_url is None or not self.database_url.get_secret_value().strip():
                raise ValueError("database_url must be set when app_env is 'production'.")
            if self.database_ssl_mode not in {"require", "verify-ca", "verify-full"}:
                raise ValueError(
                    "database_ssl_mode must be 'require', 'verify-ca', or 'verify-full' "
                    "when app_env is 'production'."
                )
            if self.llm_provider == "groq" and (
                self.groq_api_key is None or not self.groq_api_key.get_secret_value().strip()
            ):
                raise ValueError(
                    "groq_api_key must be set when app_env is 'production' and llm_provider is 'groq'."
                )
            if self.llm_provider == "gemini" and (
                self.gemini_api_key is None or not self.gemini_api_key.get_secret_value().strip()
            ):
                raise ValueError(
                    "gemini_api_key must be set when app_env is 'production' and llm_provider is 'gemini'."
                )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
