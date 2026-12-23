"""Centralized logging configuration with best-effort secret redaction.

Limitations:
    Pattern-based redaction catches common credential formats (key/value pairs,
    JSON fields, Authorization headers, JWTs, URL userinfo, and Google API keys),
    but cannot guarantee detection of every possible unstructured or encoded
    secret. Sensitive values should still be wrapped in `SecretStr` and kept out
    of log calls at the source.
"""

import logging
import re
import sys
import time
from collections.abc import Mapping
from typing import Any


_SENSITIVE_KEY_RE = re.compile(
    r"(?i)^(?:.*[_-])?(?:api[_-]?key|api[_-]?secret|access[_-]?token|refresh[_-]?token|"
    r"client[_-]?secret|private[_-]?key|signing[_-]?key|jwt|secret|token|password|"
    r"passwd|pgpassword|database[_-]?url|postgres[_-]?url|dsn|authorization|bearer|"
    r"credential|x-api-key)$"
)

_STANDARD_RECORD_ATTRS = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "message",
        "asctime",
        "taskName",
    }
)


class SecretRedactingFilter(logging.Filter):
    """Redact common secret patterns from log records without mutating caller objects."""

    _PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
        # JSON-style "key": "value"
        (
            re.compile(
                r'(?i)(["\'](?:(?:groq|gemini)[_-]?api[_-]?key|api[_-]?key|api[_-]?secret|'
                r'access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|'
                r'signing[_-]?key|jwt|x-api-key|authorization|token|password|passwd|pgpassword|'
                r'database[_-]?url|postgres[_-]?url|dsn|secret)'
                r'["\']\s*:\s*["\'])([^"\']+)(["\'])'
            ),
            r"\1[REDACTED]\3",
        ),
        # Authorization: Bearer <token> or Basic <token>
        (
            re.compile(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9\-._~+/]+=*)"),
            r"\1 [REDACTED]",
        ),
        # key=value or key: value
        (
            re.compile(
                r"(?i)\b((?:(?:groq|gemini)[_-]?)?api[_-]?key|api[_-]?secret|access[_-]?token|refresh[_-]?token|"
                r"client[_-]?secret|private[_-]?key|signing[_-]?key|jwt|x-api-key|"
                r"authorization|token|password|passwd|pgpassword|database[_-]?url|postgres[_-]?url|dsn|secret)"
                r"(\s*[:=]\s*)([^\s,;\"'\]\}]+)"
            ),
            r"\1\2[REDACTED]",
        ),
        # URL / PostgreSQL DSN embedded credentials: scheme://user:pass@host
        (
            re.compile(r"(?i)((?:https?|postgres(?:ql)?)://[^:\s/@]+:)([^@\s/]+)(@)"),
            r"\1[REDACTED]\3",
        ),
        # JWT compact serialization (header.payload.signature)
        (
            re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b"),
            "[REDACTED_JWT]",
        ),
        # Groq API keys
        (
            re.compile(r"\bgsk_[0-9A-Za-z\-_]{20,}\b"),
            "[REDACTED_GROQ_KEY]",
        ),
        # Google API keys
        (
            re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
            "[REDACTED_GOOGLE_KEY]",
        ),
    )

    def filter(self, record: logging.LogRecord) -> bool:
        """Sanitize record message, args, and extra attributes into new objects."""
        if isinstance(record.msg, (str, Mapping, list, tuple)):
            record.msg = self._sanitize_value(record.msg)
        if record.args:
            record.args = self._sanitize_value(record.args)
        for attr in list(record.__dict__.keys()):
            if attr not in _STANDARD_RECORD_ATTRS:
                record.__dict__[attr] = self._sanitize_value(
                    record.__dict__[attr], key_name=attr
                )
        return True

    @classmethod
    def redact_text(cls, text: str) -> str:
        """Apply regex-based redaction to a string."""
        sanitized = text
        for pattern, replacement in cls._PATTERNS:
            sanitized = pattern.sub(replacement, sanitized)
        return sanitized

    @classmethod
    def _sanitize_value(cls, value: Any, *, key_name: str | None = None) -> Any:
        """Recursively sanitize mappings, lists, tuples, and strings without mutation."""
        if key_name is not None and _SENSITIVE_KEY_RE.match(key_name):
            return "[REDACTED]"
        if isinstance(value, str):
            return cls.redact_text(value)
        if isinstance(value, Mapping):
            return {
                k: cls._sanitize_value(v, key_name=str(k))
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [cls._sanitize_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(cls._sanitize_value(item) for item in value)
        return value


class RedactingFormatter(logging.Formatter):
    """UTC formatter that also redacts formatted exception tracebacks."""

    converter = time.gmtime

    def format(self, record: logging.LogRecord) -> str:
        formatted = super().format(record)
        return SecretRedactingFilter.redact_text(formatted)


def configure_logging(log_level: str = "INFO") -> None:
    """Configure root logger for the KRYPTRION LangGraph AI Engine."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    formatter = RedactingFormatter(
        fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )

    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(formatter)
        handler.addFilter(SecretRedactingFilter())
        root_logger.addHandler(handler)
    else:
        for handler in root_logger.handlers:
            handler.setFormatter(formatter)
            if not any(isinstance(f, SecretRedactingFilter) for f in handler.filters):
                handler.addFilter(SecretRedactingFilter())


def get_logger(name: str) -> logging.Logger:
    """Return a module-scoped logger."""
    return logging.getLogger(name)
