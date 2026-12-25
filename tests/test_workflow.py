"""Tests for Phase 1 Step 1: configuration, logging, shared schemas, and graph state."""

import logging
import math
from datetime import datetime, timezone

import pytest
from langgraph.graph import StateGraph
from pydantic import ValidationError

from app.config import Settings, get_settings
from app.graph.state import SOCGraphState, create_initial_state
from app.logging_config import (
    RedactingFormatter,
    SecretRedactingFilter,
    configure_logging,
    get_logger,
)
from app.schemas import (
    ActionCategory,
    AgentError,
    AlertPayload,
    ConfidenceLevel,
    EvidenceItem,
    IncidentResponseResult,
    IndicatorEnrichment,
    IndicatorType,
    InvestigationFinding,
    InvestigationResult,
    LookupStatus,
    MitreMapping,
    ReputationVerdict,
    ResponseTask,
    SeverityLevel,
    ThreatIntelResult,
    TrustedUserContext,
    UserRole,
    WorkflowAction,
    WorkflowStatus,
)


@pytest.fixture(autouse=True)
def _isolate_settings_and_logging():
    """Clear cached settings and restore root logger handlers/level around each test."""
    get_settings.cache_clear()
    root_logger = logging.getLogger()
    orig_handlers = list(root_logger.handlers)
    orig_level = root_logger.level
    yield
    get_settings.cache_clear()
    root_logger.handlers = orig_handlers
    root_logger.setLevel(orig_level)


def test_settings_defaults_and_empty_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Empty env strings for secrets should normalize to None and defaults apply."""
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("GROQ_MODEL", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("API_SECRET", "   ")
    monkeypatch.setenv("GEMINI_MODEL", "")
    monkeypatch.setenv("LOG_LEVEL", "debug")

    settings = Settings(_env_file=None)
    assert settings.app_name == "KRYPTRION LangGraph AI Engine"
    assert settings.llm_provider == "groq"
    assert settings.groq_api_key is None
    assert settings.groq_model == "openai/gpt-oss-20b"
    assert settings.gemini_api_key is None
    assert settings.api_secret is None
    assert settings.gemini_model == "gemini-2.5-flash"
    assert settings.log_level == "DEBUG"

    with pytest.raises(ValidationError):
        Settings(_env_file=None, llm_provider="unsupported_provider")


def test_settings_masks_secrets_in_repr() -> None:
    """SecretStr fields must not expose raw credential values in string output."""
    settings = Settings(
        _env_file=None,
        groq_api_key="gsk_test_fake_groq_secret_key_1234567890",
        gemini_api_key="super-secret-gemini-key",
        api_secret="super-secret-api-token-32-bytes-min",
    )
    rendered = repr(settings)
    assert "gsk_test_fake_groq_secret_key_1234567890" not in rendered
    assert "super-secret-gemini-key" not in rendered
    assert "super-secret-api-token-32-bytes-min" not in rendered
    assert get_settings() is get_settings()


def test_settings_rejects_invalid_log_level() -> None:
    """Invalid log levels should raise a Pydantic ValidationError."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, log_level="VERBOSE")


def test_settings_production_secret_and_backend_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """Production requires api_secret, database_url, secure TLS, and active LLM key."""
    # Production without api_secret fails
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="production", api_secret=None)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="production", api_secret="   ")
    # Production without database_url fails
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="production",
            api_secret="prod-secret-value-at-least-32-bytes",
            database_url=None,
        )

    # Valid production config succeeds
    prod = Settings(
        _env_file=None,
        app_env="production",
        api_secret="prod-secret-value-at-least-32-bytes",
        groq_api_key="gsk_test_placeholder_groq_key_123",
        database_url="postgresql://kryptrion:test-pw@db.example.local:5432/postgres",
        kryptrion_backend_url="https://api.kryptrion.local:8443",
    )
    assert prod.app_env == "production"
    assert prod.kryptrion_backend_url == "https://api.kryptrion.local:8443"

    # Valid HTTP URL and HTTPS URL with path
    dev = Settings(_env_file=None, kryptrion_backend_url="http://127.0.0.1:3000")
    assert dev.kryptrion_backend_url == "http://127.0.0.1:3000"
    api_url = Settings(_env_file=None, kryptrion_backend_url="https://example.com:8443/api")
    assert api_url.kryptrion_backend_url == "https://example.com:8443/api"

    # Invalid backend URLs rejected (including embedded credentials)
    for bad_url in (
        "ftp://backend.local",
        "not-a-url",
        "https://backend.local:99999",
        "https://backend.local:/api",
        "https://backend.local/with space",
        "http://user:password@example.com",
        "https://user@example.com",
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, kryptrion_backend_url=bad_url)

    # Cached get_settings isolation
    monkeypatch.setenv("APP_NAME", "Isolated Test Engine")
    get_settings.cache_clear()
    assert get_settings().app_name == "Isolated Test Engine"


@pytest.mark.parametrize("insecure_ssl_mode", ["disable", "allow", "prefer"])
def test_production_rejects_insecure_database_ssl_mode_without_leaking_dsn(
    insecure_ssl_mode: str,
) -> None:
    """Production rejects non-enforcing database_ssl_mode and never exposes DSN credentials."""
    secret_dsn = "postgresql://kryptrion:super-secret-db-pw@db.example.local:5432/postgres"
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            _env_file=None,
            app_env="production",
            api_secret="prod-secret-value-at-least-32-bytes",
            groq_api_key="gsk_test_placeholder_groq_key_123",
            database_url=secret_dsn,
            database_ssl_mode=insecure_ssl_mode,  # type: ignore[arg-type]
        )
    assert "super-secret-db-pw" not in str(exc_info.value)
    assert "db.example.local" not in str(exc_info.value)


@pytest.mark.parametrize("secure_ssl_mode", ["require", "verify-ca", "verify-full"])
def test_production_accepts_secure_database_ssl_modes(secure_ssl_mode: str) -> None:
    """Production accepts TLS-enforcing database_ssl_mode values."""
    prod = Settings(
        _env_file=None,
        app_env="production",
        api_secret="prod-secret-value-at-least-32-bytes",
        groq_api_key="gsk_test_placeholder_groq_key_123",
        database_url="postgresql://kryptrion:test-pw@db.example.local:5432/postgres",
        database_ssl_mode=secure_ssl_mode,  # type: ignore[arg-type]
    )
    assert prod.database_ssl_mode == secure_ssl_mode


def test_production_requires_active_llm_provider_key_only() -> None:
    """Production requires the key for the active LLM provider without requiring inactive keys."""
    base_kwargs = {
        "_env_file": None,
        "app_env": "production",
        "api_secret": "prod-secret-value-at-least-32-bytes",
        "database_url": "postgresql://kryptrion:test-pw@db.example.local:5432/postgres",
    }

    # Groq active: missing/blank groq_api_key fails, gemini_api_key not required
    with pytest.raises(ValidationError):
        Settings(**base_kwargs, llm_provider="groq", groq_api_key=None)
    with pytest.raises(ValidationError):
        Settings(**base_kwargs, llm_provider="groq", groq_api_key="   ")
    groq_ok = Settings(
        **base_kwargs,
        llm_provider="groq",
        groq_api_key="gsk_test_placeholder_groq_key_123",
        gemini_api_key=None,
    )
    assert groq_ok.llm_provider == "groq"

    # Gemini active: missing/blank gemini_api_key fails, groq_api_key not required
    with pytest.raises(ValidationError):
        Settings(**base_kwargs, llm_provider="gemini", gemini_api_key=None)
    with pytest.raises(ValidationError):
        Settings(**base_kwargs, llm_provider="gemini", gemini_api_key="   ")
    gemini_ok = Settings(
        **base_kwargs,
        llm_provider="gemini",
        gemini_api_key="AIzaSyTestPlaceholderKey123",
        groq_api_key=None,
    )
    assert gemini_ok.llm_provider == "gemini"

    # Development remains backward-compatible with disabled SSL and unset LLM keys
    dev = Settings(
        _env_file=None,
        app_env="development",
        database_ssl_mode="disable",
        groq_api_key=None,
        gemini_api_key=None,
    )
    assert dev.app_env == "development"


def test_logging_redacts_secrets_and_avoids_duplicate_handlers() -> None:
    """SecretRedactingFilter should mask credentials and avoid duplicate root handlers."""
    root_logger = logging.getLogger()
    initial_count = len(root_logger.handlers)
    configure_logging("INFO")
    count_after_first = len(root_logger.handlers)
    configure_logging("DEBUG")
    assert len(root_logger.handlers) == count_after_first
    assert count_after_first >= initial_count

    log_filter = SecretRedactingFilter()
    record = logging.LogRecord(
        name="kryptrion.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Connecting with api_key=mysecret123 and bearer token_xyz",
        args=(),
        exc_info=None,
    )
    assert log_filter.filter(record) is True
    assert "mysecret123" not in record.msg
    assert "token_xyz" not in record.msg
    assert "[REDACTED]" in record.msg
    assert get_logger("kryptrion.test").name == "kryptrion.test"

    # Groq gsk_ keys and groq_api_key fields are redacted alongside Gemini keys
    groq_sample = (
        "groq_api_key=raw-eq-val "
        '{"groq_api_key": "raw-groq-val"} '
        "gsk_testFakeGroqKeyValue1234567890 AIzaSyFakeGoogleKeyValue123456"
    )
    redacted_groq = SecretRedactingFilter.redact_text(groq_sample)
    assert "raw-eq-val" not in redacted_groq
    assert "raw-groq-val" not in redacted_groq
    assert "gsk_testFakeGroqKeyValue1234567890" not in redacted_groq
    assert "AIzaSyFakeGoogleKeyValue123456" not in redacted_groq
    assert "[REDACTED_GROQ_KEY]" in redacted_groq
    assert "[REDACTED_GOOGLE_KEY]" in redacted_groq


def test_logging_redacts_nested_args_without_mutation_and_redacts_tracebacks() -> None:
    """Nested dict/list args must be redacted without mutating caller objects, and tracebacks redacted."""
    original_payload = {
        "user": "analyst-1",
        "api_key": "raw-secret-key",
        "nested": [{"password": "my-password"}, "https://svc:topsecret@api.example.com/v1"],
    }
    log_filter = SecretRedactingFilter()
    record = logging.LogRecord(
        name="kryptrion.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg='Request failed: {"token": "abc123"} payload=%s',
        args=(original_payload,),
        exc_info=None,
    )
    assert log_filter.filter(record) is True

    # Caller's original dict must remain untouched.
    assert original_payload["api_key"] == "raw-secret-key"
    assert original_payload["nested"][0]["password"] == "my-password"

    sanitized_arg = record.args
    assert isinstance(sanitized_arg, dict)
    assert sanitized_arg["api_key"] == "[REDACTED]"
    assert sanitized_arg["nested"][0]["password"] == "[REDACTED]"
    assert "topsecret" not in sanitized_arg["nested"][1]
    assert "abc123" not in record.msg

    # Also verify tuple args containing a dict do not mutate the original dict.
    tuple_record = logging.LogRecord(
        name="kryptrion.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Event %s with %s",
        args=("login", original_payload),
        exc_info=None,
    )
    assert log_filter.filter(tuple_record) is True
    assert tuple_record.args[1]["api_key"] == "[REDACTED]"
    assert original_payload["api_key"] == "raw-secret-key"

    # Verify RedactingFormatter redacts secrets inside exception tracebacks and formats UTC.
    formatter = RedactingFormatter(
        "%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
    try:
        raise RuntimeError("Upstream call failed with Bearer eyJhbGciOiJIUzI1NiJ9.secret")
    except RuntimeError:
        import sys

        exc_record = logging.LogRecord(
            name="kryptrion.test",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="Unhandled exception",
            args=(),
            exc_info=sys.exc_info(),
        )
    formatted = formatter.format(exc_record)
    assert "eyJhbGciOiJIUzI1NiJ9.secret" not in formatted
    assert "Bearer [REDACTED]" in formatted

    expected_utc_prefix = datetime.fromtimestamp(exc_record.created, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    assert formatted.startswith(expected_utc_prefix)

    # Verify structured LogRecord extra attributes are redacted while operational IDs remain intact.
    extra_record = logging.LogRecord(
        name="kryptrion.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Structured event",
        args=(),
        exc_info=None,
    )
    extra_record.session_id = "sess-12345"
    extra_record.request_id = "req-999"
    extra_record.signing_key = "super-signing-secret"
    extra_record.client_secret = "super-client-secret"
    extra_record.jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
    assert log_filter.filter(extra_record) is True
    assert extra_record.session_id == "sess-12345"
    assert extra_record.request_id == "req-999"
    assert extra_record.signing_key == "[REDACTED]"
    assert extra_record.client_secret == "[REDACTED]"
    assert extra_record.jwt == "[REDACTED]"

    # Repeated configure_logging does not duplicate filters on existing handlers.
    configure_logging("INFO")
    configure_logging("DEBUG")
    for h in logging.getLogger().handlers:
        redacting_filters = [f for f in h.filters if isinstance(f, SecretRedactingFilter)]
        assert len(redacting_filters) == 1


def test_trusted_user_context_forbids_extra_fields() -> None:
    """TrustedUserContext must reject unexpected fields, whitespace-only IDs, and mutations."""
    ctx = TrustedUserContext(
        user_id="  usr-1  ",
        role=UserRole.SOC_ANALYST,
        tenant_id="  tenant-abc  ",
        permissions=["  investigate:read  "],
    )
    assert ctx.user_id == "usr-1"
    assert ctx.tenant_id == "tenant-abc"
    assert ctx.permissions == ("investigate:read",)
    assert isinstance(ctx.permissions, tuple)
    assert ctx.role == UserRole.SOC_ANALYST

    with pytest.raises(AttributeError):
        ctx.permissions.append("admin:all")  # type: ignore[attr-defined]

    with pytest.raises(ValidationError):
        TrustedUserContext(
            user_id="usr-1",
            role=UserRole.SOC_ANALYST,
            tenant_id="tenant-abc",
            permissions=["investigate:read", "investigate:read"],
        )

    with pytest.raises(ValidationError):
        ctx.role = UserRole.SUPER_ADMIN  # type: ignore[misc]

    for bad_id in ("   ", "\t\n"):
        with pytest.raises(ValidationError):
            TrustedUserContext(
                user_id=bad_id,
                role=UserRole.SOC_ANALYST,
                tenant_id="tenant-abc",
            )
        with pytest.raises(ValidationError):
            TrustedUserContext(
                user_id="usr-1",
                role=UserRole.SOC_ANALYST,
                tenant_id=bad_id,
            )

    with pytest.raises(ValidationError):
        TrustedUserContext(
            user_id="usr-1",
            role=UserRole.SOC_ANALYST,
            tenant_id="tenant-abc",
            permissions=["   "],
        )

    with pytest.raises(ValidationError):
        TrustedUserContext(
            user_id="usr-1",
            role=UserRole.SOC_ANALYST,
            tenant_id="tenant-abc",
            unexpected="field",
        )


def test_alert_payload_ignores_untrusted_privilege_fields() -> None:
    """Alert payloads must ignore injected authorization fields like role/tenant_id."""
    alert = AlertPayload(
        alert_id="ALT-001",
        title="Suspicious PowerShell Execution",
        description="Encoded command observed",
        severity=SeverityLevel.HIGH,
        source="endpoint",
        evidence=[EvidenceItem(evidence_id="ev-1", summary="powershell.exe -enc ...")],
        role="super_admin",
        tenant_id="other-tenant",
        permissions=["admin:*"],
    )
    assert alert.severity == SeverityLevel.HIGH
    assert not hasattr(alert, "role")
    assert not hasattr(alert, "tenant_id")
    assert not hasattr(alert, "permissions")


def test_alert_payload_requires_id_title_and_severity() -> None:
    """Missing, whitespace-only, oversized, or deeply nested alert fields must fail validation."""
    with pytest.raises(ValidationError):
        AlertPayload(alert_id="", title="Missing ID", severity=SeverityLevel.LOW)

    with pytest.raises(ValidationError):
        AlertPayload(alert_id="   ", title="Valid Title", severity=SeverityLevel.LOW)

    with pytest.raises(ValidationError):
        AlertPayload(alert_id="ALT-002", title="  \t ", severity=SeverityLevel.LOW)

    # Collection-size limit on indicators
    with pytest.raises(ValidationError):
        AlertPayload(
            alert_id="ALT-003",
            title="Too many indicators",
            severity=SeverityLevel.MEDIUM,
            indicators=[f"192.0.2.{i}" for i in range(101)],
        )

    # Collection-size limit on evidence
    with pytest.raises(ValidationError):
        AlertPayload(
            alert_id="ALT-004",
            title="Too many evidence items",
            severity=SeverityLevel.MEDIUM,
            evidence=[f"ev-{i}" for i in range(101)],
        )

    # Deeply nested raw_event rejected
    deep: dict = {"leaf": "value"}
    for _ in range(7):
        deep = {"nested": deep}
    with pytest.raises(ValidationError):
        AlertPayload(
            alert_id="ALT-005",
            title="Deeply nested raw_event",
            severity=SeverityLevel.HIGH,
            raw_event=deep,
        )

    # Oversized nested string in evidence dict rejected
    with pytest.raises(ValidationError):
        AlertPayload(
            alert_id="ALT-006",
            title="Oversized evidence string",
            severity=SeverityLevel.HIGH,
            evidence=[{"payload": "x" * 5000}],
        )


def test_common_mitre_and_agent_error_validation() -> None:
    """MitreMapping and AgentError enforce format, whitespace, and timezone rules."""
    mapping = MitreMapping(
        tactic_id=" TA0002 ",
        tactic_name=" Execution ",
        technique_id=" T1059.001 ",
        technique_name=" PowerShell ",
        evidence_reference=" ev-1 ",
    )
    assert mapping.tactic_id == "TA0002"
    assert mapping.technique_id == "T1059.001"
    assert mapping.evidence_reference == "ev-1"

    for bad_tech in ("T123", "TA0002", "1059", "   "):
        with pytest.raises(ValidationError):
            MitreMapping(technique_id=bad_tech, technique_name="PowerShell")

    for bad_tactic in ("T1059", "TA123", "   "):
        with pytest.raises(ValidationError):
            MitreMapping(
                tactic_id=bad_tactic,
                technique_id="T1059",
                technique_name="PowerShell",
            )

    with pytest.raises(ValidationError):
        MitreMapping(technique_id="T1059", technique_name="   ")

    err = AgentError(
        agent=" soc_investigation ",
        error_type=" Timeout ",
        message=" Model timed out ",
    )
    assert err.agent == "soc_investigation"
    assert err.timestamp.tzinfo is not None

    with pytest.raises(ValidationError):
        AgentError(agent="   ", error_type="Timeout", message="msg")

    with pytest.raises(ValidationError):
        AgentError(
            agent="soc_investigation",
            error_type="Timeout",
            message="msg",
            timestamp=datetime(2026, 12, 21, 10, 0, 0),
        )


def test_alert_payload_ips_timestamps_nested_keys_and_floats() -> None:
    """AlertPayload and EvidenceItem validate IPs, aware timestamps, keys, floats, and unions."""
    aware_ts = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)
    valid_alert = AlertPayload(
        alert_id="ALT-400",
        title="Network Beacon",
        description="   ",
        severity=SeverityLevel.HIGH,
        timestamp=aware_ts,
        source_ip=" 192.0.2.5 ",
        destination_ip=" 2001:db8::10 ",
        hostname=" ws-01 ",
        evidence=[EvidenceItem(evidence_id=" ev-1 ", timestamp=aware_ts, summary=" log ")],
    )
    assert valid_alert.description == ""
    assert valid_alert.source_ip == "192.0.2.5"
    assert valid_alert.destination_ip == "2001:db8::10"
    assert valid_alert.hostname == "ws-01"

    # Invalid IPv4/IPv6
    for field in ("source_ip", "destination_ip"):
        with pytest.raises(ValidationError):
            AlertPayload(
                alert_id="ALT-401",
                title="Bad IP",
                severity=SeverityLevel.LOW,
                **{field: "999.999.1.1"},
            )

    # Naive timestamps rejected on alert and evidence
    naive_ts = datetime(2026, 12, 21, 10, 0, 0)
    with pytest.raises(ValidationError):
        AlertPayload(
            alert_id="ALT-402",
            title="Naive alert ts",
            severity=SeverityLevel.LOW,
            timestamp=naive_ts,
        )
    with pytest.raises(ValidationError):
        EvidenceItem(timestamp=naive_ts)

    # Whitespace-only optional text rejected
    with pytest.raises(ValidationError):
        AlertPayload(
            alert_id="ALT-403",
            title="Blank hostname",
            severity=SeverityLevel.LOW,
            hostname="   ",
        )

    # Blank and non-string nested dict keys rejected
    with pytest.raises(ValidationError):
        AlertPayload(
            alert_id="ALT-404",
            title="Blank nested key",
            severity=SeverityLevel.LOW,
            raw_event={"   ": "val"},
        )
    with pytest.raises(ValidationError):
        AlertPayload(
            alert_id="ALT-405",
            title="Non-string nested key",
            severity=SeverityLevel.LOW,
            raw_event={123: "val"},  # type: ignore[dict-item]
        )

    # Non-finite floats (NaN, Infinity) rejected
    for bad_float in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValidationError):
            AlertPayload(
                alert_id="ALT-406",
                title="Non-finite float",
                severity=SeverityLevel.LOW,
                raw_event={"score": bad_float},
            )

    # Malformed evidence union items rejected
    for bad_ev in ([123], ["   "], [{"raw_data": {"score": math.nan}}]):
        with pytest.raises(ValidationError):
            AlertPayload(
                alert_id="ALT-407",
                title="Malformed evidence",
                severity=SeverityLevel.LOW,
                evidence=bad_ev,
            )


def test_specialist_output_schemas() -> None:
    """Investigation, ThreatIntel, and IncidentResponse schemas validate cleanly."""
    investigation = InvestigationResult(
        alert_id="ALT-001",
        summary="Suspicious PowerShell execution observed on host WS-01.",
        original_severity=SeverityLevel.HIGH,
        recommended_severity=SeverityLevel.HIGH,
        recommended_priority="P2",
        findings=[
            InvestigationFinding(
                title="Encoded PowerShell command",
                description="Base64-encoded command line detected.",
                is_confirmed=True,
                evidence_references=["ev-1"],
                confidence=ConfidenceLevel.HIGH,
            )
        ],
        mitre_attack=[
            MitreMapping(
                tactic_id="TA0002",
                tactic_name="Execution",
                technique_id="T1059.001",
                technique_name="PowerShell",
                confidence=ConfidenceLevel.HIGH,
                evidence_reference="ev-1",
            )
        ],
        confidence=ConfidenceLevel.MEDIUM,
        uncertainty_and_limitations=["Parent process tree not available."],
    )
    assert investigation.original_severity == SeverityLevel.HIGH

    ti_result = ThreatIntelResult(
        indicators=[
            IndicatorEnrichment(
                indicator="203.0.113.42",
                indicator_type=IndicatorType.IP,
                reputation=ReputationVerdict.UNAVAILABLE,
                lookup_status=LookupStatus.UNAVAILABLE,
                source="VirusTotal",
                limitations=["API key not configured"],
            )
        ],
        sources=["VirusTotal"],
        unavailable_sources=["VirusTotal"],
    )
    assert ti_result.indicators[0].lookup_status == LookupStatus.UNAVAILABLE

    ir_result = IncidentResponseResult(
        related_alert_id="ALT-001",
        summary="Contain workstation pending analyst review.",
        recommendations=["Isolate WS-01 from corporate network pending approval."],
        tasks=[
            ResponseTask(
                task_id="TASK-001",
                title="Isolate workstation WS-01",
                description="Network-isolate WS-01 via EDR.",
                category=ActionCategory.CONTAINMENT,
                priority="P1",
                related_alert_id="ALT-001",
                requires_human_approval=True,
                is_destructive=True,
            )
        ],
    )
    assert ir_result.requires_human_approval is True
    assert ir_result.tasks[0].execution_status == "recommended"


def test_soc_graph_state_initialization() -> None:
    """create_initial_state initializes expected defaults and preserves trusted context."""
    ctx = TrustedUserContext(
        user_id="usr-1",
        role=UserRole.SOC_ANALYST,
        tenant_id="tenant-1",
    )
    alert = AlertPayload(
        alert_id="ALT-100",
        title="Brute Force Login",
        severity=SeverityLevel.MEDIUM,
    )
    state = create_initial_state(
        request_id="req-100",
        user_context=ctx,
        requested_actions=[WorkflowAction.INVESTIGATE, WorkflowAction.THREAT_INTELLIGENCE],
        alert=alert,
    )
    assert state["status"] == WorkflowStatus.PENDING
    assert state["errors"] == []
    assert state["executed_agents"] == []
    assert state["user_context"] == ctx


def test_investigation_whitespace_and_size_limits() -> None:
    """Investigation schemas must reject whitespace-only text and oversized collections."""
    with pytest.raises(ValidationError):
        InvestigationFinding(title="   ", description="Valid description")

    with pytest.raises(ValidationError):
        InvestigationFinding(title="Valid title", description=" \t\n ")

    with pytest.raises(ValidationError):
        InvestigationResult(
            alert_id="   ",
            summary="Valid summary",
            original_severity=SeverityLevel.HIGH,
            recommended_severity=SeverityLevel.CRITICAL,
        )

    with pytest.raises(ValidationError):
        InvestigationResult(
            alert_id="ALT-010",
            summary="   ",
            original_severity=SeverityLevel.HIGH,
            recommended_severity=SeverityLevel.CRITICAL,
        )

    with pytest.raises(ValidationError):
        InvestigationResult(
            alert_id="ALT-010",
            summary="Too many findings",
            original_severity=SeverityLevel.MEDIUM,
            recommended_severity=SeverityLevel.HIGH,
            findings=[
                InvestigationFinding(title=f"Finding {i}", description="Details")
                for i in range(51)
            ],
        )

    valid = InvestigationResult(
        alert_id=" ALT-010 ",
        summary=" Valid summary ",
        original_severity=SeverityLevel.LOW,
        recommended_severity=SeverityLevel.HIGH,
        evidence_references=[" ev-1 "],
        uncertainty_and_limitations=[" Telemetry gap "],
        confidence=ConfidenceLevel.MEDIUM,
    )
    assert valid.alert_id == "ALT-010"
    assert valid.original_severity == SeverityLevel.LOW
    assert valid.recommended_severity == SeverityLevel.HIGH
    assert valid.evidence_references == ["ev-1"]


def test_threat_intel_ioc_formats_timestamps_and_provenance() -> None:
    """ThreatIntel schemas must validate IOC formats, aware timestamps, and provenance."""
    aware_ts = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)

    # Valid IOCs across types
    ip_item = IndicatorEnrichment(
        indicator="2001:db8::1",
        indicator_type=IndicatorType.IP,
        reputation=ReputationVerdict.SUSPICIOUS,
        lookup_status=LookupStatus.REAL,
        source="AbuseIPDB",
        retrieved_at=aware_ts,
    )
    assert ip_item.lookup_status == LookupStatus.REAL

    sim_item = IndicatorEnrichment(
        indicator="malicious.example.com",
        indicator_type=IndicatorType.DOMAIN,
        reputation=ReputationVerdict.MALICIOUS,
        lookup_status=LookupStatus.SIMULATED,
        source="SimulatedTI",
        retrieved_at=aware_ts,
    )
    assert sim_item.lookup_status == LookupStatus.SIMULATED

    IndicatorEnrichment(
        indicator="https://evil.example.com/payload.exe",
        indicator_type=IndicatorType.URL,
        source="VirusTotal",
        retrieved_at=aware_ts,
    )
    IndicatorEnrichment(
        indicator="d41d8cd98f00b204e9800998ecf8427e",
        indicator_type=IndicatorType.HASH_MD5,
        source="VirusTotal",
        retrieved_at=aware_ts,
    )
    IndicatorEnrichment(
        indicator="da39a3ee5e6b4b0d3255bfef95601890afd80709",
        indicator_type=IndicatorType.HASH_SHA1,
        source="VirusTotal",
        retrieved_at=aware_ts,
    )
    IndicatorEnrichment(
        indicator="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        indicator_type=IndicatorType.HASH_SHA256,
        source="VirusTotal",
        retrieved_at=aware_ts,
    )

    # Invalid IOCs
    with pytest.raises(ValidationError):
        IndicatorEnrichment(
            indicator="999.999.999.999",
            indicator_type=IndicatorType.IP,
            source="AbuseIPDB",
            retrieved_at=aware_ts,
        )
    with pytest.raises(ValidationError):
        IndicatorEnrichment(
            indicator="not_a_hex_md5_hash_1234567890123",
            indicator_type=IndicatorType.HASH_MD5,
            source="VirusTotal",
            retrieved_at=aware_ts,
        )
    with pytest.raises(ValidationError):
        IndicatorEnrichment(
            indicator="localhost",
            indicator_type=IndicatorType.DOMAIN,
            source="VirusTotal",
            retrieved_at=aware_ts,
        )
    with pytest.raises(ValidationError):
        IndicatorEnrichment(
            indicator="ftp://example.com/file",
            indicator_type=IndicatorType.URL,
            source="VirusTotal",
            retrieved_at=aware_ts,
        )

    # Naive timestamp rejected
    with pytest.raises(ValidationError):
        IndicatorEnrichment(
            indicator="203.0.113.10",
            indicator_type=IndicatorType.IP,
            source="AbuseIPDB",
            retrieved_at=datetime(2026, 12, 21, 10, 0, 0),
        )

    # Supporting details depth limit rejected
    deep: dict = {"a": "b"}
    for _ in range(6):
        deep = {"nest": deep}
    with pytest.raises(ValidationError):
        IndicatorEnrichment(
            indicator="203.0.113.10",
            indicator_type=IndicatorType.IP,
            source="AbuseIPDB",
            retrieved_at=aware_ts,
            supporting_details=deep,
        )


def test_incident_response_approval_enforcement_and_owner_roles() -> None:
    """Destructive tasks must force human approval and restrict owner roles."""
    # Even if requires_human_approval=False is passed, is_destructive=True forces True.
    task = ResponseTask(
        task_id=" TASK-99 ",
        title=" Disable compromised account ",
        description=" Disable AD user jdoe pending review ",
        related_alert_id=" ALT-99 ",
        suggested_owner_role="it_operations",
        is_destructive=True,
        requires_human_approval=False,
        execution_status="pending_approval",
    )
    assert task.task_id == "TASK-99"
    assert task.suggested_owner_role == "IT Operations"
    assert task.requires_human_approval is True
    assert task.execution_status == "pending_approval"

    plan = IncidentResponseResult(
        related_alert_id="ALT-99",
        summary="Containment plan",
        tasks=[task],
        requires_human_approval=False,
    )
    assert plan.requires_human_approval is True

    # Invalid owner role rejected
    with pytest.raises(ValidationError):
        ResponseTask(
            task_id="TASK-100",
            title="Unauthorized role task",
            description="Should fail",
            related_alert_id="ALT-99",
            suggested_owner_role="External Contractor",
        )

    # Whitespace-only task title rejected
    with pytest.raises(ValidationError):
        ResponseTask(
            task_id="TASK-101",
            title="   ",
            description="Valid description",
            related_alert_id="ALT-99",
        )


def test_invalid_graph_initialization_and_parallel_superstep_reducers() -> None:
    """Graph state initialization rejects invalid inputs and parallel branches merge reducers."""
    ctx = TrustedUserContext(
        user_id="usr-1",
        role=UserRole.SOC_ANALYST,
        tenant_id="tenant-1",
    )

    with pytest.raises(ValueError):
        create_initial_state(
            request_id="   ",
            user_context=ctx,
            requested_actions=[WorkflowAction.INVESTIGATE],
        )

    with pytest.raises(ValueError):
        create_initial_state(
            request_id="req-valid",
            user_context=ctx,
            requested_actions=[],
        )

    state = create_initial_state(
        request_id="  req-parallel-1  ",
        user_context=ctx,
        requested_actions=[WorkflowAction.INVESTIGATE, WorkflowAction.THREAT_INTELLIGENCE],
    )
    assert state["request_id"] == "req-parallel-1"

    # Build a true fan-out / fan-in parallel graph from a common start node.
    def start_node(_state: SOCGraphState) -> dict:
        return {"selected_agents": ["soc_investigation", "threat_intelligence"]}

    def branch_investigation(_state: SOCGraphState) -> dict:
        return {
            "executed_agents": ["soc_investigation"],
            "warnings": ["missing command line"],
        }

    def branch_threat_intel(_state: SOCGraphState) -> dict:
        return {
            "executed_agents": ["threat_intelligence"],
            "warnings": ["virustotal rate limited"],
            "errors": [
                AgentError(
                    agent="threat_intelligence",
                    error_type="RateLimited",
                    message="429 from provider",
                )
            ],
        }

    def join_node(current: SOCGraphState) -> dict:
        observed_agents = sorted(current.get("executed_agents", []))
        observed_warnings = sorted(current.get("warnings", []))
        return {
            "status": WorkflowStatus.PARTIAL if current.get("errors") else WorkflowStatus.COMPLETED,
            "final_response": {
                "request_id": current["request_id"],
                "executed_agents": observed_agents,
                "observed_warnings": observed_warnings,
            },
        }

    builder = StateGraph(SOCGraphState)
    builder.add_node("start", start_node)
    builder.add_node("soc_investigation", branch_investigation)
    builder.add_node("threat_intelligence", branch_threat_intel)
    builder.add_node("join", join_node)

    builder.set_entry_point("start")
    builder.add_edge("start", "soc_investigation")
    builder.add_edge("start", "threat_intelligence")
    builder.add_edge("soc_investigation", "join")
    builder.add_edge("threat_intelligence", "join")
    builder.set_finish_point("join")

    compiled = builder.compile()
    result = compiled.invoke(state)

    assert set(result["executed_agents"]) == {"soc_investigation", "threat_intelligence"}
    assert set(result["warnings"]) == {"missing command line", "virustotal rate limited"}
    assert result["final_response"]["executed_agents"] == [
        "soc_investigation",
        "threat_intelligence",
    ]
    assert result["final_response"]["observed_warnings"] == [
        "missing command line",
        "virustotal rate limited",
    ]
    assert len(result["errors"]) == 1
    assert result["status"] == WorkflowStatus.PARTIAL
    assert result["user_context"] == ctx


def test_threat_intel_domain_normalization_url_and_list_validation() -> None:
    """ThreatIntel schemas normalize domains, validate URLs/ports/IPs, and clean string lists."""
    aware_ts = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)

    # Domain normalization: lowercase + trailing root dot removed
    domain_item = IndicatorEnrichment(
        indicator="Evil.EXAMPLE.COM.",
        indicator_type=IndicatorType.DOMAIN,
        source="VirusTotal",
        retrieved_at=aware_ts,
        limitations=["  Rate limit reached  "],
        recommended_actions=["  Block domain at DNS  "],
    )
    assert domain_item.indicator == "evil.example.com"
    assert domain_item.limitations == ["Rate limit reached"]
    assert domain_item.recommended_actions == ["Block domain at DNS"]

    # Invalid domains
    for bad_domain in ("-bad.example.com", "bad..example.com", "a" * 64 + ".example.com", "localhost"):
        with pytest.raises(ValidationError):
            IndicatorEnrichment(
                indicator=bad_domain,
                indicator_type=IndicatorType.DOMAIN,
                source="VirusTotal",
                retrieved_at=aware_ts,
            )

    # Valid URLs (domain with path/query/fragment, IPv4 with port, IPv6)
    url_with_parts = IndicatorEnrichment(
        indicator="https://Example.COM:8443/login?next=/admin#top",
        indicator_type=IndicatorType.URL,
        source="VirusTotal",
        retrieved_at=aware_ts,
    )
    assert url_with_parts.indicator == "https://Example.COM:8443/login?next=/admin#top"

    ip_url = IndicatorEnrichment(
        indicator="http://192.0.2.10:8080/beacon",
        indicator_type=IndicatorType.URL,
        source="VirusTotal",
        retrieved_at=aware_ts,
    )
    assert ip_url.indicator == "http://192.0.2.10:8080/beacon"

    ipv6_url = IndicatorEnrichment(
        indicator="https://[2001:db8::1]/status",
        indicator_type=IndicatorType.URL,
        source="VirusTotal",
        retrieved_at=aware_ts,
    )
    assert ipv6_url.indicator == "https://[2001:db8::1]/status"

    # Malformed URLs
    for bad_url in (
        "https://example.com:99999/path",
        "https://example.com:abc/path",
        "https://example.com:/path",
        "https://example.com:0/path",
        "https://-bad.example.com/path",
        "https:///no-host",
    ):
        with pytest.raises(ValidationError):
            IndicatorEnrichment(
                indicator=bad_url,
                indicator_type=IndicatorType.URL,
                source="VirusTotal",
                retrieved_at=aware_ts,
            )

    # Whitespace-only entries rejected in IndicatorEnrichment & ThreatIntelResult string lists
    with pytest.raises(ValidationError):
        IndicatorEnrichment(
            indicator="example.com",
            indicator_type=IndicatorType.DOMAIN,
            source="VirusTotal",
            retrieved_at=aware_ts,
            limitations=["   "],
        )
    with pytest.raises(ValidationError):
        IndicatorEnrichment(
            indicator="example.com",
            indicator_type=IndicatorType.DOMAIN,
            source="VirusTotal",
            retrieved_at=aware_ts,
            recommended_actions=["\t\n"],
        )
    for field in ("sources", "unavailable_sources", "limitations"):
        with pytest.raises(ValidationError):
            ThreatIntelResult(**{field: ["   "]})

    # Normalization of ThreatIntelResult string lists
    ti_res = ThreatIntelResult(
        sources=["  VirusTotal  "],
        unavailable_sources=["  AbuseIPDB  "],
        limitations=["  Partial enrichment only  "],
    )
    assert ti_res.sources == ["VirusTotal"]
    assert ti_res.unavailable_sources == ["AbuseIPDB"]
    assert ti_res.limitations == ["Partial enrichment only"]


def test_incident_response_list_and_optional_text_validation() -> None:
    """IncidentResponse schemas normalize optional text and validate recommendations/limitations."""
    # Optional text normalization and empty string preservation
    task = ResponseTask(
        task_id="TASK-201",
        title="Contain host",
        description="Isolate workstation pending review",
        related_alert_id="ALT-201",
        expected_outcome="  Host isolated from network  ",
        risk_and_impact="   ",
    )
    assert task.expected_outcome == "Host isolated from network"
    assert task.risk_and_impact == ""

    empty_task = ResponseTask(
        task_id="TASK-202",
        title="Verify logs",
        description="Check EDR telemetry",
        related_alert_id="ALT-201",
        expected_outcome="",
        risk_and_impact="",
    )
    assert empty_task.expected_outcome == ""
    assert empty_task.risk_and_impact == ""

    # Non-string optional text rejected
    with pytest.raises(ValidationError):
        ResponseTask(
            task_id="TASK-203",
            title="Invalid optional",
            description="Should fail",
            related_alert_id="ALT-201",
            expected_outcome=123,  # type: ignore[arg-type]
        )

    # Valid list entries normalized
    plan = IncidentResponseResult(
        related_alert_id="ALT-201",
        summary="Response plan",
        recommendations=["  Isolate host WS-01  "],
        limitations=["  EDR status unverified  "],
        tasks=[task],
    )
    assert plan.recommendations == ["Isolate host WS-01"]
    assert plan.limitations == ["EDR status unverified"]

    # Blank recommendations and limitations rejected
    for field in ("recommendations", "limitations"):
        with pytest.raises(ValidationError):
            IncidentResponseResult(
                related_alert_id="ALT-201",
                summary="Response plan",
                **{field: ["   "]},
            )

    # Oversized list entries (> 1000 chars) rejected
    for field in ("recommendations", "limitations"):
        with pytest.raises(ValidationError):
            IncidentResponseResult(
                related_alert_id="ALT-201",
                summary="Response plan",
                **{field: ["x" * 1001]},
            )


def test_graph_state_strict_input_validation() -> None:
    """create_initial_state must strictly validate user_context, actions, and optional inputs."""
    ctx = TrustedUserContext(
        user_id="usr-1",
        role=UserRole.SECURITY_ENGINEER,
        tenant_id="tenant-1",
    )
    alert = AlertPayload(
        alert_id="ALT-300",
        title="Suspicious Activity",
        severity=SeverityLevel.MEDIUM,
    )

    # Invalid user_context types
    for bad_ctx in (None, {"user_id": "usr-1"}, "usr-1"):
        with pytest.raises(ValueError):
            create_initial_state(
                request_id="req-300",
                user_context=bad_ctx,  # type: ignore[arg-type]
                requested_actions=[WorkflowAction.INVESTIGATE],
            )

    # Invalid requested_actions: non-list, raw string, invalid enum, duplicates
    for bad_actions in (
        None,
        "investigate",
        ("investigate",),
        ["investigate"],
        [123],
        [WorkflowAction.INVESTIGATE, WorkflowAction.INVESTIGATE],
    ):
        with pytest.raises(ValueError):
            create_initial_state(
                request_id="req-301",
                user_context=ctx,
                requested_actions=bad_actions,  # type: ignore[arg-type]
            )

    # Invalid alert type
    with pytest.raises(ValueError):
        create_initial_state(
            request_id="req-302",
            user_context=ctx,
            requested_actions=[WorkflowAction.INVESTIGATE],
            alert={"alert_id": "ALT-300"},  # type: ignore[arg-type]
        )

    # Invalid detection_input and governance_input types and whitespace-only keys
    for field in ("detection_input", "governance_input"):
        with pytest.raises(ValueError):
            create_initial_state(
                request_id="req-303",
                user_context=ctx,
                requested_actions=[WorkflowAction.DETECT],
                **{field: ["not-a-dict"]},  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError):
            create_initial_state(
                request_id="req-304",
                user_context=ctx,
                requested_actions=[WorkflowAction.DETECT],
                **{field: {"   ": "value"}},
            )
        with pytest.raises(ValueError):
            create_initial_state(
                request_id="req-305",
                user_context=ctx,
                requested_actions=[WorkflowAction.DETECT],
                **{field: {"outer": {"\t": "nested-bad"}}},
            )

    # Valid optional inputs preserved
    detection_payload = {"log_source": "windows_powershell", "filters": {"enabled": True}}
    governance_payload = {"window_days": 30, "scope": {"tenant": "tenant-1"}}
    valid_state = create_initial_state(
        request_id="  req-306  ",
        user_context=ctx,
        requested_actions=[WorkflowAction.INVESTIGATE, WorkflowAction.DETECT],
        alert=alert,
        detection_input=detection_payload,
        governance_input=governance_payload,
    )
    assert valid_state["request_id"] == "req-306"
    assert valid_state["alert"] == alert
    assert valid_state["detection_input"] == detection_payload
    assert valid_state["governance_input"] == governance_payload


def test_audit_alert_coercion_and_mutated_evidence_item() -> None:
    """AlertPayload rejects non-string keys before coercion and re-validates mutated EvidenceItem."""
    with pytest.raises(ValidationError):
        EvidenceItem(raw_data={123: "non-string-key"})  # type: ignore[dict-item]

    mutated_ev = EvidenceItem(evidence_id="ev-1", raw_data={"ok": 1})
    mutated_ev.raw_data["   "] = math.nan
    with pytest.raises(ValidationError):
        AlertPayload(
            alert_id="ALT-500",
            title="Mutated evidence test",
            severity=SeverityLevel.HIGH,
            evidence=[mutated_ev],
        )


def test_audit_oversized_collections_across_specialist_schemas() -> None:
    """Specialist schemas reject oversized collections before iterating."""
    aware_ts = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)

    with pytest.raises(ValidationError):
        InvestigationResult(
            alert_id="ALT-501",
            summary="Too many MITRE mappings",
            original_severity=SeverityLevel.MEDIUM,
            recommended_severity=SeverityLevel.MEDIUM,
            mitre_attack=[
                MitreMapping(technique_id="T1059", technique_name="Command")
                for _ in range(51)
            ],
        )

    with pytest.raises(ValidationError):
        ThreatIntelResult(
            indicators=[
                IndicatorEnrichment(
                    indicator="203.0.113.1",
                    indicator_type=IndicatorType.IP,
                    source="VirusTotal",
                    retrieved_at=aware_ts,
                )
                for _ in range(101)
            ]
        )

    with pytest.raises(ValidationError):
        ThreatIntelResult(sources=[f"src-{i}" for i in range(51)])

    with pytest.raises(ValidationError):
        ResponseTask(
            task_id="TASK-500",
            title="Too many steps",
            description="Details",
            related_alert_id="ALT-501",
            recommended_steps=[f"step-{i}" for i in range(31)],
        )

    with pytest.raises(ValidationError):
        IncidentResponseResult(
            related_alert_id="ALT-501",
            summary="Too many tasks",
            tasks=[
                ResponseTask(
                    task_id=f"T-{i}",
                    title="Task",
                    description="Desc",
                    related_alert_id="ALT-501",
                )
                for i in range(51)
            ],
        )


def test_audit_threat_intel_floats_keys_and_url_credentials() -> None:
    """ThreatIntel rejects non-finite floats, invalid supporting_details keys, and URL credentials."""
    aware_ts = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)

    for bad_float in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValidationError):
            IndicatorEnrichment(
                indicator="203.0.113.10",
                indicator_type=IndicatorType.IP,
                source="VirusTotal",
                retrieved_at=aware_ts,
                supporting_details={"score": bad_float},
            )

    for bad_dict in ({123: "val"}, {"   ": "val"}):
        with pytest.raises(ValidationError):
            IndicatorEnrichment(
                indicator="203.0.113.10",
                indicator_type=IndicatorType.IP,
                source="VirusTotal",
                retrieved_at=aware_ts,
                supporting_details=bad_dict,  # type: ignore[arg-type]
            )

    for cred_url in (
        "https://user:pass@example.com/login",
        "http://admin@example.com/panel",
    ):
        with pytest.raises(ValidationError):
            IndicatorEnrichment(
                indicator=cred_url,
                indicator_type=IndicatorType.URL,
                source="VirusTotal",
                retrieved_at=aware_ts,
            )


def test_audit_graph_state_limits_and_defensive_copy() -> None:
    """create_initial_state bounds request_id and nested data, and defensively copies dicts."""
    ctx = TrustedUserContext(
        user_id="usr-1",
        role=UserRole.SECURITY_ENGINEER,
        tenant_id="tenant-1",
    )

    with pytest.raises(ValueError):
        create_initial_state(
            request_id="r" * 129,
            user_context=ctx,
            requested_actions=[WorkflowAction.DETECT],
        )

    deep: dict = {"leaf": 1}
    for _ in range(7):
        deep = {"nest": deep}
    with pytest.raises(ValueError):
        create_initial_state(
            request_id="req-deep",
            user_context=ctx,
            requested_actions=[WorkflowAction.DETECT],
            detection_input=deep,
        )

    with pytest.raises(ValueError):
        create_initial_state(
            request_id="req-nan",
            user_context=ctx,
            requested_actions=[WorkflowAction.GOVERNANCE],
            governance_input={"metric": math.nan},
        )

    det = {"nested": {"rule": "sigma-1"}}
    gov = {"nested": {"scope": "org"}}
    state = create_initial_state(
        request_id="req-copy",
        user_context=ctx,
        requested_actions=[WorkflowAction.DETECT, WorkflowAction.GOVERNANCE],
        detection_input=det,
        governance_input=gov,
    )
    det["nested"]["rule"] = "mutated-externally"
    gov["nested"]["scope"] = "mutated-externally"
    assert state["detection_input"]["nested"]["rule"] == "sigma-1"
    assert state["governance_input"]["nested"]["scope"] == "org"


def test_audit_logging_structured_message_and_arbitrary_object() -> None:
    """SecretRedactingFilter sanitizes structured dict/list msg without mutating or stringifying objects."""
    class CustomOpaqueObject:
        pass

    opaque = CustomOpaqueObject()
    structured_msg = {"session_id": "sess-42", "api_key": "raw-secret", "items": [{"jwt": "x.y.z"}]}
    log_filter = SecretRedactingFilter()
    record = logging.LogRecord(
        name="kryptrion.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=structured_msg,
        args=(),
        exc_info=None,
    )
    record.opaque_obj = opaque
    assert log_filter.filter(record) is True
    assert structured_msg["api_key"] == "raw-secret"
    assert record.msg["session_id"] == "sess-42"
    assert record.msg["api_key"] == "[REDACTED]"
    assert record.msg["items"][0]["jwt"] == "[REDACTED]"
    assert record.opaque_obj is opaque


def test_audit_incident_response_approval_consistency() -> None:
    """IncidentResponseResult enforces approval when any task requires it and never marks executed."""
    non_destructive_requiring_approval = ResponseTask(
        task_id="TASK-600",
        title="Verify host status",
        description="Check EDR agent heartbeat",
        related_alert_id="ALT-600",
        is_destructive=False,
        requires_human_approval=True,
        execution_status="recommended",
    )
    plan = IncidentResponseResult(
        related_alert_id="ALT-600",
        summary="Plan",
        tasks=[non_destructive_requiring_approval],
        requires_human_approval=False,
    )
    assert plan.requires_human_approval is True

    with pytest.raises(ValidationError):
        ResponseTask(
            task_id="TASK-601",
            title="Invalid status",
            description="Should fail",
            related_alert_id="ALT-600",
            execution_status="executed",  # type: ignore[arg-type]
        )
