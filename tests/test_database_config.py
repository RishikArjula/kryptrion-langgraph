"""Offline tests for Phase 4, Step 2: database configuration, DSN redaction, and SQL migrations."""

import logging
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.config import Settings
from app.logging_config import SecretRedactingFilter

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"

TENANT_TABLES = (
    "workflow_runs",
    "alerts",
    "investigation_results",
    "threat_intel_results",
    "incident_response_recommendations",
    "detection_recommendations",
    "governance_assessments",
    "audit_events",
)


def test_database_config_optional_defaults_and_secret_masking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DATABASE_URL is optional, blanks normalize to None, and credentials stay masked."""
    monkeypatch.setenv("DATABASE_URL", "   ")
    settings = Settings(_env_file=None)
    assert settings.database_url is None
    assert settings.database_pool_min_size == 1
    assert settings.database_pool_max_size == 5
    assert settings.database_connect_timeout_seconds == 10
    assert settings.database_ssl_mode == "require"
    assert settings.llm_provider == "groq"
    assert settings.groq_model == "openai/gpt-oss-20b"

    dsn = "postgresql://kryptrion_engine_runtime:super-secret-db-pw@db.example.supabase.co:5432/postgres"
    configured = Settings(_env_file=None, database_url=dsn)
    assert configured.database_url is not None
    assert configured.database_url.get_secret_value() == dsn
    assert "super-secret-db-pw" not in repr(configured)


@pytest.mark.parametrize(
    "bad_dsn",
    [
        "https://user:pass@db.example.com/postgres",
        "sqlite:///./local.db",
        "postgresql://user:pass@:5432/postgres",
        "postgresql://user:pass@db.example.com:/postgres",
        "postgresql://user:pass@db.example.com:0/postgres",
        "postgresql://user:pass@db.example.com:notaport/postgres",
        "postgresql://user:pass with space@db.example.com:5432/postgres",
    ],
)
def test_database_config_rejects_invalid_dsn_without_leaking_credentials(
    bad_dsn: str,
) -> None:
    """Invalid DATABASE_URL values fail validation without exposing secrets."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, database_url=bad_dsn)
    assert "super-secret" not in str(exc_info.value)
    assert bad_dsn not in str(exc_info.value)


def test_database_config_rejects_pool_max_below_min() -> None:
    """database_pool_max_size must be >= database_pool_min_size."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, database_pool_min_size=10, database_pool_max_size=2)


def test_logging_redacts_postgresql_dsn_credentials_and_tracebacks() -> None:
    """SecretRedactingFilter masks PostgreSQL DSN passwords and database_url/pgpassword fields."""
    log_filter = SecretRedactingFilter()
    record = logging.LogRecord(
        name="kryptrion.db.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg=(
            "Pool failed for postgresql://runtime_user:pg-secret-999@db.example.supabase.co:5432/postgres "
            "and postgres://admin:other-secret@localhost/db "
            "database_url=postgresql://u:dsn-secret@host/db pgpassword=raw-pg-pw"
        ),
        args=(),
        exc_info=None,
    )
    assert log_filter.filter(record) is True
    for secret in ("pg-secret-999", "other-secret", "dsn-secret", "raw-pg-pw"):
        assert secret not in record.msg


def test_migrations_exist_and_enforce_rls_constraints_and_least_privilege() -> None:
    """SQL migrations define all 8 tables, approval CHECKs, forced RLS, and safe role grants."""
    m1 = MIGRATIONS_DIR / "001_initial_schema.sql"
    m2 = MIGRATIONS_DIR / "002_rls_and_roles.sql"
    assert m1.is_file()
    assert m2.is_file()

    sql_1 = m1.read_text(encoding="utf-8")
    sql_2 = m2.read_text(encoding="utf-8")

    # Dedicated soc_engine schema + all 8 tables present in schema and RLS migration
    assert "CREATE SCHEMA IF NOT EXISTS soc_engine;" in sql_1
    assert "RAISE EXCEPTION" in sql_1
    assert "RAISE EXCEPTION" in sql_2
    assert "REVOKE ALL ON SCHEMA soc_engine FROM PUBLIC;" in sql_2
    assert "REVOKE ALL ON SCHEMA soc_engine FROM anon;" in sql_2
    assert "REVOKE ALL ON SCHEMA soc_engine FROM authenticated;" in sql_2
    assert "GRANT USAGE ON SCHEMA soc_engine TO kryptrion_engine_runtime;" in sql_2

    for table in TENANT_TABLES:
        assert f"CREATE TABLE IF NOT EXISTS soc_engine.{table}" in sql_1
        assert f"ALTER TABLE soc_engine.{table} ENABLE ROW LEVEL SECURITY;" in sql_2
        assert f"ALTER TABLE soc_engine.{table} FORCE ROW LEVEL SECURITY;" in sql_2
        assert f"ON soc_engine.{table}" in sql_2

    # Human approval & recommendation-only CHECK constraints
    assert "CHECK (requires_human_approval = TRUE)" in sql_1
    assert "CHECK (execution_status = 'recommended')" in sql_1
    assert sql_1.count("CHECK (requires_human_approval = TRUE)") == 3
    assert sql_1.count("CHECK (execution_status = 'recommended')") == 3

    # Fail-closed transaction-local tenant context
    assert "current_setting('app.current_tenant_id', true)" in sql_2
    assert "NULLIF(btrim(current_setting('app.current_tenant_id', true)), '')" in sql_2

    # No unsafe runtime role privileges or embedded credentials
    sql_2_upper = sql_2.upper()
    assert "GRANT SUPERUSER" not in sql_2_upper
    assert "ALTER ROLE" not in sql_2_upper
    assert "CREATE ROLE" not in sql_2_upper.split("PASSWORD")[0] or "NOSUPERUSER" in sql_2_upper
    # Runtime role must never be granted UPDATE, DELETE, TRUNCATE, or BYPASSRLS
    assert "GRANT UPDATE" not in sql_2_upper
    assert "GRANT DELETE" not in sql_2_upper
    assert "GRANT TRUNCATE" not in sql_2_upper
    assert "GRANT BYPASSRLS" not in sql_2_upper


def test_migrations_enforce_composite_tenant_foreign_keys() -> None:
    """workflow_runs has UNIQUE (tenant_id, id) and all 6 child tables use composite tenant FKs."""
    sql_1 = (MIGRATIONS_DIR / "001_initial_schema.sql").read_text(encoding="utf-8")

    assert "CONSTRAINT uq_workflow_runs_tenant_id UNIQUE (tenant_id, id)" in sql_1
    assert "REFERENCES soc_engine.workflow_runs(id)" not in sql_1
    assert "REFERENCES public.workflow_runs" not in sql_1
    assert sql_1.count("FOREIGN KEY (tenant_id, workflow_run_id)") == 6
    assert sql_1.count("REFERENCES soc_engine.workflow_runs(tenant_id, id)") == 6

    expected_fk_names = (
        "fk_alerts_workflow_run_tenant",
        "fk_investigation_workflow_run_tenant",
        "fk_threat_intel_workflow_run_tenant",
        "fk_ir_workflow_run_tenant",
        "fk_detection_workflow_run_tenant",
        "fk_governance_workflow_run_tenant",
    )
    for fk_name in expected_fk_names:
        assert fk_name in sql_1
