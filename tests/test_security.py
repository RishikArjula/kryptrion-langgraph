"""Security tests for Phase 2, Step 4: JWT authentication, authorization, and tenant isolation."""

import logging
import time
from typing import Any

import jwt
import pytest
from fastapi.testclient import TestClient

import app.main as main_mod
from app.agents.supervisor import ROLE_ALLOWED_ACTIONS, Supervisor
from app.config import Settings
from app.schemas.common import TrustedUserContext, UserRole, WorkflowAction
from app.security.authentication import (
    AuthenticationError,
    authenticate_authorization_header,
    verify_service_jwt,
)
from app.security.authorization import (
    AuthorizationError,
    authorize_workflow_actions,
    get_allowed_actions,
)

TEST_SIGNING_SECRET = "test-only-hs256-signing-secret-do-not-use-in-prod-32bytes"


@pytest.fixture(autouse=True)
def _isolate_offline_security_settings(monkeypatch: pytest.MonkeyPatch):
    """Ensure offline security tests never load a live DATABASE_URL from .env."""
    from app.config import get_settings

    monkeypatch.setenv("DATABASE_URL", "")
    get_settings.cache_clear()
    try:
        yield
    finally:
        get_settings.cache_clear()


def _test_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "api_secret": TEST_SIGNING_SECRET,
        "jwt_issuer": "kryptrion-backend",
        "jwt_audience": "kryptrion-langgraph",
        "jwt_max_ttl_seconds": 300,
        "jwt_clock_skew_seconds": 30,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _mint_jwt(
    *,
    secret: str = TEST_SIGNING_SECRET,
    algorithm: str = "HS256",
    now: float | None = None,
    ttl: int = 120,
    omit_claims: tuple[str, ...] = (),
    **claim_overrides: Any,
) -> str:
    current = time.time() if now is None else now
    claims: dict[str, Any] = {
        "sub": "user-soc-42",
        "role": UserRole.SOC_ANALYST.value,
        "tenant_id": "tenant-verified-alpha",
        "permissions": ["investigate", "threat_intelligence"],
        "iss": "kryptrion-backend",
        "aud": "kryptrion-langgraph",
        "iat": int(current),
        "exp": int(current) + ttl,
        "jti": "jti-unique-001",
    }
    claims.update(claim_overrides)
    for key in omit_claims:
        claims.pop(key, None)
    return jwt.encode(claims, secret, algorithm=algorithm)


class _FakeWorkflow:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def ainvoke(self, state: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(state)
        return {
            "final_response": {
                "request_id": state["request_id"],
                "status": "completed",
                "selected_agents": ["soc_investigation"],
                "executed_agents": ["soc_investigation"],
                "warnings": [],
                "errors": [],
            }
        }


def _valid_request_body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "request_id": "req-sec-1",
        "alert": {
            "alert_id": "ALT-SEC-1",
            "title": "Suspicious PowerShell Execution",
            "severity": "high",
            "source": "endpoint",
        },
        "requested_actions": ["investigate"],
    }
    body.update(overrides)
    return body


# ---------------------------------------------------------------------------
# JWT Authentication Unit Tests
# ---------------------------------------------------------------------------


def test_verify_valid_signed_jwt() -> None:
    """Valid HS256 JWT produces TrustedUserContext with exact verified claims."""
    settings = _test_settings()
    token = _mint_jwt()
    ctx = authenticate_authorization_header(f"Bearer {token}", settings=settings)

    assert isinstance(ctx, TrustedUserContext)
    assert ctx.user_id == "user-soc-42"
    assert ctx.role == UserRole.SOC_ANALYST
    assert ctx.tenant_id == "tenant-verified-alpha"
    assert ctx.permissions == ("investigate", "threat_intelligence")


@pytest.mark.parametrize(
    "header_value",
    [
        None,
        "",
        "   ",
        "Token abc.def.ghi",
        "Bearer",
        "Bearer   ",
        "Bearer a b",
        "abc.def.ghi",
        "Bearer not-a-jwt",
    ],
)
def test_rejects_missing_or_malformed_authorization_header(header_value: str | None) -> None:
    """Missing, non-Bearer, or malformed Authorization headers fail closed."""
    settings = _test_settings()
    with pytest.raises(AuthenticationError):
        authenticate_authorization_header(header_value, settings=settings)


def test_rejects_invalid_signature_and_wrong_algorithm() -> None:
    """Tokens signed with wrong key or disallowed algorithm are rejected."""
    settings = _test_settings()
    wrong_sig = _mint_jwt(secret="wrong-secret-key-with-sufficient-length-32b")
    with pytest.raises(AuthenticationError):
        verify_service_jwt(wrong_sig, settings=settings)

    hs512_token = _mint_jwt(algorithm="HS512", secret="another-64-byte-secret-key-for-hs512-signing-test-only-0123456789abcdef")
    with pytest.raises(AuthenticationError):
        verify_service_jwt(hs512_token, settings=settings)

    alg_none = jwt.encode(
        {
            "sub": "user-1",
            "role": "super_admin",
            "tenant_id": "t1",
            "permissions": [],
            "iss": "kryptrion-backend",
            "aud": "kryptrion-langgraph",
            "iat": int(time.time()),
            "exp": int(time.time()) + 60,
            "jti": "jti-none",
        },
        "",
        algorithm="none",
    )
    with pytest.raises(AuthenticationError):
        verify_service_jwt(alg_none, settings=settings)


def test_rejects_expired_future_and_over_ttl_tokens() -> None:
    """Expired tokens, future iat beyond clock skew, and over-TTL tokens are rejected."""
    settings = _test_settings(jwt_clock_skew_seconds=10, jwt_max_ttl_seconds=300)
    now = time.time()

    expired = _mint_jwt(now=now - 200, ttl=100)  # expired 100s ago (> 10s leeway)
    with pytest.raises(AuthenticationError):
        verify_service_jwt(expired, settings=settings)

    future_iat = _mint_jwt(now=now + 60, ttl=120)  # iat 60s in future (> 10s leeway)
    with pytest.raises(AuthenticationError):
        verify_service_jwt(future_iat, settings=settings)

    over_ttl = _mint_jwt(now=now, ttl=301)  # exceeds 300s max TTL
    with pytest.raises(AuthenticationError):
        verify_service_jwt(over_ttl, settings=settings)


def test_rejects_invalid_issuer_and_audience() -> None:
    """Tokens with wrong issuer or audience are rejected."""
    settings = _test_settings()
    with pytest.raises(AuthenticationError):
        verify_service_jwt(_mint_jwt(iss="untrusted-issuer"), settings=settings)
    with pytest.raises(AuthenticationError):
        verify_service_jwt(_mint_jwt(aud="wrong-audience"), settings=settings)


@pytest.mark.parametrize(
    "missing_claim",
    ["sub", "role", "tenant_id", "permissions", "iss", "aud", "iat", "exp", "jti"],
)
def test_rejects_missing_required_claims(missing_claim: str) -> None:
    """Tokens omitting any required claim are rejected."""
    settings = _test_settings()
    token = _mint_jwt(omit_claims=(missing_claim,))
    with pytest.raises(AuthenticationError):
        verify_service_jwt(token, settings=settings)


@pytest.mark.parametrize(
    "bad_claims",
    [
        {"sub": "   "},
        {"sub": 12345},
        {"tenant_id": ""},
        {"tenant_id": None},
        {"jti": "   "},
        {"role": "root_admin"},
        {"role": 123},
        {"permissions": "investigate"},
        {"permissions": ["investigate", "   "]},
        {"permissions": ["investigate", "investigate"]},
        {"permissions": [123]},
    ],
)
def test_rejects_invalid_identity_role_and_permission_claims(bad_claims: dict[str, Any]) -> None:
    """Malformed sub, tenant_id, jti, role, or permissions claims are rejected."""
    settings = _test_settings()
    token = _mint_jwt(**bad_claims)
    with pytest.raises(AuthenticationError):
        verify_service_jwt(token, settings=settings)


def test_fails_closed_when_api_secret_is_missing() -> None:
    """Authentication fails closed if api_secret is unset."""
    settings = _test_settings(api_secret=None)
    token = _mint_jwt()
    with pytest.raises(AuthenticationError):
        verify_service_jwt(token, settings=settings)


@pytest.mark.parametrize("env_name", ["development", "staging", "production", "test"])
def test_settings_rejects_short_api_secret_without_leaking_value(env_name: str) -> None:
    """Configured non-empty api_secret under 32 UTF-8 bytes is rejected across all environments."""
    from pydantic import ValidationError

    short_secret = "too-short-secret-value"
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, app_env=env_name, api_secret=short_secret)
    assert short_secret not in str(exc_info.value)


@pytest.mark.parametrize("claim_name", ["iat", "exp"])
@pytest.mark.parametrize(
    "bad_value",
    [
        True,
        False,
        "not-a-number",
        "1700000000",
        float("nan"),
        float("inf"),
        float("-inf"),
        None,
        [1700000000],
        {"ts": 1700000000},
        10**400,
        -(10**400),
    ],
)
def test_rejects_malformed_numeric_iat_and_exp_claims(
    claim_name: str, bad_value: Any
) -> None:
    """Malformed iat/exp types and non-finite floats raise AuthenticationError safely."""
    settings = _test_settings()
    token = _mint_jwt(**{claim_name: bad_value})
    with pytest.raises(AuthenticationError):
        verify_service_jwt(token, settings=settings)


# ---------------------------------------------------------------------------
# Authorization & Supervisor Parity Tests
# ---------------------------------------------------------------------------


def test_authorization_matches_supervisor_matrix_and_permissions_only_restrict() -> None:
    """Authorization enforces ROLE_ALLOWED_ACTIONS and permissions can only restrict."""
    analyst_ctx = TrustedUserContext(
        user_id="u1",
        role=UserRole.SOC_ANALYST,
        tenant_id="t1",
        permissions=(),
    )
    assert get_allowed_actions(analyst_ctx) == ROLE_ALLOWED_ACTIONS[UserRole.SOC_ANALYST]
    authorize_workflow_actions(analyst_ctx, [WorkflowAction.INVESTIGATE])

    with pytest.raises(AuthorizationError):
        authorize_workflow_actions(analyst_ctx, [WorkflowAction.GOVERNANCE])

    # Explicit action permissions restrict analyst to investigate only
    restricted_ctx = TrustedUserContext(
        user_id="u1",
        role=UserRole.SOC_ANALYST,
        tenant_id="t1",
        permissions=("investigate",),
    )
    assert get_allowed_actions(restricted_ctx) == frozenset({WorkflowAction.INVESTIGATE})
    with pytest.raises(AuthorizationError):
        authorize_workflow_actions(restricted_ctx, [WorkflowAction.THREAT_INTELLIGENCE])

    # Permission claim for governance CANNOT expand SOC_ANALYST role
    escalated_claim_ctx = TrustedUserContext(
        user_id="u1",
        role=UserRole.SOC_ANALYST,
        tenant_id="t1",
        permissions=("governance",),
    )
    assert get_allowed_actions(escalated_claim_ctx) == frozenset()
    with pytest.raises(AuthorizationError):
        authorize_workflow_actions(escalated_claim_ctx, [WorkflowAction.GOVERNANCE])

    # Supervisor parity check
    assert Supervisor.check_authorization(analyst_ctx, [WorkflowAction.GOVERNANCE]) == [
        WorkflowAction.GOVERNANCE
    ]


def test_authorization_unknown_permissions_stay_restricted_to_role_matrix() -> None:
    """Unknown permission names fall back to ROLE_ALLOWED_ACTIONS and never expand role access."""
    it_ops_unknown_perms = TrustedUserContext(
        user_id="it-1",
        role=UserRole.IT_OPERATIONS,
        tenant_id="t1",
        permissions=("unknown:permission", "admin:all", "governance_override"),
    )
    assert get_allowed_actions(it_ops_unknown_perms) == ROLE_ALLOWED_ACTIONS[UserRole.IT_OPERATIONS]
    authorize_workflow_actions(
        it_ops_unknown_perms,
        [WorkflowAction.INVESTIGATE, WorkflowAction.RESPONSE_RECOMMENDATIONS],
    )
    for forbidden_action in (
        WorkflowAction.THREAT_INTELLIGENCE,
        WorkflowAction.DETECT,
        WorkflowAction.GOVERNANCE,
    ):
        with pytest.raises(AuthorizationError):
            authorize_workflow_actions(it_ops_unknown_perms, [forbidden_action])


# ---------------------------------------------------------------------------
# FastAPI Endpoint Security Integration & Log Redaction Tests
# ---------------------------------------------------------------------------


def test_endpoint_rejects_unauthenticated_and_ignores_injected_request_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Workflow endpoint returns 401 without valid JWT, even if request.state is injected."""
    import app.security.authentication as auth_mod

    monkeypatch.setattr(auth_mod, "get_settings", _test_settings)
    fake_wf = _FakeWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)

    test_app = main_mod.create_app()

    @test_app.middleware("http")
    async def _spoof_state(request, call_next):
        request.state.trusted_user_context = TrustedUserContext(
            user_id="spoof",
            role=UserRole.SUPER_ADMIN,
            tenant_id="spoof-tenant",
            permissions=(),
        )
        return await call_next(request)

    with TestClient(test_app) as client:
        resp = client.post("/api/v1/workflows/execute", json=_valid_request_body())
        assert resp.status_code == 401
        assert fake_wf.calls == []


def test_endpoint_tenant_isolation_and_spoofing_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verified JWT sets tenant_id; unverified headers and body identity fields are rejected/ignored."""
    import app.security.authentication as auth_mod

    monkeypatch.setattr(auth_mod, "get_settings", _test_settings)
    fake_wf = _FakeWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)

    token = _mint_jwt(
        sub="analyst-real",
        role=UserRole.SOC_ANALYST.value,
        tenant_id="tenant-verified-only",
        permissions=["investigate"],
    )
    test_app = main_mod.create_app()

    with TestClient(test_app) as client:
        # 1. Spoofed X-Tenant-Id header is ignored; verified JWT tenant_id is used
        resp = client.post(
            "/api/v1/workflows/execute",
            json=_valid_request_body(),
            headers={
                "Authorization": f"Bearer {token}",
                "X-Tenant-Id": "tenant-spoofed-evil",
                "X-User-Id": "super-admin-spoof",
            },
        )
        assert resp.status_code == 200
        assert len(fake_wf.calls) == 1
        ctx = fake_wf.calls[0]["user_context"]
        assert ctx.tenant_id == "tenant-verified-only"
        assert ctx.user_id == "analyst-real"

        # 2. Request-body identity spoofing rejected with 422
        spoof_body = _valid_request_body(tenant_id="tenant-spoofed-evil")
        resp_body_spoof = client.post(
            "/api/v1/workflows/execute",
            json=spoof_body,
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp_body_spoof.status_code == 422


def test_endpoint_returns_403_for_unauthorized_role_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Authenticated user requesting an unauthorized action receives HTTP 403."""
    import app.security.authentication as auth_mod

    monkeypatch.setattr(auth_mod, "get_settings", _test_settings)
    fake_wf = _FakeWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)

    token = _mint_jwt(
        role=UserRole.IT_OPERATIONS.value,
        permissions=[],
    )
    test_app = main_mod.create_app()

    with TestClient(test_app) as client:
        resp = client.post(
            "/api/v1/workflows/execute",
            json=_valid_request_body(
                requested_actions=["threat_intelligence"],
            ),
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403
        assert fake_wf.calls == []


def test_no_tokens_secrets_or_claims_leaked_in_errors_or_logs(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Neither HTTP error responses nor security logs expose tokens, secrets, or sensitive claims."""
    import app.security.authentication as auth_mod

    monkeypatch.setattr(auth_mod, "get_settings", _test_settings)
    fake_wf = _FakeWorkflow()
    monkeypatch.setattr(main_mod, "build_workflow", lambda: fake_wf)

    sensitive_user = "sensitive-user-999"
    sensitive_tenant = "sensitive-tenant-888"
    bad_sig_token = _mint_jwt(
        secret="wrong-secret-key-with-sufficient-length-32b",
        sub=sensitive_user,
        tenant_id=sensitive_tenant,
    )
    test_app = main_mod.create_app()

    with caplog.at_level(logging.WARNING):
        with TestClient(test_app) as client:
            resp = client.post(
                "/api/v1/workflows/execute",
                json=_valid_request_body(),
                headers={"Authorization": f"Bearer {bad_sig_token}"},
            )
            assert resp.status_code == 401

    combined_logs = "\n".join(record.getMessage() for record in caplog.records)
    for sensitive in (
        bad_sig_token,
        TEST_SIGNING_SECRET,
        sensitive_user,
        sensitive_tenant,
    ):
        assert sensitive not in resp.text
        assert sensitive not in combined_logs
