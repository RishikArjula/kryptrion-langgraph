"""Short-lived HS256 JWT authentication for the Express-to-FastAPI service boundary.

Tenant identity, user identity, role, and permissions are extracted exclusively
from verified JWT claims signed by the trusted Express backend using `API_SECRET`.
"""

import math
import time
from typing import Any

import jwt
from jwt import PyJWTError
from pydantic import ValidationError

from app.config import Settings, get_settings
from app.logging_config import get_logger
from app.schemas.common import TrustedUserContext, UserRole

logger = get_logger(__name__)

ALLOWED_JWT_ALGORITHM = "HS256"
MAX_JWT_TOKEN_LENGTH = 8192
MAX_CLAIM_ID_LENGTH = 256
REQUIRED_JWT_CLAIMS = (
    "sub",
    "role",
    "tenant_id",
    "permissions",
    "iss",
    "aud",
    "iat",
    "exp",
    "jti",
)


class AuthenticationError(Exception):
    """Raised when service-boundary authentication fails.

    Always carries a generic message without exposing JWT errors, secrets, or claims.
    """


def extract_bearer_token(authorization_header: str | None) -> str:
    """Extract and validate a Bearer token from an Authorization header."""
    if not isinstance(authorization_header, str):
        logger.warning("Authentication rejected | reason=missing_authorization_header")
        raise AuthenticationError("Authentication required.")

    stripped = authorization_header.strip()
    if not stripped:
        logger.warning("Authentication rejected | reason=empty_authorization_header")
        raise AuthenticationError("Authentication required.")

    parts = stripped.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        logger.warning("Authentication rejected | reason=invalid_authorization_scheme")
        raise AuthenticationError("Authentication required.")

    token = parts[1].strip()
    if not token or len(token) > MAX_JWT_TOKEN_LENGTH:
        logger.warning("Authentication rejected | reason=invalid_token_length")
        raise AuthenticationError("Authentication required.")

    return token


def _validate_non_empty_str_claim(claims: dict[str, Any], name: str) -> str:
    value = claims.get(name)
    if not isinstance(value, str):
        raise ValueError(f"Invalid claim type for {name}.")
    stripped = value.strip()
    if not stripped or len(stripped) > MAX_CLAIM_ID_LENGTH:
        raise ValueError(f"Invalid claim length or blank value for {name}.")
    return stripped


def _validate_timestamp_claim(value: Any, reason: str) -> int | float:
    """Validate that a numeric JWT timestamp claim is a finite int/float (not bool)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        logger.warning("Authentication rejected | reason=%s", reason)
        raise AuthenticationError("Authentication failed.")
    if isinstance(value, float) and not math.isfinite(value):
        logger.warning("Authentication rejected | reason=%s", reason)
        raise AuthenticationError("Authentication failed.")
    return value


def _verify_service_jwt_impl(
    token: str,
    *,
    settings: Settings | None = None,
) -> tuple[TrustedUserContext, str]:
    """Verify an HS256 service JWT and return (TrustedUserContext, jti)."""
    if not isinstance(token, str) or not token.strip() or len(token) > MAX_JWT_TOKEN_LENGTH:
        logger.warning("Authentication rejected | reason=malformed_token")
        raise AuthenticationError("Authentication failed.")

    active_settings = settings or get_settings()
    api_secret = active_settings.api_secret
    if api_secret is None or not api_secret.get_secret_value().strip():
        logger.error("Authentication failed | reason=missing_api_secret")
        raise AuthenticationError("Authentication failed.")

    signing_key = api_secret.get_secret_value()

    try:
        header = jwt.get_unverified_header(token)
    except PyJWTError:
        logger.warning("Authentication rejected | reason=invalid_header")
        raise AuthenticationError("Authentication failed.") from None

    if not isinstance(header, dict) or header.get("alg") != ALLOWED_JWT_ALGORITHM:
        logger.warning("Authentication rejected | reason=unsupported_algorithm")
        raise AuthenticationError("Authentication failed.")

    try:
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=[ALLOWED_JWT_ALGORITHM],
            issuer=active_settings.jwt_issuer,
            audience=active_settings.jwt_audience,
            leeway=active_settings.jwt_clock_skew_seconds,
            options={
                "require": list(REQUIRED_JWT_CLAIMS),
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except jwt.ExpiredSignatureError:
        logger.warning("Authentication rejected | reason=expired_token")
        raise AuthenticationError("Authentication failed.") from None
    except jwt.InvalidIssuerError:
        logger.warning("Authentication rejected | reason=invalid_issuer")
        raise AuthenticationError("Authentication failed.") from None
    except jwt.InvalidAudienceError:
        logger.warning("Authentication rejected | reason=invalid_audience")
        raise AuthenticationError("Authentication failed.") from None
    except jwt.MissingRequiredClaimError:
        logger.warning("Authentication rejected | reason=missing_required_claim")
        raise AuthenticationError("Authentication failed.") from None
    except jwt.InvalidSignatureError:
        logger.warning("Authentication rejected | reason=invalid_signature")
        raise AuthenticationError("Authentication failed.") from None
    except PyJWTError:
        logger.warning("Authentication rejected | reason=jwt_decode_error")
        raise AuthenticationError("Authentication failed.") from None

    if not isinstance(claims, dict):
        logger.warning("Authentication rejected | reason=invalid_claims_payload")
        raise AuthenticationError("Authentication failed.")

    now = time.time()
    try:
        iat = _validate_timestamp_claim(claims.get("iat"), "invalid_iat")
        exp = _validate_timestamp_claim(claims.get("exp"), "invalid_exp")
        if iat > now + active_settings.jwt_clock_skew_seconds:
            logger.warning("Authentication rejected | reason=future_iat")
            raise AuthenticationError("Authentication failed.")
        if exp <= iat:
            logger.warning("Authentication rejected | reason=invalid_lifetime")
            raise AuthenticationError("Authentication failed.")
        if (exp - iat) > active_settings.jwt_max_ttl_seconds:
            logger.warning("Authentication rejected | reason=ttl_exceeded")
            raise AuthenticationError("Authentication failed.")
    except (OverflowError, TypeError, ValueError):
        logger.warning("Authentication rejected | reason=invalid_timestamp_bounds")
        raise AuthenticationError("Authentication failed.") from None

    try:
        user_id = _validate_non_empty_str_claim(claims, "sub")
        tenant_id = _validate_non_empty_str_claim(claims, "tenant_id")
        jti = _validate_non_empty_str_claim(claims, "jti")
        role_str = _validate_non_empty_str_claim(claims, "role")
        role = UserRole(role_str)
    except ValueError:
        logger.warning("Authentication rejected | reason=invalid_identity_claims")
        raise AuthenticationError("Authentication failed.") from None

    permissions = claims.get("permissions")
    if not isinstance(permissions, list):
        logger.warning("Authentication rejected | reason=invalid_permissions_type")
        raise AuthenticationError("Authentication failed.")

    try:
        context = TrustedUserContext(
            user_id=user_id,
            role=role,
            tenant_id=tenant_id,
            permissions=permissions,
        )
    except (ValidationError, ValueError):
        logger.warning("Authentication rejected | reason=invalid_trusted_context")
        raise AuthenticationError("Authentication failed.") from None

    return context, jti


def verify_service_jwt(
    token: str,
    *,
    settings: Settings | None = None,
) -> TrustedUserContext:
    """Validate an HS256 service JWT and return TrustedUserContext."""
    context, _ = verify_service_jwt_with_jti(token, settings=settings)
    return context


def verify_service_jwt_with_jti(
    token: str,
    *,
    settings: Settings | None = None,
) -> tuple[TrustedUserContext, str]:
    """Validate an HS256 service JWT and return (TrustedUserContext, jti)."""
    return _verify_service_jwt_impl(token, settings=settings)


def authenticate_authorization_header(
    authorization_header: str | None,
    *,
    settings: Settings | None = None,
) -> TrustedUserContext:
    """Authenticate an HTTP Authorization header and return TrustedUserContext."""
    token = extract_bearer_token(authorization_header)
    return verify_service_jwt(token, settings=settings)


def authenticate_authorization_header_with_jti(
    authorization_header: str | None,
    *,
    settings: Settings | None = None,
) -> tuple[TrustedUserContext, str]:
    """Authenticate an HTTP Authorization header and return (TrustedUserContext, jti)."""
    token = extract_bearer_token(authorization_header)
    return verify_service_jwt_with_jti(token, settings=settings)
