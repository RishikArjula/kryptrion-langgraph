"""FastAPI dependencies for trusted authentication/authorization context."""

from fastapi import Header, HTTPException, status

from app.schemas.common import TrustedUserContext
from app.security.authentication import (
    AuthenticationError,
    authenticate_authorization_header,
)


async def get_trusted_user_context(
    authorization: str | None = Header(default=None),
) -> TrustedUserContext:
    """Fail-closed dependency returning TrustedUserContext from a verified JWT.

    Extracts the Bearer JWT exclusively from the HTTP `Authorization` header
    and validates it using `API_SECRET`. Never constructs identity from request
    body fields, arbitrary headers, query parameters, or injected request state.
    """
    try:
        return authenticate_authorization_header(authorization)
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
