"""Centralized FastAPI exception handlers and request-ID correlation."""

import re
from uuid import uuid4

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.logging_config import get_logger
from app.schemas.api import ErrorResponse

logger = get_logger(__name__)

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

_HTTP_ERROR_CODES: dict[int, tuple[str, str]] = {
    status.HTTP_400_BAD_REQUEST: ("bad_request", "Invalid request."),
    status.HTTP_401_UNAUTHORIZED: ("authentication_required", "Authentication required."),
    status.HTTP_403_FORBIDDEN: (
        "forbidden",
        "Insufficient permissions for requested workflow actions.",
    ),
    status.HTTP_404_NOT_FOUND: ("not_found", "The requested resource was not found."),
    status.HTTP_405_METHOD_NOT_ALLOWED: ("method_not_allowed", "Method not allowed."),
    status.HTTP_409_CONFLICT: ("conflict", "A workflow with this request_id already exists."),
    status.HTTP_422_UNPROCESSABLE_CONTENT: ("validation_error", "Request validation failed."),
    status.HTTP_500_INTERNAL_SERVER_ERROR: (
        "internal_server_error",
        "An internal error occurred.",
    ),
    status.HTTP_503_SERVICE_UNAVAILABLE: (
        "service_unavailable",
        "Service is temporarily unavailable.",
    ),
}


def get_or_create_request_id(request: Request) -> str:
    """Return a validated correlation request_id from request state, header, or UUID."""
    existing = getattr(request.state, "request_id", None)
    if isinstance(existing, str) and _REQUEST_ID_RE.match(existing):
        return existing

    header_val = request.headers.get("X-Request-ID")
    if isinstance(header_val, str):
        candidate = header_val.strip()
        if _REQUEST_ID_RE.match(candidate):
            request.state.request_id = candidate
            return candidate

    generated = f"req-{uuid4()}"
    request.state.request_id = generated
    return generated


def _build_error_response(
    *,
    status_code: int,
    error_code: str,
    message: str,
    request_id: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    payload = ErrorResponse(
        error=error_code,
        message=message,
        request_id=request_id,
    )
    merged_headers = dict(headers or {})
    merged_headers["X-Request-ID"] = request_id
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(mode="json"),
        headers=merged_headers,
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Register centralized, non-leaking exception handlers on the FastAPI app."""

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        request_id = get_or_create_request_id(request)
        error_code, safe_message = _HTTP_ERROR_CODES.get(
            exc.status_code, (f"http_{exc.status_code}", "Request could not be processed.")
        )

        return _build_error_response(
            status_code=exc.status_code,
            error_code=error_code,
            message=safe_message,
            request_id=request_id,
            headers=dict(exc.headers) if exc.headers else None,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_exception(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        request_id = get_or_create_request_id(request)
        logger.warning(
            "Request validation failed | request_id=%s error_count=%d",
            request_id,
            len(exc.errors()),
        )
        return _build_error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            error_code="validation_error",
            message="Request validation failed.",
            request_id=request_id,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_exception(
        request: Request, exc: Exception
    ) -> JSONResponse:
        request_id = get_or_create_request_id(request)
        logger.error(
            "Unhandled API exception | request_id=%s error_type=%s",
            request_id,
            type(exc).__name__,
        )
        return _build_error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="internal_server_error",
            message="An internal error occurred.",
            request_id=request_id,
        )
