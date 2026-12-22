"""FastAPI application entrypoint and lifecycle management for KRYPTRION."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request

from app.api.errors import get_or_create_request_id, register_exception_handlers
from app.api.routes import router
from app.config import get_settings
from app.graph.workflow import build_workflow
from app.logging_config import configure_logging, get_logger

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize logging and compile the LangGraph workflow once on startup."""
    settings = get_settings()
    configure_logging(settings.log_level)
    logger.info(
        "Starting %s | env=%s",
        settings.app_name,
        settings.app_env,
    )
    app.state.workflow = build_workflow()
    try:
        yield
    finally:
        app.state.workflow = None
        logger.info("Shutting down %s.", settings.app_name)


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        lifespan=lifespan,
    )

    @application.middleware("http")
    async def attach_request_id(request: Request, call_next):
        request_id = get_or_create_request_id(request)
        response = await call_next(request)
        final_request_id = getattr(request.state, "request_id", request_id)
        response.headers["X-Request-ID"] = str(final_request_id)
        return response

    register_exception_handlers(application)
    application.include_router(router)
    return application


app = create_app()
