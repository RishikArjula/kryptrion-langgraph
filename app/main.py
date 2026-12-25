"""FastAPI application entrypoint and lifecycle management for KRYPTRION."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from psycopg_pool import AsyncConnectionPool

from app.api.errors import get_or_create_request_id, register_exception_handlers
from app.api.routes import router
from app.config import get_settings
from app.graph.workflow import build_workflow
from app.logging_config import configure_logging, get_logger
from app.persistence import PostgresWorkflowRepository

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize logging, DB connection pool, and compiled LangGraph workflow once on startup."""
    settings = get_settings()
    configure_logging(settings.log_level)
    logger.info(
        "Starting %s | env=%s",
        settings.app_name,
        settings.app_env,
    )
    app.state.workflow = build_workflow()
    app.state.db_pool = None
    app.state.repository = None

    if settings.database_url is not None:
        pool = AsyncConnectionPool(
            conninfo=settings.database_url.get_secret_value(),
            min_size=settings.database_pool_min_size,
            max_size=settings.database_pool_max_size,
            open=False,
            kwargs={
                "sslmode": settings.database_ssl_mode,
                "connect_timeout": settings.database_connect_timeout_seconds,
                "prepare_threshold": None,
            },
        )
        try:
            await pool.open(
                wait=True,
                timeout=float(settings.database_connect_timeout_seconds),
            )
        except Exception:
            await pool.close()
            raise
        app.state.db_pool = pool
        app.state.repository = PostgresWorkflowRepository(pool)
        logger.info(
            "Database connection pool initialized | min_size=%d max_size=%d ssl_mode=%s",
            settings.database_pool_min_size,
            settings.database_pool_max_size,
            settings.database_ssl_mode,
        )

    try:
        yield
    finally:
        app.state.workflow = None
        app.state.repository = None
        if app.state.db_pool is not None:
            await app.state.db_pool.close()
            app.state.db_pool = None
        logger.info("Shutting down %s.", settings.app_name)


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    is_production = settings.app_env == "production"
    application = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None if is_production else "/docs",
        redoc_url=None if is_production else "/redoc",
        openapi_url=None if is_production else "/openapi.json",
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


def main() -> None:
    """Run Uvicorn with SelectorEventLoop on Windows for psycopg async compatibility."""
    import asyncio
    import sys
    import uvicorn

    settings = get_settings()
    config = uvicorn.Config(
        "app.main:app",
        host=settings.api_host,
        port=settings.api_port,
    )
    server = uvicorn.Server(config)
    if sys.platform == "win32":
        asyncio.run(server.serve(), loop_factory=asyncio.SelectorEventLoop)
    else:
        server.run()


if __name__ == "__main__":
    main()
