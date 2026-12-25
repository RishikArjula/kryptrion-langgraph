"""FastAPI routes for the KRYPTRION LangGraph AI Engine."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import ValidationError

from app.api.dependencies import get_trusted_user_context
from app.api.errors import get_or_create_request_id
from app.config import get_settings
from app.graph.state import create_initial_state
from app.logging_config import get_logger
from app.persistence import DuplicateRequestError, PersistenceError
from app.schemas.api import (
    HealthResponse,
    WorkflowExecutionRequest,
    WorkflowExecutionResponse,
)
from app.schemas.common import TrustedUserContext, WorkflowStatus
from app.security.authorization import AuthorizationError, authorize_workflow_actions
from app.services.llm_service import LLMConfigurationError

logger = get_logger(__name__)

router = APIRouter()


async def _check_database_readiness(request: Request, settings) -> None:
    """Verify lightweight database connectivity when persistence is configured."""
    db_pool = getattr(request.app.state, "db_pool", None)
    repository = getattr(request.app.state, "repository", None)
    persistence_configured = (
        settings.database_url is not None
        or db_pool is not None
        or repository is not None
    )

    if not persistence_configured:
        return

    check_fn = getattr(repository, "check_connectivity", None)
    if repository is None or not callable(check_fn):
        logger.error("Readiness check failed | reason=persistence_unavailable")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service is temporarily unavailable.",
        )
    try:
        await check_fn()
    except PersistenceError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service is temporarily unavailable.",
        ) from exc


@router.get("/health/live", response_model=HealthResponse, tags=["health"])
async def liveness_check() -> HealthResponse:
    """Return process liveness status without contacting external dependencies."""
    settings = get_settings()
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version="0.1.0",
    )


@router.get("/health/ready", response_model=HealthResponse, tags=["health"])
async def readiness_check(request: Request) -> HealthResponse:
    """Return readiness status after verifying workflow initialization and DB connectivity."""
    settings = get_settings()
    workflow = getattr(request.app.state, "workflow", None)
    if workflow is None:
        logger.error("Readiness check failed | reason=workflow_unavailable")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service is temporarily unavailable.",
        )

    await _check_database_readiness(request, settings)
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version="0.1.0",
    )


@router.get("/health", response_model=HealthResponse, tags=["health"])
async def health_check(request: Request) -> HealthResponse:
    """Return service health status without exposing secrets or internal details."""
    settings = get_settings()
    workflow = getattr(request.app.state, "workflow", None)
    if workflow is None:
        return HealthResponse(
            status="degraded",
            service=settings.app_name,
            version="0.1.0",
        )

    await _check_database_readiness(request, settings)
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version="0.1.0",
    )


@router.post(
    "/api/v1/workflows/execute",
    response_model=WorkflowExecutionResponse,
    tags=["workflows"],
)
async def execute_workflow(
    payload: WorkflowExecutionRequest,
    request: Request,
    user_context: TrustedUserContext = Depends(get_trusted_user_context),
) -> WorkflowExecutionResponse:
    """Execute the compiled LangGraph SOC workflow for an authenticated request."""
    workflow = getattr(request.app.state, "workflow", None)
    if workflow is None or not callable(getattr(workflow, "ainvoke", None)):
        logger.error("Workflow execution requested while workflow graph is unavailable.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Workflow engine is not available.",
        )

    request_id = payload.request_id or get_or_create_request_id(request)
    request.state.request_id = request_id

    try:
        authorize_workflow_actions(user_context, payload.requested_actions)
    except AuthorizationError as exc:
        logger.warning(
            "Rejected unauthorized workflow request | request_id=%s role=%s",
            request_id,
            user_context.role.value,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for requested workflow actions.",
        ) from exc

    try:
        initial_state = create_initial_state(
            request_id=request_id,
            user_context=user_context,
            requested_actions=payload.requested_actions,
            alert=payload.alert,
            detection_input=payload.detection_input,
            governance_input=payload.governance_input,
        )
    except ValueError as exc:
        logger.warning(
            "Invalid workflow state initialization | request_id=%s error_type=%s",
            request_id,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid workflow request parameters.",
        ) from exc

    repository = getattr(request.app.state, "repository", None)
    if repository is not None:
        exists_check = getattr(repository, "workflow_run_exists", None)
        if callable(exists_check):
            try:
                already_exists = await exists_check(
                    user_context=user_context,
                    request_id=request_id,
                )
            except PersistenceError as exc:
                logger.error(
                    "Duplicate request precheck failed | request_id=%s error_type=%s",
                    request_id,
                    type(exc).__name__,
                )
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Persistence service is temporarily unavailable.",
                ) from exc
            if already_exists:
                logger.warning(
                    "Duplicate workflow request_id rejected before execution | request_id=%s",
                    request_id,
                )
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A workflow with this request_id already exists.",
                )

    try:
        result = await workflow.ainvoke(initial_state)
    except LLMConfigurationError as exc:
        logger.error(
            "Workflow execution failed due to unavailable LLM configuration | request_id=%s error_type=%s",
            request_id,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI engine configuration is unavailable.",
        ) from exc
    except Exception as exc:
        logger.error(
            "Workflow execution failed unexpectedly | request_id=%s error_type=%s",
            request_id,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Workflow execution failed due to an internal error.",
        ) from exc

    final_response = result.get("final_response") if isinstance(result, dict) else None
    if not isinstance(final_response, dict):
        logger.error(
            "Workflow execution did not produce a valid final_response | request_id=%s",
            request_id,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Workflow execution failed to produce a valid response.",
        )

    try:
        validated_response = WorkflowExecutionResponse.model_validate(final_response)
    except ValidationError as exc:
        logger.error(
            "Workflow final_response failed schema validation | request_id=%s error_type=%s",
            request_id,
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Workflow execution produced an invalid response.",
        ) from exc

    if validated_response.status == WorkflowStatus.REJECTED:
        logger.warning(
            "Workflow request rejected | request_id=%s status=%s",
            request_id,
            validated_response.status.value,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request rejected due to insufficient permissions or invalid workflow scope.",
        )

    repository = getattr(request.app.state, "repository", None)
    if repository is not None:
        verified_jti = getattr(request.state, "verified_jwt_jti", None)
        if not isinstance(verified_jti, str) or not verified_jti.strip():
            verified_jti = None
        try:
            await repository.save_workflow_execution(
                user_context=user_context,
                request=payload,
                response=validated_response,
                jti=verified_jti,
            )
        except DuplicateRequestError as exc:
            logger.warning(
                "Duplicate workflow request_id rejected | request_id=%s",
                request_id,
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A workflow with this request_id already exists.",
            ) from exc
        except PersistenceError as exc:
            logger.error(
                "Workflow persistence failed | request_id=%s error_type=%s",
                request_id,
                type(exc).__name__,
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Persistence service is temporarily unavailable.",
            ) from exc

    return validated_response
