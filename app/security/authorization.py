"""Deterministic workflow authorization enforcing the Supervisor role matrix.

Uses `ROLE_ALLOWED_ACTIONS` from `app.agents.supervisor` as the single
authoritative policy. Permission claims in `TrustedUserContext` may further
restrict allowed actions, but can never expand access beyond the user's role.

Tenant isolation boundary:
    The Express backend is responsible for verifying that the authenticated user
    is authorized to access `tenant_id` before minting the short-lived JWT.
    FastAPI preserves that verified `tenant_id` exclusively from JWT claims.
"""

from app.agents.supervisor import ROLE_ALLOWED_ACTIONS
from app.schemas.common import TrustedUserContext, UserRole, WorkflowAction


class AuthorizationError(Exception):
    """Raised when an authenticated user is not permitted to run requested actions."""


def get_allowed_actions(user_context: TrustedUserContext) -> frozenset[WorkflowAction]:
    """Return the effective set of WorkflowActions permitted for the trusted user.

    Starts from `ROLE_ALLOWED_ACTIONS[user_context.role]`. If explicit
    `WorkflowAction` names appear in `user_context.permissions`, they intersect
    with (restrict) the role's allowed actions and never expand them.
    """
    role_allowed = ROLE_ALLOWED_ACTIONS.get(user_context.role, frozenset())
    known_action_values = {action.value for action in WorkflowAction}
    explicit_action_perms = frozenset(
        WorkflowAction(perm)
        for perm in user_context.permissions
        if perm in known_action_values
    )
    if explicit_action_perms:
        return role_allowed & explicit_action_perms
    return role_allowed


def authorize_workflow_actions(
    user_context: TrustedUserContext,
    requested_actions: list[WorkflowAction],
) -> None:
    """Verify all requested actions are authorized for the verified user context.

    Raises:
        AuthorizationError: If `user_context` is invalid or any requested action
            is outside the permitted action set.
    """
    if not isinstance(user_context, TrustedUserContext):
        raise AuthorizationError("Invalid user context.")
    if not isinstance(user_context.role, UserRole):
        raise AuthorizationError("Invalid user role.")

    allowed = get_allowed_actions(user_context)
    unauthorized = [action for action in requested_actions if action not in allowed]
    if unauthorized:
        raise AuthorizationError(
            "Insufficient permissions for requested workflow actions."
        )
