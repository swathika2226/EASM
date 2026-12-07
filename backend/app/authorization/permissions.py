from typing import Any, Callable

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pymongo.database import Database

from app.authentication.jwt_handler import ACCESS_COOKIE_NAME, decode_token
from app.database.connection import get_database
from app.models.collections import COLLECTIONS, parse_object_id, serialize_document
from app.utils.exceptions import ForbiddenError, NotFoundError, UnauthorizedError

bearer_scheme = HTTPBearer(auto_error=False)


def _extract_access_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
) -> str | None:
    if credentials is not None and credentials.scheme.lower() == "bearer":
        return credentials.credentials
    return request.cookies.get(ACCESS_COOKIE_NAME)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Database = Depends(get_database),
) -> dict[str, Any]:
    """Verify JWT (HttpOnly cookie or Bearer header) and return active user."""
    token = _extract_access_token(request, credentials)
    if not token:
        raise UnauthorizedError("Authentication required.")

    payload = decode_token(token, expected_type="access")
    user_oid = parse_object_id(payload.get("sub", ""), "user")

    user_doc = db[COLLECTIONS["users"]].find_one(
        {"_id": user_oid},
        {"password_hash": 0},
    )
    if user_doc is None:
        raise UnauthorizedError("Authenticated user account was not found.")
    if user_doc.get("is_active") is False:
        raise ForbiddenError("User account is deactivated.")

    return serialize_document(user_doc)  # type: ignore[return-value]


def get_optional_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Database = Depends(get_database),
) -> dict[str, Any] | None:
    """Return authenticated user if valid token is present, otherwise None."""
    token = _extract_access_token(request, credentials)
    if not token:
        return None
    try:
        payload = decode_token(token, expected_type="access")
        user_oid = parse_object_id(payload.get("sub", ""), "user")
        user_doc = db[COLLECTIONS["users"]].find_one(
            {"_id": user_oid},
            {"password_hash": 0},
        )
        return serialize_document(user_doc)
    except Exception:
        return None


def require_roles(*allowed_roles: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Restrict endpoint access to specific user roles."""

    def role_dependency(
        current_user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if current_user.get("role") not in allowed_roles:
            raise ForbiddenError(
                "You do not have permission to perform this action."
            )
        return current_user

    return role_dependency


def get_accessible_business(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
    *,
    require_owner_or_admin: bool = False,
) -> dict[str, Any]:
    """Load a business and enforce strict Admin / Client-owner / Assigned-Analyst RBAC."""
    business_oid = parse_object_id(business_id, "business")
    doc = db[COLLECTIONS["businesses"]].find_one({"_id": business_oid})
    if doc is None:
        raise NotFoundError("Business profile not found.")

    business = serialize_document(doc)
    assert business is not None
    role = current_user.get("role")
    user_id = str(current_user.get("id"))

    if role == "admin":
        return business

    if role == "client":
        if str(business.get("owner_id")) != user_id:
            raise ForbiddenError(
                "Access denied: you can only access your own business data."
            )
        return business

    if role == "analyst":
        if require_owner_or_admin:
            raise ForbiddenError(
                "Security analysts cannot modify client business ownership or scope."
            )
        assigned = [str(item) for item in business.get("assigned_analyst_ids", [])]
        if user_id not in assigned:
            raise ForbiddenError(
                "Access denied: this business is not assigned to you."
            )
        return business

    raise ForbiddenError("Access denied.")


def verify_user_read_access(
    target_user_id: str,
    current_user: dict[str, Any],
) -> None:
    """Allow a user to view their own record, or allow Admin."""
    if current_user.get("role") == "admin":
        return
    if str(current_user.get("id")) != str(target_user_id):
        raise ForbiddenError("Access denied: cannot view another user's profile.")
