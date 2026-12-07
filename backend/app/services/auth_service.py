from typing import Any

from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.authentication.jwt_handler import (
    create_access_token,
    create_refresh_token,
    decode_token,
)
from app.authentication.password_handler import hash_password, verify_password
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.auth import LoginRequest, RegisterRequest
from app.services.audit_service import record_audit_log
from app.utils.exceptions import (
    ConflictError,
    ForbiddenError,
    UnauthorizedError,
)


def _issue_tokens_for_user(user: dict[str, Any]) -> tuple[str, str]:
    access_token = create_access_token(
        subject=user["id"],
        role=user["role"],
    )
    refresh_token = create_refresh_token(
        subject=user["id"],
        role=user["role"],
    )
    return access_token, refresh_token


def register_client(
    db: Database, payload: RegisterRequest
) -> tuple[dict[str, Any], str, str]:
    """Register a new Client account (privileged roles cannot be self-assigned)."""
    normalized_email = payload.email.lower().strip()
    users_col = db[COLLECTIONS["users"]]

    if users_col.find_one({"email": normalized_email}):
        raise ConflictError("An account with this email already exists.")

    doc = {
        "name": payload.name,
        "email": normalized_email,
        "password_hash": hash_password(payload.password),
        "role": "client",
        "is_active": True,
        "organization_name": (
            payload.organization_name.strip()
            if payload.organization_name
            else None
        ),
        "created_at": utc_now(),
    }

    try:
        result = users_col.insert_one(doc)
    except DuplicateKeyError as exc:
        raise ConflictError("An account with this email already exists.") from exc

    created_doc = users_col.find_one(
        {"_id": result.inserted_id},
        {"password_hash": 0},
    )
    user = serialize_document(created_doc)
    assert user is not None

    record_audit_log(
        db,
        action="user_registered",
        resource_type="user",
        resource_id=user["id"],
        user=user,
        metadata={"role": "client"},
    )

    access_token, refresh_token = _issue_tokens_for_user(user)
    return user, access_token, refresh_token


def authenticate_user(
    db: Database, payload: LoginRequest
) -> tuple[dict[str, Any], str, str]:
    """Validate credentials against bcrypt hash and return user + JWT tokens."""
    normalized_email = payload.email.lower().strip()
    users_col = db[COLLECTIONS["users"]]
    doc = users_col.find_one({"email": normalized_email})

    if doc is None or not verify_password(
        payload.password, doc.get("password_hash", "")
    ):
        record_audit_log(
            db,
            action="login_failed",
            resource_type="auth",
            user_id=str(doc["_id"]) if doc else None,
            metadata={"email": normalized_email},
        )
        raise UnauthorizedError("Invalid email or password.")

    if doc.get("is_active") is False:
        raise ForbiddenError("This account has been deactivated.")

    doc.pop("password_hash", None)
    user = serialize_document(doc)
    assert user is not None

    record_audit_log(
        db,
        action="user_login",
        resource_type="auth",
        resource_id=user["id"],
        user=user,
        metadata={"role": user["role"]},
    )

    access_token, refresh_token = _issue_tokens_for_user(user)
    return user, access_token, refresh_token


def refresh_session(
    db: Database, refresh_token: str
) -> tuple[dict[str, Any], str, str]:
    """Verify refresh token and issue fresh access + refresh tokens."""
    payload = decode_token(refresh_token, expected_type="refresh")
    user_oid = parse_object_id(payload.get("sub", ""), "user")

    doc = db[COLLECTIONS["users"]].find_one(
        {"_id": user_oid},
        {"password_hash": 0},
    )
    if doc is None:
        raise UnauthorizedError("User account not found.")
    if doc.get("is_active") is False:
        raise ForbiddenError("This account has been deactivated.")

    user = serialize_document(doc)
    assert user is not None
    access_token, new_refresh_token = _issue_tokens_for_user(user)
    return user, access_token, new_refresh_token


def record_logout(db: Database, current_user: dict[str, Any] | None) -> None:
    """Record logout event in audit logs if user session was active."""
    if current_user:
        record_audit_log(
            db,
            action="user_logout",
            resource_type="auth",
            resource_id=current_user.get("id"),
            user=current_user,
        )
