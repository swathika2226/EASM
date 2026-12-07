from typing import Any

from pymongo.database import Database

from app.authorization.permissions import verify_user_read_access
from app.models.collections import COLLECTIONS, parse_object_id, serialize_document
from app.schemas.user import UserUpdate
from app.services.audit_service import record_audit_log
from app.utils.exceptions import ForbiddenError, NotFoundError


def get_user_by_id(
    db: Database,
    user_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Fetch a user record without exposing password_hash."""
    verify_user_read_access(user_id, current_user)
    user_oid = parse_object_id(user_id, "user")

    doc = db[COLLECTIONS["users"]].find_one(
        {"_id": user_oid},
        {"password_hash": 0},
    )
    if doc is None:
        raise NotFoundError("User not found.")

    return serialize_document(doc)  # type: ignore[return-value]


def update_user(
    db: Database,
    user_id: str,
    payload: UserUpdate,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Allow a user to update their own profile name/organization, or Admin."""
    if current_user.get("role") != "admin" and str(current_user.get("id")) != str(
        user_id
    ):
        raise ForbiddenError("Access denied: cannot update another user.")

    user_oid = parse_object_id(user_id, "user")
    users_col = db[COLLECTIONS["users"]]
    if users_col.find_one({"_id": user_oid}) is None:
        raise NotFoundError("User not found.")

    updates = payload.model_dump(exclude_none=True)
    if updates:
        users_col.update_one({"_id": user_oid}, {"$set": updates})
        record_audit_log(
            db,
            action="user_updated",
            resource_type="user",
            resource_id=user_id,
            user=current_user,
            metadata={"updated_fields": list(updates.keys())},
        )

    updated = users_col.find_one({"_id": user_oid}, {"password_hash": 0})
    return serialize_document(updated)  # type: ignore[return-value]
