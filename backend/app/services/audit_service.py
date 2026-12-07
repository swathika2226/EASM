from typing import Any

from pymongo.database import Database

from app.models.collections import COLLECTIONS, utc_now

SENSITIVE_KEYS = {
    "password",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "jwt_secret_key",
}


def _sanitize_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if not metadata:
        return {}
    return {
        key: value
        for key, value in metadata.items()
        if key.lower() not in SENSITIVE_KEYS
    }


def record_audit_log(
    db: Database,
    *,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    user: dict[str, Any] | None = None,
    user_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Persist a non-sensitive audit log entry in MongoDB `audit_logs`."""
    doc = {
        "user_id": user.get("id") if user else user_id,
        "actor_email": user.get("email") if user else None,
        "actor_role": user.get("role") if user else None,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "timestamp": utc_now(),
        "metadata": _sanitize_metadata(metadata),
    }
    db[COLLECTIONS["audit_logs"]].insert_one(doc)
