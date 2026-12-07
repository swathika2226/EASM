import math
import re
from typing import Any

from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.authentication.password_handler import hash_password
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.user import UserCreate
from app.services.audit_service import record_audit_log
from app.utils.exceptions import BadRequestError, ConflictError, NotFoundError


def get_admin_overview(db: Database) -> dict[str, Any]:
    """Return real collection counts for Admin Dashboard (no fabricated numbers)."""
    users_col = db[COLLECTIONS["users"]]
    findings_col = db[COLLECTIONS["security_findings"]]
    scans_col = db[COLLECTIONS["scans"]]
    severity_levels = ("Critical", "High", "Medium", "Low", "Informational")
    findings_by_severity = {
        sev: findings_col.count_documents(
            {"severity": sev, "validation_status": {"$ne": "false_positive"}}
        )
        for sev in severity_levels
    }
    return {
        "total_users": users_col.count_documents({}),
        "total_clients": users_col.count_documents({"role": "client"}),
        "total_analysts": users_col.count_documents({"role": "analyst"}),
        "total_admins": users_col.count_documents({"role": "admin"}),
        "total_businesses": db[COLLECTIONS["businesses"]].count_documents({}),
        "total_domains": db[COLLECTIONS["domains"]].count_documents({}),
        "verified_domains": db[COLLECTIONS["domains"]].count_documents(
            {"verification_status": "verified"}
        ),
        "total_registered_assets": db[
            COLLECTIONS["asset_inventory"]
        ].count_documents({}),
        "total_discovered_assets": db[
            COLLECTIONS["discovered_assets"]
        ].count_documents({}),
        "shadow_assets_count": db[COLLECTIONS["discovered_assets"]].count_documents(
            {
                "in_asset_inventory": False,
                "review_status": {
                    "$nin": ["false_positive", "decommissioned", "rejected"]
                },
            }
        ),
        "total_scans": scans_col.count_documents({}),
        "active_scans": scans_col.count_documents(
            {"status": {"$in": ["queued", "running"]}}
        ),
        "failed_scans": scans_col.count_documents({"status": "failed"}),
        "completed_scans": scans_col.count_documents({"status": "completed"}),
        "total_findings": findings_col.count_documents(
            {"validation_status": {"$ne": "false_positive"}}
        ),
        "findings_by_severity": findings_by_severity,
        "open_remediation_tasks": db[
            COLLECTIONS["remediation_tasks"]
        ].count_documents({"status": {"$ne": "verified_resolved"}}),
        "total_reports": db[COLLECTIONS["reports"]].count_documents({}),
    }


def list_users(
    db: Database,
    *,
    role: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    """List users excluding password_hash."""
    query: dict[str, Any] = {}
    if role:
        query["role"] = role
    if search and search.strip():
        escaped = re.escape(search.strip())
        query["$or"] = [
            {"name": {"$regex": escaped, "$options": "i"}},
            {"email": {"$regex": escaped, "$options": "i"}},
        ]

    cursor = (
        db[COLLECTIONS["users"]]
        .find(query, {"password_hash": 0})
        .sort("created_at", -1)
    )
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]


def create_user_by_admin(
    db: Database,
    payload: UserCreate,
    admin_user: dict[str, Any],
) -> dict[str, Any]:
    """Allow Admin to provision users of any supported role."""
    normalized_email = payload.email.lower().strip()
    users_col = db[COLLECTIONS["users"]]

    if users_col.find_one({"email": normalized_email}):
        raise ConflictError("An account with this email already exists.")

    doc = {
        "name": payload.name,
        "email": normalized_email,
        "password_hash": hash_password(payload.password),
        "role": payload.role,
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

    created = serialize_document(
        users_col.find_one({"_id": result.inserted_id}, {"password_hash": 0})
    )
    assert created is not None

    record_audit_log(
        db,
        action="admin_user_created",
        resource_type="user",
        resource_id=created["id"],
        user=admin_user,
        metadata={"created_email": normalized_email, "role": payload.role},
    )
    return created


def update_user_role(
    db: Database,
    user_id: str,
    new_role: str,
    admin_user: dict[str, Any],
) -> dict[str, Any]:
    """Update a user's role (Admin only)."""
    user_oid = parse_object_id(user_id, "user")
    users_col = db[COLLECTIONS["users"]]
    existing = users_col.find_one({"_id": user_oid}, {"password_hash": 0})
    if existing is None:
        raise NotFoundError("User not found.")

    if str(existing["_id"]) == str(admin_user["id"]) and new_role != "admin":
        raise BadRequestError("Admins cannot demote their own active account.")

    users_col.update_one({"_id": user_oid}, {"$set": {"role": new_role}})
    record_audit_log(
        db,
        action="user_role_updated",
        resource_type="user",
        resource_id=user_id,
        user=admin_user,
        metadata={
            "previous_role": existing.get("role"),
            "new_role": new_role,
        },
    )
    updated = users_col.find_one({"_id": user_oid}, {"password_hash": 0})
    return serialize_document(updated)  # type: ignore[return-value]


def update_user_status(
    db: Database,
    user_id: str,
    is_active: bool,
    admin_user: dict[str, Any],
) -> dict[str, Any]:
    """Activate or deactivate a user account (Admin only)."""
    user_oid = parse_object_id(user_id, "user")
    users_col = db[COLLECTIONS["users"]]
    existing = users_col.find_one({"_id": user_oid}, {"password_hash": 0})
    if existing is None:
        raise NotFoundError("User not found.")

    if str(existing["_id"]) == str(admin_user["id"]) and not is_active:
        raise BadRequestError("Admins cannot deactivate their own account.")

    users_col.update_one({"_id": user_oid}, {"$set": {"is_active": is_active}})
    record_audit_log(
        db,
        action="user_status_updated",
        resource_type="user",
        resource_id=user_id,
        user=admin_user,
        metadata={"is_active": is_active},
    )
    updated = users_col.find_one({"_id": user_oid}, {"password_hash": 0})
    return serialize_document(updated)  # type: ignore[return-value]


def list_all_businesses(db: Database) -> list[dict[str, Any]]:
    """Return all registered businesses for Admin oversight."""
    cursor = db[COLLECTIONS["businesses"]].find({}).sort("created_at", -1)
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]


def assign_analysts_to_business(
    db: Database,
    business_id: str,
    analyst_ids: list[str],
    admin_user: dict[str, Any],
) -> dict[str, Any]:
    """Assign validated Security Analyst accounts to a business."""
    business_oid = parse_object_id(business_id, "business")
    businesses_col = db[COLLECTIONS["businesses"]]
    if businesses_col.find_one({"_id": business_oid}) is None:
        raise NotFoundError("Business profile not found.")

    unique_ids = list(dict.fromkeys(analyst_ids))
    users_col = db[COLLECTIONS["users"]]
    for analyst_id in unique_ids:
        analyst_oid = parse_object_id(analyst_id, "analyst")
        analyst_doc = users_col.find_one({"_id": analyst_oid})
        if analyst_doc is None or analyst_doc.get("role") != "analyst":
            raise BadRequestError(
                f'User "{analyst_id}" is not a valid Security Analyst.'
            )

    businesses_col.update_one(
        {"_id": business_oid},
        {
            "$set": {
                "assigned_analyst_ids": unique_ids,
                "updated_at": utc_now(),
            }
        },
    )

    record_audit_log(
        db,
        action="analysts_assigned",
        resource_type="business",
        resource_id=business_id,
        user=admin_user,
        metadata={"assigned_analyst_ids": unique_ids},
    )

    updated = businesses_col.find_one({"_id": business_oid})
    return serialize_document(updated)  # type: ignore[return-value]


def list_scans(db: Database) -> list[dict[str, Any]]:
    """List scan records from MongoDB `scans` collection (empty until scans exist)."""
    cursor = db[COLLECTIONS["scans"]].find({}).sort("created_at", -1).limit(50)
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]


def get_user_detail(db: Database, user_id: str) -> dict[str, Any]:
    """Return user account detail without password_hash."""
    user_oid = parse_object_id(user_id, "user")
    doc = db[COLLECTIONS["users"]].find_one({"_id": user_oid}, {"password_hash": 0})
    if doc is None:
        raise NotFoundError("User not found.")
    return serialize_document(doc)  # type: ignore[return-value]


def list_analysts_with_workload(db: Database) -> list[dict[str, Any]]:
    """Return analysts paired with real assigned business counts and review queue sizes."""
    analysts = list(
        db[COLLECTIONS["users"]]
        .find({"role": "analyst"}, {"password_hash": 0})
        .sort("name", 1)
    )
    businesses = [
        serialize_document(b)
        for b in db[COLLECTIONS["businesses"]].find({})
        if b is not None
    ]
    results: list[dict[str, Any]] = []
    for raw in analysts:
        user = serialize_document(raw)
        if not user:
            continue
        uid = user["id"]
        assigned = [
            {"id": b["id"], "business_name": b.get("business_name", "")}
            for b in businesses
            if b and uid in (b.get("assigned_analyst_ids") or [])
        ]
        biz_ids = [b["id"] for b in assigned]
        pending_findings = (
            db[COLLECTIONS["security_findings"]].count_documents(
                {
                    "business_id": {"$in": biz_ids},
                    "validation_status": {
                        "$in": ["pending_validation", "requires_investigation"]
                    },
                }
            )
            if biz_ids
            else 0
        )
        open_tasks = (
            db[COLLECTIONS["remediation_tasks"]].count_documents(
                {
                    "business_id": {"$in": biz_ids},
                    "status": {"$ne": "verified_resolved"},
                }
            )
            if biz_ids
            else 0
        )
        results.append(
            {
                "id": uid,
                "name": user.get("name", ""),
                "email": user.get("email", ""),
                "is_active": bool(user.get("is_active", True)),
                "assigned_business_count": len(assigned),
                "assigned_businesses": assigned,
                "pending_validation_findings": pending_findings,
                "open_remediation_tasks": open_tasks,
            }
        )
    return results


def list_audit_logs(
    db: Database,
    *,
    action: str | None = None,
    resource_type: str | None = None,
    actor_role: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> dict[str, Any]:
    """Return paginated audit log entries."""
    query: dict[str, Any] = {}
    if action and action.strip():
        query["action"] = action.strip()
    if resource_type and resource_type.strip():
        query["resource_type"] = resource_type.strip()
    if actor_role and actor_role.strip():
        query["actor_role"] = actor_role.strip()

    col = db[COLLECTIONS["audit_logs"]]
    total = col.count_documents(query)
    total_pages = max(1, math.ceil(total / page_size)) if total else 1
    skip = (page - 1) * page_size

    cursor = col.find(query).sort("timestamp", -1).skip(skip).limit(page_size)
    items = [serialize_document(doc) for doc in cursor if doc is not None]

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }
