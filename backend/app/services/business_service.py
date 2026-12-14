import secrets
from typing import Any

from pymongo.database import Database

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.business import BusinessCreate, BusinessUpdate
from app.services.audit_service import record_audit_log
from app.utils.exceptions import ConflictError, ForbiddenError, NotFoundError


def build_domain_document(
    business_id: str,
    domain_name: str,
    *,
    domain_type: str = "additional",
    verification_method: str = "dns_txt",
) -> dict[str, Any]:
    """Build an unverified domain document with a cryptographically random TXT token."""
    token = secrets.token_urlsafe(16)
    return {
        "business_id": business_id,
        "domain_name": domain_name,
        "domain_type": domain_type,
        "verification_status": "unverified",
        "verification_method": verification_method,
        "txt_record_name": f"_sentinelscope-verify.{domain_name}",
        "txt_record_value": f"sentinelscope-site-verification={token}",
        "created_at": utc_now(),
        "verified_at": None,
        "last_check_attempt_at": None,
    }


def _sync_primary_domain_record(
    db: Database,
    business_id: str,
    primary_domain: str,
) -> None:
    """Keep the domains collection aligned when primary_domain is set or changed."""
    domains_col = db[COLLECTIONS["domains"]]
    domains_col.update_many(
        {"business_id": business_id},
        {"$set": {"domain_type": "additional"}},
    )
    existing = domains_col.find_one(
        {"business_id": business_id, "domain_name": primary_domain}
    )
    if existing:
        domains_col.update_one(
            {"_id": existing["_id"]},
            {"$set": {"domain_type": "primary"}},
        )
    else:
        domains_col.insert_one(
            build_domain_document(
                business_id, primary_domain, domain_type="primary"
            )
        )


def create_business(
    db: Database,
    payload: BusinessCreate,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Create a business profile for the owning client (or specified client if Admin)."""
    role = current_user.get("role")
    if role not in ("client", "admin"):
        raise ForbiddenError("Only clients or admins can create business profiles.")

    owner_id = current_user["id"]
    if role == "admin" and payload.owner_id:
        owner_oid = parse_object_id(payload.owner_id, "owner")
        owner_doc = db[COLLECTIONS["users"]].find_one({"_id": owner_oid})
        if owner_doc is None:
            raise NotFoundError("Specified business owner user not found.")
        owner_id = str(owner_doc["_id"])

    businesses_col = db[COLLECTIONS["businesses"]]
    if role == "client" and businesses_col.find_one(
        {"owner_id": owner_id, "is_demo": {"$ne": True}}
    ):
        raise ConflictError("A business profile already exists for your account.")

    now = utc_now()
    doc = {
        "owner_id": owner_id,
        "business_name": payload.business_name,
        "primary_domain": payload.primary_domain,
        "industry": payload.industry,
        "business_size": payload.business_size,
        "country": payload.country,
        "description": payload.description,
        "IT_team_availability": payload.IT_team_availability,
        "important_services": payload.important_services,
        "downtime_sensitivity": payload.downtime_sensitivity,
        "customer_data_sensitivity": payload.customer_data_sensitivity,
        "compliance_obligations": payload.compliance_obligations,
        "daily_operating_hours": payload.daily_operating_hours,
        "estimated_daily_revenue": payload.estimated_daily_revenue,
        "employee_count": payload.employee_count,
        "customer_count": payload.customer_count,
        "downtime_tolerance_hours": payload.downtime_tolerance_hours,
        "assigned_analyst_ids": [],
        "created_at": now,
        "updated_at": now,
    }

    result = businesses_col.insert_one(doc)
    business_id = str(result.inserted_id)
    _sync_primary_domain_record(db, business_id, payload.primary_domain)

    record_audit_log(
        db,
        action="business_created",
        resource_type="business",
        resource_id=business_id,
        user=current_user,
        metadata={
            "business_name": payload.business_name,
            "primary_domain": payload.primary_domain,
        },
    )

    created = businesses_col.find_one({"_id": result.inserted_id})
    return serialize_document(created)  # type: ignore[return-value]


def list_businesses(
    db: Database,
    current_user: dict[str, Any],
) -> list[dict[str, Any]]:
    """List businesses scoped strictly by caller role."""
    role = current_user.get("role")
    user_id = str(current_user.get("id"))
    businesses_col = db[COLLECTIONS["businesses"]]

    if role == "admin":
        query: dict[str, Any] = {}
    elif role == "client":
        query = {"owner_id": user_id}
    elif role == "analyst":
        query = {"assigned_analyst_ids": user_id}
    else:
        raise ForbiddenError("Access denied.")

    cursor = businesses_col.find(query).sort("created_at", -1)
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]


def get_business_by_id(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Fetch a single business after enforcing ownership/assignment/admin checks."""
    return get_accessible_business(db, business_id, current_user)


def update_business(
    db: Database,
    business_id: str,
    payload: BusinessUpdate,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Update a business profile (owning client or admin only)."""
    existing = get_accessible_business(
        db, business_id, current_user, require_owner_or_admin=True
    )
    updates = payload.model_dump(exclude_none=True)

    if updates:
        updates["updated_at"] = utc_now()
        business_oid = parse_object_id(existing["id"], "business")
        db[COLLECTIONS["businesses"]].update_one(
            {"_id": business_oid},
            {"$set": updates},
        )
        if "primary_domain" in updates:
            _sync_primary_domain_record(
                db, existing["id"], updates["primary_domain"]
            )
        record_audit_log(
            db,
            action="business_updated",
            resource_type="business",
            resource_id=existing["id"],
            user=current_user,
            metadata={"updated_fields": list(updates.keys())},
        )

    updated = db[COLLECTIONS["businesses"]].find_one(
        {"_id": parse_object_id(existing["id"], "business")}
    )
    return serialize_document(updated)  # type: ignore[return-value]


def delete_business(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> None:
    """Delete a business and its associated domains and registered assets."""
    existing = get_accessible_business(
        db, business_id, current_user, require_owner_or_admin=True
    )
    business_oid = parse_object_id(existing["id"], "business")

    db[COLLECTIONS["domains"]].delete_many({"business_id": existing["id"]})
    db[COLLECTIONS["asset_inventory"]].delete_many({"business_id": existing["id"]})
    db[COLLECTIONS["businesses"]].delete_one({"_id": business_oid})

    record_audit_log(
        db,
        action="business_deleted",
        resource_type="business",
        resource_id=existing["id"],
        user=current_user,
        metadata={"business_name": existing.get("business_name")},
    )
