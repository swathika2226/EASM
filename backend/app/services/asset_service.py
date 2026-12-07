import math
import re
from typing import Any

from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.asset import (
    AssetCreate,
    AssetUpdate,
    validate_asset_name_for_type,
)
from app.services.audit_service import record_audit_log
from app.utils.exceptions import BadRequestError, ConflictError, NotFoundError


def create_asset(
    db: Database,
    payload: AssetCreate,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Register a client-provided authorized asset in `asset_inventory`."""
    business = get_accessible_business(
        db, payload.business_id, current_user, require_owner_or_admin=True
    )
    assets_col = db[COLLECTIONS["asset_inventory"]]

    if assets_col.find_one(
        {
            "business_id": business["id"],
            "asset_type": payload.asset_type,
            "asset_name": payload.asset_name,
        }
    ):
        raise ConflictError(
            f'A {payload.asset_type} asset named "{payload.asset_name}" already exists.'
        )

    now = utc_now()
    doc = {
        "business_id": business["id"],
        "asset_name": payload.asset_name,
        "asset_type": payload.asset_type,
        "purpose": payload.purpose,
        "importance": payload.importance,
        "authorization_status": payload.authorization_status,
        "description": payload.description,
        "source": "client_provided",
        "created_at": now,
        "updated_at": now,
    }

    try:
        result = assets_col.insert_one(doc)
    except DuplicateKeyError as exc:
        raise ConflictError(
            f'A {payload.asset_type} asset named "{payload.asset_name}" already exists.'
        ) from exc

    created = serialize_document(
        assets_col.find_one({"_id": result.inserted_id})
    )
    assert created is not None

    record_audit_log(
        db,
        action="asset_created",
        resource_type="asset",
        resource_id=created["id"],
        user=current_user,
        metadata={
            "business_id": business["id"],
            "asset_name": payload.asset_name,
            "asset_type": payload.asset_type,
        },
    )
    return created


def list_assets_by_business(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
    *,
    search: str | None = None,
    asset_type: str | None = None,
    importance: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List client-registered assets with search, filtering, and pagination."""
    business = get_accessible_business(db, business_id, current_user)
    assets_col = db[COLLECTIONS["asset_inventory"]]

    query: dict[str, Any] = {"business_id": business["id"]}
    if asset_type:
        query["asset_type"] = asset_type
    if importance:
        query["importance"] = importance
    if search and search.strip():
        escaped = re.escape(search.strip())
        query["$or"] = [
            {"asset_name": {"$regex": escaped, "$options": "i"}},
            {"purpose": {"$regex": escaped, "$options": "i"}},
            {"description": {"$regex": escaped, "$options": "i"}},
        ]

    total = assets_col.count_documents(query)
    total_pages = max(1, math.ceil(total / page_size)) if total else 1
    skip = (page - 1) * page_size

    cursor = (
        assets_col.find(query)
        .sort("created_at", -1)
        .skip(skip)
        .limit(page_size)
    )
    items = [serialize_document(doc) for doc in cursor if doc is not None]

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


def get_asset_by_id(
    db: Database,
    asset_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Retrieve a single asset after checking business ownership/assignment."""
    asset_oid = parse_object_id(asset_id, "asset")
    doc = db[COLLECTIONS["asset_inventory"]].find_one({"_id": asset_oid})
    if doc is None:
        raise NotFoundError("Asset not found.")
    get_accessible_business(db, doc["business_id"], current_user)
    return serialize_document(doc)  # type: ignore[return-value]


def update_asset(
    db: Database,
    asset_id: str,
    payload: AssetUpdate,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Update a client-registered asset after enforcing ownership."""
    asset_oid = parse_object_id(asset_id, "asset")
    assets_col = db[COLLECTIONS["asset_inventory"]]
    existing = assets_col.find_one({"_id": asset_oid})
    if existing is None:
        raise NotFoundError("Asset not found.")

    business = get_accessible_business(
        db, existing["business_id"], current_user, require_owner_or_admin=True
    )
    updates = payload.model_dump(exclude_none=True)

    if updates:
        next_type = updates.get("asset_type", existing["asset_type"])
        next_name = updates.get("asset_name", existing["asset_name"])
        try:
            updates["asset_name"] = validate_asset_name_for_type(
                next_name, next_type
            )
        except ValueError as exc:
            raise BadRequestError(str(exc)) from exc

        duplicate = assets_col.find_one(
            {
                "_id": {"$ne": asset_oid},
                "business_id": business["id"],
                "asset_type": next_type,
                "asset_name": updates["asset_name"],
            }
        )
        if duplicate:
            raise ConflictError(
                f'Another {next_type} asset named "{updates["asset_name"]}" already exists.'
            )

        updates["updated_at"] = utc_now()
        assets_col.update_one({"_id": asset_oid}, {"$set": updates})
        record_audit_log(
            db,
            action="asset_updated",
            resource_type="asset",
            resource_id=asset_id,
            user=current_user,
            metadata={"updated_fields": list(updates.keys())},
        )

    updated = assets_col.find_one({"_id": asset_oid})
    return serialize_document(updated)  # type: ignore[return-value]


def delete_asset(
    db: Database,
    asset_id: str,
    current_user: dict[str, Any],
) -> None:
    """Delete a client-registered asset after enforcing ownership."""
    asset_oid = parse_object_id(asset_id, "asset")
    assets_col = db[COLLECTIONS["asset_inventory"]]
    existing = assets_col.find_one({"_id": asset_oid})
    if existing is None:
        raise NotFoundError("Asset not found.")

    get_accessible_business(
        db, existing["business_id"], current_user, require_owner_or_admin=True
    )
    assets_col.delete_one({"_id": asset_oid})
    record_audit_log(
        db,
        action="asset_deleted",
        resource_type="asset",
        resource_id=asset_id,
        user=current_user,
        metadata={
            "business_id": existing.get("business_id"),
            "asset_name": existing.get("asset_name"),
        },
    )
