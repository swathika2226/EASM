import re
from typing import Any

from pymongo.database import Database

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.business import normalize_domain_value
from app.services.audit_service import record_audit_log
from app.utils.exceptions import NotFoundError


def save_discovered_subdomains(
    db: Database,
    *,
    business_id: str,
    parent_domain: str,
    scan_id: str,
    hostnames: list[str],
    discovery_source: str = "owasp_amass_passive",
    source_map: dict[str, str] | None = None,
) -> dict[str, int]:
    """Compare discovered subdomains with asset_inventory and store deduplicated records."""
    inventory_docs = list(
        db[COLLECTIONS["asset_inventory"]].find({"business_id": business_id})
    )
    inventory_by_host: dict[str, str] = {}
    for inv in inventory_docs:
        norm = normalize_domain_value(inv.get("asset_name", ""))
        if norm:
            inventory_by_host[norm] = str(inv["_id"])

    discovered_col = db[COLLECTIONS["discovered_assets"]]
    evidence_col = db[COLLECTIONS["asset_discovery_evidence"]]
    now = utc_now()
    new_count = 0
    matched_inventory = 0

    for host in hostnames:
        clean_host = normalize_domain_value(host)
        if not clean_host:
            continue

        host_source = (source_map or {}).get(clean_host, discovery_source)
        inv_id = inventory_by_host.get(clean_host)
        in_inventory = inv_id is not None
        if in_inventory:
            matched_inventory += 1

        existing = discovered_col.find_one(
            {"business_id": business_id, "discovered_hostname": clean_host}
        )
        if existing:
            prev_sources = existing.get("discovery_sources") or [
                existing.get("discovery_source", discovery_source)
            ]
            merged_sources = list(dict.fromkeys([*prev_sources, host_source]))
            discovered_col.update_one(
                {"_id": existing["_id"]},
                {
                    "$set": {
                        "associated_scan_id": scan_id,
                        "in_asset_inventory": in_inventory,
                        "inventory_asset_id": inv_id,
                        "discovery_sources": merged_sources,
                        "last_seen_at": now,
                    }
                },
            )
            asset_id_str = str(existing["_id"])
        else:
            res = discovered_col.insert_one(
                {
                    "business_id": business_id,
                    "parent_domain": parent_domain,
                    "discovered_hostname": clean_host,
                    "discovery_source": host_source,
                    "discovery_sources": [host_source],
                    "discovery_date": now,
                    "last_seen_at": now,
                    "review_status": "pending_review",
                    "authorization_status": "pending_authorization",
                    "associated_scan_id": scan_id,
                    "in_asset_inventory": in_inventory,
                    "inventory_asset_id": inv_id,
                    "exposed_services": [],
                    "ip_addresses": [],
                    "dns_records": {},
                    "ssl_info": {},
                    "http_headers_summary": {},
                    "last_assessed_at": None,
                    "review_notes": "",
                }
            )
            asset_id_str = str(res.inserted_id)
            new_count += 1

        evidence_col.insert_one(
            {
                "business_id": business_id,
                "asset_id": asset_id_str,
                "hostname": clean_host,
                "parent_domain": parent_domain,
                "scan_id": scan_id,
                "source": host_source,
                "in_asset_inventory": in_inventory,
                "observed_at": now,
            }
        )

    return {
        "total_discovered": len(hostnames),
        "new_discovered": new_count,
        "matched_inventory": matched_inventory,
    }


def list_discovered_assets(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
    *,
    review_status: str | None = None,
    authorization_status: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    """List passively discovered assets for an accessible business."""
    business = get_accessible_business(db, business_id, current_user)
    query: dict[str, Any] = {"business_id": business["id"]}

    if review_status:
        query["review_status"] = review_status
    if authorization_status:
        query["authorization_status"] = authorization_status
    if search and search.strip():
        escaped = re.escape(search.strip())
        query["$or"] = [
            {"discovered_hostname": {"$regex": escaped, "$options": "i"}},
            {"parent_domain": {"$regex": escaped, "$options": "i"}},
        ]

    cursor = (
        db[COLLECTIONS["discovered_assets"]]
        .find(query)
        .sort("discovery_date", -1)
    )
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]


def review_discovered_asset(
    db: Database,
    discovered_asset_id: str,
    *,
    action: str,
    notes: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Allow Client owner, assigned Analyst, or Admin to approve/reject discovered assets."""
    asset_oid = parse_object_id(discovered_asset_id, "discovered asset")
    col = db[COLLECTIONS["discovered_assets"]]
    existing = col.find_one({"_id": asset_oid})
    if existing is None:
        raise NotFoundError("Discovered asset not found.")

    get_accessible_business(db, existing["business_id"], current_user)

    if action == "approve":
        review_status = "approved"
        authorization_status = "authorized"
    else:
        review_status = "rejected"
        authorization_status = "unauthorized"

    col.update_one(
        {"_id": asset_oid},
        {
            "$set": {
                "review_status": review_status,
                "authorization_status": authorization_status,
                "review_notes": notes.strip(),
                "reviewed_by": current_user["id"],
                "reviewed_at": utc_now(),
            }
        },
    )

    updated = serialize_document(col.find_one({"_id": asset_oid}))
    assert updated is not None

    record_audit_log(
        db,
        action="discovered_asset_reviewed",
        resource_type="discovered_asset",
        resource_id=discovered_asset_id,
        user=current_user,
        metadata={
            "business_id": existing["business_id"],
            "hostname": existing["discovered_hostname"],
            "review_status": review_status,
            "authorization_status": authorization_status,
        },
    )
    return updated
