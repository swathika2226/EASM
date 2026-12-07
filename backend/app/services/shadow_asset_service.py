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
from app.schemas.business import normalize_domain_value
from app.schemas.shadow_asset import (
    ShadowAssetApproveRequest,
    ShadowAssetRejectRequest,
    ShadowAssetReviewRequest,
)
from app.services.audit_service import record_audit_log
from app.utils.exceptions import NotFoundError

HIGH_RISK_HOST_TOKENS = (
    "admin",
    "vpn",
    "remote",
    "rdp",
    "ssh",
    "citrix",
    "db",
    "sql",
    "mongo",
    "backup",
    "bak",
    "internal",
    "intranet",
)
MEDIUM_RISK_HOST_TOKENS = (
    "dev",
    "staging",
    "stage",
    "test",
    "qa",
    "uat",
    "beta",
    "api",
    "portal",
    "mail",
    "webmail",
    "jenkins",
    "git",
    "legacy",
)
SENSITIVE_PORTS = {21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 6379, 27017}


def _get_accessible_business_map(
    db: Database, current_user: dict[str, Any], business_id: str | None = None
) -> dict[str, dict[str, Any]]:
    """Return map of accessible business_id -> serialized business doc."""
    if business_id:
        biz = get_accessible_business(db, business_id, current_user)
        return {biz["id"]: biz}

    role = current_user.get("role")
    user_id = str(current_user.get("id"))
    if role == "admin":
        query: dict[str, Any] = {}
    elif role == "client":
        query = {"owner_id": user_id}
    else:
        query = {"assigned_analyst_ids": user_id}

    docs = db[COLLECTIONS["businesses"]].find(query)
    result: dict[str, dict[str, Any]] = {}
    for doc in docs:
        serialized = serialize_document(doc)
        if serialized:
            result[serialized["id"]] = serialized
    return result


def _assess_shadow_risk(
    doc: dict[str, Any],
    findings_count: int,
    highest_finding_severity: str | None,
    in_inventory: bool,
) -> tuple[str, str, str]:
    """Compute transparent risk indicator, reason, and classification from observed data."""
    hostname = (doc.get("discovered_hostname") or "").lower()
    services = doc.get("exposed_services") or []
    ports = {
        int(svc.get("port"))
        for svc in services
        if isinstance(svc, dict) and str(svc.get("port", "")).isdigit()
    }
    sensitive_ports_found = sorted(ports.intersection(SENSITIVE_PORTS))

    reasons: list[str] = []
    if not in_inventory:
        reasons.append("Not registered in approved asset_inventory")

    matched_high = [tok for tok in HIGH_RISK_HOST_TOKENS if tok in hostname]
    matched_med = [tok for tok in MEDIUM_RISK_HOST_TOKENS if tok in hostname]

    if matched_high:
        reasons.append(
            f"Hostname contains sensitive function keyword(s): {', '.join(matched_high)}"
        )
    elif matched_med:
        reasons.append(
            f"Hostname suggests non-production or auxiliary service ({', '.join(matched_med)})"
        )

    if sensitive_ports_found:
        reasons.append(
            f"Observed sensitive exposed port(s): {', '.join(str(p) for p in sensitive_ports_found)}"
        )
    elif services:
        reasons.append(f"{len(services)} exposed service(s) recorded by assessment")

    if findings_count > 0:
        reasons.append(
            f"{findings_count} security finding(s) linked (highest: {highest_finding_severity or 'Informational'})"
        )

    review_status = doc.get("review_status", "pending_review")
    if review_status in ("false_positive", "decommissioned", "rejected"):
        classification = review_status
    elif not in_inventory:
        classification = "unmanaged_shadow_asset"
    else:
        classification = "managed_in_inventory"

    if highest_finding_severity == "Critical" or (
        sensitive_ports_found and not in_inventory
    ):
        risk = "Critical"
    elif (
        highest_finding_severity == "High"
        or (matched_high and not in_inventory)
        or (findings_count > 0 and not in_inventory)
    ):
        risk = "High"
    elif matched_med or services or not in_inventory:
        risk = "Medium" if (matched_med or services) else "Low"
    else:
        risk = "Informational"

    if not reasons:
        reasons.append("Matched against registered asset inventory")

    return risk, "; ".join(reasons) + ".", classification


def _enrich_shadow_records(
    db: Database,
    biz_map: dict[str, dict[str, Any]],
    *,
    status_filter: str | None = None,
    risk_level: str | None = None,
    search: str | None = None,
    include_inventory_assets: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Compare discovered_assets against asset_inventory and compute shadow summary."""
    biz_ids = list(biz_map.keys())
    if not biz_ids:
        empty_summary = {
            "total_discovered": 0,
            "total_shadow_assets": 0,
            "in_inventory_count": 0,
            "pending_review_count": 0,
            "confirmed_shadow_count": 0,
            "approved_count": 0,
            "rejected_or_decommissioned_count": 0,
            "high_risk_shadow_count": 0,
        }
        return [], empty_summary

    inv_docs = list(
        db[COLLECTIONS["asset_inventory"]].find({"business_id": {"$in": biz_ids}})
    )
    inv_lookup: dict[tuple[str, str], str] = {}
    for inv in inv_docs:
        norm = normalize_domain_value(inv.get("asset_name", ""))
        if norm:
            inv_lookup[(inv["business_id"], norm)] = str(inv["_id"])

    findings_docs = list(
        db[COLLECTIONS["security_findings"]].find(
            {
                "business_id": {"$in": biz_ids},
                "validation_status": {"$ne": "false_positive"},
            },
            {"asset_id": 1, "severity": 1},
        )
    )
    severity_rank = {
        "Critical": 5,
        "High": 4,
        "Medium": 3,
        "Low": 2,
        "Informational": 1,
    }
    findings_by_asset: dict[str, list[str]] = {}
    for f in findings_docs:
        aid = str(f.get("asset_id") or "")
        if aid:
            findings_by_asset.setdefault(aid, []).append(
                f.get("severity", "Informational")
            )

    disc_cursor = (
        db[COLLECTIONS["discovered_assets"]]
        .find({"business_id": {"$in": biz_ids}})
        .sort("discovery_date", -1)
    )

    items: list[dict[str, Any]] = []
    summary = {
        "total_discovered": 0,
        "total_shadow_assets": 0,
        "in_inventory_count": 0,
        "pending_review_count": 0,
        "confirmed_shadow_count": 0,
        "approved_count": 0,
        "rejected_or_decommissioned_count": 0,
        "high_risk_shadow_count": 0,
    }

    search_lower = search.strip().lower() if search and search.strip() else ""

    for raw in disc_cursor:
        doc = serialize_document(raw)
        if not doc:
            continue
        summary["total_discovered"] += 1

        biz_id = doc["business_id"]
        norm_host = normalize_domain_value(doc.get("discovered_hostname", ""))
        matched_inv_id = inv_lookup.get((biz_id, norm_host)) or doc.get(
            "inventory_asset_id"
        )
        in_inventory = matched_inv_id is not None and (
            (biz_id, norm_host) in inv_lookup
        )
        if in_inventory:
            summary["in_inventory_count"] += 1

        review_status = doc.get("review_status", "pending_review")
        is_shadow = not in_inventory
        if is_shadow:
            summary["total_shadow_assets"] += 1

        if review_status in ("pending_review", "under_review"):
            summary["pending_review_count"] += 1
        elif review_status == "confirmed_shadow":
            summary["confirmed_shadow_count"] += 1
        elif review_status == "approved":
            summary["approved_count"] += 1
        elif review_status in ("rejected", "false_positive", "decommissioned"):
            summary["rejected_or_decommissioned_count"] += 1

        asset_sevs = list(findings_by_asset.get(doc["id"], []))
        if matched_inv_id:
            asset_sevs.extend(findings_by_asset.get(matched_inv_id, []))
        highest_sev = (
            max(asset_sevs, key=lambda s: severity_rank.get(s, 0))
            if asset_sevs
            else None
        )

        risk_indicator, risk_reason, classification = _assess_shadow_risk(
            doc, len(asset_sevs), highest_sev, in_inventory
        )
        if is_shadow and risk_indicator in ("Critical", "High"):
            summary["high_risk_shadow_count"] += 1

        if not include_inventory_assets and not is_shadow:
            continue
        if status_filter and review_status != status_filter:
            continue
        if risk_level and risk_indicator != risk_level:
            continue
        if search_lower:
            haystack = " ".join(
                [
                    doc.get("discovered_hostname", ""),
                    doc.get("parent_domain", ""),
                    biz_map.get(biz_id, {}).get("business_name", ""),
                    risk_reason,
                ]
            ).lower()
            if search_lower not in haystack:
                continue

        exposed_services = doc.get("exposed_services") or []
        items.append(
            {
                "id": doc["id"],
                "business_id": biz_id,
                "business_name": biz_map.get(biz_id, {}).get("business_name", ""),
                "parent_domain": doc.get("parent_domain", ""),
                "discovered_hostname": doc.get("discovered_hostname", ""),
                "discovery_source": doc.get("discovery_source", "owasp_amass_passive"),
                "discovery_date": doc.get("discovery_date"),
                "last_seen_at": doc.get("last_seen_at"),
                "review_status": review_status,
                "authorization_status": doc.get(
                    "authorization_status", "pending_authorization"
                ),
                "in_asset_inventory": in_inventory,
                "inventory_asset_id": matched_inv_id if in_inventory else None,
                "is_shadow_asset": is_shadow,
                "shadow_classification": classification,
                "risk_indicator": risk_indicator,
                "risk_reason": risk_reason,
                "exposed_services_count": len(exposed_services),
                "exposed_services": exposed_services,
                "linked_findings_count": len(asset_sevs),
                "review_notes": doc.get("review_notes", ""),
                "reviewed_by": doc.get("reviewed_by"),
                "reviewed_at": doc.get("reviewed_at"),
            }
        )

    return items, summary


def list_shadow_assets(
    db: Database,
    current_user: dict[str, Any],
    *,
    business_id: str | None = None,
    status_filter: str | None = None,
    risk_level: str | None = None,
    search: str | None = None,
    include_inventory_assets: bool = False,
) -> dict[str, Any]:
    """List shadow assets across accessible businesses."""
    biz_map = _get_accessible_business_map(db, current_user, business_id)
    items, summary = _enrich_shadow_records(
        db,
        biz_map,
        status_filter=status_filter,
        risk_level=risk_level,
        search=search,
        include_inventory_assets=include_inventory_assets,
    )
    return {"items": items, "summary": summary}


def get_shadow_asset_by_id(
    db: Database,
    asset_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Retrieve a single discovered/shadow asset with full context."""
    asset_oid = parse_object_id(asset_id, "shadow asset")
    raw = db[COLLECTIONS["discovered_assets"]].find_one({"_id": asset_oid})
    if raw is None:
        raise NotFoundError("Shadow asset record not found.")

    biz = get_accessible_business(db, raw["business_id"], current_user)
    items, _ = _enrich_shadow_records(
        db,
        {biz["id"]: biz},
        include_inventory_assets=True,
    )
    for item in items:
        if item["id"] == asset_id:
            return item
    raise NotFoundError("Shadow asset record not found.")


def _record_shadow_exposure_event(
    db: Database,
    *,
    business_id: str,
    event_type: str,
    title: str,
    description: str,
    severity: str,
    asset_id: str,
    hostname: str,
    actor: dict[str, Any],
) -> None:
    db[COLLECTIONS["exposure_events"]].insert_one(
        {
            "business_id": business_id,
            "event_type": event_type,
            "title": title,
            "description": description,
            "severity": severity,
            "asset_id": asset_id,
            "hostname": hostname,
            "actor_id": actor.get("id"),
            "detected_at": utc_now(),
        }
    )


def approve_shadow_asset(
    db: Database,
    asset_id: str,
    payload: ShadowAssetApproveRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Approve a shadow asset, optionally promoting it into asset_inventory."""
    asset_oid = parse_object_id(asset_id, "shadow asset")
    disc_col = db[COLLECTIONS["discovered_assets"]]
    existing = disc_col.find_one({"_id": asset_oid})
    if existing is None:
        raise NotFoundError("Shadow asset record not found.")

    get_accessible_business(db, existing["business_id"], current_user)
    now = utc_now()
    hostname = normalize_domain_value(existing["discovered_hostname"])
    inv_id = existing.get("inventory_asset_id")
    in_inventory = bool(existing.get("in_asset_inventory"))

    if payload.add_to_inventory:
        inv_col = db[COLLECTIONS["asset_inventory"]]
        inv_doc = inv_col.find_one(
            {
                "business_id": existing["business_id"],
                "asset_name": hostname,
            }
        )
        if inv_doc:
            inv_id = str(inv_doc["_id"])
        else:
            try:
                res = inv_col.insert_one(
                    {
                        "business_id": existing["business_id"],
                        "asset_name": hostname,
                        "asset_type": payload.asset_type,
                        "purpose": payload.purpose.strip(),
                        "importance": payload.importance,
                        "authorization_status": "Owned & Authorized",
                        "description": (
                            payload.notes.strip()
                            or f"Promoted from passive discovery ({existing.get('parent_domain', '')})"
                        ),
                        "source": "client_provided",
                        "promoted_from_discovered_id": asset_id,
                        "created_at": now,
                        "updated_at": now,
                    }
                )
                inv_id = str(res.inserted_id)
            except DuplicateKeyError:
                dup = inv_col.find_one(
                    {
                        "business_id": existing["business_id"],
                        "asset_type": payload.asset_type,
                        "asset_name": hostname,
                    }
                )
                inv_id = str(dup["_id"]) if dup else inv_id
        in_inventory = inv_id is not None

    disc_col.update_one(
        {"_id": asset_oid},
        {
            "$set": {
                "review_status": "approved",
                "authorization_status": "authorized",
                "in_asset_inventory": in_inventory,
                "inventory_asset_id": inv_id,
                "review_notes": payload.notes.strip(),
                "reviewed_by": current_user["id"],
                "reviewed_at": now,
            }
        },
    )

    _record_shadow_exposure_event(
        db,
        business_id=existing["business_id"],
        event_type="shadow_asset_approved",
        title=f"Shadow asset approved: {hostname}",
        description=(
            "Approved and registered in authorized asset inventory."
            if in_inventory
            else "Approved for authorized security assessment."
        ),
        severity="Informational",
        asset_id=asset_id,
        hostname=hostname,
        actor=current_user,
    )

    record_audit_log(
        db,
        action="shadow_asset_approved",
        resource_type="discovered_asset",
        resource_id=asset_id,
        user=current_user,
        metadata={
            "business_id": existing["business_id"],
            "hostname": hostname,
            "added_to_inventory": payload.add_to_inventory,
            "inventory_asset_id": inv_id,
        },
    )
    return get_shadow_asset_by_id(db, asset_id, current_user)


def reject_shadow_asset(
    db: Database,
    asset_id: str,
    payload: ShadowAssetRejectRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Reject or classify a shadow asset as unauthorized/decommissioned/false positive."""
    asset_oid = parse_object_id(asset_id, "shadow asset")
    disc_col = db[COLLECTIONS["discovered_assets"]]
    existing = disc_col.find_one({"_id": asset_oid})
    if existing is None:
        raise NotFoundError("Shadow asset record not found.")

    get_accessible_business(db, existing["business_id"], current_user)
    now = utc_now()
    hostname = existing.get("discovered_hostname", "")

    disc_col.update_one(
        {"_id": asset_oid},
        {
            "$set": {
                "review_status": payload.classification,
                "authorization_status": "unauthorized",
                "review_notes": payload.notes.strip(),
                "reviewed_by": current_user["id"],
                "reviewed_at": now,
            }
        },
    )

    _record_shadow_exposure_event(
        db,
        business_id=existing["business_id"],
        event_type="shadow_asset_rejected",
        title=f"Shadow asset classified as {payload.classification}: {hostname}",
        description=payload.notes.strip() or "Marked unauthorized for active assessment.",
        severity="Low",
        asset_id=asset_id,
        hostname=hostname,
        actor=current_user,
    )

    record_audit_log(
        db,
        action="shadow_asset_rejected",
        resource_type="discovered_asset",
        resource_id=asset_id,
        user=current_user,
        metadata={
            "business_id": existing["business_id"],
            "hostname": hostname,
            "classification": payload.classification,
        },
    )
    return get_shadow_asset_by_id(db, asset_id, current_user)


def review_shadow_asset_status(
    db: Database,
    asset_id: str,
    payload: ShadowAssetReviewRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Update shadow asset review status (under_review, confirmed_shadow, etc.)."""
    if payload.status == "approved":
        return approve_shadow_asset(
            db,
            asset_id,
            ShadowAssetApproveRequest(add_to_inventory=True, notes=payload.notes),
            current_user,
        )
    if payload.status in ("rejected", "false_positive", "decommissioned"):
        return reject_shadow_asset(
            db,
            asset_id,
            ShadowAssetRejectRequest(
                classification=payload.status, notes=payload.notes
            ),
            current_user,
        )

    asset_oid = parse_object_id(asset_id, "shadow asset")
    disc_col = db[COLLECTIONS["discovered_assets"]]
    existing = disc_col.find_one({"_id": asset_oid})
    if existing is None:
        raise NotFoundError("Shadow asset record not found.")

    get_accessible_business(db, existing["business_id"], current_user)
    now = utc_now()
    disc_col.update_one(
        {"_id": asset_oid},
        {
            "$set": {
                "review_status": payload.status,
                "review_notes": payload.notes.strip(),
                "reviewed_by": current_user["id"],
                "reviewed_at": now,
            }
        },
    )

    record_audit_log(
        db,
        action="shadow_asset_reviewed",
        resource_type="discovered_asset",
        resource_id=asset_id,
        user=current_user,
        metadata={
            "business_id": existing["business_id"],
            "hostname": existing.get("discovered_hostname", ""),
            "review_status": payload.status,
        },
    )
    return get_shadow_asset_by_id(db, asset_id, current_user)
