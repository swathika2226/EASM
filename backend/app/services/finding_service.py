import math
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
from app.services.audit_service import record_audit_log
from app.utils.exceptions import ForbiddenError, NotFoundError

SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low", "Informational")


def upsert_finding(
    db: Database,
    *,
    business_id: str,
    asset_id: str,
    scan_id: str,
    finding_data: dict[str, Any],
    detection_source: str,
) -> dict[str, Any]:
    """Insert a new evidence-based finding or update last_detected_date on re-detection."""
    col = db[COLLECTIONS["security_findings"]]
    now = utc_now()
    title = finding_data["finding_title"]

    existing = col.find_one(
        {
            "business_id": business_id,
            "asset_id": asset_id,
            "finding_title": title,
            "detection_source": detection_source,
        }
    )

    if existing:
        col.update_one(
            {"_id": existing["_id"]},
            {
                "$set": {
                    "scan_id": scan_id,
                    "last_detected_date": now,
                    "evidence": finding_data.get(
                        "evidence", existing.get("evidence", "")
                    ),
                    "severity": finding_data.get(
                        "severity", existing.get("severity", "Informational")
                    ),
                    "cve_id": finding_data.get("cve_id")
                    or existing.get("cve_id"),
                    "cvss_score": finding_data.get("cvss_score")
                    if finding_data.get("cvss_score") is not None
                    else existing.get("cvss_score"),
                    "known_exploited": bool(
                        finding_data.get("known_exploited", existing.get("known_exploited", False))
                    ),
                }
            },
        )
        return serialize_document(col.find_one({"_id": existing["_id"]}))  # type: ignore[return-value]

    doc = {
        "business_id": business_id,
        "asset_id": asset_id,
        "scan_id": scan_id,
        "finding_title": title,
        "description": finding_data.get("description", ""),
        "severity": finding_data.get("severity", "Informational"),
        "cve_id": finding_data.get("cve_id"),
        "cvss_score": finding_data.get("cvss_score"),
        "known_exploited": bool(finding_data.get("known_exploited", False)),
        "affected_service": finding_data.get("affected_service", ""),
        "evidence": finding_data.get("evidence", ""),
        "detection_source": detection_source,
        "template_id": finding_data.get("template_id"),
        "template_version": finding_data.get("template_version"),
        "first_detected_date": now,
        "last_detected_date": now,
        "validation_status": "pending_validation",
        "false_positive_reason": "",
        "remediation_recommendation": finding_data.get(
            "remediation_recommendation", ""
        ),
        "validated_by": None,
        "validated_at": None,
    }
    result = col.insert_one(doc)
    return serialize_document(col.find_one({"_id": result.inserted_id}))  # type: ignore[return-value]


def _get_accessible_business_ids(
    db: Database, current_user: dict[str, Any]
) -> list[str] | None:
    role = current_user.get("role")
    user_id = str(current_user.get("id"))
    if role == "admin":
        return None
    if role == "client":
        docs = db[COLLECTIONS["businesses"]].find({"owner_id": user_id}, {"_id": 1})
        return [str(d["_id"]) for d in docs]
    if role == "analyst":
        docs = db[COLLECTIONS["businesses"]].find(
            {"assigned_analyst_ids": user_id}, {"_id": 1}
        )
        return [str(d["_id"]) for d in docs]
    return []


def list_findings(
    db: Database,
    current_user: dict[str, Any],
    *,
    business_id: str | None = None,
    asset_id: str | None = None,
    severity: str | None = None,
    validation_status: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """List findings scoped strictly by role and optional filters."""
    query: dict[str, Any] = {}

    if business_id:
        business = get_accessible_business(db, business_id, current_user)
        query["business_id"] = business["id"]
    else:
        accessible_ids = _get_accessible_business_ids(db, current_user)
        if accessible_ids is not None:
            query["business_id"] = {"$in": accessible_ids}

    base_scope_query = dict(query)
    if asset_id:
        query["asset_id"] = asset_id
    if severity:
        query["severity"] = severity
    if validation_status:
        query["validation_status"] = validation_status
    if search and search.strip():
        escaped = re.escape(search.strip())
        query["$or"] = [
            {"finding_title": {"$regex": escaped, "$options": "i"}},
            {"cve_id": {"$regex": escaped, "$options": "i"}},
            {"affected_service": {"$regex": escaped, "$options": "i"}},
        ]

    col = db[COLLECTIONS["security_findings"]]
    total = col.count_documents(query)
    total_pages = max(1, math.ceil(total / page_size)) if total else 1
    skip = (page - 1) * page_size

    cursor = (
        col.find(query)
        .sort("last_detected_date", -1)
        .skip(skip)
        .limit(page_size)
    )
    items = [serialize_document(doc) for doc in cursor if doc is not None]

    severity_counts = {
        level: col.count_documents({**base_scope_query, "severity": level})
        for level in SEVERITY_LEVELS
    }

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "severity_counts": severity_counts,
    }


def get_finding_by_id(
    db: Database, finding_id: str, current_user: dict[str, Any]
) -> dict[str, Any]:
    """Get a single finding after verifying access to its parent business."""
    finding_oid = parse_object_id(finding_id, "finding")
    doc = db[COLLECTIONS["security_findings"]].find_one({"_id": finding_oid})
    if doc is None:
        raise NotFoundError("Security finding not found.")
    get_accessible_business(db, doc["business_id"], current_user)
    return serialize_document(doc)  # type: ignore[return-value]


def validate_finding(
    db: Database,
    finding_id: str,
    *,
    validation_status: str,
    false_positive_reason: str,
    validation_notes: str = "",
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Allow authorized Security Analysts (assigned) and Admins to validate findings."""
    if current_user.get("role") not in ("analyst", "admin"):
        raise ForbiddenError(
            "Only authorized security analysts or admins can validate findings."
        )

    finding_oid = parse_object_id(finding_id, "finding")
    col = db[COLLECTIONS["security_findings"]]
    existing = col.find_one({"_id": finding_oid})
    if existing is None:
        raise NotFoundError("Security finding not found.")

    get_accessible_business(db, existing["business_id"], current_user)

    now = utc_now()
    col.update_one(
        {"_id": finding_oid},
        {
            "$set": {
                "validation_status": validation_status,
                "false_positive_reason": (
                    false_positive_reason if validation_status == "false_positive" else ""
                ),
                "validation_notes": validation_notes.strip(),
                "validated_by": current_user["id"],
                "validated_at": now,
            }
        },
    )

    updated = serialize_document(col.find_one({"_id": finding_oid}))
    assert updated is not None

    record_audit_log(
        db,
        action="finding_validated",
        resource_type="security_finding",
        resource_id=finding_id,
        user=current_user,
        metadata={
            "business_id": existing["business_id"],
            "validation_status": validation_status,
            "has_notes": bool(validation_notes.strip()),
        },
    )
    return updated
