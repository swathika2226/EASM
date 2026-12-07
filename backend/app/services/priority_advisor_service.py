from typing import Any

from pymongo.database import Database

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.priority_advisor import (
    RemediationTaskCreateRequest,
    RemediationTaskUpdateRequest,
    VerificationRequestPayload,
)
from app.services import scan_service
from app.services.audit_service import record_audit_log
from app.services.business_impact_service import _build_asset_lookup
from app.utils.exceptions import (
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
)

SEVERITY_PRIORITY_BASE = {
    "Critical": 50,
    "High": 36,
    "Medium": 22,
    "Low": 10,
    "Informational": 4,
}
IMPORTANCE_BONUS = {"Critical": 24, "High": 16, "Medium": 9, "Low": 3}
PRIORITY_BUCKETS = (
    "Immediate Action",
    "Short-Term Priority",
    "Scheduled Maintenance",
    "Monitor / Informational",
)


def _estimate_effort(finding: dict[str, Any]) -> str:
    text = (
        f"{finding.get('finding_title', '')} "
        f"{finding.get('remediation_recommendation', '')}"
    ).lower()
    if any(
        token in text
        for token in (
            "header",
            "hsts",
            "csp",
            "cookie",
            "banner",
            "tls",
            "cipher",
            "redirect",
            "x-frame",
            "robots",
        )
    ):
        return "Quick Win"
    if any(
        token in text
        for token in (
            "upgrade",
            "architecture",
            "migration",
            "replace",
            "legacy",
            "database",
            "authentication",
        )
    ):
        return "Substantial"
    return "Moderate"


def _bucket_for_score(score: int, severity: str) -> str:
    if severity == "Critical" or score >= 75:
        return "Immediate Action"
    if severity == "High" or score >= 52:
        return "Short-Term Priority"
    if score >= 26:
        return "Scheduled Maintenance"
    return "Monitor / Informational"


def _build_action_steps(finding: dict[str, Any], asset_name: str) -> list[str]:
    steps: list[str] = []
    rec = (finding.get("remediation_recommendation") or "").strip()
    if rec:
        steps.append(rec)
    service = (finding.get("affected_service") or "").strip()
    if service:
        steps.append(
            f"Verify configuration and network exposure for service '{service}' on {asset_name}."
        )
    if finding.get("cve_id"):
        steps.append(
            f"Consult vendor advisories and apply verified patches addressing {finding['cve_id']}."
        )
    if finding.get("validation_status") in ("pending_validation", "requires_investigation"):
        steps.append(
            "Coordinate with assigned Security Analyst to confirm exposure evidence prior to or alongside remediation."
        )
    steps.append(
        "After applying the fix, request verification in SentinelScope so an analyst or authorized re-scan confirms closure."
    )
    return steps


def _score_finding_priority(
    finding: dict[str, Any],
    business: dict[str, Any],
    asset_lookup: dict[str, dict[str, Any]],
    tasks_by_finding: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    asset_id = str(finding.get("asset_id") or "")
    asset_info = asset_lookup.get(
        asset_id, {"name": "Authorized Asset", "importance": "Medium"}
    )
    importance = asset_info.get("importance", "Medium")
    severity = finding.get("severity", "Informational")
    validation_status = finding.get("validation_status", "pending_validation")
    effort = _estimate_effort(finding)

    score = SEVERITY_PRIORITY_BASE.get(severity, 5)
    score += IMPORTANCE_BONUS.get(importance, 8)

    if validation_status == "confirmed":
        score += 12
    elif validation_status == "requires_investigation":
        score += 5

    if finding.get("cve_id"):
        score += 8
    if effort == "Quick Win" and severity in ("High", "Medium"):
        score += 6
    if business.get("downtime_sensitivity") in ("High", "Critical"):
        score += 5

    score = min(100, max(1, score))
    bucket = _bucket_for_score(score, severity)

    reasons = [
        f"{severity} severity",
        f"{importance} importance asset ({asset_info['name']})",
        f"Validation: {validation_status.replace('_', ' ')}",
    ]
    if finding.get("cve_id"):
        reasons.append(f"Linked CVE {finding['cve_id']}")
    if effort == "Quick Win":
        reasons.append("Quick-win configuration fix")

    task = (tasks_by_finding or {}).get(finding["id"])
    return {
        "finding_id": finding["id"],
        "finding_title": finding.get("finding_title", "Untitled finding"),
        "severity": severity,
        "cve_id": finding.get("cve_id"),
        "validation_status": validation_status,
        "asset_id": asset_id,
        "asset_name": asset_info["name"],
        "asset_importance": importance,
        "priority_score": score,
        "priority_bucket": bucket,
        "estimated_effort": effort,
        "why_fix_first": "Ranked using " + "; ".join(reasons) + ".",
        "actionable_steps": _build_action_steps(finding, asset_info["name"]),
        "has_remediation_task": task is not None,
        "remediation_task_id": task["id"] if task else None,
        "remediation_task_status": task.get("status") if task else None,
    }


def get_priority_roadmap(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Build deterministic prioritized remediation roadmap from real database findings."""
    business = get_accessible_business(db, business_id, current_user)
    findings_cursor = db[COLLECTIONS["security_findings"]].find(
        {
            "business_id": business["id"],
            "validation_status": {"$nin": ["false_positive", "remediated"]},
        }
    )
    findings = [serialize_document(d) for d in findings_cursor if d is not None]
    asset_lookup = _build_asset_lookup(db, business["id"])

    tasks_cursor = db[COLLECTIONS["remediation_tasks"]].find(
        {"business_id": business["id"]}
    )
    tasks_by_finding: dict[str, dict[str, Any]] = {}
    for t in tasks_cursor:
        td = serialize_document(t)
        if td and td.get("finding_id"):
            tasks_by_finding[td["finding_id"]] = td

    ranked = [
        _score_finding_priority(f, business, asset_lookup, tasks_by_finding)
        for f in findings
    ]
    ranked.sort(key=lambda item: item["priority_score"], reverse=True)
    for idx, item in enumerate(ranked, start=1):
        item["rank"] = idx

    bucket_counts = {b: 0 for b in PRIORITY_BUCKETS}
    for item in ranked:
        bucket_counts[item["priority_bucket"]] = (
            bucket_counts.get(item["priority_bucket"], 0) + 1
        )

    now = utc_now()
    note = (
        "No open findings require prioritization yet."
        if not ranked
        else "Prioritization derived deterministically from finding severity, asset criticality, validation status, CVE linkage, and effort estimate."
    )

    db[COLLECTIONS["priority_assessments"]].insert_one(
        {
            "business_id": business["id"],
            "generated_by": current_user["id"],
            "generated_at": now,
            "total_actionable_findings": len(ranked),
            "bucket_counts": bucket_counts,
            "top_finding_ids": [r["finding_id"] for r in ranked[:10]],
        }
    )

    return {
        "business_id": business["id"],
        "business_name": business.get("business_name", ""),
        "total_actionable_findings": len(ranked),
        "bucket_counts": bucket_counts,
        "items": ranked,
        "data_availability_note": note,
        "generated_at": now,
    }


def get_finding_priority_detail(
    db: Database,
    finding_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Return single-finding prioritization rationale and remediation guidance."""
    finding_oid = parse_object_id(finding_id, "finding")
    raw = db[COLLECTIONS["security_findings"]].find_one({"_id": finding_oid})
    if raw is None:
        raise NotFoundError("Security finding not found.")
    finding = serialize_document(raw)
    assert finding is not None

    business = get_accessible_business(db, finding["business_id"], current_user)
    asset_lookup = _build_asset_lookup(db, business["id"])
    task_doc = serialize_document(
        db[COLLECTIONS["remediation_tasks"]].find_one({"finding_id": finding["id"]})
    )
    tasks_map = {finding["id"]: task_doc} if task_doc else {}
    scored = _score_finding_priority(finding, business, asset_lookup, tasks_map)
    scored["rank"] = 1
    return scored


def _get_accessible_business_map(
    db: Database, current_user: dict[str, Any], business_id: str | None = None
) -> dict[str, dict[str, Any]]:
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
    return {
        s["id"]: s
        for s in (serialize_document(d) for d in docs)
        if s is not None
    }


def create_remediation_task(
    db: Database,
    payload: RemediationTaskCreateRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Create a tracked remediation task linked to an accessible finding."""
    business = get_accessible_business(db, payload.business_id, current_user)
    finding_oid = parse_object_id(payload.finding_id, "finding")
    raw_finding = db[COLLECTIONS["security_findings"]].find_one(
        {"_id": finding_oid}
    )
    if raw_finding is None or raw_finding.get("business_id") != business["id"]:
        raise NotFoundError("Finding not found within this business scope.")

    finding = serialize_document(raw_finding)
    assert finding is not None
    if finding.get("validation_status") == "false_positive":
        raise BadRequestError(
            "Cannot open a remediation task for a finding marked false positive."
        )

    existing = db[COLLECTIONS["remediation_tasks"]].find_one(
        {
            "business_id": business["id"],
            "finding_id": finding["id"],
            "status": {"$ne": "verified_resolved"},
        }
    )
    if existing:
        raise ConflictError(
            "An active remediation task already exists for this finding."
        )

    asset_lookup = _build_asset_lookup(db, business["id"])
    scored = _score_finding_priority(finding, business, asset_lookup)
    now = utc_now()

    doc = {
        "business_id": business["id"],
        "business_name": business.get("business_name", ""),
        "finding_id": finding["id"],
        "finding_title": finding.get("finding_title", ""),
        "severity": finding.get("severity", "Informational"),
        "asset_id": str(finding.get("asset_id") or ""),
        "asset_name": scored["asset_name"],
        "priority_bucket": scored["priority_bucket"],
        "priority_score": scored["priority_score"],
        "estimated_effort": scored["estimated_effort"],
        "status": "open",
        "assigned_to_name": payload.assigned_to_name.strip() or "Unassigned",
        "due_date": payload.due_date,
        "notes": payload.notes.strip(),
        "verification_notes": "",
        "verification_scan_id": None,
        "verification_scan_note": "",
        "created_by": current_user["id"],
        "verified_by": None,
        "verified_at": None,
        "created_at": now,
        "updated_at": now,
    }
    res = db[COLLECTIONS["remediation_tasks"]].insert_one(doc)
    saved = serialize_document(
        db[COLLECTIONS["remediation_tasks"]].find_one({"_id": res.inserted_id})
    )
    assert saved is not None

    record_audit_log(
        db,
        action="remediation_task_created",
        resource_type="remediation_task",
        resource_id=saved["id"],
        user=current_user,
        metadata={
            "business_id": business["id"],
            "finding_id": finding["id"],
            "priority_bucket": scored["priority_bucket"],
        },
    )
    return saved


def list_remediation_tasks(
    db: Database,
    current_user: dict[str, Any],
    *,
    business_id: str | None = None,
    status_filter: str | None = None,
    priority_bucket: str | None = None,
) -> list[dict[str, Any]]:
    """List remediation tasks scoped strictly by accessible businesses."""
    biz_map = _get_accessible_business_map(db, current_user, business_id)
    if not biz_map:
        return []
    query: dict[str, Any] = {"business_id": {"$in": list(biz_map.keys())}}
    if status_filter:
        query["status"] = status_filter
    if priority_bucket:
        query["priority_bucket"] = priority_bucket

    cursor = (
        db[COLLECTIONS["remediation_tasks"]]
        .find(query)
        .sort([("priority_score", -1), ("updated_at", -1)])
    )
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]


def get_remediation_task(
    db: Database, task_id: str, current_user: dict[str, Any]
) -> dict[str, Any]:
    task_oid = parse_object_id(task_id, "remediation task")
    doc = db[COLLECTIONS["remediation_tasks"]].find_one({"_id": task_oid})
    if doc is None:
        raise NotFoundError("Remediation task not found.")
    get_accessible_business(db, doc["business_id"], current_user)
    return serialize_document(doc)  # type: ignore[return-value]


def update_remediation_task(
    db: Database,
    task_id: str,
    payload: RemediationTaskUpdateRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Update remediation task status or metadata enforcing analyst verification permissions."""
    task_oid = parse_object_id(task_id, "remediation task")
    col = db[COLLECTIONS["remediation_tasks"]]
    existing = col.find_one({"_id": task_oid})
    if existing is None:
        raise NotFoundError("Remediation task not found.")

    get_accessible_business(db, existing["business_id"], current_user)

    role = current_user.get("role")
    if payload.status in ("verified_resolved", "reopened") and role not in (
        "analyst",
        "admin",
    ):
        raise ForbiddenError(
            "Only assigned Security Analysts or Admins can mark remediation verified_resolved or reopened."
        )

    updates: dict[str, Any] = {"updated_at": utc_now()}
    if payload.status is not None:
        updates["status"] = payload.status
    if payload.assigned_to_name is not None:
        updates["assigned_to_name"] = payload.assigned_to_name.strip()
    if payload.due_date is not None:
        updates["due_date"] = payload.due_date
    if payload.notes is not None:
        updates["notes"] = payload.notes.strip()
    if payload.verification_notes is not None:
        updates["verification_notes"] = payload.verification_notes.strip()

    if payload.status == "verified_resolved":
        updates["verified_by"] = current_user["id"]
        updates["verified_at"] = utc_now()
        finding_oid = parse_object_id(existing["finding_id"], "finding")
        db[COLLECTIONS["security_findings"]].update_one(
            {"_id": finding_oid},
            {
                "$set": {
                    "validation_status": "remediated",
                    "validated_by": current_user["id"],
                    "validated_at": utc_now(),
                }
            },
        )
    elif payload.status == "reopened":
        finding_oid = parse_object_id(existing["finding_id"], "finding")
        db[COLLECTIONS["security_findings"]].update_one(
            {"_id": finding_oid},
            {"$set": {"validation_status": "confirmed"}},
        )

    col.update_one({"_id": task_oid}, {"$set": updates})
    updated = serialize_document(col.find_one({"_id": task_oid}))
    assert updated is not None

    record_audit_log(
        db,
        action="remediation_task_updated",
        resource_type="remediation_task",
        resource_id=task_id,
        user=current_user,
        metadata={
            "business_id": existing["business_id"],
            "status": updated.get("status"),
        },
    )
    return updated


def request_remediation_verification(
    db: Database,
    task_id: str,
    payload: VerificationRequestPayload,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Mark remediation ready for analyst verification and optionally run a real verification scan."""
    task_oid = parse_object_id(task_id, "remediation task")
    col = db[COLLECTIONS["remediation_tasks"]]
    existing = col.find_one({"_id": task_oid})
    if existing is None:
        raise NotFoundError("Remediation task not found.")

    get_accessible_business(db, existing["business_id"], current_user)
    now = utc_now()

    verification_scan_id: str | None = None
    verification_scan_note = (
        "Queued for Security Analyst review (manual evidence verification)."
    )

    if payload.trigger_scan:
        asset_id = str(existing.get("asset_id") or "")
        asset_source = "inventory"
        if asset_id:
            try:
                asset_oid = parse_object_id(asset_id, "asset")
                if db[COLLECTIONS["asset_inventory"]].find_one({"_id": asset_oid}) is None:
                    asset_source = "discovered"
                scan_doc = scan_service.start_vulnerability_scan(
                    db,
                    business_id=existing["business_id"],
                    asset_id=asset_id,
                    asset_source=asset_source,
                    current_user=current_user,
                )
                verification_scan_id = scan_doc["id"]
                verification_scan_note = (
                    f"Controlled Nuclei verification scan started (scan ID: {verification_scan_id})."
                )
            except Exception as exc:
                verification_scan_note = (
                    f"Automated verification re-scan could not start: {getattr(exc, 'detail', str(exc))}"
                )

    col.update_one(
        {"_id": task_oid},
        {
            "$set": {
                "status": "fixed_pending_verification",
                "notes": (
                    payload.notes.strip()
                    or existing.get("notes", "")
                ),
                "verification_scan_id": verification_scan_id,
                "verification_scan_note": verification_scan_note,
                "updated_at": now,
            }
        },
    )
    updated = serialize_document(col.find_one({"_id": task_oid}))
    assert updated is not None

    record_audit_log(
        db,
        action="remediation_verification_requested",
        resource_type="remediation_task",
        resource_id=task_id,
        user=current_user,
        metadata={
            "business_id": existing["business_id"],
            "trigger_scan": payload.trigger_scan,
            "verification_scan_id": verification_scan_id,
        },
    )
    return updated
