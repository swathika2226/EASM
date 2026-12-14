from datetime import datetime, timezone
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
from app.services.business_impact_service import (
    _build_asset_lookup,
    _evaluate_finding_impact,
)
from app.services.scanners.passive_enrichment import (
    inspect_dns_records,
    inspect_http_headers,
    inspect_ssl_certificate,
)
from app.services.scope_validator import (
    get_verified_domains_for_business,
    hostname_within_verified_domains,
)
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


def _classification_for_score(score: int, severity: str) -> str:
    if severity == "Critical" or score >= 82:
        return "Immediate Action"
    if score >= 68:
        return "Urgent"
    if severity == "High" or score >= 52:
        return "High Priority"
    if score >= 28:
        return "Medium Priority"
    return "Low Priority"


def _timeline_for_priority(classification: str, effort: str) -> str:
    if classification in ("Immediate Action", "Urgent") or (
        classification == "High Priority" and effort == "Quick Win"
    ):
        return "7_day"
    if classification == "High Priority" or classification == "Medium Priority":
        return "30_day"
    return "90_day"


def _lookup_cvss_score(db: Database | None, finding: dict[str, Any]) -> float | None:
    if isinstance(finding.get("cvss_score"), (int, float)):
        return float(finding["cvss_score"])
    cve_id = finding.get("cve_id")
    if db is not None and cve_id:
        cached = db[COLLECTIONS["cve_cache"]].find_one(
            {"cache_key": f"cve:{str(cve_id).upper()}"}
        )
        if cached and isinstance(cached.get("payload"), dict):
            score = cached["payload"].get("cvss_score")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def _score_finding_priority(
    finding: dict[str, Any],
    business: dict[str, Any],
    asset_lookup: dict[str, dict[str, Any]],
    tasks_by_finding: dict[str, dict[str, Any]] | None = None,
    *,
    db: Database | None = None,
) -> dict[str, Any]:
    asset_id = str(finding.get("asset_id") or "")
    asset_info = asset_lookup.get(
        asset_id, {"name": "Authorized Asset", "importance": "Medium", "source": "inventory"}
    )
    importance = asset_info.get("importance", "Medium")
    severity = finding.get("severity", "Informational")
    validation_status = finding.get("validation_status", "pending_validation")
    effort = _estimate_effort(finding)
    cvss_score = _lookup_cvss_score(db, finding)
    known_exploited = bool(finding.get("known_exploited", False))
    remediation_rec = (finding.get("remediation_recommendation") or "").strip()
    remediation_available = bool(remediation_rec)

    impact_eval = _evaluate_finding_impact(finding, business, asset_lookup)
    business_impact_score = impact_eval["impact_score"]

    confidence_map = {
        "confirmed": 95,
        "requires_investigation": 65,
        "pending_validation": 75,
        "remediated": 100,
    }
    finding_confidence = confidence_map.get(validation_status, 70)
    if finding.get("evidence"):
        finding_confidence = min(100, finding_confidence + 5)

    if asset_info.get("source") == "discovered":
        internet_exposure = "External Shadow Asset"
    elif finding.get("affected_service"):
        internet_exposure = f"Internet-Facing ({finding.get('affected_service')})"
    else:
        internet_exposure = "External"

    score = SEVERITY_PRIORITY_BASE.get(severity, 5)
    score += IMPORTANCE_BONUS.get(importance, 8)

    if cvss_score is not None:
        if cvss_score >= 9.0:
            score += 10
        elif cvss_score >= 7.0:
            score += 6
        elif cvss_score >= 4.0:
            score += 3

    if known_exploited:
        score += 10

    if validation_status == "confirmed":
        score += 10
    elif validation_status == "requires_investigation":
        score += 4

    if finding.get("cve_id"):
        score += 6
    if effort == "Quick Win" and severity in ("High", "Medium"):
        score += 5
    if business.get("downtime_sensitivity") in ("High", "Critical"):
        score += 4
    if business_impact_score >= 70:
        score += 4

    score = min(100, max(1, score))
    bucket = _bucket_for_score(score, severity)
    classification = _classification_for_score(score, severity)
    timeline_bucket = _timeline_for_priority(classification, effort)

    reasons = [
        f"{severity} severity",
        f"{importance} importance asset ({asset_info['name']})",
        f"Business impact {business_impact_score}/100",
        f"Validation: {validation_status.replace('_', ' ')}",
    ]
    if cvss_score is not None:
        reasons.append(f"CVSS {cvss_score}")
    if known_exploited:
        reasons.append("Known exploitation evidence")
    if finding.get("cve_id"):
        reasons.append(f"Linked CVE {finding['cve_id']}")
    if effort == "Quick Win":
        reasons.append("Quick-win configuration fix")

    task = (tasks_by_finding or {}).get(finding["id"])
    now = utc_now()
    is_overdue = False
    if task and task.get("due_date") and task.get("status") != "verified_resolved":
        due = task["due_date"]
        if isinstance(due, datetime):
            due_aware = due if due.tzinfo else due.replace(tzinfo=timezone.utc)
            is_overdue = due_aware < now

    title = finding.get("finding_title", "Untitled finding")
    what_is_wrong = (
        finding.get("description")
        or f"{title} detected on {asset_info['name']} ({finding.get('affected_service') or 'external service'})."
    )
    why_it_matters = impact_eval["plain_language_impact"]
    what_to_fix_first = (
        f"Prioritize as '{classification}' ({timeline_bucket.replace('_', '-')} window) because "
        + "; ".join(reasons[:3])
        + "."
    )
    how_to_fix = (
        remediation_rec
        or f"Harden configuration or restrict external exposure for {finding.get('affected_service') or asset_info['name']}."
    )
    how_to_verify = (
        "Mark fixed in SentinelScope Remediation Center and trigger an authorized non-invasive re-check / analyst verification."
    )
    expected_improvement = (
        f"Reduces qualitative business impact on {asset_info['name']} (currently {business_impact_score}/100) "
        f"and improves overall Security Posture Score."
    )

    return {
        "finding_id": finding["id"],
        "finding_title": title,
        "severity": severity,
        "cve_id": finding.get("cve_id"),
        "cvss_score": cvss_score,
        "internet_exposure": internet_exposure,
        "known_exploitation_evidence": known_exploited,
        "business_impact_score": business_impact_score,
        "finding_confidence": finding_confidence,
        "remediation_available": remediation_available,
        "validation_status": validation_status,
        "asset_id": asset_id,
        "asset_name": asset_info["name"],
        "asset_importance": importance,
        "priority_score": score,
        "priority_bucket": bucket,
        "priority_classification": classification,
        "timeline_bucket": timeline_bucket,
        "estimated_effort": effort,
        "why_fix_first": "Ranked using " + "; ".join(reasons) + ".",
        "what_is_wrong": what_is_wrong,
        "why_it_matters": why_it_matters,
        "affected_asset": f"{asset_info['name']} ({importance} criticality)",
        "what_to_fix_first": what_to_fix_first,
        "how_to_fix": how_to_fix,
        "how_to_verify": how_to_verify,
        "expected_improvement": expected_improvement,
        "actionable_steps": _build_action_steps(finding, asset_info["name"]),
        "has_remediation_task": task is not None,
        "remediation_task_id": task["id"] if task else None,
        "remediation_task_status": task.get("status") if task else None,
        "is_overdue": is_overdue,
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
        _score_finding_priority(f, business, asset_lookup, tasks_by_finding, db=db)
        for f in findings
    ]
    ranked.sort(key=lambda item: item["priority_score"], reverse=True)
    for idx, item in enumerate(ranked, start=1):
        item["rank"] = idx

    bucket_counts = {b: 0 for b in PRIORITY_BUCKETS}
    classification_counts = {
        "Immediate Action": 0,
        "Urgent": 0,
        "High Priority": 0,
        "Medium Priority": 0,
        "Low Priority": 0,
    }
    for item in ranked:
        bucket_counts[item["priority_bucket"]] = (
            bucket_counts.get(item["priority_bucket"], 0) + 1
        )
        cls_key = item["priority_classification"]
        classification_counts[cls_key] = classification_counts.get(cls_key, 0) + 1

    quick_wins = [i for i in ranked if i["estimated_effort"] == "Quick Win"]
    critical_issues = [
        i
        for i in ranked
        if i["severity"] == "Critical"
        or i["priority_classification"] in ("Immediate Action", "Urgent")
    ]
    now = utc_now()
    overdue_fixes = []
    for t in tasks_by_finding.values():
        due = t.get("due_date")
        if due and t.get("status") != "verified_resolved":
            due_aware = (
                due if isinstance(due, datetime) and due.tzinfo else (due.replace(tzinfo=timezone.utc) if isinstance(due, datetime) else None)
            )
            if due_aware and due_aware < now:
                overdue_fixes.append(
                    {
                        "task_id": t["id"],
                        "finding_id": t.get("finding_id"),
                        "finding_title": t.get("finding_title"),
                        "asset_name": t.get("asset_name"),
                        "due_date": due_aware.isoformat(),
                        "status": t.get("status"),
                    }
                )

    roadmap_7_30_90 = {
        "7_day": [i for i in ranked if i["timeline_bucket"] == "7_day"],
        "30_day": [i for i in ranked if i["timeline_bucket"] == "30_day"],
        "90_day": [i for i in ranked if i["timeline_bucket"] == "90_day"],
    }

    from app.services import posture_service

    posture_now = posture_service.calculate_security_posture(
        db, business["id"], current_user, record_snapshot=False
    )
    verified_resolved_count = sum(
        1 for t in tasks_by_finding.values() if t.get("status") == "verified_resolved"
    )
    projected_after_quick_wins = min(
        100, posture_now["current_score"] + min(25, len(quick_wins) * 5)
    )
    before_after_comparison = {
        "current_posture_score": posture_now["current_score"],
        "projected_posture_after_top_fixes": min(
            100, posture_now["current_score"] + min(35, len(ranked) * 6)
        ),
        "projected_posture_after_quick_wins": projected_after_quick_wins,
        "verified_resolved_tasks": verified_resolved_count,
        "open_actionable_findings": len(ranked),
    }

    note = (
        "No open findings require prioritization yet."
        if not ranked
        else "Prioritization evaluates severity, CVSS, internet exposure, exploitation evidence, asset criticality, business impact, confidence, and remediation availability."
    )

    db[COLLECTIONS["priority_assessments"]].insert_one(
        {
            "business_id": business["id"],
            "generated_by": current_user["id"],
            "generated_at": now,
            "total_actionable_findings": len(ranked),
            "bucket_counts": bucket_counts,
            "classification_counts": classification_counts,
            "top_finding_ids": [r["finding_id"] for r in ranked[:10]],
        }
    )

    return {
        "business_id": business["id"],
        "business_name": business.get("business_name", ""),
        "total_actionable_findings": len(ranked),
        "bucket_counts": bucket_counts,
        "classification_counts": classification_counts,
        "items": ranked,
        "quick_wins": quick_wins,
        "critical_issues": critical_issues,
        "overdue_fixes": overdue_fixes,
        "roadmap_7_30_90": roadmap_7_30_90,
        "before_after_comparison": before_after_comparison,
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
    scored = _score_finding_priority(finding, business, asset_lookup, tasks_map, db=db)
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
    scored = _score_finding_priority(finding, business, asset_lookup, db=db)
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
        "verification_outcome": "pending_verification",
        "verification_scan_id": None,
        "verification_scan_note": "",
        "history": [
            {
                "timestamp": now,
                "actor_id": current_user["id"],
                "status": "open",
                "outcome": "pending_verification",
                "note": payload.notes.strip() or "Remediation task created",
            }
        ],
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

    outcome = existing.get("verification_outcome", "pending_verification")
    if payload.status == "verified_resolved":
        outcome = "verified_fixed"
        updates["verification_outcome"] = outcome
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
        outcome = "still_vulnerable"
        updates["verification_outcome"] = outcome
        finding_oid = parse_object_id(existing["finding_id"], "finding")
        db[COLLECTIONS["security_findings"]].update_one(
            {"_id": finding_oid},
            {"$set": {"validation_status": "confirmed"}},
        )

    history_entry = {
        "timestamp": utc_now(),
        "actor_id": current_user["id"],
        "status": updates.get("status", existing.get("status")),
        "outcome": outcome,
        "note": (
            payload.verification_notes
            or payload.notes
            or f"Task updated to {updates.get('status', existing.get('status'))}"
        ),
    }

    col.update_one(
        {"_id": task_oid},
        {"$set": updates, "$push": {"history": history_entry}},
    )
    updated = serialize_document(col.find_one({"_id": task_oid}))
    assert updated is not None

    if payload.status == "verified_resolved":
        from app.services import posture_service

        posture_service.calculate_security_posture(
            db, existing["business_id"], current_user, record_snapshot=True
        )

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

    business = get_accessible_business(db, existing["business_id"], current_user)
    now = utc_now()

    verification_scan_id: str | None = None
    verification_scan_note = (
        "Queued for Security Analyst review (manual evidence verification)."
    )

    if payload.trigger_scan:
        if business.get("is_demo"):
            verification_scan_note = (
                "DEMO DATA (Simulated): Active Nuclei verification scanning is disabled for demo businesses."
            )
        else:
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
                "verification_outcome": "pending_verification",
                "notes": (
                    payload.notes.strip()
                    or existing.get("notes", "")
                ),
                "verification_scan_id": verification_scan_id,
                "verification_scan_note": verification_scan_note,
                "updated_at": now,
            },
            "$push": {
                "history": {
                    "timestamp": now,
                    "actor_id": current_user["id"],
                    "status": "fixed_pending_verification",
                    "outcome": "pending_verification",
                    "note": verification_scan_note,
                }
            },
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


def run_automated_remediation_verification(
    db: Database,
    task_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Perform authorized non-invasive re-check and compare with original finding evidence."""
    task_oid = parse_object_id(task_id, "remediation task")
    col = db[COLLECTIONS["remediation_tasks"]]
    existing = col.find_one({"_id": task_oid})
    if existing is None:
        raise NotFoundError("Remediation task not found.")

    business = get_accessible_business(db, existing["business_id"], current_user)
    finding_oid = parse_object_id(existing["finding_id"], "finding")
    finding = serialize_document(
        db[COLLECTIONS["security_findings"]].find_one({"_id": finding_oid})
    )
    if finding is None:
        raise NotFoundError("Linked security finding not found.")

    asset_name = (existing.get("asset_name") or "").strip().lower()
    verified_domains = [
        d.get("domain_name", "")
        for d in get_verified_domains_for_business(db, existing["business_id"])
        if d.get("domain_name")
    ]
    in_scope = bool(
        not business.get("is_demo")
        and asset_name
        and verified_domains
        and hostname_within_verified_domains(asset_name, verified_domains)
    )

    title_lower = (finding.get("finding_title") or "").lower()
    original_evidence = finding.get("evidence", "")
    now = utc_now()
    outcome = "pending_verification"
    new_evidence = (
        "DEMO DATA (Simulated): Live external HTTP/TLS/DNS verification probes are disabled for synthetic demo businesses."
        if business.get("is_demo")
        else "Unable to run automated check (requires verified domain scope or analyst review)."
    )
    check_type = "demo_simulated" if business.get("is_demo") else "manual_review"

    if in_scope:
        if any(k in title_lower for k in ("hsts", "csp", "header", "x-frame", "x-content")):
            check_type = "http_headers"
            hdrs = inspect_http_headers(asset_name)
            if hdrs.get("reachable"):
                missing = hdrs.get("missing_security_headers") or []
                present = hdrs.get("present_security_headers") or []
                new_evidence = f"Present headers: {present}; Missing: {missing}"
                if (
                    ("hsts" in title_lower and "strict-transport-security" in present)
                    or ("csp" in title_lower and "content-security-policy" in present)
                    or ("x-frame" in title_lower and "x-frame-options" in present)
                    or not missing
                ):
                    outcome = "verified_fixed"
                else:
                    outcome = "still_vulnerable"
        elif any(k in title_lower for k in ("ssl", "tls", "certificate", "cert")):
            check_type = "ssl_certificate"
            cert = inspect_ssl_certificate(asset_name)
            new_evidence = f"TLS status: {cert.get('status')}; days_remaining={cert.get('days_remaining')}"
            if cert.get("status") == "valid":
                outcome = "verified_fixed"
            elif cert.get("status") in ("expired", "invalid_or_untrusted", "expiring_soon"):
                outcome = "still_vulnerable"
        elif any(k in title_lower for k in ("spf", "dmarc", "email")):
            check_type = "dns_txt"
            dns = inspect_dns_records(asset_name)
            new_evidence = f"SPF present={dns.get('spf_present')}, DMARC present={dns.get('dmarc_present')}"
            if ("spf" in title_lower and dns.get("spf_present")) or (
                "dmarc" in title_lower and dns.get("dmarc_present")
            ):
                outcome = "verified_fixed"
            else:
                outcome = "still_vulnerable"

    ver_doc = {
        "business_id": existing["business_id"],
        "task_id": task_id,
        "finding_id": finding["id"],
        "asset_name": asset_name,
        "check_type": check_type,
        "original_evidence": original_evidence,
        "latest_evidence": new_evidence,
        "outcome": outcome,
        "checked_by": current_user["id"],
        "checked_at": now,
    }
    ver_res = db[COLLECTIONS["remediation_verifications"]].insert_one(ver_doc)

    if outcome == "verified_fixed":
        next_status = "verified_resolved"
        db[COLLECTIONS["security_findings"]].update_one(
            {"_id": finding_oid},
            {"$set": {"validation_status": "remediated", "validated_at": now}},
        )
        from app.services import posture_service

        posture_service.calculate_security_posture(
            db, existing["business_id"], current_user, record_snapshot=True
        )
    elif outcome == "still_vulnerable":
        next_status = "reopened"
        db[COLLECTIONS["security_findings"]].update_one(
            {"_id": finding_oid},
            {"$set": {"validation_status": "confirmed"}},
        )
    else:
        next_status = "fixed_pending_verification"

    col.update_one(
        {"_id": task_oid},
        {
            "$set": {
                "status": next_status,
                "verification_outcome": outcome,
                "verification_notes": new_evidence,
                "verified_at": now if outcome == "verified_fixed" else existing.get("verified_at"),
                "updated_at": now,
            },
            "$push": {
                "history": {
                    "timestamp": now,
                    "actor_id": current_user["id"],
                    "status": next_status,
                    "outcome": outcome,
                    "note": f"Automated check ({check_type}): {new_evidence}",
                }
            },
        },
    )

    updated = serialize_document(col.find_one({"_id": task_oid}))
    assert updated is not None
    return {
        "verification_id": str(ver_res.inserted_id),
        "task": updated,
        "check_type": check_type,
        "outcome": outcome,
        "original_evidence": original_evidence,
        "latest_evidence": new_evidence,
        "checked_at": now,
    }


def list_task_verifications(
    db: Database, task_id: str, current_user: dict[str, Any]
) -> list[dict[str, Any]]:
    task_oid = parse_object_id(task_id, "remediation task")
    existing = db[COLLECTIONS["remediation_tasks"]].find_one({"_id": task_oid})
    if existing is None:
        raise NotFoundError("Remediation task not found.")
    get_accessible_business(db, existing["business_id"], current_user)
    cursor = (
        db[COLLECTIONS["remediation_verifications"]]
        .find({"task_id": task_id})
        .sort("checked_at", -1)
    )
    return [serialize_document(d) for d in cursor if d is not None]  # type: ignore[misc]
