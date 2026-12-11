from datetime import datetime, timedelta, timezone
from typing import Any

from pymongo.database import Database

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.exposure_monitoring import (
    MonitoringScheduleCreateRequest,
    MonitoringScheduleUpdateRequest,
)
from app.services.audit_service import record_audit_log
from app.services.scope_validator import (
    validate_active_assessment_target,
    validate_discovery_target,
)
from app.utils.exceptions import BadRequestError, ConflictError, NotFoundError

FREQUENCY_DELTAS = {
    "daily": timedelta(days=1),
    "weekly": timedelta(days=7),
    "monthly": timedelta(days=30),
}


def _to_aware(dt: Any) -> datetime:
    if isinstance(dt, datetime):
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc_now()


def _collect_timeline_events(
    db: Database, business_id: str, limit: int = 50
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []

    for raw in (
        db[COLLECTIONS["exposure_events"]]
        .find({"business_id": business_id})
        .sort("detected_at", -1)
        .limit(limit)
    ):
        doc = serialize_document(raw)
        if doc:
            events.append(
                {
                    "id": f"evt-{doc['id']}",
                    "business_id": business_id,
                    "event_type": doc.get("event_type", "surface_change"),
                    "title": doc.get("title", "Exposure Event"),
                    "description": doc.get("description", ""),
                    "severity": doc.get("severity", "Informational"),
                    "timestamp": _to_aware(doc.get("detected_at")),
                    "source": "exposure_events",
                    "metadata": {"hostname": doc.get("hostname", "")},
                }
            )

    for raw in (
        db[COLLECTIONS["discovered_assets"]]
        .find({"business_id": business_id})
        .sort("discovery_date", -1)
        .limit(limit)
    ):
        doc = serialize_document(raw)
        if doc:
            is_shadow = not doc.get("in_asset_inventory", False)
            events.append(
                {
                    "id": f"disc-{doc['id']}",
                    "business_id": business_id,
                    "event_type": (
                        "shadow_asset_discovered"
                        if is_shadow
                        else "subdomain_discovered"
                    ),
                    "title": (
                        f"New unmanaged subdomain discovered: {doc.get('discovered_hostname')}"
                        if is_shadow
                        else f"Known subdomain observed: {doc.get('discovered_hostname')}"
                    ),
                    "description": (
                        f"Parent domain {doc.get('parent_domain')} via {doc.get('discovery_source')}; "
                        f"review status: {doc.get('review_status')}."
                    ),
                    "severity": "Medium" if is_shadow else "Informational",
                    "timestamp": _to_aware(doc.get("discovery_date")),
                    "source": "discovered_assets",
                    "metadata": {
                        "hostname": doc.get("discovered_hostname"),
                        "in_inventory": not is_shadow,
                    },
                }
            )

    for raw in (
        db[COLLECTIONS["security_findings"]]
        .find({"business_id": business_id})
        .sort("first_detected_date", -1)
        .limit(limit)
    ):
        doc = serialize_document(raw)
        if doc:
            events.append(
                {
                    "id": f"find-{doc['id']}",
                    "business_id": business_id,
                    "event_type": (
                        "finding_remediated"
                        if doc.get("validation_status") == "remediated"
                        else "finding_detected"
                    ),
                    "title": f"[{doc.get('severity')}] {doc.get('finding_title')}",
                    "description": (
                        f"Service: {doc.get('affected_service') or 'N/A'} | "
                        f"Status: {doc.get('validation_status')}"
                    ),
                    "severity": doc.get("severity", "Informational"),
                    "timestamp": _to_aware(doc.get("first_detected_date")),
                    "source": "security_findings",
                    "metadata": {
                        "finding_id": doc["id"],
                        "cve_id": doc.get("cve_id"),
                    },
                }
            )

    for raw in (
        db[COLLECTIONS["scans"]]
        .find({"business_id": business_id})
        .sort("created_at", -1)
        .limit(limit)
    ):
        doc = serialize_document(raw)
        if doc:
            events.append(
                {
                    "id": f"scan-{doc['id']}",
                    "business_id": business_id,
                    "event_type": f"scan_{doc.get('status', 'queued')}",
                    "title": f"{doc.get('scan_type', 'scan').replace('_', ' ').title()} ({doc.get('status')}) on {doc.get('target')}",
                    "description": doc.get("summary_message")
                    or f"Scan initiated by user {doc.get('initiated_by')}.",
                    "severity": (
                        "High" if doc.get("status") == "failed" else "Informational"
                    ),
                    "timestamp": _to_aware(
                        doc.get("completed_at") or doc.get("created_at")
                    ),
                    "source": "scans",
                    "metadata": {"scan_id": doc["id"]},
                }
            )

    events.sort(key=lambda e: e["timestamp"], reverse=True)
    return events[:limit]


def get_exposure_overview(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Return real surface monitoring metrics and recent change events."""
    business = get_accessible_business(db, business_id, current_user)
    biz_id = business["id"]
    now = utc_now()
    seven_days_ago = now - timedelta(days=7)

    verified_domains_count = db[COLLECTIONS["domains"]].count_documents(
        {"business_id": biz_id, "verification_status": "verified"}
    )
    disc_docs = list(
        db[COLLECTIONS["discovered_assets"]].find({"business_id": biz_id})
    )
    total_discovered = len(disc_docs)
    shadow_count = sum(
        1
        for d in disc_docs
        if not d.get("in_asset_inventory", False)
        and d.get("review_status")
        not in ("false_positive", "decommissioned", "rejected")
    )
    new_subdomains_7d = sum(
        1
        for d in disc_docs
        if d.get("discovery_date") and _to_aware(d["discovery_date"]) >= seven_days_ago
    )

    exposed_ports_observed: list[dict[str, Any]] = []
    for d in disc_docs:
        for svc in d.get("exposed_services") or []:
            if isinstance(svc, dict) and svc.get("port"):
                exposed_ports_observed.append(
                    {
                        "hostname": d.get("discovered_hostname"),
                        "port": svc.get("port"),
                        "protocol": svc.get("protocol", "tcp"),
                        "service": svc.get("service", ""),
                    }
                )
    for inv in db[COLLECTIONS["asset_inventory"]].find({"business_id": biz_id}):
        for svc in inv.get("exposed_services") or []:
            if isinstance(svc, dict) and svc.get("port"):
                exposed_ports_observed.append(
                    {
                        "hostname": inv.get("asset_name"),
                        "port": svc.get("port"),
                        "protocol": svc.get("protocol", "tcp"),
                        "service": svc.get("service", ""),
                    }
                )

    total_scans_completed = db[COLLECTIONS["scans"]].count_documents(
        {"business_id": biz_id, "status": "completed"}
    )

    findings = list(
        db[COLLECTIONS["security_findings"]].find({"business_id": biz_id})
    )
    open_findings = [
        f
        for f in findings
        if f.get("validation_status") not in ("false_positive", "remediated")
    ]
    crit_high_open = sum(
        1 for f in open_findings if f.get("severity") in ("Critical", "High")
    )
    remediated_count = sum(
        1 for f in findings if f.get("validation_status") == "remediated"
    )
    new_findings_7d = sum(
        1
        for f in open_findings
        if f.get("first_detected_date")
        and _to_aware(f["first_detected_date"]) >= seven_days_ago
    )

    active_schedules_count = db[COLLECTIONS["monitoring_schedules"]].count_documents(
        {"business_id": biz_id, "is_paused": False}
    )

    recent_changes = _collect_timeline_events(db, biz_id, limit=25)
    note = (
        "No discovery or assessment scans have completed yet for this business."
        if total_scans_completed == 0 and total_discovered == 0 and len(findings) == 0
        else "Change detection reflects actual database records from scans, discoveries, and security findings."
    )

    return {
        "business_id": biz_id,
        "business_name": business.get("business_name", ""),
        "verified_domains_count": verified_domains_count,
        "total_discovered_subdomains": total_discovered,
        "shadow_assets_count": shadow_count,
        "total_scans_completed": total_scans_completed,
        "open_findings_count": len(open_findings),
        "critical_high_findings_count": crit_high_open,
        "remediated_findings_count": remediated_count,
        "active_schedules_count": active_schedules_count,
        "new_subdomains_last_7_days": new_subdomains_7d,
        "new_findings_last_7_days": new_findings_7d,
        "exposed_ports_observed": exposed_ports_observed[:50],
        "recent_changes": recent_changes,
        "data_availability_note": note,
    }


def get_exposure_timeline(
    db: Database, business_id: str, current_user: dict[str, Any]
) -> list[dict[str, Any]]:
    business = get_accessible_business(db, business_id, current_user)
    return _collect_timeline_events(db, business["id"], limit=60)


def create_monitoring_schedule(
    db: Database,
    payload: MonitoringScheduleCreateRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Create a recurring monitoring schedule after strict domain/asset authorization checks."""
    business = get_accessible_business(db, payload.business_id, current_user)
    biz_id = business["id"]

    if payload.scan_type == "discovery":
        if not payload.domain_id:
            raise BadRequestError(
                "domain_id is required when creating a passive discovery schedule."
            )
        domain_doc = validate_discovery_target(db, biz_id, payload.domain_id)
        target_id = str(domain_doc.get("id") or domain_doc.get("_id"))
        target_label = domain_doc.get("domain_name", "")
        asset_source = None
    else:
        if not payload.asset_id:
            raise BadRequestError(
                "asset_id is required when creating an asset assessment schedule."
            )
        target_info = validate_active_assessment_target(
            db,
            biz_id,
            payload.asset_id,
            asset_source=payload.asset_source,
        )
        target_id = payload.asset_id
        target_label = target_info.get("target_display", target_id)
        asset_source = payload.asset_source

    sched_col = db[COLLECTIONS["monitoring_schedules"]]
    if sched_col.find_one(
        {
            "business_id": biz_id,
            "target_id": target_id,
            "scan_type": payload.scan_type,
        }
    ):
        raise ConflictError(
            f"A {payload.scan_type} monitoring schedule already exists for target '{target_label}'."
        )

    now = utc_now()
    next_run = now + FREQUENCY_DELTAS[payload.frequency]
    doc = {
        "business_id": biz_id,
        "scan_type": payload.scan_type,
        "target_id": target_id,
        "domain_id": target_id if payload.scan_type == "discovery" else None,
        "target_label": target_label,
        "asset_source": asset_source,
        "frequency": payload.frequency,
        "status": "active",
        "is_paused": False,
        "next_run_at": next_run,
        "last_run_at": None,
        "notes": payload.notes.strip(),
        "created_by": current_user["id"],
        "created_at": now,
        "updated_at": now,
    }
    res = sched_col.insert_one(doc)
    saved = serialize_document(sched_col.find_one({"_id": res.inserted_id}))
    assert saved is not None

    record_audit_log(
        db,
        action="monitoring_schedule_created",
        resource_type="monitoring_schedule",
        resource_id=saved["id"],
        user=current_user,
        metadata={
            "business_id": biz_id,
            "scan_type": payload.scan_type,
            "target": target_label,
            "frequency": payload.frequency,
        },
    )
    return saved


def list_monitoring_schedules(
    db: Database,
    current_user: dict[str, Any],
    *,
    business_id: str | None = None,
) -> list[dict[str, Any]]:
    if business_id:
        biz = get_accessible_business(db, business_id, current_user)
        query: dict[str, Any] = {"business_id": biz["id"]}
    else:
        role = current_user.get("role")
        uid = str(current_user.get("id"))
        if role == "admin":
            query = {}
        elif role == "client":
            biz_ids = [
                str(b["_id"])
                for b in db[COLLECTIONS["businesses"]].find({"owner_id": uid}, {"_id": 1})
            ]
            query = {"business_id": {"$in": biz_ids}}
        else:
            biz_ids = [
                str(b["_id"])
                for b in db[COLLECTIONS["businesses"]].find(
                    {"assigned_analyst_ids": uid}, {"_id": 1}
                )
            ]
            query = {"business_id": {"$in": biz_ids}}

    cursor = (
        db[COLLECTIONS["monitoring_schedules"]]
        .find(query)
        .sort("created_at", -1)
    )
    return [serialize_document(d) for d in cursor if d is not None]  # type: ignore[misc]


def update_monitoring_schedule(
    db: Database,
    schedule_id: str,
    payload: MonitoringScheduleUpdateRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    sched_oid = parse_object_id(schedule_id, "monitoring schedule")
    col = db[COLLECTIONS["monitoring_schedules"]]
    existing = col.find_one({"_id": sched_oid})
    if existing is None:
        raise NotFoundError("Monitoring schedule not found.")

    get_accessible_business(db, existing["business_id"], current_user)

    now = utc_now()
    updates: dict[str, Any] = {"updated_at": now}
    if payload.frequency is not None:
        updates["frequency"] = payload.frequency
        updates["next_run_at"] = now + FREQUENCY_DELTAS[payload.frequency]
    if payload.is_paused is not None:
        updates["is_paused"] = payload.is_paused
        updates["status"] = "paused" if payload.is_paused else "active"
    if payload.notes is not None:
        updates["notes"] = payload.notes.strip()

    col.update_one({"_id": sched_oid}, {"$set": updates})
    updated = serialize_document(col.find_one({"_id": sched_oid}))
    assert updated is not None

    record_audit_log(
        db,
        action="monitoring_schedule_updated",
        resource_type="monitoring_schedule",
        resource_id=schedule_id,
        user=current_user,
        metadata={
            "business_id": existing["business_id"],
            "status": updated.get("status"),
            "frequency": updated.get("frequency"),
        },
    )
    return updated


def _build_current_surface_state(
    db: Database, business_id: str, current_user: dict[str, Any]
) -> dict[str, Any]:
    from app.services import posture_service

    posture = posture_service.calculate_security_posture(
        db, business_id, current_user, record_snapshot=False
    )
    disc_docs = [
        serialize_document(d)
        for d in db[COLLECTIONS["discovered_assets"]].find({"business_id": business_id})
        if d is not None
    ]
    inv_docs = [
        serialize_document(a)
        for a in db[COLLECTIONS["asset_inventory"]].find({"business_id": business_id})
        if a is not None
    ]

    hostnames: set[str] = set()
    ports_map: dict[str, dict[str, Any]] = {}
    dns_map: dict[str, list[str]] = {}
    ssl_map: dict[str, str] = {}

    for d in disc_docs:
        h = (d.get("discovered_hostname") or "").lower()
        if not h:
            continue
        if d.get("review_status") not in ("false_positive", "decommissioned", "rejected"):
            hostnames.add(h)
        ips = sorted(d.get("ip_addresses") or (d.get("dns_records") or {}).get("a") or [])
        if ips:
            dns_map[h] = ips
        ssl_st = (d.get("ssl_info") or {}).get("status")
        if ssl_st:
            ssl_map[h] = ssl_st
        for svc in d.get("exposed_services") or []:
            if isinstance(svc, dict) and svc.get("port"):
                key = f"{h}:{svc['port']}/{svc.get('protocol', 'tcp')}"
                ports_map[key] = {
                    "hostname": h,
                    "port": svc["port"],
                    "protocol": svc.get("protocol", "tcp"),
                    "service": svc.get("service_name") or svc.get("service", ""),
                }

    for inv in inv_docs:
        h = (inv.get("asset_name") or "").lower()
        if h:
            hostnames.add(h)
        for svc in inv.get("exposed_services") or []:
            if isinstance(svc, dict) and svc.get("port"):
                key = f"{h}:{svc['port']}/{svc.get('protocol', 'tcp')}"
                ports_map[key] = {
                    "hostname": h,
                    "port": svc["port"],
                    "protocol": svc.get("protocol", "tcp"),
                    "service": svc.get("service_name") or svc.get("service", ""),
                }

    findings = [
        serialize_document(f)
        for f in db[COLLECTIONS["security_findings"]].find(
            {"business_id": business_id, "validation_status": {"$ne": "false_positive"}}
        )
        if f is not None
    ]
    open_findings = {
        f["id"]: {
            "id": f["id"],
            "title": f.get("finding_title", ""),
            "severity": f.get("severity", "Informational"),
            "service": f.get("affected_service", ""),
        }
        for f in findings
        if f.get("validation_status") != "remediated"
    }
    resolved_findings = {
        f["id"]: {
            "id": f["id"],
            "title": f.get("finding_title", ""),
            "severity": f.get("severity", "Informational"),
        }
        for f in findings
        if f.get("validation_status") == "remediated"
    }

    return {
        "hostnames": sorted(hostnames),
        "ports_map": ports_map,
        "dns_map": dns_map,
        "ssl_map": ssl_map,
        "open_findings": open_findings,
        "resolved_findings": resolved_findings,
        "posture_score": posture["current_score"],
    }


def capture_attack_surface_snapshot(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Persist an attack surface snapshot to enable historical diff detection."""
    business = get_accessible_business(db, business_id, current_user)
    biz_id = business["id"]
    state = _build_current_surface_state(db, biz_id, current_user)
    now = utc_now()
    doc = {
        "business_id": biz_id,
        **state,
        "detected_at": now,
    }
    res = db[COLLECTIONS["attack_surface_changes"]].insert_one(doc)
    saved = serialize_document(
        db[COLLECTIONS["attack_surface_changes"]].find_one({"_id": res.inserted_id})
    )
    assert saved is not None
    return saved


def get_attack_surface_diff(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Compare current/latest assessment snapshot with the prior snapshot."""
    business = get_accessible_business(db, business_id, current_user)
    biz_id = business["id"]
    snaps = [
        serialize_document(s)
        for s in db[COLLECTIONS["attack_surface_changes"]]
        .find({"business_id": biz_id})
        .sort([("detected_at", -1), ("_id", -1)])
        .limit(10)
        if s is not None
    ]
    current_state = _build_current_surface_state(db, biz_id, current_user)

    if not snaps:
        latest = capture_attack_surface_snapshot(db, biz_id, current_user)
        snaps = [latest]

    latest_snap = current_state
    latest_ts = _to_aware(snaps[0].get("detected_at")) if snaps else utc_now()
    prev_snap = snaps[1] if len(snaps) >= 2 else None

    if prev_snap is None:
        return {
            "business_id": biz_id,
            "business_name": business.get("business_name", ""),
            "has_previous_snapshot": False,
            "latest_snapshot_at": latest_ts,
            "previous_snapshot_at": None,
            "newly_discovered_assets": [],
            "removed_assets": [],
            "newly_exposed_ports": [],
            "new_security_findings": [],
            "resolved_security_findings": [],
            "dns_changes": [],
            "ssl_changes": [],
            "risk_score_change": 0,
            "current_posture_score": current_state["posture_score"],
            "previous_posture_score": None,
            "change_timeline": _collect_timeline_events(db, biz_id, limit=40),
        }

    curr_hosts = set(latest_snap["hostnames"])
    prev_hosts = set(prev_snap.get("hostnames") or [])
    new_hosts = sorted(curr_hosts - prev_hosts)
    removed_hosts = sorted(prev_hosts - curr_hosts)

    curr_ports = latest_snap["ports_map"]
    prev_ports = prev_snap.get("ports_map") or {}
    new_ports = [curr_ports[k] for k in sorted(set(curr_ports) - set(prev_ports))]

    curr_open = latest_snap["open_findings"]
    prev_open = prev_snap.get("open_findings") or {}
    new_findings = [curr_open[k] for k in set(curr_open) - set(prev_open)]
    resolved_ids = set(prev_open) - set(curr_open)
    resolved_list = [
        latest_snap["resolved_findings"].get(fid) or prev_open[fid]
        for fid in resolved_ids
    ]

    dns_changes: list[dict[str, Any]] = []
    prev_dns = prev_snap.get("dns_map") or {}
    for host, curr_ips in latest_snap["dns_map"].items():
        old_ips = prev_dns.get(host)
        if old_ips is not None and old_ips != curr_ips:
            dns_changes.append(
                {"hostname": host, "previous_ips": old_ips, "current_ips": curr_ips}
            )

    ssl_changes: list[dict[str, Any]] = []
    prev_ssl = prev_snap.get("ssl_map") or {}
    for host, curr_st in latest_snap["ssl_map"].items():
        old_st = prev_ssl.get(host)
        if old_st is not None and old_st != curr_st:
            ssl_changes.append(
                {"hostname": host, "previous_status": old_st, "current_status": curr_st}
            )

    prev_score = int(prev_snap.get("posture_score", current_state["posture_score"]))
    curr_score = int(current_state["posture_score"])

    return {
        "business_id": biz_id,
        "business_name": business.get("business_name", ""),
        "has_previous_snapshot": True,
        "latest_snapshot_at": latest_ts,
        "previous_snapshot_at": _to_aware(prev_snap.get("detected_at")),
        "newly_discovered_assets": new_hosts,
        "removed_assets": removed_hosts,
        "newly_exposed_ports": new_ports,
        "new_security_findings": new_findings,
        "resolved_security_findings": resolved_list,
        "dns_changes": dns_changes,
        "ssl_changes": ssl_changes,
        "risk_score_change": curr_score - prev_score,
        "current_posture_score": curr_score,
        "previous_posture_score": prev_score,
        "change_timeline": _collect_timeline_events(db, biz_id, limit=40),
    }
