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
from app.utils.exceptions import NotFoundError

RISKY_PORTS = {21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 6379, 27017}


def _upsert_notification(
    db: Database,
    *,
    business_id: str,
    alert_key: str,
    alert_type: str,
    title: str,
    message: str,
    severity: str,
    related_resource_type: str = "",
    related_resource_id: str = "",
) -> dict[str, Any] | None:
    col = db[COLLECTIONS["notifications"]]
    existing = col.find_one({"business_id": business_id, "alert_key": alert_key})
    if existing:
        return None
    now = utc_now()
    doc = {
        "business_id": business_id,
        "alert_key": alert_key,
        "alert_type": alert_type,
        "title": title,
        "message": message,
        "severity": severity,
        "status": "unread",
        "related_resource_type": related_resource_type,
        "related_resource_id": related_resource_id,
        "created_at": now,
        "updated_at": now,
    }
    res = col.insert_one(doc)
    return serialize_document(col.find_one({"_id": res.inserted_id}))


def sync_notifications_for_business(db: Database, business_id: str) -> int:
    """Evaluate real DB state and generate deduplicated security alert notifications."""
    created = 0

    # 1. Newly discovered shadow assets
    for d in db[COLLECTIONS["discovered_assets"]].find(
        {
            "business_id": business_id,
            "in_asset_inventory": False,
            "review_status": {"$in": ["pending_review", "confirmed_shadow"]},
        }
    ):
        did = str(d["_id"])
        host = d.get("discovered_hostname", "unknown")
        if _upsert_notification(
            db,
            business_id=business_id,
            alert_key=f"shadow:{did}",
            alert_type="shadow_asset_discovered",
            title=f"Unmanaged Shadow Asset: {host}",
            message=f"{host} was discovered outside your approved asset inventory and requires review.",
            severity="Medium",
            related_resource_type="discovered_asset",
            related_resource_id=did,
        ):
            created += 1

        # 2. Expiring / expired SSL certificates
        ssl_info = d.get("ssl_info") or {}
        if ssl_info.get("status") in ("expired", "expiring_soon"):
            sev = "Critical" if ssl_info.get("status") == "expired" else "High"
            if _upsert_notification(
                db,
                business_id=business_id,
                alert_key=f"ssl:{did}:{ssl_info.get('status')}",
                alert_type="expiring_ssl_certificate",
                title=f"SSL Certificate {ssl_info.get('status').replace('_', ' ').title()}: {host}",
                message=(
                    f"TLS certificate on {host} is {ssl_info.get('status').replace('_', ' ')} "
                    f"(days remaining: {ssl_info.get('days_remaining')})."
                ),
                severity=sev,
                related_resource_type="discovered_asset",
                related_resource_id=did,
            ):
                created += 1

        # 3. Exposed sensitive services
        for svc in d.get("exposed_services") or []:
            if isinstance(svc, dict) and str(svc.get("port", "")).isdigit():
                port = int(svc["port"])
                if port in RISKY_PORTS:
                    if _upsert_notification(
                        db,
                        business_id=business_id,
                        alert_key=f"port:{did}:{port}",
                        alert_type="new_exposed_service",
                        title=f"Sensitive Port {port} Exposed on {host}",
                        message=f"Service '{svc.get('service_name', 'unknown')}' on port {port} is reachable externally.",
                        severity="High",
                        related_resource_type="discovered_asset",
                        related_resource_id=did,
                    ):
                        created += 1

    # 4. Critical findings & known-exploited / high-CVSS CVEs
    for f in db[COLLECTIONS["security_findings"]].find(
        {
            "business_id": business_id,
            "validation_status": {"$nin": ["false_positive", "remediated"]},
        }
    ):
        fid = str(f["_id"])
        if f.get("severity") == "Critical":
            if _upsert_notification(
                db,
                business_id=business_id,
                alert_key=f"critical_finding:{fid}",
                alert_type="critical_security_finding",
                title=f"Critical Security Finding: {f.get('finding_title')}",
                message=f"Critical exposure detected on service '{f.get('affected_service') or 'external target'}'.",
                severity="Critical",
                related_resource_type="security_finding",
                related_resource_id=fid,
            ):
                created += 1
        if f.get("known_exploited") or (
            isinstance(f.get("cvss_score"), (int, float)) and f["cvss_score"] >= 9.0
        ):
            if _upsert_notification(
                db,
                business_id=business_id,
                alert_key=f"kev:{fid}",
                alert_type="known_exploited_vulnerability",
                title=f"High-Priority Exploitable Vulnerability: {f.get('cve_id') or f.get('finding_title')}",
                message="High-CVSS or known-exploited vulnerability requires urgent remediation.",
                severity="Critical",
                related_resource_type="security_finding",
                related_resource_id=fid,
            ):
                created += 1

    # 5. Significant posture score decline
    snaps = list(
        db[COLLECTIONS["security_posture_history"]]
        .find({"business_id": business_id})
        .sort("calculated_at", -1)
        .limit(2)
    )
    if len(snaps) == 2 and (snaps[1]["score"] - snaps[0]["score"]) >= 10:
        sid = str(snaps[0]["_id"])
        if _upsert_notification(
            db,
            business_id=business_id,
            alert_key=f"posture_drop:{sid}",
            alert_type="risk_score_increase",
            title="Security Posture Score Declined",
            message=(
                f"Posture score dropped from {snaps[1]['score']} to {snaps[0]['score']}."
            ),
            severity="High",
            related_resource_type="posture",
            related_resource_id=sid,
        ):
            created += 1

    return created


def list_notifications(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
    *,
    status_filter: str | None = None,
    sync_first: bool = True,
) -> list[dict[str, Any]]:
    business = get_accessible_business(db, business_id, current_user)
    biz_id = business["id"]
    if sync_first:
        sync_notifications_for_business(db, biz_id)

    query: dict[str, Any] = {"business_id": biz_id}
    if status_filter:
        query["status"] = status_filter
    cursor = db[COLLECTIONS["notifications"]].find(query).sort("created_at", -1).limit(100)
    return [serialize_document(d) for d in cursor if d is not None]  # type: ignore[misc]


def update_notification_status(
    db: Database,
    notification_id: str,
    new_status: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    notif_oid = parse_object_id(notification_id, "notification")
    col = db[COLLECTIONS["notifications"]]
    existing = col.find_one({"_id": notif_oid})
    if existing is None:
        raise NotFoundError("Notification not found.")

    get_accessible_business(db, existing["business_id"], current_user)
    col.update_one(
        {"_id": notif_oid},
        {"$set": {"status": new_status, "updated_at": utc_now()}},
    )
    updated = serialize_document(col.find_one({"_id": notif_oid}))
    assert updated is not None

    record_audit_log(
        db,
        action="notification_updated",
        resource_type="notification",
        resource_id=notification_id,
        user=current_user,
        metadata={"status": new_status},
    )
    return updated


def mark_all_read(
    db: Database, business_id: str, current_user: dict[str, Any]
) -> dict[str, int]:
    business = get_accessible_business(db, business_id, current_user)
    res = db[COLLECTIONS["notifications"]].update_many(
        {"business_id": business["id"], "status": "unread"},
        {"$set": {"status": "read", "updated_at": utc_now()}},
    )
    return {"updated_count": res.modified_count}
