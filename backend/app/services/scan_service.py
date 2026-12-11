from concurrent.futures import ThreadPoolExecutor
import logging
import subprocess
import threading
from typing import Any

from pymongo.database import Database

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.services import (
    discovery_service,
    exposure_monitoring_service,
    finding_service,
    notification_service,
    nvd_service,
)
from app.services.audit_service import record_audit_log
from app.services.scanners.amass_runner import run_amass_passive_discovery
from app.services.scanners.base import (
    ScannerExecutionError,
    ScannerUnavailableError,
)
from app.services.scanners.nmap_runner import run_nmap_service_scan
from app.services.scanners.nuclei_runner import run_nuclei_safe_scan
from app.services.scanners.passive_enrichment import fetch_crtsh_subdomains
from app.services.scope_validator import (
    validate_active_assessment_target,
    validate_discovery_target,
)
from app.utils.config import get_settings
from app.utils.exceptions import BadRequestError, ConflictError, NotFoundError

logger = logging.getLogger(__name__)

_SCAN_LOCK = threading.Lock()
_ACTIVE_SCOPE_KEYS: dict[str, str] = {}
_ACTIVE_PROCESSES: dict[str, subprocess.Popen] = {}
_CANCELLED_SCAN_IDS: set[str] = set()
_EXECUTOR: ThreadPoolExecutor | None = None


def _get_executor() -> ThreadPoolExecutor:
    global _EXECUTOR
    if _EXECUTOR is None:
        settings = get_settings()
        _EXECUTOR = ThreadPoolExecutor(
            max_workers=settings.scan_max_concurrency,
            thread_name_prefix="sentinelscope-scan",
        )
    return _EXECUTOR


def _register_active_job(scope_key: str, scan_id: str) -> None:
    with _SCAN_LOCK:
        if scope_key in _ACTIVE_SCOPE_KEYS:
            raise ConflictError(
                "An active scan of this type is already running for the selected target."
            )
        _ACTIVE_SCOPE_KEYS[scope_key] = scan_id


def _release_active_job(scope_key: str, scan_id: str) -> None:
    with _SCAN_LOCK:
        if _ACTIVE_SCOPE_KEYS.get(scope_key) == scan_id:
            _ACTIVE_SCOPE_KEYS.pop(scope_key, None)
        _ACTIVE_PROCESSES.pop(scan_id, None)
        _CANCELLED_SCAN_IDS.discard(scan_id)


def _register_process(scan_id: str, proc: subprocess.Popen) -> None:
    with _SCAN_LOCK:
        if scan_id in _CANCELLED_SCAN_IDS:
            proc.terminate()
            return
        _ACTIVE_PROCESSES[scan_id] = proc


def _is_cancelled(db: Database, scan_id: str) -> bool:
    with _SCAN_LOCK:
        if scan_id in _CANCELLED_SCAN_IDS:
            return True
    doc = db[COLLECTIONS["scans"]].find_one(
        {"_id": parse_object_id(scan_id, "scan")}, {"status": 1}
    )
    return bool(doc and doc.get("status") == "cancelled")


def _mark_scan_status(
    db: Database,
    scan_id: str,
    *,
    status: str,
    progress: int,
    error_details: str | None = None,
    summary: dict[str, Any] | None = None,
    completed: bool = False,
) -> None:
    if status != "cancelled" and _is_cancelled(db, scan_id):
        return
    updates: dict[str, Any] = {
        "status": status,
        "progress": progress,
    }
    if error_details is not None:
        updates["error_details"] = error_details
    if summary is not None:
        updates["summary"] = summary
    if completed:
        updates["completion_time"] = utc_now()

    db[COLLECTIONS["scans"]].update_one(
        {"_id": parse_object_id(scan_id, "scan")},
        {"$set": updates},
    )


def _execute_discovery_job(
    db: Database,
    *,
    scan_id: str,
    business_id: str,
    domain_name: str,
    scope_key: str,
    actor: dict[str, Any],
) -> None:
    try:
        if _is_cancelled(db, scan_id):
            return
        _mark_scan_status(db, scan_id, status="running", progress=25)

        hostnames = run_amass_passive_discovery(
            domain_name,
            on_start=lambda proc: _register_process(scan_id, proc),
        )
        if _is_cancelled(db, scan_id):
            return

        ct_hosts = fetch_crtsh_subdomains(domain_name)
        source_map: dict[str, str] = {}
        for h in ct_hosts:
            source_map[h] = "certificate_transparency_crtsh"
        for h in hostnames:
            source_map[h] = (
                "amass_and_crtsh"
                if h in source_map
                else "owasp_amass_passive"
            )
        merged_hosts = sorted(set(hostnames) | set(ct_hosts))

        _mark_scan_status(db, scan_id, status="running", progress=80)
        summary = discovery_service.save_discovered_subdomains(
            db,
            business_id=business_id,
            parent_domain=domain_name,
            scan_id=scan_id,
            hostnames=merged_hosts,
            source_map=source_map,
        )
        _mark_scan_status(
            db,
            scan_id,
            status="completed",
            progress=100,
            summary=summary,
            completed=True,
        )
        record_audit_log(
            db,
            action="scan_completed",
            resource_type="scan",
            resource_id=scan_id,
            user=actor,
            metadata={"scan_type": "passive_discovery", **summary},
        )
        try:
            exposure_monitoring_service.capture_attack_surface_snapshot(
                db, business_id, actor
            )
            notification_service.sync_notifications_for_business(db, business_id)
        except Exception:
            logger.debug("Post-discovery snapshot/notification sync skipped")
    except (ScannerUnavailableError, ScannerExecutionError) as exc:
        if not _is_cancelled(db, scan_id):
            _mark_scan_status(
                db,
                scan_id,
                status="failed",
                progress=100,
                error_details=str(exc),
                completed=True,
            )
            record_audit_log(
                db,
                action="scan_failed",
                resource_type="scan",
                resource_id=scan_id,
                user=actor,
                metadata={"scan_type": "passive_discovery", "reason": str(exc)},
            )
    except Exception as exc:
        logger.exception("Unexpected error in discovery job %s", scan_id)
        if not _is_cancelled(db, scan_id):
            _mark_scan_status(
                db,
                scan_id,
                status="failed",
                progress=100,
                error_details=f"Discovery job failed unexpectedly ({type(exc).__name__}).",
                completed=True,
            )
    finally:
        _release_active_job(scope_key, scan_id)


def _execute_service_assessment_job(
    db: Database,
    *,
    scan_id: str,
    business_id: str,
    target_info: dict[str, Any],
    scope_key: str,
    actor: dict[str, Any],
) -> None:
    try:
        if _is_cancelled(db, scan_id):
            return
        _mark_scan_status(db, scan_id, status="running", progress=25)

        services = run_nmap_service_scan(
            target_info["resolved_ips"][0],
            on_start=lambda proc: _register_process(scan_id, proc),
        )
        if _is_cancelled(db, scan_id):
            return

        _mark_scan_status(db, scan_id, status="running", progress=70)
        now = utc_now()

        # Persist exposed services on the target asset record
        collection_key = (
            "discovered_assets"
            if target_info["asset_source"] == "discovered"
            else "asset_inventory"
        )
        db[COLLECTIONS[collection_key]].update_one(
            {"_id": parse_object_id(target_info["asset_id"], "asset")},
            {
                "$set": {
                    "exposed_services": services,
                    "last_assessed_at": now,
                }
            },
        )

        # Query NVD only when concrete product AND version evidence were observed
        cve_findings_created = 0
        for svc in services:
            product = svc.get("product", "").strip()
            version = svc.get("version", "").strip()
            if not product or not version:
                continue
            matched_cves = nvd_service.search_cves_for_software_version(
                db, product, version
            )
            for cve in matched_cves:
                finding_service.upsert_finding(
                    db,
                    business_id=business_id,
                    asset_id=target_info["asset_id"],
                    scan_id=scan_id,
                    detection_source="nmap_nvd",
                    finding_data={
                        "finding_title": f'{cve["cve_id"]} ({product} {version})',
                        "description": cve.get("description", ""),
                        "severity": cve.get("severity", "Informational"),
                        "cve_id": cve.get("cve_id"),
                        "cvss_score": cve.get("cvss_score"),
                        "affected_service": f'{svc["port"]}/{svc["protocol"]} {product} {version}',
                        "evidence": (
                            f'Nmap detected service banner "{svc.get("banner", "")}" on port {svc["port"]}/{svc["protocol"]}; '
                            f'CVSS: {cve.get("cvss_score")}'
                        ),
                        "remediation_recommendation": (
                            f"Review vendor advisories for {product} {version} and upgrade to a patched release."
                        ),
                    },
                )
                cve_findings_created += 1

        summary = {
            "open_ports_count": len(services),
            "services": services,
            "cve_candidates_logged": cve_findings_created,
        }
        _mark_scan_status(
            db,
            scan_id,
            status="completed",
            progress=100,
            summary=summary,
            completed=True,
        )
        record_audit_log(
            db,
            action="scan_completed",
            resource_type="scan",
            resource_id=scan_id,
            user=actor,
            metadata={
                "scan_type": "service_assessment",
                "open_ports_count": len(services),
                "cve_candidates_logged": cve_findings_created,
            },
        )
        try:
            exposure_monitoring_service.capture_attack_surface_snapshot(
                db, business_id, actor
            )
            notification_service.sync_notifications_for_business(db, business_id)
        except Exception:
            logger.debug("Post-service snapshot/notification sync skipped")
    except (ScannerUnavailableError, ScannerExecutionError) as exc:
        if not _is_cancelled(db, scan_id):
            _mark_scan_status(
                db,
                scan_id,
                status="failed",
                progress=100,
                error_details=str(exc),
                completed=True,
            )
            record_audit_log(
                db,
                action="scan_failed",
                resource_type="scan",
                resource_id=scan_id,
                user=actor,
                metadata={"scan_type": "service_assessment", "reason": str(exc)},
            )
    except Exception as exc:
        logger.exception("Unexpected error in service assessment %s", scan_id)
        if not _is_cancelled(db, scan_id):
            _mark_scan_status(
                db,
                scan_id,
                status="failed",
                progress=100,
                error_details=f"Service assessment failed ({type(exc).__name__}).",
                completed=True,
            )
    finally:
        _release_active_job(scope_key, scan_id)


def _execute_vulnerability_assessment_job(
    db: Database,
    *,
    scan_id: str,
    business_id: str,
    target_info: dict[str, Any],
    scope_key: str,
    actor: dict[str, Any],
) -> None:
    try:
        if _is_cancelled(db, scan_id):
            return
        _mark_scan_status(db, scan_id, status="running", progress=25)

        raw_findings = run_nuclei_safe_scan(
            target_info["target_url"],
            on_start=lambda proc: _register_process(scan_id, proc),
        )
        if _is_cancelled(db, scan_id):
            return

        _mark_scan_status(db, scan_id, status="running", progress=75)
        severity_breakdown: dict[str, int] = {}

        for finding in raw_findings:
            if finding.get("cve_id"):
                cve_details = nvd_service.get_cve_details(db, finding["cve_id"])
                if cve_details:
                    if not finding.get("description") and cve_details.get(
                        "description"
                    ):
                        finding["description"] = cve_details["description"]
                    if cve_details.get("severity"):
                        finding["severity"] = cve_details["severity"]
                    if cve_details.get("cvss_score") is not None:
                        finding["cvss_score"] = cve_details["cvss_score"]

            saved = finding_service.upsert_finding(
                db,
                business_id=business_id,
                asset_id=target_info["asset_id"],
                scan_id=scan_id,
                detection_source="nuclei",
                finding_data=finding,
            )
            sev = saved.get("severity", "Informational")
            severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

        summary = {
            "findings_count": len(raw_findings),
            "severity_breakdown": severity_breakdown,
        }
        _mark_scan_status(
            db,
            scan_id,
            status="completed",
            progress=100,
            summary=summary,
            completed=True,
        )
        record_audit_log(
            db,
            action="scan_completed",
            resource_type="scan",
            resource_id=scan_id,
            user=actor,
            metadata={
                "scan_type": "vulnerability_assessment",
                "findings_count": len(raw_findings),
            },
        )
        try:
            exposure_monitoring_service.capture_attack_surface_snapshot(
                db, business_id, actor
            )
            notification_service.sync_notifications_for_business(db, business_id)
        except Exception:
            logger.debug("Post-vulnerability snapshot/notification sync skipped")
    except (ScannerUnavailableError, ScannerExecutionError) as exc:
        if not _is_cancelled(db, scan_id):
            _mark_scan_status(
                db,
                scan_id,
                status="failed",
                progress=100,
                error_details=str(exc),
                completed=True,
            )
            record_audit_log(
                db,
                action="scan_failed",
                resource_type="scan",
                resource_id=scan_id,
                user=actor,
                metadata={
                    "scan_type": "vulnerability_assessment",
                    "reason": str(exc),
                },
            )
    except Exception as exc:
        logger.exception("Unexpected error in vulnerability assessment %s", scan_id)
        if not _is_cancelled(db, scan_id):
            _mark_scan_status(
                db,
                scan_id,
                status="failed",
                progress=100,
                error_details=f"Vulnerability assessment failed ({type(exc).__name__}).",
                completed=True,
            )
    finally:
        _release_active_job(scope_key, scan_id)


def start_discovery_scan(
    db: Database,
    *,
    business_id: str,
    domain_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Validate verified domain scope and queue passive Amass discovery job."""
    business = get_accessible_business(db, business_id, current_user)
    domain = validate_discovery_target(db, business["id"], domain_id)

    scope_key = f"{business['id']}:passive_discovery:{domain['domain_name']}"
    doc = {
        "business_id": business["id"],
        "scan_type": "passive_discovery",
        "target": domain["domain_name"],
        "target_domain_id": domain["id"],
        "target_asset_id": None,
        "initiated_by": current_user["id"],
        "start_time": utc_now(),
        "created_at": utc_now(),
        "completion_time": None,
        "status": "queued",
        "progress": 0,
        "error_details": None,
        "summary": {},
    }
    res = db[COLLECTIONS["scans"]].insert_one(doc)
    scan_id = str(res.inserted_id)

    try:
        _register_active_job(scope_key, scan_id)
    except ConflictError:
        db[COLLECTIONS["scans"]].delete_one({"_id": res.inserted_id})
        raise

    record_audit_log(
        db,
        action="scan_started",
        resource_type="scan",
        resource_id=scan_id,
        user=current_user,
        metadata={
            "business_id": business["id"],
            "scan_type": "passive_discovery",
            "target": domain["domain_name"],
        },
    )

    _get_executor().submit(
        _execute_discovery_job,
        db,
        scan_id=scan_id,
        business_id=business["id"],
        domain_name=domain["domain_name"],
        scope_key=scope_key,
        actor=current_user,
    )

    created = db[COLLECTIONS["scans"]].find_one({"_id": res.inserted_id})
    return serialize_document(created)  # type: ignore[return-value]


def start_service_assessment(
    db: Database,
    *,
    business_id: str,
    asset_id: str,
    asset_source: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Validate approved asset scope and queue controlled Nmap service assessment."""
    business = get_accessible_business(db, business_id, current_user)
    target_info = validate_active_assessment_target(
        db, business["id"], asset_id=asset_id, asset_source=asset_source
    )

    scope_key = f"{business['id']}:service_assessment:{target_info['asset_id']}"
    now = utc_now()
    doc = {
        "business_id": business["id"],
        "scan_type": "service_assessment",
        "target": target_info["target"],
        "target_asset_id": target_info["asset_id"],
        "target_domain_id": None,
        "initiated_by": current_user["id"],
        "start_time": now,
        "created_at": now,
        "completion_time": None,
        "status": "queued",
        "progress": 0,
        "error_details": None,
        "summary": {},
    }
    res = db[COLLECTIONS["scans"]].insert_one(doc)
    scan_id = str(res.inserted_id)

    try:
        _register_active_job(scope_key, scan_id)
    except ConflictError:
        db[COLLECTIONS["scans"]].delete_one({"_id": res.inserted_id})
        raise

    record_audit_log(
        db,
        action="scan_started",
        resource_type="scan",
        resource_id=scan_id,
        user=current_user,
        metadata={
            "business_id": business["id"],
            "scan_type": "service_assessment",
            "target": target_info["target"],
        },
    )

    _get_executor().submit(
        _execute_service_assessment_job,
        db,
        scan_id=scan_id,
        business_id=business["id"],
        target_info=target_info,
        scope_key=scope_key,
        actor=current_user,
    )

    created = db[COLLECTIONS["scans"]].find_one({"_id": res.inserted_id})
    return serialize_document(created)  # type: ignore[return-value]


def start_vulnerability_assessment(
    db: Database,
    *,
    business_id: str,
    asset_id: str,
    asset_source: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Validate approved asset scope and queue safe Nuclei vulnerability assessment."""
    business = get_accessible_business(db, business_id, current_user)
    target_info = validate_active_assessment_target(
        db, business["id"], asset_id=asset_id, asset_source=asset_source
    )

    scope_key = (
        f"{business['id']}:vulnerability_assessment:{target_info['asset_id']}"
    )
    now = utc_now()
    doc = {
        "business_id": business["id"],
        "scan_type": "vulnerability_assessment",
        "target": target_info["target"],
        "target_asset_id": target_info["asset_id"],
        "target_domain_id": None,
        "initiated_by": current_user["id"],
        "start_time": now,
        "created_at": now,
        "completion_time": None,
        "status": "queued",
        "progress": 0,
        "error_details": None,
        "summary": {},
    }
    res = db[COLLECTIONS["scans"]].insert_one(doc)
    scan_id = str(res.inserted_id)

    try:
        _register_active_job(scope_key, scan_id)
    except ConflictError:
        db[COLLECTIONS["scans"]].delete_one({"_id": res.inserted_id})
        raise

    record_audit_log(
        db,
        action="scan_started",
        resource_type="scan",
        resource_id=scan_id,
        user=current_user,
        metadata={
            "business_id": business["id"],
            "scan_type": "vulnerability_assessment",
            "target": target_info["target"],
        },
    )

    _get_executor().submit(
        _execute_vulnerability_assessment_job,
        db,
        scan_id=scan_id,
        business_id=business["id"],
        target_info=target_info,
        scope_key=scope_key,
        actor=current_user,
    )

    created = db[COLLECTIONS["scans"]].find_one({"_id": res.inserted_id})
    return serialize_document(created)  # type: ignore[return-value]


def list_scans(
    db: Database,
    current_user: dict[str, Any],
    *,
    business_id: str | None = None,
) -> list[dict[str, Any]]:
    """List scan jobs scoped strictly by caller role."""
    query: dict[str, Any] = {}
    if business_id:
        business = get_accessible_business(db, business_id, current_user)
        query["business_id"] = business["id"]
    else:
        role = current_user.get("role")
        user_id = str(current_user.get("id"))
        if role == "client":
            biz_ids = [
                str(d["_id"])
                for d in db[COLLECTIONS["businesses"]].find(
                    {"owner_id": user_id}, {"_id": 1}
                )
            ]
            query["business_id"] = {"$in": biz_ids}
        elif role == "analyst":
            biz_ids = [
                str(d["_id"])
                for d in db[COLLECTIONS["businesses"]].find(
                    {"assigned_analyst_ids": user_id}, {"_id": 1}
                )
            ]
            query["business_id"] = {"$in": biz_ids}

    cursor = db[COLLECTIONS["scans"]].find(query).sort("start_time", -1).limit(100)
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]


def get_scan_by_id(
    db: Database, scan_id: str, current_user: dict[str, Any]
) -> dict[str, Any]:
    """Fetch a single scan job after enforcing business access."""
    scan_oid = parse_object_id(scan_id, "scan")
    doc = db[COLLECTIONS["scans"]].find_one({"_id": scan_oid})
    if doc is None:
        raise NotFoundError("Scan job not found.")
    get_accessible_business(db, doc["business_id"], current_user)
    return serialize_document(doc)  # type: ignore[return-value]


def cancel_scan(
    db: Database, scan_id: str, current_user: dict[str, Any]
) -> dict[str, Any]:
    """Cancel a queued or running scan job and terminate active subprocess."""
    scan_oid = parse_object_id(scan_id, "scan")
    col = db[COLLECTIONS["scans"]]
    doc = col.find_one({"_id": scan_oid})
    if doc is None:
        raise NotFoundError("Scan job not found.")

    get_accessible_business(db, doc["business_id"], current_user)
    if doc.get("status") in ("completed", "failed", "cancelled"):
        raise BadRequestError(
            f'Scan is already in "{doc.get("status")}" state and cannot be cancelled.'
        )

    with _SCAN_LOCK:
        _CANCELLED_SCAN_IDS.add(scan_id)
        proc = _ACTIVE_PROCESSES.get(scan_id)
        if proc is not None and proc.poll() is None:
            proc.terminate()
        for key, active_id in list(_ACTIVE_SCOPE_KEYS.items()):
            if active_id == scan_id:
                _ACTIVE_SCOPE_KEYS.pop(key, None)

    col.update_one(
        {"_id": scan_oid},
        {
            "$set": {
                "status": "cancelled",
                "completion_time": utc_now(),
                "error_details": "Scan cancelled by user.",
            }
        },
    )

    record_audit_log(
        db,
        action="scan_cancelled",
        resource_type="scan",
        resource_id=scan_id,
        user=current_user,
        metadata={"business_id": doc["business_id"]},
    )

    updated = col.find_one({"_id": scan_oid})
    return serialize_document(updated)  # type: ignore[return-value]
