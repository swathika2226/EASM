from datetime import datetime, timedelta, timezone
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
    ShadowDeepCheckRequest,
)
from app.services import discovery_service
from app.services.audit_service import record_audit_log
from app.services.scanners.passive_enrichment import (
    fetch_crtsh_subdomains,
    inspect_dns_records,
    inspect_http_headers,
    inspect_ssl_certificate,
)
from app.services.scope_validator import (
    get_verified_domains_for_business,
    hostname_within_verified_domains,
    is_public_routable_ip,
)
from app.utils.exceptions import BadRequestError, NotFoundError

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


def _to_aware_dt(dt: Any) -> datetime | None:
    if isinstance(dt, datetime):
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


def _compute_confidence_and_classification(
    doc: dict[str, Any],
    *,
    in_inventory: bool,
    within_verified_scope: bool,
    findings_count: int,
    duplicate_of: str | None,
) -> tuple[int, list[str], str, list[str], str, bool]:
    """Compute transparent 0-100 confidence score, 5-class label, evidence, and action."""
    now = utc_now()
    dns_records = doc.get("dns_records") or {}
    ssl_info = doc.get("ssl_info") or {}
    http_summary = doc.get("http_headers_summary") or {}
    services = doc.get("exposed_services") or []
    review_status = doc.get("review_status", "pending_review")
    sources = doc.get("discovery_sources") or [
        doc.get("discovery_source", "owasp_amass_passive")
    ]

    score = 20
    factors: list[str] = ["Discovered via passive attack surface enumeration (+20)"]
    evidence: list[str] = [
        f"Discovery source(s): {', '.join(str(s) for s in sources)}"
    ]

    if within_verified_scope:
        score += 20
        factors.append("Hostname matches a DNS-verified business domain scope (+20)")

    if in_inventory:
        score += 25
        factors.append("Matched against registered authorized asset inventory (+25)")
    elif len(sources) > 1 or "amass_and_crtsh" in sources:
        score += 15
        factors.append("Corroborated across multiple passive sources (+15)")

    ip_list = list(doc.get("ip_addresses") or dns_records.get("a") or [])
    if ip_list or dns_records.get("resolves"):
        score += 20
        factors.append(f"Active public DNS resolution observed ({', '.join(ip_list[:3]) or 'CNAME/AAAA'}) (+20)")
        evidence.append(f"DNS A/AAAA/CNAME resolves ({', '.join(ip_list[:3]) or 'active record'})")
    elif dns_records:
        score -= 10
        factors.append("No active A/AAAA DNS record observed during check (-10)")
        evidence.append("DNS check returned no A/AAAA records")

    if ssl_info and ssl_info.get("status") not in (None, "unavailable"):
        score += 10
        factors.append(f"TLS certificate observed ({ssl_info.get('status')}) (+10)")
        evidence.append(
            f"SSL status: {ssl_info.get('status')}"
            + (
                f" ({ssl_info.get('days_remaining')}d remaining)"
                if ssl_info.get("days_remaining") is not None
                else ""
            )
        )

    if services:
        score += 10
        factors.append(f"{len(services)} exposed service(s) verified (+10)")
        evidence.append(
            "Services: "
            + ", ".join(
                f"{s.get('port')}/{s.get('service_name', s.get('service', 'tcp'))}"
                for s in services[:4]
                if isinstance(s, dict)
            )
        )

    if http_summary.get("reachable"):
        missing_hdrs = http_summary.get("missing_security_headers") or []
        evidence.append(
            f"HTTP {http_summary.get('status_code', '')} reachable; missing headers: {', '.join(missing_hdrs) or 'none'}"
        )

    if dns_records.get("dangling_cname"):
        score -= 15
        factors.append("Potential dangling CNAME pointing to unresolvable target (-15)")
        evidence.append(
            f"Dangling CNAME detected: {', '.join(dns_records.get('cname', []))}"
        )

    if duplicate_of:
        evidence.append(f"Shares infrastructure/IP overlap with {duplicate_of}")

    if findings_count > 0:
        evidence.append(f"{findings_count} linked security finding(s)")

    if review_status in ("false_positive", "rejected", "decommissioned"):
        score = max(10, score - 25)
        factors.append(f"Marked '{review_status}' during review (-25)")

    score = max(5, min(100, score))

    first_seen = _to_aware_dt(doc.get("discovery_date"))
    last_seen = _to_aware_dt(doc.get("last_seen_at")) or first_seen
    is_stale = bool(last_seen and (now - last_seen) > timedelta(days=30))
    is_recent = bool(first_seen and (now - first_seen) <= timedelta(days=7))
    ssl_expired = ssl_info.get("status") == "expired"

    if review_status == "decommissioned" or dns_records.get("dangling_cname") or is_stale or (
        ssl_expired and not in_inventory
    ):
        asset_classification = "Potentially Abandoned Asset"
        recommended_action = (
            "Verify whether this subdomain is still needed; remove dangling DNS records or decommission the service."
        )
    elif in_inventory and review_status != "rejected":
        asset_classification = "Verified Asset"
        recommended_action = (
            "Maintain routine TLS/header checks and scheduled vulnerability assessments."
        )
    elif not in_inventory and is_recent and review_status == "pending_review":
        asset_classification = "Newly Discovered Asset"
        recommended_action = (
            "Confirm ownership: promote to Authorized Asset Inventory if legitimate, or investigate & decommission."
        )
    elif score < 50 or not within_verified_scope or (dns_records and not dns_records.get("resolves")):
        asset_classification = "Unverified Asset"
        recommended_action = (
            "Treat result as uncertain until DNS ownership and live reachability are manually verified."
        )
    else:
        asset_classification = "Potential Shadow Asset"
        recommended_action = (
            "Review unmanaged internet-facing host; approve into inventory for scanning or restrict public access."
        )

    uncertain = score < 50 or not within_verified_scope or (bool(dns_records) and not dns_records.get("resolves"))
    return score, factors, asset_classification, evidence, recommended_action, uncertain


def _assess_shadow_risk(
    doc: dict[str, Any],
    findings_count: int,
    highest_finding_severity: str | None,
    in_inventory: bool,
) -> tuple[str, str, str]:
    """Compute transparent risk indicator, reason, and classification from observed data."""
    hostname = (doc.get("discovered_hostname") or "").lower()
    services = doc.get("exposed_services") or []
    dns_records = doc.get("dns_records") or {}
    ssl_info = doc.get("ssl_info") or {}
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

    if dns_records.get("dangling_cname"):
        reasons.append("Dangling CNAME points to unresolvable target (potential subdomain takeover risk)")

    if ssl_info.get("status") in ("expired", "expiring_soon", "invalid_or_untrusted"):
        reasons.append(f"SSL certificate status: {ssl_info.get('status')}")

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

    if (
        highest_finding_severity == "Critical"
        or (sensitive_ports_found and not in_inventory)
        or dns_records.get("dangling_cname")
    ):
        risk = "Critical"
    elif (
        highest_finding_severity == "High"
        or (matched_high and not in_inventory)
        or (findings_count > 0 and not in_inventory)
        or ssl_info.get("status") == "expired"
    ):
        risk = "High"
    elif (
        matched_med
        or services
        or ssl_info.get("status") in ("expiring_soon", "invalid_or_untrusted")
        or not in_inventory
    ):
        risk = (
            "Medium"
            if (matched_med or services or ssl_info.get("status") in ("expiring_soon", "invalid_or_untrusted"))
            else "Low"
        )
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
    classification_filter: str | None = None,
    search: str | None = None,
    include_inventory_assets: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Compare discovered_assets against asset_inventory and compute shadow intelligence."""
    biz_ids = list(biz_map.keys())
    empty_summary = {
        "total_discovered": 0,
        "total_shadow_assets": 0,
        "in_inventory_count": 0,
        "pending_review_count": 0,
        "confirmed_shadow_count": 0,
        "approved_count": 0,
        "rejected_or_decommissioned_count": 0,
        "high_risk_shadow_count": 0,
        "verified_assets_count": 0,
        "potential_shadow_count": 0,
        "unverified_assets_count": 0,
        "potentially_abandoned_count": 0,
        "newly_discovered_count": 0,
        "expiring_ssl_count": 0,
        "duplicate_overlap_count": 0,
    }
    if not biz_ids:
        return [], empty_summary

    inv_docs = list(
        db[COLLECTIONS["asset_inventory"]].find({"business_id": {"$in": biz_ids}})
    )
    inv_lookup: dict[tuple[str, str], str] = {}
    for inv in inv_docs:
        norm = normalize_domain_value(inv.get("asset_name", ""))
        if norm:
            inv_lookup[(inv["business_id"], norm)] = str(inv["_id"])

    verified_domains_by_biz: dict[str, list[str]] = {}
    for bid in biz_ids:
        verified_domains_by_biz[bid] = [
            d.get("domain_name", "")
            for d in get_verified_domains_for_business(db, bid)
            if d.get("domain_name")
        ]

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

    raw_disc_docs = [
        serialize_document(raw)
        for raw in db[COLLECTIONS["discovered_assets"]]
        .find({"business_id": {"$in": biz_ids}})
        .sort("discovery_date", -1)
    ]
    disc_docs = [d for d in raw_disc_docs if d is not None]

    # Build IP/CNAME overlap map for duplicate asset detection
    ip_owner_map: dict[tuple[str, str], str] = {}
    cname_owner_map: dict[tuple[str, str], str] = {}
    for d in disc_docs:
        bid = d["business_id"]
        host = normalize_domain_value(d.get("discovered_hostname", ""))
        ips = list(d.get("ip_addresses") or (d.get("dns_records") or {}).get("a") or [])
        for ip in ips:
            ip_owner_map.setdefault((bid, ip), host)
        for cname in (d.get("dns_records") or {}).get("cname") or []:
            cname_owner_map.setdefault((bid, cname.lower()), host)

    items: list[dict[str, Any]] = []
    summary = dict(empty_summary)
    search_lower = search.strip().lower() if search and search.strip() else ""

    for doc in disc_docs:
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

        dns_records = doc.get("dns_records") or {}
        ssl_info = doc.get("ssl_info") or {}
        ip_addresses = list(doc.get("ip_addresses") or dns_records.get("a") or [])
        duplicate_of: str | None = None
        for ip in ip_addresses:
            first_host = ip_owner_map.get((biz_id, ip))
            if first_host and first_host != norm_host:
                duplicate_of = first_host
                summary["duplicate_overlap_count"] += 1
                break
        if duplicate_of is None:
            for cname in dns_records.get("cname") or []:
                first_host = cname_owner_map.get((biz_id, cname.lower()))
                if first_host and first_host != norm_host:
                    duplicate_of = first_host
                    summary["duplicate_overlap_count"] += 1
                    break

        if ssl_info.get("status") in ("expired", "expiring_soon"):
            summary["expiring_ssl_count"] += 1

        verified_list = verified_domains_by_biz.get(biz_id, [])
        within_scope = (
            hostname_within_verified_domains(norm_host, verified_list)
            if verified_list
            else False
        )

        (
            confidence_score,
            confidence_factors,
            asset_classification,
            evidence_items,
            recommended_action,
            uncertain,
        ) = _compute_confidence_and_classification(
            doc,
            in_inventory=in_inventory,
            within_verified_scope=within_scope,
            findings_count=len(asset_sevs),
            duplicate_of=duplicate_of,
        )

        if asset_classification == "Verified Asset":
            summary["verified_assets_count"] += 1
        elif asset_classification == "Potential Shadow Asset":
            summary["potential_shadow_count"] += 1
        elif asset_classification == "Unverified Asset":
            summary["unverified_assets_count"] += 1
        elif asset_classification == "Potentially Abandoned Asset":
            summary["potentially_abandoned_count"] += 1
        elif asset_classification == "Newly Discovered Asset":
            summary["newly_discovered_count"] += 1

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
        if classification_filter and asset_classification != classification_filter:
            continue
        if search_lower:
            haystack = " ".join(
                [
                    doc.get("discovered_hostname", ""),
                    doc.get("parent_domain", ""),
                    biz_map.get(biz_id, {}).get("business_name", ""),
                    risk_reason,
                    asset_classification,
                    " ".join(ip_addresses),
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
                "first_discovered_at": doc.get("discovery_date"),
                "last_seen_at": doc.get("last_seen_at"),
                "review_status": review_status,
                "authorization_status": doc.get(
                    "authorization_status", "pending_authorization"
                ),
                "in_asset_inventory": in_inventory,
                "inventory_asset_id": matched_inv_id if in_inventory else None,
                "is_shadow_asset": is_shadow,
                "shadow_classification": classification,
                "asset_classification": asset_classification,
                "confidence_score": confidence_score,
                "confidence_factors": confidence_factors,
                "ip_addresses": ip_addresses,
                "dns_records": dns_records,
                "ssl_info": ssl_info,
                "http_headers_summary": doc.get("http_headers_summary") or {},
                "evidence_items": evidence_items,
                "recommended_action": recommended_action,
                "duplicate_of": duplicate_of,
                "uncertain": uncertain,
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
    classification_filter: str | None = None,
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
        classification_filter=classification_filter,
        search=search,
        include_inventory_assets=include_inventory_assets,
    )
    return {"items": items, "summary": summary}


def run_deep_shadow_analysis(
    db: Database,
    business_id: str,
    payload: ShadowDeepCheckRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Run passive CT discovery plus authorized DNS/SSL/HTTP checks on verified scope."""
    business = get_accessible_business(db, business_id, current_user)
    biz_id = business["id"]
    if business.get("is_demo"):
        res = list_shadow_assets(
            db,
            current_user,
            business_id=biz_id,
            include_inventory_assets=False,
        )
        res["mode"] = "demo_simulated"
        res["notice"] = (
            "DEMO DATA (Simulated): Live CT/DNS/SSL/HTTP network probes are disabled for synthetic demo businesses. "
            "Displaying stored demo shadow asset intelligence."
        )
        return res
    verified_domains = get_verified_domains_for_business(db, biz_id)
    if not verified_domains:
        raise BadRequestError(
            "Verify at least one domain via DNS TXT before running shadow asset intelligence."
        )

    verified_names = [d["domain_name"] for d in verified_domains if d.get("domain_name")]
    now = utc_now()

    if payload.include_ct_lookup:
        for domain_name in verified_names:
            ct_hosts = fetch_crtsh_subdomains(domain_name)
            all_hosts = sorted(set(ct_hosts) | {domain_name})
            discovery_service.save_discovered_subdomains(
                db,
                business_id=biz_id,
                parent_domain=domain_name,
                scan_id=f"ct-enrich-{int(now.timestamp())}",
                hostnames=all_hosts,
                discovery_source="certificate_transparency_crtsh",
            )

    disc_col = db[COLLECTIONS["discovered_assets"]]
    targets = list(disc_col.find({"business_id": biz_id}).limit(25))

    for target in targets:
        hostname = normalize_domain_value(target.get("discovered_hostname", ""))
        if not hostname or not hostname_within_verified_domains(hostname, verified_names):
            continue

        prev_dns = target.get("dns_records") or {}
        dns_info = inspect_dns_records(hostname)
        ip_addresses = list(dict.fromkeys([*(dns_info.get("a") or []), *(dns_info.get("aaaa") or [])]))
        all_public_ips = bool(ip_addresses) and all(
            is_public_routable_ip(ip) for ip in ip_addresses
        )

        ssl_info = (
            inspect_ssl_certificate(hostname)
            if payload.include_ssl_check and dns_info.get("resolves") and all_public_ips
            else (target.get("ssl_info") or {})
        )
        http_summary = (
            inspect_http_headers(hostname)
            if payload.include_http_headers and dns_info.get("resolves") and all_public_ips
            else (target.get("http_headers_summary") or {})
        )

        # Detect unexpected DNS change compared to prior snapshot
        prev_ips = sorted(prev_dns.get("a") or [])
        curr_ips = sorted(dns_info.get("a") or [])
        if prev_dns and prev_ips != curr_ips:
            db[COLLECTIONS["exposure_events"]].insert_one(
                {
                    "business_id": biz_id,
                    "event_type": "dns_record_changed",
                    "title": f"DNS A-record change detected on {hostname}",
                    "description": f"Previous IPs: {prev_ips or ['none']} -> Current IPs: {curr_ips or ['none']}",
                    "severity": "Medium",
                    "asset_id": str(target["_id"]),
                    "hostname": hostname,
                    "actor_id": current_user["id"],
                    "detected_at": now,
                }
            )

        disc_col.update_one(
            {"_id": target["_id"]},
            {
                "$set": {
                    "ip_addresses": ip_addresses,
                    "dns_records": dns_info,
                    "ssl_info": ssl_info,
                    "http_headers_summary": http_summary,
                    "last_seen_at": now,
                }
            },
        )

    record_audit_log(
        db,
        action="shadow_deep_analysis_completed",
        resource_type="business",
        resource_id=biz_id,
        user=current_user,
        metadata={"analyzed_hosts": len(targets)},
    )
    return list_shadow_assets(
        db, current_user, business_id=biz_id, include_inventory_assets=True
    )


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
