from datetime import datetime, timezone
from typing import Any

from pymongo.database import Database

from app.authorization.permissions import get_accessible_business
from app.models.collections import COLLECTIONS, serialize_document, utc_now
from app.schemas.business import normalize_domain_value
from app.services import business_impact_service

RISKY_PORTS = {21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 6379, 27017}

POSTURE_METHODOLOGY = (
    "Security Posture Score (0-100) is a weighted composite of 7 technical dimensions: "
    "Vulnerability Findings (25%), External Asset Exposure (15%), SSL/TLS Configuration (15%), "
    "Shadow Assets (15%), HTTP Security Headers (10%), Email Security SPF/DMARC (10%), and "
    "Remediation Verification Progress (10%)."
)


def _to_aware(dt: Any) -> datetime:
    if isinstance(dt, datetime):
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc_now()


def _grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def _status_for_subscore(score: int) -> str:
    if score >= 85:
        return "Strong"
    if score >= 65:
        return "Moderate"
    if score >= 40:
        return "Needs Attention"
    return "At Risk"


def calculate_security_posture(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
    *,
    record_snapshot: bool = True,
) -> dict[str, Any]:
    """Compute transparent 0-100 Security Posture Score from real MongoDB state."""
    business = get_accessible_business(db, business_id, current_user)
    biz_id = business["id"]
    now = utc_now()

    inventory = list(db[COLLECTIONS["asset_inventory"]].find({"business_id": biz_id}))
    discovered = list(db[COLLECTIONS["discovered_assets"]].find({"business_id": biz_id}))
    findings = list(
        db[COLLECTIONS["security_findings"]].find(
            {"business_id": biz_id, "validation_status": {"$ne": "false_positive"}}
        )
    )
    tasks = list(db[COLLECTIONS["remediation_tasks"]].find({"business_id": biz_id}))

    open_findings = [
        f for f in findings if f.get("validation_status") != "remediated"
    ]
    remediated_findings = [
        f for f in findings if f.get("validation_status") == "remediated"
    ]

    active_shadows = [
        d
        for d in discovered
        if not d.get("in_asset_inventory", False)
        and d.get("review_status") not in ("false_positive", "decommissioned", "rejected")
    ]

    # 1. External Asset Exposure (15%)
    total_ports = 0
    risky_ports_count = 0
    for asset in [*inventory, *discovered]:
        for svc in asset.get("exposed_services") or []:
            if isinstance(svc, dict) and svc.get("port"):
                total_ports += 1
                if int(svc["port"]) in RISKY_PORTS:
                    risky_ports_count += 1
    exposure_score = max(15, 100 - risky_ports_count * 18 - max(0, total_ports - 4) * 3)

    # 2. SSL/TLS Configuration (15%)
    ssl_issues = 0
    ssl_checked = 0
    for d in discovered:
        ssl_info = d.get("ssl_info") or {}
        st = ssl_info.get("status")
        if st and st != "unavailable":
            ssl_checked += 1
            if st in ("expired", "invalid_or_untrusted"):
                ssl_issues += 2
            elif st == "expiring_soon":
                ssl_issues += 1
    for f in open_findings:
        title = (f.get("finding_title") or "").lower()
        if any(k in title for k in ("ssl", "tls", "certificate", "https")):
            ssl_issues += 1
    ssl_score = max(15, 100 - ssl_issues * 20)

    # 3. HTTP Security Headers (10%)
    missing_hdr_total = 0
    http_checked = 0
    for d in discovered:
        hdrs = d.get("http_headers_summary") or {}
        if hdrs.get("reachable"):
            http_checked += 1
            missing_hdr_total += len(hdrs.get("missing_security_headers") or [])
    for f in open_findings:
        title = (f.get("finding_title") or "").lower()
        if any(k in title for k in ("hsts", "csp", "header", "x-frame", "x-content")):
            missing_hdr_total += 2
    headers_score = max(20, 100 - missing_hdr_total * 8)

    # 4. Email Security SPF/DMARC (10%)
    email_checked = 0
    spf_ok = 0
    dmarc_ok = 0
    for d in discovered:
        dns = d.get("dns_records") or {}
        if dns:
            email_checked += 1
            if dns.get("spf_present"):
                spf_ok += 1
            if dns.get("dmarc_present"):
                dmarc_ok += 1
    if email_checked == 0:
        email_score = 70
        email_summary = "Baseline (run shadow/DNS analysis to evaluate SPF and DMARC)"
    else:
        email_score = 40 + (30 if spf_ok > 0 else 0) + (30 if dmarc_ok > 0 else 0)
        email_summary = (
            f"SPF {'present' if spf_ok else 'missing'}, DMARC {'present' if dmarc_ok else 'missing'}"
        )

    # 5. Vulnerability Findings (25%)
    sev_penalty = {"Critical": 28, "High": 18, "Medium": 9, "Low": 4, "Informational": 1}
    vuln_penalty = sum(sev_penalty.get(f.get("severity", "Informational"), 2) for f in open_findings)
    vuln_score = max(5, 100 - vuln_penalty)

    # 6. Shadow Assets (15%)
    abandoned_count = sum(
        1
        for d in discovered
        if (d.get("dns_records") or {}).get("dangling_cname")
        or (d.get("ssl_info") or {}).get("status") == "expired"
    )
    shadow_score = max(10, 100 - len(active_shadows) * 14 - abandoned_count * 12)

    # 7. Remediation Status (10%)
    total_tracked = len(findings)
    if total_tracked == 0:
        remediation_score = 100
        rem_summary = "No open remediation backlog"
    else:
        verified_tasks = sum(1 for t in tasks if t.get("status") == "verified_resolved")
        closed = max(len(remediated_findings), verified_tasks)
        remediation_score = min(100, max(15, round((closed / total_tracked) * 100)))
        rem_summary = f"{closed}/{total_tracked} finding(s) verified remediated"

    categories = [
        {
            "category": "Vulnerability Findings",
            "score": vuln_score,
            "weight_percent": 25,
            "status": _status_for_subscore(vuln_score),
            "summary": f"{len(open_findings)} open finding(s) evaluated",
        },
        {
            "category": "External Asset Exposure",
            "score": exposure_score,
            "weight_percent": 15,
            "status": _status_for_subscore(exposure_score),
            "summary": f"{total_ports} open service(s), {risky_ports_count} sensitive port(s)",
        },
        {
            "category": "SSL/TLS Configuration",
            "score": ssl_score,
            "weight_percent": 15,
            "status": _status_for_subscore(ssl_score),
            "summary": f"{ssl_checked} TLS host(s) inspected, {ssl_issues} issue(s)",
        },
        {
            "category": "Shadow Assets",
            "score": shadow_score,
            "weight_percent": 15,
            "status": _status_for_subscore(shadow_score),
            "summary": f"{len(active_shadows)} unmanaged shadow asset(s), {abandoned_count} abandoned indicator(s)",
        },
        {
            "category": "HTTP Security Headers",
            "score": headers_score,
            "weight_percent": 10,
            "status": _status_for_subscore(headers_score),
            "summary": f"{http_checked} web endpoint(s) checked",
        },
        {
            "category": "Email Security (SPF/DMARC)",
            "score": email_score,
            "weight_percent": 10,
            "status": _status_for_subscore(email_score),
            "summary": email_summary,
        },
        {
            "category": "Remediation Status",
            "score": remediation_score,
            "weight_percent": 10,
            "status": _status_for_subscore(remediation_score),
            "summary": rem_summary,
        },
    ]

    current_score = round(
        sum(c["score"] * (c["weight_percent"] / 100.0) for c in categories)
    )
    current_score = max(0, min(100, current_score))

    hist_col = db[COLLECTIONS["security_posture_history"]]
    history_docs = [
        serialize_document(h)
        for h in hist_col.find({"business_id": biz_id}).sort("calculated_at", -1).limit(12)
        if h is not None
    ]

    previous_score: int | None = None
    if history_docs:
        last_snap = history_docs[0]
        if last_snap["score"] != current_score:
            previous_score = last_snap["score"]
        elif len(history_docs) > 1:
            previous_score = history_docs[1]["score"]

    if record_snapshot:
        should_insert = not history_docs or history_docs[0]["score"] != current_score
        if should_insert:
            snap = {
                "business_id": biz_id,
                "score": current_score,
                "grade": _grade_for_score(current_score),
                "open_findings": len(open_findings),
                "shadow_assets": len(active_shadows),
                "calculated_at": now,
            }
            res = hist_col.insert_one(snap)
            snap["id"] = str(res.inserted_id)
            history_docs.insert(0, serialize_document(snap))

    score_delta = (current_score - previous_score) if previous_score is not None else 0
    if previous_score is None:
        trend = "baseline"
    elif score_delta > 0:
        trend = "improved"
    elif score_delta < 0:
        trend = "declined"
    else:
        trend = "unchanged"

    main_factors: list[str] = []
    for cat in sorted(categories, key=lambda c: c["score"]):
        if cat["score"] < 85:
            main_factors.append(f"{cat['category']} ({cat['score']}/100): {cat['summary']}")
    if not main_factors:
        main_factors.append("All evaluated posture dimensions are currently healthy based on recorded checks.")

    recommended_actions: list[str] = []
    if open_findings:
        recommended_actions.append("Prioritize and verify remediation of Critical/High open findings.")
    if active_shadows:
        recommended_actions.append("Review unmanaged shadow assets and either approve into inventory or decommission.")
    if risky_ports_count:
        recommended_actions.append("Restrict sensitive remote/database ports behind VPN or IP allowlists.")
    if ssl_issues:
        recommended_actions.append("Renew expiring or invalid SSL/TLS certificates immediately.")
    if missing_hdr_total:
        recommended_actions.append("Enable HSTS, CSP, X-Frame-Options, and X-Content-Type-Options headers.")
    if email_checked > 0 and (spf_ok == 0 or dmarc_ok == 0):
        recommended_actions.append("Publish SPF and DMARC DNS TXT records to prevent domain spoofing.")
    if not recommended_actions:
        recommended_actions.append("Maintain recurring discovery and assessment schedules to detect drift early.")

    return {
        "business_id": biz_id,
        "business_name": business.get("business_name", ""),
        "current_score": current_score,
        "previous_score": previous_score,
        "score_delta": score_delta,
        "posture_grade": _grade_for_score(current_score),
        "trend": trend,
        "categories": categories,
        "main_factors": main_factors[:5],
        "recommended_actions": recommended_actions[:5],
        "methodology_note": POSTURE_METHODOLOGY,
        "non_certification_disclaimer": (
            "This Security Posture Score is an internal technical risk indicator derived from "
            "authorized external checks and remediation records. It is not a formal security certification."
        ),
        "history": [
            {
                "id": h["id"],
                "score": h["score"],
                "grade": h.get("grade", _grade_for_score(h["score"])),
                "open_findings": h.get("open_findings", 0),
                "shadow_assets": h.get("shadow_assets", 0),
                "calculated_at": h["calculated_at"],
            }
            for h in reversed(history_docs[:12])
        ],
        "calculated_at": now,
    }


def get_executive_summary(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Generate management-level non-technical executive summary from live records."""
    business = get_accessible_business(db, business_id, current_user)
    biz_id = business["id"]

    posture = calculate_security_posture(
        db, biz_id, current_user, record_snapshot=False
    )
    impact = business_impact_service.get_business_impact_overview(
        db, biz_id, current_user
    )

    inventory_count = db[COLLECTIONS["asset_inventory"]].count_documents(
        {"business_id": biz_id}
    )
    discovered = list(
        db[COLLECTIONS["discovered_assets"]].find({"business_id": biz_id})
    )
    shadow_count = sum(
        1
        for d in discovered
        if not d.get("in_asset_inventory", False)
        and d.get("review_status") not in ("false_positive", "decommissioned", "rejected")
    )

    open_findings = [
        serialize_document(f)
        for f in db[COLLECTIONS["security_findings"]].find(
            {
                "business_id": biz_id,
                "validation_status": {"$nin": ["false_positive", "remediated"]},
            }
        )
        if f is not None
    ]
    sev_order = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}
    open_findings.sort(
        key=lambda f: sev_order.get(f.get("severity", "Informational"), 0),
        reverse=True,
    )

    severity_breakdown = {
        lvl: sum(1 for f in open_findings if f.get("severity") == lvl)
        for lvl in ("Critical", "High", "Medium", "Low", "Informational")
    }

    score = posture["current_score"]
    if score >= 85 and severity_breakdown["Critical"] == 0:
        status_label = "Strong / Well-Managed"
    elif score >= 65 and severity_breakdown["Critical"] == 0:
        status_label = "Moderate Exposure — Focused Hardening Needed"
    elif score >= 45:
        status_label = "Elevated Exposure — Prompt Remediation Required"
    else:
        status_label = "High Exposure — Immediate Executive Attention Required"

    highest_issues = [
        {
            "id": f["id"],
            "title": f.get("finding_title"),
            "severity": f.get("severity"),
            "affected_service": f.get("affected_service"),
            "remediation_recommendation": f.get("remediation_recommendation"),
        }
        for f in open_findings[:5]
    ]

    if posture["previous_score"] is None:
        comparison = "Baseline assessment recorded; run future assessments to track posture progression."
    elif posture["score_delta"] > 0:
        comparison = f"Posture score improved by +{posture['score_delta']} points (from {posture['previous_score']} to {score})."
    elif posture["score_delta"] < 0:
        comparison = f"Posture score declined by {posture['score_delta']} points (from {posture['previous_score']} to {score}) due to new exposures."
    else:
        comparison = f"Posture score remained steady at {score}/100 compared to the prior snapshot."

    return {
        "business_id": biz_id,
        "business_name": business.get("business_name", ""),
        "overall_security_status": status_label,
        "posture_score": score,
        "posture_delta": posture["score_delta"],
        "total_assets_discovered": len(discovered),
        "approved_inventory_count": inventory_count,
        "shadow_assets_identified": shadow_count,
        "total_security_findings": len(open_findings),
        "severity_breakdown": severity_breakdown,
        "highest_risk_issues": highest_issues,
        "business_impact_summary": impact.get("plain_language_summary", ""),
        "top_five_actions": posture["recommended_actions"][:5],
        "comparison_with_previous": comparison,
        "generated_at": utc_now(),
    }


def get_attack_surface_map(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Build real graph nodes and edges linking business -> domains -> assets -> services -> findings."""
    business = get_accessible_business(db, business_id, current_user)
    biz_id = business["id"]

    domains = [
        serialize_document(d)
        for d in db[COLLECTIONS["domains"]].find({"business_id": biz_id})
        if d is not None
    ]
    inventory = [
        serialize_document(a)
        for a in db[COLLECTIONS["asset_inventory"]].find({"business_id": biz_id})
        if a is not None
    ]
    discovered = [
        serialize_document(d)
        for d in db[COLLECTIONS["discovered_assets"]].find({"business_id": biz_id})
        if d is not None
    ]
    findings = [
        serialize_document(f)
        for f in db[COLLECTIONS["security_findings"]].find(
            {
                "business_id": biz_id,
                "validation_status": {"$nin": ["false_positive", "remediated"]},
            }
        )
        if f is not None
    ]

    nodes: list[dict[str, Any]] = [
        {
            "id": f"biz:{biz_id}",
            "type": "business",
            "label": business.get("business_name", "Organization"),
            "status": "root",
            "meta": {"primary_domain": business.get("primary_domain", "")},
        }
    ]
    edges: list[dict[str, str]] = []

    domain_node_by_name: dict[str, str] = {}
    for dom in domains:
        nid = f"dom:{dom['id']}"
        dname = normalize_domain_value(dom.get("domain_name", ""))
        domain_node_by_name[dname] = nid
        nodes.append(
            {
                "id": nid,
                "type": "domain",
                "label": dname,
                "status": dom.get("verification_status", "unverified"),
                "meta": {"domain_type": dom.get("domain_type", "additional")},
            }
        )
        edges.append({"source": f"biz:{biz_id}", "target": nid, "relation": "owns_domain"})

    asset_node_map: dict[str, str] = {}
    seen_hosts: set[str] = set()

    for inv in inventory:
        host = normalize_domain_value(inv.get("asset_name", ""))
        seen_hosts.add(host)
        nid = f"asset:{inv['id']}"
        asset_node_map[inv["id"]] = nid
        nodes.append(
            {
                "id": nid,
                "type": "verified_asset",
                "label": inv.get("asset_name", host),
                "status": inv.get("importance", "Medium"),
                "meta": {
                    "asset_type": inv.get("asset_type"),
                    "services": inv.get("exposed_services") or [],
                },
            }
        )
        parent_nid = next(
            (dnid for dname, dnid in domain_node_by_name.items() if host == dname or host.endswith(f".{dname}")),
            f"biz:{biz_id}",
        )
        edges.append({"source": parent_nid, "target": nid, "relation": "authorized_asset"})

    for disc in discovered:
        host = normalize_domain_value(disc.get("discovered_hostname", ""))
        if host in seen_hosts:
            if disc.get("inventory_asset_id") in asset_node_map:
                asset_node_map[disc["id"]] = asset_node_map[disc["inventory_asset_id"]]
            continue
        nid = f"disc:{disc['id']}"
        asset_node_map[disc["id"]] = nid
        nodes.append(
            {
                "id": nid,
                "type": "shadow_asset",
                "label": host,
                "status": disc.get("review_status", "pending_review"),
                "meta": {
                    "ips": disc.get("ip_addresses") or [],
                    "services": disc.get("exposed_services") or [],
                },
            }
        )
        pdom = normalize_domain_value(disc.get("parent_domain", ""))
        parent_nid = domain_node_by_name.get(pdom, f"biz:{biz_id}")
        edges.append({"source": parent_nid, "target": nid, "relation": "discovered_subdomain"})

    for f in findings[:40]:
        fid = f"finding:{f['id']}"
        nodes.append(
            {
                "id": fid,
                "type": "finding",
                "label": f.get("finding_title", "Finding"),
                "status": f.get("severity", "Informational"),
                "meta": {"cve_id": f.get("cve_id"), "service": f.get("affected_service")},
            }
        )
        parent_nid = asset_node_map.get(str(f.get("asset_id") or ""), f"biz:{biz_id}")
        edges.append({"source": parent_nid, "target": fid, "relation": "exposes_finding"})

    return {
        "business_id": biz_id,
        "business_name": business.get("business_name", ""),
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "domains": len(domains),
            "verified_assets": len(inventory),
            "shadow_assets": sum(1 for n in nodes if n["type"] == "shadow_asset"),
            "open_findings": len(findings),
        },
    }
