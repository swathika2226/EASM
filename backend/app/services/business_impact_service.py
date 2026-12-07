from typing import Any

from pymongo.database import Database

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.business_impact import BusinessImpactSimulateRequest
from app.services.audit_service import record_audit_log
from app.utils.exceptions import NotFoundError

SEVERITY_BASE_SCORE = {
    "Critical": 34,
    "High": 24,
    "Medium": 14,
    "Low": 7,
    "Informational": 2,
}
ASSET_IMPORTANCE_WEIGHT = {
    "Critical": 1.45,
    "High": 1.25,
    "Medium": 1.0,
    "Low": 0.75,
}
DOWNTIME_SENSITIVITY_MULT = {
    "Critical": 1.25,
    "High": 1.15,
    "Medium": 1.0,
    "Low": 0.85,
}
DATA_SENSITIVITY_BONUS = {"High": 12, "Moderate": 6, "Low": 2}


def _score_to_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def _build_asset_lookup(
    db: Database, business_id: str
) -> dict[str, dict[str, Any]]:
    lookup: dict[str, dict[str, Any]] = {}
    for inv in db[COLLECTIONS["asset_inventory"]].find({"business_id": business_id}):
        doc = serialize_document(inv)
        if doc:
            lookup[doc["id"]] = {
                "name": doc.get("asset_name", ""),
                "importance": doc.get("importance", "Medium"),
                "purpose": doc.get("purpose", ""),
                "source": "inventory",
            }
    for disc in db[COLLECTIONS["discovered_assets"]].find({"business_id": business_id}):
        doc = serialize_document(disc)
        if doc and doc["id"] not in lookup:
            lookup[doc["id"]] = {
                "name": doc.get("discovered_hostname", ""),
                "importance": "High" if not doc.get("in_asset_inventory") else "Medium",
                "purpose": f"Discovered subdomain ({doc.get('parent_domain', '')})",
                "source": "discovered",
            }
    return lookup


def _match_services(
    asset_info: dict[str, Any],
    finding: dict[str, Any],
    important_services: list[str],
    service_override: str | None = None,
) -> list[str]:
    if service_override:
        return [service_override]
    text = " ".join(
        [
            asset_info.get("name", ""),
            asset_info.get("purpose", ""),
            finding.get("finding_title", ""),
            finding.get("affected_service", ""),
        ]
    ).lower()
    matched = [
        svc
        for svc in important_services
        if any(word in text for word in svc.lower().split() if len(word) > 3)
    ]
    if matched:
        return matched
    return important_services[:2] if important_services else ["Core External Operations"]


def _evaluate_finding_impact(
    finding: dict[str, Any],
    business: dict[str, Any],
    asset_lookup: dict[str, dict[str, Any]],
    *,
    asset_id_override: str | None = None,
    criticality_override: str | None = None,
    downtime_override: str | None = None,
    service_override: str | None = None,
) -> dict[str, Any]:
    asset_id = str(finding.get("asset_id") or "")
    asset_info = asset_lookup.get(
        asset_id,
        {"name": "Authorized Asset", "importance": "Medium", "purpose": ""},
    )
    importance = (
        criticality_override
        if criticality_override and (not asset_id_override or asset_id_override == asset_id)
        else asset_info.get("importance", "Medium")
    )
    downtime_sens = downtime_override or business.get("downtime_sensitivity", "Medium")
    severity = finding.get("severity", "Informational")
    base = SEVERITY_BASE_SCORE.get(severity, 5)
    weight = ASSET_IMPORTANCE_WEIGHT.get(importance, 1.0)
    dt_mult = DOWNTIME_SENSITIVITY_MULT.get(downtime_sens, 1.0)

    raw_score = base * weight * dt_mult
    if finding.get("validation_status") == "confirmed":
        raw_score += 8
    if finding.get("cve_id"):
        raw_score += 6
    impact_score = min(100, max(5, round(raw_score)))
    impact_level = _score_to_level(impact_score)

    important_services = business.get("important_services") or []
    affected_services = _match_services(
        asset_info, finding, important_services, service_override
    )

    factors = [
        f"Finding severity: {severity} ({finding.get('validation_status', 'pending_validation')})",
        f"Target asset '{asset_info['name']}' marked {importance} importance",
        f"Business downtime sensitivity: {downtime_sens}",
    ]
    if finding.get("cve_id"):
        factors.append(f"Associated vulnerability reference: {finding['cve_id']}")
    if finding.get("affected_service"):
        factors.append(f"Exposed service/port: {finding['affected_service']}")

    plain_language = (
        f"If exploited, '{finding.get('finding_title')}' on {asset_info['name']} "
        f"could affect {', '.join(affected_services)} with {impact_level.lower()} "
        f"operational impact, given {importance.lower()} asset criticality and "
        f"{downtime_sens.lower()} downtime sensitivity."
    )

    return {
        "finding_id": finding["id"],
        "finding_title": finding.get("finding_title", "Untitled finding"),
        "severity": severity,
        "asset_id": asset_id,
        "asset_name": asset_info["name"],
        "asset_importance": importance,
        "validation_status": finding.get("validation_status", "pending_validation"),
        "impact_score": impact_score,
        "impact_level": impact_level,
        "affected_business_services": affected_services,
        "plain_language_impact": plain_language,
        "contributing_factors": factors,
    }


def _compute_posture_from_findings(
    business: dict[str, Any],
    findings: list[dict[str, Any]],
    shadow_count: int,
    asset_lookup: dict[str, dict[str, Any]],
    *,
    asset_id_override: str | None = None,
    criticality_override: str | None = None,
    downtime_override: str | None = None,
    service_override: str | None = None,
) -> dict[str, Any]:
    downtime_sens = downtime_override or business.get("downtime_sensitivity", "Medium")
    data_sens = business.get("customer_data_sensitivity", "Moderate")
    compliance = business.get("compliance_obligations") or []

    finding_impacts = [
        _evaluate_finding_impact(
            f,
            business,
            asset_lookup,
            asset_id_override=asset_id_override,
            criticality_override=criticality_override,
            downtime_override=downtime_override,
            service_override=service_override,
        )
        for f in findings
    ]
    finding_impacts.sort(key=lambda x: x["impact_score"], reverse=True)

    if finding_impacts:
        top_score = finding_impacts[0]["impact_score"]
        extra_exposure = min(22, sum(item["impact_score"] // 8 for item in finding_impacts[1:6]))
        shadow_penalty = min(15, shadow_count * 4)
        overall_score = min(100, top_score + extra_exposure + shadow_penalty)
    elif shadow_count > 0:
        overall_score = min(45, 12 + shadow_count * 6)
    else:
        overall_score = 0

    overall_level = _score_to_level(overall_score) if overall_score > 0 else "Low"

    data_bonus = DATA_SENSITIVITY_BONUS.get(data_sens, 4) if findings else 0
    op_score = overall_score
    disruption_score = min(
        100,
        round(overall_score * DOWNTIME_SENSITIVITY_MULT.get(downtime_sens, 1.0)),
    ) if overall_score > 0 else 0
    data_score = min(100, overall_score + data_bonus) if findings else 0
    reputation_score = (
        min(100, round(overall_score * 0.9 + (8 if shadow_count else 0)))
        if overall_score > 0
        else 0
    )
    compliance_score = (
        min(100, overall_score + min(15, len(compliance) * 5))
        if findings and compliance
        else (min(100, round(overall_score * 0.75)) if overall_score > 0 else 0)
    )

    dimensions = {
        "operational_impact": _score_to_level(op_score),
        "service_disruption_risk": _score_to_level(disruption_score),
        "data_exposure_risk": _score_to_level(data_score),
        "reputational_risk": _score_to_level(reputation_score),
        "compliance_governance_risk": _score_to_level(compliance_score),
    }

    drivers: list[str] = []
    if finding_impacts:
        crit_high = sum(
            1 for f in findings if f.get("severity") in ("Critical", "High")
        )
        drivers.append(
            f"{len(findings)} active finding(s) ({crit_high} Critical/High) across registered/discovered external assets"
        )
    if shadow_count > 0:
        drivers.append(
            f"{shadow_count} unmanaged shadow asset(s) outside the approved inventory"
        )
    drivers.append(
        f"Business profile indicates {downtime_sens} downtime sensitivity and {data_sens} customer data sensitivity"
    )
    if compliance:
        drivers.append(f"Compliance scope includes: {', '.join(compliance)}")

    if not findings and shadow_count == 0:
        note = "No active findings or unmanaged shadow assets exist for this business yet."
        summary = (
            f"{business.get('business_name', 'This organization')} currently has zero open security findings "
            "and zero unmanaged shadow assets recorded in SentinelScope."
        )
    else:
        note = "Impact score is a qualitative risk metric derived from database findings, asset criticality, and business profile."
        summary = (
            f"{business.get('business_name', 'This organization')} faces a {overall_level.lower()} qualitative business impact "
            f"(score {overall_score}/100) driven by {len(findings)} active finding(s) and {shadow_count} shadow asset(s)."
        )

    return {
        "overall_score": overall_score,
        "overall_level": overall_level,
        "dimensions": dimensions,
        "drivers": drivers,
        "summary": summary,
        "note": note,
        "finding_impacts": finding_impacts,
    }


def _load_active_findings_and_shadows(
    db: Database, business_id: str
) -> tuple[list[dict[str, Any]], int]:
    findings_cursor = db[COLLECTIONS["security_findings"]].find(
        {
            "business_id": business_id,
            "validation_status": {"$nin": ["false_positive", "remediated"]},
        }
    )
    findings = [serialize_document(d) for d in findings_cursor if d is not None]
    shadow_count = db[COLLECTIONS["discovered_assets"]].count_documents(
        {
            "business_id": business_id,
            "in_asset_inventory": False,
            "review_status": {"$nin": ["false_positive", "decommissioned", "rejected"]},
        }
    )
    return findings, shadow_count


def get_business_impact_overview(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Compute real-data qualitative business impact overview for a business."""
    business = get_accessible_business(db, business_id, current_user)
    findings, shadow_count = _load_active_findings_and_shadows(db, business["id"])
    asset_lookup = _build_asset_lookup(db, business["id"])
    posture = _compute_posture_from_findings(
        business, findings, shadow_count, asset_lookup
    )

    return {
        "business_id": business["id"],
        "business_name": business.get("business_name", ""),
        "industry": business.get("industry", ""),
        "downtime_sensitivity": business.get("downtime_sensitivity", "Medium"),
        "customer_data_sensitivity": business.get("customer_data_sensitivity", "Moderate"),
        "compliance_obligations": business.get("compliance_obligations", []),
        "important_services": business.get("important_services", []),
        "active_findings_count": len(findings),
        "shadow_assets_count": shadow_count,
        "overall_impact_score": posture["overall_score"],
        "overall_impact_level": posture["overall_level"],
        "dimensions": posture["dimensions"],
        "key_risk_drivers": posture["drivers"],
        "plain_language_summary": posture["summary"],
        "top_finding_impacts": posture["finding_impacts"][:10],
        "data_availability_note": posture["note"],
        "calculated_at": utc_now(),
    }


def get_finding_business_impact(
    db: Database,
    finding_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Compute finding-specific qualitative business impact."""
    finding_oid = parse_object_id(finding_id, "finding")
    raw = db[COLLECTIONS["security_findings"]].find_one({"_id": finding_oid})
    if raw is None:
        raise NotFoundError("Security finding not found.")
    finding = serialize_document(raw)
    assert finding is not None
    business = get_accessible_business(db, finding["business_id"], current_user)
    asset_lookup = _build_asset_lookup(db, business["id"])
    return _evaluate_finding_impact(finding, business, asset_lookup)


def simulate_business_impact(
    db: Database,
    payload: BusinessImpactSimulateRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Simulate remediating selected findings or shifting criticality/downtime context."""
    business = get_accessible_business(db, payload.business_id, current_user)
    findings, shadow_count = _load_active_findings_and_shadows(db, business["id"])
    asset_lookup = _build_asset_lookup(db, business["id"])

    baseline = _compute_posture_from_findings(
        business, findings, shadow_count, asset_lookup
    )

    remediate_set = set(payload.remediated_finding_ids)
    remaining_findings = [f for f in findings if f["id"] not in remediate_set]
    remediated_items = [f for f in findings if f["id"] in remediate_set]

    simulated = _compute_posture_from_findings(
        business,
        remaining_findings,
        shadow_count,
        asset_lookup,
        asset_id_override=payload.asset_id,
        criticality_override=payload.asset_criticality_override,
        downtime_override=payload.downtime_sensitivity_override,
        service_override=payload.affected_service_focus,
    )

    services_protected: list[str] = []
    important_services = business.get("important_services") or []
    for rem in remediated_items:
        info = asset_lookup.get(str(rem.get("asset_id") or ""), {})
        for svc in _match_services(
            info, rem, important_services, payload.affected_service_focus
        ):
            if svc not in services_protected:
                services_protected.append(svc)

    delta = baseline["overall_score"] - simulated["overall_score"]
    if len(remediated_items) > 0:
        notes = (
            f"Simulating resolution of {len(remediated_items)} finding(s) shifts qualitative "
            f"business impact from {baseline['overall_score']}/100 ({baseline['overall_level']}) "
            f"to {simulated['overall_score']}/100 ({simulated['overall_level']})."
        )
    else:
        notes = (
            f"Scenario modeling '{payload.scenario_name}' shifts qualitative business impact "
            f"from {baseline['overall_score']}/100 to {simulated['overall_score']}/100."
        )

    now = utc_now()
    record = {
        "business_id": business["id"],
        "scenario_name": payload.scenario_name.strip(),
        "created_by": current_user["id"],
        "created_at": now,
        "baseline_score": baseline["overall_score"],
        "baseline_level": baseline["overall_level"],
        "simulated_score": simulated["overall_score"],
        "simulated_level": simulated["overall_level"],
        "risk_reduction_points": delta,
        "remediated_findings_count": len(remediated_items),
        "remaining_active_findings_count": len(remaining_findings),
        "baseline_dimensions": baseline["dimensions"],
        "simulated_dimensions": simulated["dimensions"],
        "services_protected": services_protected,
        "simulation_notes": notes,
        "parameters": {
            "remediated_finding_ids": list(remediate_set),
            "asset_id": payload.asset_id,
            "asset_criticality_override": payload.asset_criticality_override,
            "downtime_sensitivity_override": payload.downtime_sensitivity_override,
            "affected_service_focus": payload.affected_service_focus,
        },
    }
    res = db[COLLECTIONS["business_impact_assessments"]].insert_one(record)
    saved = serialize_document(
        db[COLLECTIONS["business_impact_assessments"]].find_one(
            {"_id": res.inserted_id}
        )
    )
    assert saved is not None

    record_audit_log(
        db,
        action="business_impact_simulated",
        resource_type="business_impact_assessment",
        resource_id=saved["id"],
        user=current_user,
        metadata={
            "business_id": business["id"],
            "baseline_score": baseline["overall_score"],
            "simulated_score": simulated["overall_score"],
            "remediated_count": len(remediated_items),
        },
    )
    return saved


def list_simulation_history(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> list[dict[str, Any]]:
    """Return saved simulation snapshots for an accessible business."""
    business = get_accessible_business(db, business_id, current_user)
    cursor = (
        db[COLLECTIONS["business_impact_assessments"]]
        .find({"business_id": business["id"]})
        .sort("created_at", -1)
        .limit(30)
    )
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]
