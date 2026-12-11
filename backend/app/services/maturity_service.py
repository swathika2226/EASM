from typing import Any

from pymongo.database import Database

from app.authorization.permissions import get_accessible_business
from app.models.collections import COLLECTIONS, serialize_document, utc_now
from app.schemas.posture_and_ops import SecurityMaturitySubmitRequest
from app.services.audit_service import record_audit_log

MATURITY_DOMAINS = {
    "domain_management": {
        "label": "Domain Management",
        "recommendation": "Maintain a centralized domain registrar inventory, enable registrar lock, and verify DNS ownership regularly.",
    },
    "website_security": {
        "label": "Website Security",
        "recommendation": "Enforce HTTPS everywhere with valid TLS certificates, HSTS, CSP, and secure cookie flags.",
    },
    "email_security": {
        "label": "Email Security",
        "recommendation": "Configure SPF, DKIM, and enforcing DMARC policies to prevent phishing and domain spoofing.",
    },
    "asset_inventory": {
        "label": "Asset Inventory",
        "recommendation": "Review newly discovered subdomains monthly and decommission unused staging or test hosts.",
    },
    "vulnerability_management": {
        "label": "Vulnerability Management",
        "recommendation": "Track open exposures with owners and SLAs, prioritizing Critical/High fixes first.",
    },
    "backup_practices": {
        "label": "Backup Practices",
        "recommendation": "Maintain automated offline/immutable backups and test restoration quarterly.",
    },
    "incident_response": {
        "label": "Incident Response Readiness",
        "recommendation": "Document an emergency contact list and response checklist for ransomware or website compromise.",
    },
    "security_monitoring": {
        "label": "Security Monitoring",
        "recommendation": "Enable recurring external surface monitoring and review alerts for unexpected ports or certificates.",
    },
}


def _level_for_score(score: int) -> str:
    if score >= 80:
        return "Advanced"
    if score >= 60:
        return "Intermediate"
    if score >= 35:
        return "Developing"
    return "Beginner"


def submit_maturity_assessment(
    db: Database,
    payload: SecurityMaturitySubmitRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    business = get_accessible_business(db, payload.business_id, current_user)
    biz_id = business["id"]

    answers_by_key = {a.domain_key: a for a in payload.answers}
    domain_scores: list[dict[str, Any]] = []
    recommendations: list[str] = []

    for key, meta in MATURITY_DOMAINS.items():
        ans = answers_by_key.get(key)
        raw = ans.score if ans else 0
        pct = round((raw / 4.0) * 100)
        domain_scores.append(
            {
                "domain_key": key,
                "label": meta["label"],
                "raw_score": raw,
                "max_score": 4,
                "percent_score": pct,
                "notes": ans.notes.strip() if ans else "",
            }
        )
        if raw <= 2:
            recommendations.append(f"{meta['label']}: {meta['recommendation']}")

    overall_score = round(
        sum(d["percent_score"] for d in domain_scores) / max(1, len(domain_scores))
    )
    maturity_level = _level_for_score(overall_score)
    if not recommendations:
        recommendations.append(
            "Maturity questionnaire practices are strong across all 8 domains; continue validating controls against technical scan evidence."
        )

    now = utc_now()
    doc = {
        "business_id": biz_id,
        "business_name": business.get("business_name", ""),
        "overall_score": overall_score,
        "maturity_level": maturity_level,
        "domain_scores": domain_scores,
        "recommendations": recommendations,
        "assessed_by": current_user["id"],
        "assessed_at": now,
    }
    res = db[COLLECTIONS["security_maturity_assessments"]].insert_one(doc)
    saved = serialize_document(
        db[COLLECTIONS["security_maturity_assessments"]].find_one({"_id": res.inserted_id})
    )
    assert saved is not None

    record_audit_log(
        db,
        action="maturity_assessment_submitted",
        resource_type="security_maturity_assessment",
        resource_id=saved["id"],
        user=current_user,
        metadata={"business_id": biz_id, "maturity_level": maturity_level, "score": overall_score},
    )
    return saved


def get_latest_maturity_assessment(
    db: Database, business_id: str, current_user: dict[str, Any]
) -> dict[str, Any] | None:
    business = get_accessible_business(db, business_id, current_user)
    doc = (
        db[COLLECTIONS["security_maturity_assessments"]]
        .find({"business_id": business["id"]})
        .sort("assessed_at", -1)
        .limit(1)
    )
    items = list(doc)
    if not items:
        return None
    return serialize_document(items[0])


def list_maturity_history(
    db: Database, business_id: str, current_user: dict[str, Any]
) -> list[dict[str, Any]]:
    business = get_accessible_business(db, business_id, current_user)
    cursor = (
        db[COLLECTIONS["security_maturity_assessments"]]
        .find({"business_id": business["id"]})
        .sort("assessed_at", -1)
        .limit(20)
    )
    return [serialize_document(d) for d in cursor if d is not None]  # type: ignore[misc]
