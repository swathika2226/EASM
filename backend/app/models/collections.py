from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId

from app.utils.exceptions import BadRequestError

# Complete SentinelScope MongoDB collection registry (no dummy records).
COLLECTIONS = {
    "users": "users",
    "businesses": "businesses",
    "domains": "domains",
    "asset_inventory": "asset_inventory",
    "discovered_assets": "discovered_assets",
    "asset_discovery_evidence": "asset_discovery_evidence",
    "scans": "scans",
    "security_findings": "security_findings",
    "risk_assessments": "risk_assessments",
    "business_impact_assessments": "business_impact_assessments",
    "priority_assessments": "priority_assessments",
    "remediation_tasks": "remediation_tasks",
    "remediation_verifications": "remediation_verifications",
    "ai_conversations": "ai_conversations",
    "exposure_events": "exposure_events",
    "attack_surface_changes": "attack_surface_changes",
    "security_posture_history": "security_posture_history",
    "notifications": "notifications",
    "security_maturity_assessments": "security_maturity_assessments",
    "monitoring_schedules": "monitoring_schedules",
    "reports": "reports",
    "audit_logs": "audit_logs",
    "cve_cache": "cve_cache",
}


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def parse_object_id(raw_id: str, resource_name: str = "resource") -> ObjectId:
    """Validate and convert a string ID into a BSON ObjectId."""
    try:
        return ObjectId(raw_id)
    except (InvalidId, TypeError) as exc:
        raise BadRequestError(f"Invalid {resource_name} identifier.") from exc


def serialize_document(doc: dict[str, Any] | None) -> dict[str, Any] | None:
    """Convert MongoDB `_id` and nested ObjectIds into JSON-safe strings."""
    if doc is None:
        return None
    serialized = dict(doc)
    if "_id" in serialized:
        serialized["id"] = str(serialized.pop("_id"))
    for key, value in list(serialized.items()):
        if isinstance(value, ObjectId):
            serialized[key] = str(value)
        elif isinstance(value, list):
            serialized[key] = [
                str(item) if isinstance(item, ObjectId) else item
                for item in value
            ]
    return serialized
