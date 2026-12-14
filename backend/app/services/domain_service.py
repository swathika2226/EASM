from typing import Any

import dns.exception
import dns.resolver
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.domain import DomainCreate, DomainUpdate
from app.services.audit_service import record_audit_log
from app.services.business_service import build_domain_document
from app.services.scope_validator import is_demo_reserved_domain
from app.utils.exceptions import (
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
)


def _lookup_dns_txt_records(hostname: str) -> list[str]:
    """Query DNS TXT records for the target hostname using dnspython."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 4.0
    answers = resolver.resolve(hostname, "TXT")
    records: list[str] = []
    for rdata in answers:
        txt_chunks = [
            chunk.decode("utf-8", errors="ignore")
            if isinstance(chunk, bytes)
            else str(chunk)
            for chunk in getattr(rdata, "strings", [])
        ]
        records.append("".join(txt_chunks) if txt_chunks else str(rdata).strip('"'))
    return records


def create_domain(
    db: Database,
    payload: DomainCreate,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Add an authorized domain to a business (always begins unverified)."""
    business = get_accessible_business(
        db, payload.business_id, current_user, require_owner_or_admin=True
    )
    domains_col = db[COLLECTIONS["domains"]]

    if domains_col.find_one(
        {"business_id": business["id"], "domain_name": payload.domain_name}
    ):
        raise ConflictError(
            f'Domain "{payload.domain_name}" is already registered.'
        )

    if payload.domain_type == "primary":
        domains_col.update_many(
            {"business_id": business["id"]},
            {"$set": {"domain_type": "additional"}},
        )
        db[COLLECTIONS["businesses"]].update_one(
            {"_id": parse_object_id(business["id"], "business")},
            {
                "$set": {
                    "primary_domain": payload.domain_name,
                    "updated_at": utc_now(),
                }
            },
        )

    doc = build_domain_document(
        business["id"],
        payload.domain_name,
        domain_type=payload.domain_type,
        verification_method=payload.verification_method,
    )

    try:
        result = domains_col.insert_one(doc)
    except DuplicateKeyError as exc:
        raise ConflictError(
            f'Domain "{payload.domain_name}" is already registered.'
        ) from exc

    created = serialize_document(
        domains_col.find_one({"_id": result.inserted_id})
    )
    assert created is not None

    record_audit_log(
        db,
        action="domain_added",
        resource_type="domain",
        resource_id=created["id"],
        user=current_user,
        metadata={
            "business_id": business["id"],
            "domain_name": payload.domain_name,
            "domain_type": payload.domain_type,
        },
    )
    return created


def list_domains_by_business(
    db: Database,
    business_id: str,
    current_user: dict[str, Any],
) -> list[dict[str, Any]]:
    """List domains for an accessible business."""
    business = get_accessible_business(db, business_id, current_user)
    cursor = (
        db[COLLECTIONS["domains"]]
        .find({"business_id": business["id"]})
        .sort([("domain_type", -1), ("created_at", 1)])
    )
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]


def get_domain_by_id(
    db: Database,
    domain_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Retrieve a single domain record after enforcing business access."""
    domain_oid = parse_object_id(domain_id, "domain")
    doc = db[COLLECTIONS["domains"]].find_one({"_id": domain_oid})
    if doc is None:
        raise NotFoundError("Domain not found.")
    get_accessible_business(db, doc["business_id"], current_user)
    return serialize_document(doc)  # type: ignore[return-value]


def update_domain(
    db: Database,
    domain_id: str,
    payload: DomainUpdate,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Update domain metadata; changing domain_name resets verification status."""
    domain_oid = parse_object_id(domain_id, "domain")
    domains_col = db[COLLECTIONS["domains"]]
    existing = domains_col.find_one({"_id": domain_oid})
    if existing is None:
        raise NotFoundError("Domain not found.")

    business = get_accessible_business(
        db, existing["business_id"], current_user, require_owner_or_admin=True
    )

    updates: dict[str, Any] = {}
    if payload.domain_name and payload.domain_name != existing["domain_name"]:
        if domains_col.find_one(
            {
                "_id": {"$ne": domain_oid},
                "business_id": business["id"],
                "domain_name": payload.domain_name,
            }
        ):
            raise ConflictError(
                f'Domain "{payload.domain_name}" is already registered.'
            )
        rebuilt = build_domain_document(
            business["id"],
            payload.domain_name,
            domain_type=payload.domain_type or existing["domain_type"],
        )
        updates["domain_name"] = rebuilt["domain_name"]
        updates["verification_status"] = "unverified"
        updates["verified_at"] = None
        updates["txt_record_name"] = rebuilt["txt_record_name"]
        updates["txt_record_value"] = rebuilt["txt_record_value"]

    if payload.domain_type is not None:
        updates["domain_type"] = payload.domain_type
        if payload.domain_type == "primary":
            domains_col.update_many(
                {"business_id": business["id"], "_id": {"$ne": domain_oid}},
                {"$set": {"domain_type": "additional"}},
            )
            db[COLLECTIONS["businesses"]].update_one(
                {"_id": parse_object_id(business["id"], "business")},
                {
                    "$set": {
                        "primary_domain": updates.get(
                            "domain_name", existing["domain_name"]
                        ),
                        "updated_at": utc_now(),
                    }
                },
            )

    if updates:
        domains_col.update_one({"_id": domain_oid}, {"$set": updates})
        record_audit_log(
            db,
            action="domain_updated",
            resource_type="domain",
            resource_id=domain_id,
            user=current_user,
            metadata={"updated_fields": list(updates.keys())},
        )

    updated = domains_col.find_one({"_id": domain_oid})
    return serialize_document(updated)  # type: ignore[return-value]


def verify_domain_dns_txt(
    db: Database,
    domain_id: str,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Perform live DNS TXT lookup and mark domain verified ONLY on token match."""
    domain_oid = parse_object_id(domain_id, "domain")
    domains_col = db[COLLECTIONS["domains"]]
    target = domains_col.find_one({"_id": domain_oid})
    if target is None:
        raise NotFoundError("Domain not found.")

    business = get_accessible_business(
        db, target["business_id"], current_user, require_owner_or_admin=True
    )
    if business.get("is_demo") or is_demo_reserved_domain(target["domain_name"]):
        raise ForbiddenError(
            "Demo mode safety guard: synthetic example domains cannot bypass or perform live DNS TXT verification."
        )

    expected_token = target["txt_record_value"]
    lookup_hosts = [target["txt_record_name"], target["domain_name"]]
    found_records: list[str] = []

    for host in lookup_hosts:
        try:
            found_records.extend(_lookup_dns_txt_records(host))
        except dns.exception.DNSException:
            continue

    now = utc_now()
    is_verified = any(expected_token in record for record in found_records)

    if is_verified:
        domains_col.update_one(
            {"_id": domain_oid},
            {
                "$set": {
                    "verification_status": "verified",
                    "verified_at": now,
                    "last_check_attempt_at": now,
                }
            },
        )
        message = f'DNS TXT ownership verified for "{target["domain_name"]}".'
        audit_action = "domain_verified"
    else:
        next_status = (
            "verified"
            if target.get("verification_status") == "verified"
            else "pending_dns"
        )
        domains_col.update_one(
            {"_id": domain_oid},
            {
                "$set": {
                    "verification_status": next_status,
                    "last_check_attempt_at": now,
                }
            },
        )
        message = (
            f'Verification TXT record "{expected_token}" was not found at '
            f'"{target["txt_record_name"]}". Domain remains unverified.'
        )
        audit_action = "domain_verification_failed"

    updated = serialize_document(domains_col.find_one({"_id": domain_oid}))
    assert updated is not None

    record_audit_log(
        db,
        action=audit_action,
        resource_type="domain",
        resource_id=domain_id,
        user=current_user,
        metadata={
            "domain_name": target["domain_name"],
            "verified": is_verified,
        },
    )

    return {
        "verified": is_verified,
        "message": message,
        "domain": updated,
    }


def delete_domain(
    db: Database,
    domain_id: str,
    current_user: dict[str, Any],
) -> None:
    """Remove a non-primary domain after verifying ownership."""
    domain_oid = parse_object_id(domain_id, "domain")
    domains_col = db[COLLECTIONS["domains"]]
    target = domains_col.find_one({"_id": domain_oid})
    if target is None:
        raise NotFoundError("Domain not found.")

    business = get_accessible_business(
        db, target["business_id"], current_user, require_owner_or_admin=True
    )
    if business.get("is_demo") or is_demo_reserved_domain(target["domain_name"]):
        raise ForbiddenError(
            "Demo mode safety guard: synthetic example domains cannot bypass or perform live DNS TXT verification."
        )
    if target.get("domain_type") == "primary":
        raise BadRequestError(
            "Primary domain cannot be deleted while it is marked primary."
        )

    domains_col.delete_one({"_id": domain_oid})
    record_audit_log(
        db,
        action="domain_deleted",
        resource_type="domain",
        resource_id=domain_id,
        user=current_user,
        metadata={"domain_name": target.get("domain_name")},
    )
