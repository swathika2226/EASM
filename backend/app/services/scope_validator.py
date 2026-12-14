import ipaddress
import socket
from typing import Any
from urllib.parse import urlparse

from pymongo.database import Database

from app.models.collections import COLLECTIONS, parse_object_id, serialize_document
from app.schemas.business import DOMAIN_REGEX, normalize_domain_value
from app.utils.exceptions import BadRequestError, ForbiddenError, NotFoundError

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
FORBIDDEN_HOSTNAME_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".localdomain",
    ".arpa",
    ".lan",
    ".home",
)
DEMO_RESERVED_SUFFIXES = (
    ".example.com",
    ".example.org",
    ".example.net",
)


def is_demo_reserved_domain(host_or_ip: str) -> bool:
    """Return True if host belongs to reserved RFC 2606 / demo example domains."""
    clean = normalize_domain_value(host_or_ip or "")
    return any(
        clean == suffix.lstrip(".") or clean.endswith(suffix)
        for suffix in DEMO_RESERVED_SUFFIXES
    )


def is_public_routable_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return False

    return bool(ip_obj.is_global)


def extract_target_host(raw_value: str, asset_type: str) -> str:
    """Extract clean hostname or IP from an asset value."""
    cleaned = (raw_value or "").strip()
    if asset_type in ("Website", "API endpoint"):
        candidate = (
            cleaned
            if cleaned.lower().startswith(("http://", "https://"))
            else f"https://{cleaned}"
        )
        parsed = urlparse(candidate)
        return (parsed.hostname or "").lower().rstrip(".")
    return normalize_domain_value(cleaned)


def validate_host_or_ip_not_internal(host_or_ip: str) -> list[str]:
    """Validate target is neither an internal name nor resolves to private/metadata IPs."""
    candidate = (host_or_ip or "").strip().lower().rstrip(".")
    if not candidate:
        raise BadRequestError("Target host cannot be empty.")

    if candidate == "localhost" or any(
        candidate.endswith(suffix) for suffix in FORBIDDEN_HOSTNAME_SUFFIXES
    ):
        raise ForbiddenError(
            "Out-of-scope target rejected: internal or localhost hostnames are prohibited."
        )

    if is_demo_reserved_domain(candidate):
        raise ForbiddenError(
            "Demo mode safety guard: reserved example domains cannot be actively scanned or probed."
        )

    # Direct IP address check (block CIDR ranges and non-public IPs)
    if "/" in candidate:
        raise BadRequestError(
            "CIDR ranges are not permitted for active assessment targets."
        )

    try:
        ipaddress.ip_address(candidate)
        if not is_public_routable_ip(candidate):
            raise ForbiddenError(
                "Out-of-scope target rejected: private, loopback, or cloud metadata IPs are prohibited."
            )
        return [candidate]
    except ValueError:
        pass

    if not DOMAIN_REGEX.match(candidate):
        raise BadRequestError(
            f'Target "{candidate}" is not a valid domain hostname or IP.'
        )

    # Resolve hostname and verify ALL returned IPs are public (anti-DNS-rebinding)
    try:
        addr_info = socket.getaddrinfo(candidate, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise BadRequestError(
            f'Target "{candidate}" could not be resolved in public DNS.'
        ) from exc

    resolved_ips: list[str] = []
    for entry in addr_info:
        ip_str = entry[4][0]
        if not is_public_routable_ip(ip_str):
            raise ForbiddenError(
                f'Out-of-scope target rejected: "{candidate}" resolves to a non-public IP address.'
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise BadRequestError(
            f'Target "{candidate}" did not resolve to any valid public IP address.'
        )

    return resolved_ips


def hostname_within_verified_domains(
    hostname: str, verified_domains: list[str]
) -> bool:
    """Return True if hostname equals or is a subdomain of a verified domain."""
    clean = normalize_domain_value(hostname)
    for root in verified_domains:
        if clean == root or clean.endswith(f".{root}"):
            return True
    return False


def get_verified_domains_for_business(
    db: Database, business_id: str
) -> list[dict[str, Any]]:
    """Return all DNS-verified domain documents for a business."""
    cursor = db[COLLECTIONS["domains"]].find(
        {"business_id": business_id, "verification_status": "verified"}
    )
    return [serialize_document(doc) for doc in cursor if doc is not None]  # type: ignore[misc]


def validate_discovery_target(
    db: Database, business_id: str, domain_id: str
) -> dict[str, Any]:
    """Validate that the domain belongs to the business and is DNS-verified."""
    biz_doc = db[COLLECTIONS["businesses"]].find_one(
        {"_id": parse_object_id(business_id, "business")}
    )
    if biz_doc and biz_doc.get("is_demo"):
        raise ForbiddenError(
            "Demo mode safety guard: passive/active scanner execution is disabled for synthetic demo businesses."
        )
    domain_oid = parse_object_id(domain_id, "domain")
    domain_doc = db[COLLECTIONS["domains"]].find_one(
        {"_id": domain_oid, "business_id": business_id}
    )
    if domain_doc is None:
        raise NotFoundError("Domain not found for this business.")

    domain = serialize_document(domain_doc)
    assert domain is not None

    if domain.get("verification_status") != "verified":
        raise ForbiddenError(
            f'Domain "{domain["domain_name"]}" must pass DNS TXT verification before asset discovery can run.'
        )

    validate_host_or_ip_not_internal(domain["domain_name"])
    return domain


def validate_active_assessment_target(
    db: Database,
    business_id: str,
    *,
    asset_id: str,
    asset_source: str,
) -> dict[str, Any]:
    """Enforce strict verified-domain, approved-asset, and public-IP scope checks."""
    biz_doc = db[COLLECTIONS["businesses"]].find_one(
        {"_id": parse_object_id(business_id, "business")}
    )
    if biz_doc and biz_doc.get("is_demo"):
        raise ForbiddenError(
            "Demo mode safety guard: active Nmap/Nuclei scanning is disabled for synthetic demo businesses."
        )
    verified_docs = get_verified_domains_for_business(db, business_id)
    verified_hostnames = [d["domain_name"] for d in verified_docs]
    if not verified_hostnames:
        raise ForbiddenError(
            "At least one DNS-verified domain is required before running security assessments."
        )

    asset_oid = parse_object_id(asset_id, "asset")

    if asset_source == "discovered":
        doc = db[COLLECTIONS["discovered_assets"]].find_one(
            {"_id": asset_oid, "business_id": business_id}
        )
        if doc is None:
            raise NotFoundError("Discovered asset not found for this business.")
        asset = serialize_document(doc)
        assert asset is not None

        if (
            asset.get("review_status") != "approved"
            or asset.get("authorization_status") != "authorized"
        ):
            raise ForbiddenError(
                "Discovered asset must be reviewed and approved before scanning."
            )

        target_host = normalize_domain_value(asset["discovered_hostname"])
        if not hostname_within_verified_domains(target_host, verified_hostnames):
            raise ForbiddenError(
                "Target hostname is outside this business's verified domain scope."
            )

        resolved_ips = validate_host_or_ip_not_internal(target_host)
        return {
            "asset_id": asset["id"],
            "asset_source": "discovered",
            "asset_type": "Subdomain",
            "target": target_host,
            "target_host": target_host,
            "target_url": f"https://{target_host}",
            "resolved_ips": resolved_ips,
        }

    # Client-registered asset in asset_inventory
    doc = db[COLLECTIONS["asset_inventory"]].find_one(
        {"_id": asset_oid, "business_id": business_id}
    )
    if doc is None:
        raise NotFoundError("Authorized asset not found for this business.")
    asset = serialize_document(doc)
    assert asset is not None

    if asset.get("authorization_status") != "Owned & Authorized":
        raise ForbiddenError(
            'Only assets with authorization status "Owned & Authorized" can be assessed.'
        )

    asset_type = asset["asset_type"]
    target_host = extract_target_host(asset["asset_name"], asset_type)

    if asset_type != "IP address":
        if not hostname_within_verified_domains(target_host, verified_hostnames):
            raise ForbiddenError(
                f'Asset "{asset["asset_name"]}" is outside your verified domain scope ({", ".join(verified_hostnames)}).'
            )

    resolved_ips = validate_host_or_ip_not_internal(target_host)

    raw_name = asset["asset_name"].strip()
    if asset_type in ("Website", "API endpoint"):
        target_url = (
            raw_name
            if raw_name.lower().startswith(("http://", "https://"))
            else f"https://{raw_name}"
        )
    else:
        target_url = f"https://{target_host}"

    return {
        "asset_id": asset["id"],
        "asset_source": "inventory",
        "asset_type": asset_type,
        "target": asset["asset_name"],
        "target_host": target_host,
        "target_url": target_url,
        "resolved_ips": resolved_ips,
    }
