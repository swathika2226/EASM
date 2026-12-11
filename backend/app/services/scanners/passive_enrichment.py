from datetime import datetime, timezone
import logging
import socket
import ssl
from typing import Any

import dns.exception
import dns.resolver
import httpx

from app.schemas.business import DOMAIN_REGEX, normalize_domain_value

logger = logging.getLogger(__name__)


def fetch_crtsh_subdomains(domain_name: str, *, timeout_seconds: float = 8.0) -> list[str]:
    """Query public Certificate Transparency logs (crt.sh) for passive subdomains."""
    root = normalize_domain_value(domain_name)
    if not root or not DOMAIN_REGEX.match(root):
        return []

    url = f"https://crt.sh/?q=%.{root}&output=json"
    discovered: set[str] = set()
    try:
        with httpx.Client(timeout=timeout_seconds, follow_redirects=True) as client:
            resp = client.get(url, headers={"Accept": "application/json"})
            if resp.status_code != 200:
                return []
            entries = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.debug("crt.sh passive lookup skipped (%s)", type(exc).__name__)
        return []

    if not isinstance(entries, list):
        return []

    for item in entries[:500]:
        if not isinstance(item, dict):
            continue
        raw_names = str(item.get("name_value", ""))
        for line in raw_names.splitlines():
            candidate = normalize_domain_value(line.lstrip("*."))
            if not candidate or not DOMAIN_REGEX.match(candidate):
                continue
            if candidate == root or candidate.endswith(f".{root}"):
                discovered.add(candidate)

    return sorted(discovered)


def _resolve_record_values(resolver: dns.resolver.Resolver, host: str, rtype: str) -> list[str]:
    try:
        answers = resolver.resolve(host, rtype)
        return [str(r).strip().rstrip(".") for r in answers]
    except dns.exception.DNSException:
        return []


def inspect_dns_records(hostname: str) -> dict[str, Any]:
    """Perform non-invasive DNS record lookup and detect dangling CNAME or email policy gaps."""
    clean = normalize_domain_value(hostname)
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.5
    resolver.lifetime = 3.5

    a_records = _resolve_record_values(resolver, clean, "A")
    aaaa_records = _resolve_record_values(resolver, clean, "AAAA")
    cname_records = _resolve_record_values(resolver, clean, "CNAME")
    mx_records = _resolve_record_values(resolver, clean, "MX")
    txt_records = _resolve_record_values(resolver, clean, "TXT")
    dmarc_records = _resolve_record_values(resolver, f"_dmarc.{clean}", "TXT")

    dangling_cname = False
    if cname_records and not a_records and not aaaa_records:
        target = cname_records[0]
        target_a = _resolve_record_values(resolver, target, "A")
        target_aaaa = _resolve_record_values(resolver, target, "AAAA")
        if not target_a and not target_aaaa:
            dangling_cname = True

    txt_joined = " ".join(txt_records).lower()
    dmarc_joined = " ".join(dmarc_records).lower()

    return {
        "a": a_records,
        "aaaa": aaaa_records,
        "cname": cname_records,
        "mx": mx_records,
        "txt_count": len(txt_records),
        "spf_present": "v=spf1" in txt_joined,
        "dmarc_present": "v=dmarc1" in dmarc_joined,
        "dangling_cname": dangling_cname,
        "resolves": bool(a_records or aaaa_records or cname_records),
    }


def inspect_ssl_certificate(hostname: str, *, port: int = 443, timeout_seconds: float = 3.0) -> dict[str, Any]:
    """Perform authorized non-invasive TLS handshake to check certificate expiry and issuer."""
    clean = normalize_domain_value(hostname)
    if not clean:
        return {"status": "unavailable"}

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean, port), timeout=timeout_seconds) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return {
            "status": "invalid_or_untrusted",
            "error": str(exc)[:200],
        }
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        return {
            "status": "unavailable",
            "error": type(exc).__name__,
        }

    if not cert:
        return {"status": "unavailable"}

    not_after_raw = cert.get("notAfter")
    days_remaining: int | None = None
    cert_status = "valid"
    expires_iso: str | None = None

    if not_after_raw:
        try:
            exp_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            expires_iso = exp_dt.isoformat()
            days_remaining = (exp_dt - datetime.now(timezone.utc)).days
            if days_remaining < 0:
                cert_status = "expired"
            elif days_remaining <= 30:
                cert_status = "expiring_soon"
        except ValueError:
            pass

    issuer_parts = [
        f"{k}={v}"
        for group in cert.get("issuer", ())
        for k, v in group
        if k in ("organizationName", "commonName")
    ]
    subject_parts = [
        f"{k}={v}"
        for group in cert.get("subject", ())
        for k, v in group
        if k in ("commonName",)
    ]
    sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]

    return {
        "status": cert_status,
        "expires_at": expires_iso,
        "days_remaining": days_remaining,
        "issuer": ", ".join(issuer_parts) or "Unknown",
        "subject": ", ".join(subject_parts) or clean,
        "san_count": len(sans),
    }


def inspect_http_headers(hostname: str, *, timeout_seconds: float = 3.0) -> dict[str, Any]:
    """Perform authorized non-invasive HTTP header inspection for security posture checks."""
    clean = normalize_domain_value(hostname)
    if not clean:
        return {"reachable": False}

    for scheme in ("https", "http"):
        url = f"{scheme}://{clean}"
        try:
            with httpx.Client(timeout=timeout_seconds, follow_redirects=False) as client:
                resp = client.head(url)
                if resp.status_code == 405:
                    resp = client.get(url)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            present = []
            missing = []
            for hdr in (
                "strict-transport-security",
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
            ):
                if hdr in headers:
                    present.append(hdr)
                else:
                    missing.append(hdr)
            return {
                "reachable": True,
                "scheme": scheme,
                "status_code": resp.status_code,
                "server": headers.get("server", ""),
                "present_security_headers": present,
                "missing_security_headers": missing,
            }
        except httpx.HTTPError:
            continue

    return {"reachable": False}
