from datetime import timedelta
import logging
from typing import Any

import httpx
from pymongo.database import Database

from app.models.collections import COLLECTIONS, utc_now
from app.utils.config import get_settings

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL_HOURS = 24


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str]:
    """Extract highest-priority CVSS baseScore and baseSeverity from NVD metrics."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            cvss_data = entries[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            severity = (
                cvss_data.get("baseSeverity")
                or entries[0].get("baseSeverity")
                or "Informational"
            )
            return score, _normalize_severity(str(severity))
    return None, "Informational"


def _normalize_severity(raw: str) -> str:
    lowered = (raw or "").strip().lower()
    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Informational",
        "informational": "Informational",
    }
    return mapping.get(lowered, "Informational")


def _extract_affected_versions(cve_item: dict[str, Any]) -> list[str]:
    versions: list[str] = []
    for config in cve_item.get("configurations", []):
        for node in config.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                if not cpe_match.get("vulnerable", False):
                    continue
                criteria = cpe_match.get("criteria", "")
                start_inc = cpe_match.get("versionStartIncluding")
                end_exc = cpe_match.get("versionEndExcluding")
                end_inc = cpe_match.get("versionEndIncluding")
                range_parts = []
                if start_inc:
                    range_parts.append(f">={start_inc}")
                if end_exc:
                    range_parts.append(f"<{end_exc}")
                elif end_inc:
                    range_parts.append(f"<={end_inc}")
                label = f"{criteria} ({', '.join(range_parts)})" if range_parts else criteria
                if label and label not in versions:
                    versions.append(label)
                if len(versions) >= 8:
                    return versions
    return versions


def _parse_nvd_cve_item(vuln_wrapper: dict[str, Any]) -> dict[str, Any]:
    cve = vuln_wrapper.get("cve", {})
    cve_id = cve.get("id", "")
    descriptions = cve.get("descriptions", [])
    en_desc = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value", "") if descriptions else "",
    )
    cvss_score, severity = _extract_cvss(cve.get("metrics", {}))
    references = [
        ref.get("url")
        for ref in cve.get("references", [])
        if ref.get("url")
    ][:5]
    return {
        "cve_id": cve_id,
        "description": en_desc,
        "severity": severity,
        "cvss_score": cvss_score,
        "affected_versions": _extract_affected_versions(cve),
        "reference_links": references,
    }


def _get_cached_entry(db: Database, cache_key: str) -> dict[str, Any] | None:
    doc = db[COLLECTIONS["cve_cache"]].find_one({"cache_key": cache_key})
    if not doc:
        return None
    cached_at = doc.get("cached_at")
    if cached_at is not None:
        if cached_at.tzinfo is None:
            from datetime import timezone

            cached_at = cached_at.replace(tzinfo=timezone.utc)
        if utc_now() - cached_at > timedelta(hours=CACHE_TTL_HOURS):
            return None
    return doc


def _upsert_cache_entry(
    db: Database, cache_key: str, payload: dict[str, Any]
) -> None:
    db[COLLECTIONS["cve_cache"]].update_one(
        {"cache_key": cache_key},
        {
            "$set": {
                "cache_key": cache_key,
                "payload": payload,
                "cached_at": utc_now(),
            }
        },
        upsert=True,
    )


def _query_nvd_api(params: dict[str, Any]) -> dict[str, Any] | None:
    settings = get_settings()
    headers = {"Accept": "application/json"}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key

    try:
        with httpx.Client(timeout=10.0) as client:
            response = client.get(NVD_API_URL, params=params, headers=headers)
            if response.status_code == 429:
                logger.warning("NVD API rate limit (429) encountered.")
                return None
            if response.status_code >= 400:
                logger.warning("NVD API returned HTTP %s.", response.status_code)
                return None
            return response.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("NVD API request failed (%s).", type(exc).__name__)
        return None


def get_cve_details(db: Database, cve_id: str) -> dict[str, Any] | None:
    """Retrieve a single CVE record from MongoDB cache or NIST NVD 2.0 API."""
    clean_id = (cve_id or "").strip().upper()
    if not clean_id.startswith("CVE-"):
        return None

    cache_key = f"cve:{clean_id}"
    cached = _get_cached_entry(db, cache_key)
    if cached:
        return cached.get("payload")

    data = _query_nvd_api({"cveId": clean_id})
    if not data:
        return None

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None

    parsed = _parse_nvd_cve_item(vulns[0])
    _upsert_cache_entry(db, cache_key, parsed)
    return parsed


def search_cves_for_software_version(
    db: Database,
    product: str,
    version: str,
    *,
    max_results: int = 3,
) -> list[dict[str, Any]]:
    """Query NVD API only when BOTH concrete software product and version evidence exist."""
    clean_product = (product or "").strip()
    clean_version = (version or "").strip()
    if not clean_product or not clean_version:
        return []

    cache_key = f"sw:{clean_product.lower()}:{clean_version.lower()}"
    cached = _get_cached_entry(db, cache_key)
    if cached:
        return cached.get("payload", {}).get("items", [])

    keyword = f"{clean_product} {clean_version}"
    data = _query_nvd_api(
        {"keywordSearch": keyword, "resultsPerPage": max_results}
    )
    if not data:
        return []

    items = [
        _parse_nvd_cve_item(vuln)
        for vuln in data.get("vulnerabilities", [])[:max_results]
    ]
    _upsert_cache_entry(db, cache_key, {"items": items})
    return items
