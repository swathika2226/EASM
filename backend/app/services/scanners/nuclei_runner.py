import json
import subprocess
from typing import Any, Callable

from app.services.scanners.base import (
    ScannerExecutionError,
    resolve_executable,
    run_safe_subprocess,
)
from app.utils.config import get_settings

SAFE_NUCLEI_TAGS = "headers,ssl,tls,misconfig,exposure,tech"
EXCLUDED_NUCLEI_TAGS = "dos,exploit,intrusive,fuzz,bruteforce,rce"

SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
    "informational": "Informational",
}


def _sanitize_evidence(raw_entry: dict[str, Any]) -> str:
    """Build concise, non-sensitive evidence summary from a Nuclei match."""
    parts: list[str] = []
    if raw_entry.get("matched-at"):
        parts.append(f"Matched at: {raw_entry['matched-at']}")
    if raw_entry.get("matcher-name"):
        parts.append(f"Matcher: {raw_entry['matcher-name']}")
    extracted = raw_entry.get("extracted-results")
    if isinstance(extracted, list) and extracted:
        safe_items = [str(item)[:120] for item in extracted[:3]]
        parts.append(f"Observed: {', '.join(safe_items)}")
    return " | ".join(parts)[:500]


def parse_nuclei_jsonl(jsonl_text: str) -> list[dict[str, Any]]:
    """Parse Nuclei JSONL output into structured non-confirmed findings."""
    findings: list[dict[str, Any]] = []
    for line in (jsonl_text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            item = json.loads(stripped)
        except json.JSONDecodeError:
            continue

        info = item.get("info", {}) or {}
        classification = info.get("classification", {}) or {}
        raw_cves = classification.get("cve-id")
        cve_id = None
        if isinstance(raw_cves, list) and raw_cves:
            cve_id = str(raw_cves[0]).upper()
        elif isinstance(raw_cves, str) and raw_cves.strip():
            cve_id = raw_cves.strip().upper()

        raw_sev = str(info.get("severity", "info")).lower()
        severity = SEVERITY_MAP.get(raw_sev, "Informational")

        metadata = info.get("metadata", {}) or {}
        template_version = str(
            metadata.get("version") or info.get("version") or "unknown"
        )

        findings.append(
            {
                "template_id": item.get("template-id", "unknown-template"),
                "template_version": template_version,
                "finding_title": info.get("name")
                or item.get("template-id", "Nuclei Detection"),
                "description": (info.get("description") or "").strip()[:1000],
                "severity": severity,
                "cve_id": cve_id,
                "affected_service": item.get("host")
                or item.get("matched-at")
                or "",
                "evidence": _sanitize_evidence(item),
                "remediation_recommendation": (
                    info.get("remediation")
                    or "Review configuration against vendor hardening guidance and validate exposure."
                ).strip()[:1000],
            }
        )
    return findings


def run_nuclei_safe_scan(
    target_url: str,
    *,
    on_start: Callable[[subprocess.Popen], None] | None = None,
) -> list[dict[str, Any]]:
    """Run Nuclei strictly with safe, non-destructive template tags and rate limits."""
    settings = get_settings()
    nuclei_exe = resolve_executable(
        settings.nuclei_bin,
        fallback_paths=[
            r"C:\ProgramData\chocolatey\bin\nuclei.exe",
            r"C:\Tools\nuclei\nuclei.exe",
        ],
    )

    cmd = [
        nuclei_exe,
        "-u",
        target_url,
        "-jsonl",
        "-silent",
        "-no-interactsh",
        "-rate-limit",
        "10",
        "-timeout",
        "10",
        "-retries",
        "1",
        "-tags",
        SAFE_NUCLEI_TAGS,
        "-exclude-tags",
        EXCLUDED_NUCLEI_TAGS,
    ]
    returncode, stdout, stderr = run_safe_subprocess(
        cmd,
        timeout_seconds=settings.nuclei_timeout_seconds,
        on_start=on_start,
    )
    if returncode != 0 and not stdout.strip() and stderr.strip():
        raise ScannerExecutionError(
            f"Nuclei exited with code {returncode}: {stderr[:300]}"
        )

    return parse_nuclei_jsonl(stdout)
