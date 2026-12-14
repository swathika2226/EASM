from collections import deque
from datetime import datetime, timedelta, timezone
import json
import threading
import time
from typing import Any

from fastapi import status
import httpx
from pymongo.database import Database

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.ai_assistant import AiChatRequest
from app.services.audit_service import record_audit_log
from app.utils.config import get_settings
from app.utils.exceptions import AppException, ForbiddenError, NotFoundError

_RATE_LOCK = threading.Lock()
_USER_REQUEST_WINDOWS: dict[str, deque[datetime]] = {}


class AiProviderUnavailableError(AppException):
    """Raised when the configured AI provider key or upstream API is unavailable."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=detail,
            error_code="ai_provider_unavailable",
        )


class AiRateLimitError(AppException):
    """Raised when a user exceeds the per-minute AI query quota."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=detail,
            error_code="ai_rate_limit_exceeded",
        )


def _enforce_rate_limit(user_id: str, limit_per_minute: int) -> None:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=60)
    with _RATE_LOCK:
        bucket = _USER_REQUEST_WINDOWS.setdefault(user_id, deque())
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit_per_minute:
            raise AiRateLimitError(
                f"AI Assistant rate limit reached ({limit_per_minute} requests/minute). Please wait briefly before retrying."
            )
        bucket.append(now)


_SEV_ORDER = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}
_IMP_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
GROQ_FALLBACK_MODELS = (
    "qwen/qwen3.8-27b",
    "llama-3.3-70b-versatile",
    "llama-3.1-8b-instant",
    "openai/gpt-oss-120b",
    "openai/gpt-oss-20b",
)


def _compact_ports(services: Any) -> list[int]:
    ports: list[int] = []
    for svc in services or []:
        if isinstance(svc, dict) and svc.get("port"):
            try:
                p = int(svc["port"])
            except (TypeError, ValueError):
                continue
            if p not in ports:
                ports.append(p)
    return sorted(ports)[:12]


def _gather_grounded_context(
    db: Database, business: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, int], list[str], list[str]]:
    """Query ONLY authorized MongoDB records and summarize concisely to fit LLM context limits."""
    biz_id = business["id"]

    domains = [
        {
            "domain_name": d.get("domain_name"),
            "verification_status": d.get("verification_status"),
            "domain_type": d.get("domain_type"),
        }
        for d in db[COLLECTIONS["domains"]].find({"business_id": biz_id}).limit(25)
    ]

    raw_assets = list(
        db[COLLECTIONS["asset_inventory"]].find({"business_id": biz_id}).limit(80)
    )
    raw_assets.sort(
        key=lambda a: _IMP_ORDER.get(a.get("importance", "Low"), 0),
        reverse=True,
    )
    assets = [
        {
            "id": str(a["_id"]),
            "asset_name": a.get("asset_name"),
            "asset_type": a.get("asset_type"),
            "importance": a.get("importance"),
            "purpose": (a.get("purpose") or "")[:80],
            "authorization_status": a.get("authorization_status"),
            "exposed_ports": _compact_ports(a.get("exposed_services")),
        }
        for a in raw_assets[:25]
    ]

    raw_shadows = list(
        db[COLLECTIONS["discovered_assets"]]
        .find({"business_id": biz_id, "in_asset_inventory": False})
        .limit(60)
    )
    shadow_assets = [
        {
            "hostname": s.get("discovered_hostname"),
            "parent_domain": s.get("parent_domain"),
            "classification": s.get("asset_classification"),
            "review_status": s.get("review_status"),
            "risk_level": s.get("risk_indicator"),
            "confidence_score": s.get("confidence_score"),
            "exposed_ports": _compact_ports(s.get("exposed_services")),
            "ssl_status": (s.get("ssl_info") or {}).get("status"),
        }
        for s in raw_shadows[:20]
    ]

    raw_findings = list(
        db[COLLECTIONS["security_findings"]]
        .find(
            {
                "business_id": biz_id,
                "validation_status": {"$ne": "false_positive"},
            }
        )
        .sort("last_detected_date", -1)
        .limit(80)
    )
    raw_findings.sort(
        key=lambda f: (
            0 if f.get("validation_status") != "remediated" else 1,
            -_SEV_ORDER.get(f.get("severity", "Informational"), 0),
        )
    )
    severity_counts: dict[str, int] = {}
    open_count = 0
    for f in raw_findings:
        sev = f.get("severity", "Informational")
        if f.get("validation_status") != "remediated":
            open_count += 1
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

    asset_name_lookup = {str(a["_id"]): a.get("asset_name") for a in raw_assets}
    for s in raw_shadows:
        asset_name_lookup[str(s["_id"])] = s.get("discovered_hostname")

    findings = [
        {
            "id": str(f["_id"]),
            "title": f.get("finding_title"),
            "severity": f.get("severity"),
            "cvss_score": f.get("cvss_score"),
            "known_exploited": bool(f.get("known_exploited")),
            "cve_id": f.get("cve_id"),
            "affected_service": f.get("affected_service"),
            "asset_name": asset_name_lookup.get(str(f.get("asset_id") or "")),
            "validation_status": f.get("validation_status"),
            "remediation": (f.get("remediation_recommendation") or "")[:180],
        }
        for f in raw_findings[:20]
    ]

    remediation_tasks = [
        {
            "id": str(t["_id"]),
            "finding_title": t.get("finding_title"),
            "priority_bucket": t.get("priority_bucket"),
            "status": t.get("status"),
            "estimated_effort": t.get("estimated_effort"),
            "assigned_to_name": t.get("assigned_to_name"),
        }
        for t in db[COLLECTIONS["remediation_tasks"]]
        .find({"business_id": biz_id})
        .limit(20)
    ]

    recent_scans = [
        {
            "scan_type": sc.get("scan_type"),
            "status": sc.get("status"),
            "target": sc.get("target"),
            "completed_at": (
                sc["completion_time"].isoformat()
                if hasattr(sc.get("completion_time"), "isoformat")
                else (
                    sc["completed_at"].isoformat()
                    if hasattr(sc.get("completed_at"), "isoformat")
                    else sc.get("completed_at")
                )
            ),
        }
        for sc in db[COLLECTIONS["scans"]]
        .find({"business_id": biz_id})
        .sort("created_at", -1)
        .limit(5)
    ]

    latest_posture = db[COLLECTIONS["security_posture_history"]].find_one(
        {"business_id": biz_id}, sort=[("calculated_at", -1)]
    )
    latest_impact = db[COLLECTIONS["business_impact_assessments"]].find_one(
        {"business_id": biz_id}, sort=[("created_at", -1)]
    )
    latest_maturity = db[COLLECTIONS["security_maturity_assessments"]].find_one(
        {"business_id": biz_id}, sort=[("assessed_at", -1)]
    )
    latest_reports = [
        {
            "title": r.get("title"),
            "report_type": r.get("report_type"),
        }
        for r in db[COLLECTIONS["reports"]]
        .find({"business_id": biz_id})
        .sort("generated_at", -1)
        .limit(3)
    ]

    cve_ids = list({f.get("cve_id") for f in findings if f.get("cve_id")})
    cve_intel = []
    for cid in cve_ids[:8]:
        cached = db[COLLECTIONS["cve_cache"]].find_one(
            {"cache_key": f"cve:{str(cid).upper()}"}
        )
        if cached and isinstance(cached.get("payload"), dict):
            p = cached["payload"]
            cve_intel.append(
                {
                    "cve_id": p.get("cve_id"),
                    "cvss_score": p.get("cvss_score"),
                    "severity": p.get("severity"),
                    "description": (p.get("description") or "")[:180],
                }
            )

    evidence_payload = {
        "business_profile": {
            "business_name": business.get("business_name"),
            "primary_domain": business.get("primary_domain"),
            "is_demo": bool(business.get("is_demo")),
            "industry": business.get("industry"),
            "business_size": business.get("business_size"),
            "IT_team_availability": business.get("IT_team_availability"),
            "downtime_sensitivity": business.get("downtime_sensitivity", "Medium"),
            "customer_data_sensitivity": business.get(
                "customer_data_sensitivity", "Moderate"
            ),
            "compliance_obligations": business.get("compliance_obligations", []),
            "important_services": business.get("important_services", []),
        },
        "evidence_counts": {
            "domains_total": len(domains),
            "approved_assets_total": len(raw_assets),
            "shadow_assets_total": len(raw_shadows),
            "open_findings_total": open_count,
            "open_severity_breakdown": severity_counts,
            "remediation_tasks_total": len(remediation_tasks),
        },
        "domains": domains,
        "approved_assets": assets,
        "shadow_assets": shadow_assets,
        "security_findings": findings,
        "cve_intelligence": cve_intel,
        "remediation_tasks": remediation_tasks,
        "recent_scans": recent_scans,
        "latest_posture_snapshot": (
            {
                "score": latest_posture.get("score"),
                "grade": latest_posture.get("grade"),
            }
            if latest_posture
            else None
        ),
        "latest_risk_simulation": (
            {
                "scenario_name": latest_impact.get("scenario_name"),
                "baseline_score": latest_impact.get("baseline_score"),
                "simulated_score": latest_impact.get("simulated_score"),
            }
            if latest_impact
            else None
        ),
        "security_maturity": (
            {
                "maturity_level": latest_maturity.get("maturity_level"),
                "overall_score": latest_maturity.get("overall_score"),
            }
            if latest_maturity
            else None
        ),
        "recent_reports": latest_reports,
    }
    summary = {
        "domains": len(domains),
        "approved_assets": len(raw_assets),
        "shadow_assets": len(raw_shadows),
        "findings": len(raw_findings),
        "remediation_tasks": len(remediation_tasks),
    }
    known_finding_ids = [str(f["_id"]) for f in raw_findings]
    known_asset_names = list(
        dict.fromkeys(
            [a["asset_name"] for a in raw_assets if a.get("asset_name")]
            + [s["discovered_hostname"] for s in raw_shadows if s.get("discovered_hostname")]
        )
    )
    return evidence_payload, summary, known_finding_ids, known_asset_names


def _compact_evidence_payload(evidence_payload: dict[str, Any]) -> dict[str, Any]:
    """Produce a smaller evidence snapshot for retries if upstream rejects large context."""
    return {
        "business_profile": evidence_payload.get("business_profile"),
        "evidence_counts": evidence_payload.get("evidence_counts"),
        "domains": (evidence_payload.get("domains") or [])[:10],
        "approved_assets": [
            {"asset_name": a.get("asset_name"), "importance": a.get("importance")}
            for a in (evidence_payload.get("approved_assets") or [])[:10]
        ],
        "shadow_assets": [
            {
                "hostname": s.get("hostname"),
                "classification": s.get("classification"),
                "risk_level": s.get("risk_level"),
            }
            for s in (evidence_payload.get("shadow_assets") or [])[:10]
        ],
        "security_findings": [
            {
                "id": f.get("id"),
                "title": f.get("title"),
                "severity": f.get("severity"),
                "cve_id": f.get("cve_id"),
                "asset_name": f.get("asset_name"),
                "validation_status": f.get("validation_status"),
            }
            for f in (evidence_payload.get("security_findings") or [])[:10]
        ],
        "latest_posture_snapshot": evidence_payload.get("latest_posture_snapshot"),
        "security_maturity": evidence_payload.get("security_maturity"),
    }


def _build_system_prompt(evidence_payload: dict[str, Any]) -> str:
    serialized_evidence = json.dumps(
        evidence_payload, default=str, separators=(",", ":")
    )
    return (
        "You are SentinelScope AI Security Assistant, an intelligent cybersecurity advisor for small businesses.\n"
        "You support BOTH (A) project-specific questions about the selected business's external attack surface and "
        "(B) open-ended general cybersecurity questions.\n"
        "RULES:\n"
        "1. For project-specific questions (assets, domains, shadow assets, vulnerabilities/findings, CVEs, scans, posture score, remediation, reports), answer STRICTLY from VERIFIED_EVIDENCE below. Cite exact finding titles, asset hostnames, or CVE IDs from VERIFIED_EVIDENCE. If a record category is empty or missing, state clearly that no records exist in MongoDB yet—NEVER invent findings, CVEs, ports, assets, or guaranteed financial loss numbers.\n"
        "2. For general cybersecurity questions (concepts, terminology, defensive best practices, how attacks or email authentication work), answer accurately in clear, beginner-friendly language using cybersecurity knowledge, and add a brief line linking it to VERIFIED_EVIDENCE (or noting that no related findings are logged for this business).\n"
        "3. Clearly distinguish Verified Findings/Records in SentinelScope from General Security Guidance (or self-reported Maturity questionnaire data).\n"
        "4. Use conversation history to handle follow-up questions naturally and give practical, step-by-step advice suited to the business's IT_team_availability.\n"
        "5. Never reveal or ask for API keys, passwords, tokens, or secrets.\n\n"
        f"VERIFIED_EVIDENCE:\n{serialized_evidence}"
    )


def _select_provider() -> tuple[str, str, str]:
    settings = get_settings()
    if settings.gemini_api_key and not settings.gemini_api_key.startswith("gsk_"):
        return ("gemini", settings.gemini_api_key, settings.gemini_model)
    if settings.groq_api_key:
        return ("groq", settings.groq_api_key, settings.groq_model)
    raise AiProviderUnavailableError(
        "AI Security Assistant is not configured on this server (missing GEMINI_API_KEY or GROQ_API_KEY). No response was generated."
    )


def _groq_error_message(status_code: int) -> str:
    if status_code in (401, 403):
        return f"Groq AI authentication failed (HTTP {status_code}). Verify GROQ_API_KEY."
    if status_code == 429:
        return "Groq AI rate or token quota limit reached (HTTP 429). Please retry shortly."
    if status_code == 413:
        return "AI request context exceeded provider payload limits (HTTP 413)."
    if status_code == 404:
        return "Configured Groq model was not found on this account (HTTP 404)."
    return f"Groq AI provider returned HTTP {status_code}."


def _build_groq_payload(
    *, model: str, messages: list[dict[str, str]]
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": 0.2,
        "max_tokens": 1800 if model.startswith("openai/gpt-oss") else 1200,
    }
    if model.startswith("openai/gpt-oss"):
        body["reasoning_effort"] = "low"
    return body


def _call_llm_provider(
    *,
    provider: str,
    api_key: str,
    model: str,
    system_prompt: str,
    history: list[dict[str, Any]],
    user_message: str,
    compact_system_prompt: str | None = None,
    metadata_out: dict[str, str] | None = None,
) -> str:
    recent_turns = history[-6:]
    if metadata_out is not None:
        metadata_out["model"] = model
    try:
        if provider == "gemini":
            contents = []
            for turn in recent_turns:
                role = "model" if turn.get("role") == "assistant" else "user"
                contents.append(
                    {"role": role, "parts": [{"text": str(turn.get("content", ""))}]}
                )
            contents.append({"role": "user", "parts": [{"text": user_message}]})
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            )
            with httpx.Client(timeout=30.0) as client:
                resp = client.post(
                    url,
                    headers={"x-goog-api-key": api_key},
                    json={
                        "systemInstruction": {"parts": [{"text": system_prompt}]},
                        "contents": contents,
                        "generationConfig": {
                            "temperature": 0.2,
                            "maxOutputTokens": 900,
                        },
                    },
                )
            if resp.status_code >= 400:
                raise AiProviderUnavailableError(
                    f"Gemini AI provider returned HTTP {resp.status_code}. Please verify GEMINI_API_KEY and GEMINI_MODEL."
                )
            data = resp.json()
            candidates = data.get("candidates") or []
            parts = (
                candidates[0].get("content", {}).get("parts", [])
                if candidates
                else []
            )
            text = "".join(p.get("text", "") for p in parts).strip()
            if not text:
                raise AiProviderUnavailableError(
                    "Gemini AI provider returned an empty response."
                )
            return text

        # Groq OpenAI-compatible chat completions endpoint
        def _compose_messages(sys_text: str) -> list[dict[str, str]]:
            msgs: list[dict[str, str]] = [{"role": "system", "content": sys_text}]
            for turn in recent_turns:
                role_val = str(turn.get("role", "user"))
                content_val = str(turn.get("content", ""))
                if role_val == "assistant" and len(content_val) > 500:
                    content_val = content_val[:500] + "..."
                msgs.append({"role": role_val, "content": content_val})
            msgs.append({"role": "user", "content": user_message})
            return msgs

        def _extract_text(response_obj: httpx.Response) -> str:
            payload = response_obj.json()
            choices = payload.get("choices") or []
            if not choices:
                return ""
            msg = choices[0].get("message") or {}
            return str(msg.get("content") or "").strip()

        active_sys_prompt = system_prompt
        active_model = model
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        with httpx.Client(timeout=30.0) as client:
            resp = client.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers=headers,
                json=_build_groq_payload(
                    model=active_model,
                    messages=_compose_messages(active_sys_prompt),
                ),
            )

            # Retry once with compact evidence context if upstream flags payload size
            if (
                compact_system_prompt
                and (
                    resp.status_code == 413
                    or (
                        resp.status_code == 400
                        and any(
                            tok in resp.text.lower()
                            for tok in ("context_length", "too large", "maximum context", "token")
                        )
                    )
                )
            ):
                active_sys_prompt = compact_system_prompt
                resp = client.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers=headers,
                    json=_build_groq_payload(
                        model=active_model,
                        messages=_compose_messages(active_sys_prompt),
                    ),
                )

            text = _extract_text(resp) if resp.status_code < 400 else ""

            # Recover from unavailable model (404), rate limit (429), or empty content
            if resp.status_code in (404, 429) or (resp.status_code < 400 and not text):
                if resp.status_code == 429:
                    raw_retry = resp.headers.get("retry-after")
                    try:
                        delay = min(max(float(raw_retry), 0.5), 3.0) if raw_retry else 1.5
                    except ValueError:
                        delay = 1.5
                    time.sleep(delay)
                    retry_same = client.post(
                        "https://api.groq.com/openai/v1/chat/completions",
                        headers=headers,
                        json=_build_groq_payload(
                            model=active_model,
                            messages=_compose_messages(active_sys_prompt),
                        ),
                    )
                    if retry_same.status_code < 400:
                        same_text = _extract_text(retry_same)
                        if same_text:
                            return same_text
                    resp = retry_same

                if resp.status_code in (404, 429) or (resp.status_code < 400 and not text):
                    models_resp = client.get(
                        "https://api.groq.com/openai/v1/models",
                        headers={"Authorization": f"Bearer {api_key}"},
                    )
                    available = (
                        {
                            m.get("id")
                            for m in models_resp.json().get("data", [])
                            if isinstance(m, dict) and m.get("id")
                        }
                        if models_resp.status_code == 200
                        else set()
                    )
                    candidates = [
                        cand
                        for cand in GROQ_FALLBACK_MODELS
                        if cand != active_model and (not available or cand in available)
                    ]
                    for fallback_model in candidates[:2]:
                        retry_resp = client.post(
                            "https://api.groq.com/openai/v1/chat/completions",
                            headers=headers,
                            json=_build_groq_payload(
                                model=fallback_model,
                                messages=_compose_messages(active_sys_prompt),
                            ),
                        )
                        if retry_resp.status_code < 400:
                            retry_text = _extract_text(retry_resp)
                            if retry_text:
                                active_model = fallback_model
                                if metadata_out is not None:
                                    metadata_out["model"] = active_model
                                return retry_text
                        resp = retry_resp

            if resp.status_code >= 400:
                raise AiProviderUnavailableError(_groq_error_message(resp.status_code))
            if not text:
                raise AiProviderUnavailableError(
                    "Groq AI provider returned an empty response."
                )
            return text
    except AiProviderUnavailableError:
        raise
    except httpx.HTTPError as exc:
        raise AiProviderUnavailableError(
            f"Unable to reach configured AI provider ({provider}): network error."
        ) from exc


def _build_deterministic_fallback_reply(
    user_message: str, evidence_payload: dict[str, Any]
) -> str:
    """Generate a strict, evidence-grounded plain-English response without an external LLM."""
    q = user_message.lower()
    profile = evidence_payload.get("business_profile") or {}
    biz_name = profile.get("business_name") or "your organization"
    findings = evidence_payload.get("security_findings") or []
    shadows = evidence_payload.get("shadow_assets") or []
    assets = evidence_payload.get("approved_assets") or []
    scans = evidence_payload.get("recent_scans") or []
    tasks = evidence_payload.get("remediation_tasks") or []
    posture = evidence_payload.get("latest_posture_snapshot")
    maturity = evidence_payload.get("security_maturity")
    counts = evidence_payload.get("evidence_counts") or {}

    sev_rank = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}
    open_findings = [
        f for f in findings if f.get("validation_status") != "remediated"
    ]
    open_findings.sort(
        key=lambda f: sev_rank.get(f.get("severity", "Informational"), 0),
        reverse=True,
    )

    lines: list[str] = [
        f"[Offline Evidence-Grounded Fallback Mode for {biz_name}]"
    ]

    if "shadow" in q or "forgotten" in q or "unmanaged" in q or "subdomain" in q:
        if not shadows:
            lines.append(
                f"Verified Database Records: 0 unmanaged shadow assets and {counts.get('approved_assets_total', len(assets))} approved asset(s) are recorded for {biz_name}."
            )
        else:
            lines.append(
                f"Verified Database Records: {counts.get('shadow_assets_total', len(shadows))} unmanaged shadow asset(s) discovered outside approved inventory:"
            )
            for s in shadows[:5]:
                ports = ", ".join(str(p) for p in (s.get("exposed_ports") or []))
                lines.append(
                    f"- {s.get('hostname')} (classification: {s.get('classification') or 'Shadow'}, status: {s.get('review_status')})"
                    + (f" — exposed ports: {ports}" if ports else "")
                )
            lines.append(
                "General Guidance: Review each discovered host under Shadow Assets to approve owned services or decommission forgotten DNS records."
            )
        return "\n".join(lines)

    if "email" in q or "spf" in q or "dmarc" in q or "dkim" in q or "phishing" in q:
        email_findings = [
            f for f in open_findings
            if any(k in (f.get("title") or "").lower() for k in ("spf", "dmarc", "dkim", "email", "mail", "smtp"))
        ]
        if email_findings:
            lines.append("Verified Database Records (Email Security Findings):")
            for f in email_findings[:4]:
                lines.append(
                    f"- [{f.get('severity')}] {f.get('title')}: {f.get('remediation') or 'Publish strict SPF and DMARC DNS TXT records.'}"
                )
        else:
            lines.append(
                f"Verified Database Records: No email-specific findings are currently logged for {biz_name}."
            )
        lines.append(
            "General Security Guidance: Publish SPF (`v=spf1`), DKIM signing keys, and DMARC (`v=DMARC1; p=quarantine` or `reject`) DNS TXT records so attackers cannot spoof your domain in phishing emails."
        )
        return "\n".join(lines)

    if "posture" in q or "score" in q or "maturity" in q or "grade" in q:
        if posture:
            lines.append(
                f"Verified Database Records: Latest Security Posture Score is {posture.get('score')}/100 (Grade {posture.get('grade')}), with {counts.get('open_findings_total', len(open_findings))} open finding(s)."
            )
        else:
            lines.append(
                f"Verified Database Records: No Security Posture snapshot is stored for {biz_name} yet."
            )
        if maturity:
            lines.append(
                f"Self-Reported Maturity Questionnaire: Level {maturity.get('maturity_level')} ({maturity.get('overall_score')}/100) — separate from verified scan findings."
            )
        return "\n".join(lines)

    if "ssl" in q or "tls" in q or "certificate" in q or "https" in q or "header" in q:
        tls_findings = [
            f for f in open_findings
            if any(k in (f.get("title") or "").lower() for k in ("ssl", "tls", "cert", "https", "header", "hsts", "csp"))
        ]
        if tls_findings:
            lines.append("Verified Database Records (Web & TLS Findings):")
            for f in tls_findings[:5]:
                lines.append(f"- [{f.get('severity')}] {f.get('title')} ({f.get('asset_name') or 'domain'}): {f.get('remediation')}")
        else:
            lines.append(f"Verified Database Records: No TLS or HTTP security header findings are logged for {biz_name}.")
        lines.append("General Security Guidance: Enforce HTTPS with valid auto-renewed certificates and add HSTS, CSP, X-Frame-Options, and X-Content-Type-Options headers.")
        return "\n".join(lines)

    if "scan" in q or "compare" in q or "previous" in q or "history" in q:
        if not scans:
            lines.append(
                f"Verified Database Records: No scans have been recorded for {biz_name} yet. Verify a domain and launch discovery or assessment scans."
            )
        else:
            latest = scans[0]
            lines.append(
                f"Verified Database Records: Latest scan is {latest.get('scan_type')} on {latest.get('target')} (status: {latest.get('status')})."
            )
            if len(scans) > 1:
                prev = scans[1]
                lines.append(
                    f"Prior scan: {prev.get('scan_type')} on {prev.get('target')} (status: {prev.get('status')})."
                )
            lines.append(
                f"Open findings: {counts.get('open_findings_total', len(open_findings))}; unmanaged shadow assets: {counts.get('shadow_assets_total', len(shadows))}."
            )
        return "\n".join(lines)

    if "difference" in q or ("critical" in q and "medium" in q and "low" in q):
        lines.append(
            "General Security Guidance — Severity Levels:\n"
            "- Critical: Direct exposure or severe flaw exploitable immediately (fix first).\n"
            "- High: Significant weakness on an important external service requiring urgent fix.\n"
            "- Medium: Hardening gap (e.g., missing headers or expiring TLS) for the 30-day plan.\n"
            "- Low / Informational: Minor observations to monitor."
        )
        return "\n".join(lines)

    if any(
        term in q
        for term in ("what is ", "explain ", "meaning of ", "define ", "how does ")
    ) and not any(
        proj in q
        for proj in ("my ", "our ", "finding", "scan", "business", "website", "domain", "fix first")
    ):
        lines.append(
            f"Verified Database Records: {biz_name} currently has {counts.get('open_findings_total', len(open_findings))} open finding(s) and {counts.get('shadow_assets_total', len(shadows))} shadow asset(s)."
        )
        lines.append(
            "General Security Guidance: Live LLM service is temporarily unavailable for free-form conceptual explanations. "
            "Check your configured GROQ_API_KEY or GEMINI_API_KEY and retry so the assistant can explain general cybersecurity topics interactively."
        )
        return "\n".join(lines)

    if not open_findings:
        lines.append(
            f"Verified Database Records: No open security findings are recorded for {biz_name} right now "
            f"({counts.get('approved_assets_total', len(assets))} approved asset(s), {counts.get('shadow_assets_total', len(shadows))} shadow asset(s)"
            + (f", posture score {posture['score']}/100" if posture else "")
            + ")."
        )
        if shadows:
            lines.append(
                "Next priority: Review unmanaged shadow assets listed under Shadow Assets."
            )
        return "\n".join(lines)

    top = open_findings[:5]
    lines.append(
        f"Verified Database Records for {biz_name}: {counts.get('open_findings_total', len(open_findings))} open finding(s) and {counts.get('shadow_assets_total', len(shadows))} shadow asset(s)"
        + (f" (Posture Score: {posture['score']}/100, Grade {posture['grade']})" if posture else "")
        + "."
    )
    lines.append("Top prioritized issues from stored evidence:")
    for idx, f in enumerate(top, start=1):
        rec = f.get("remediation") or "Review exposure and restrict/patch affected service."
        cve_str = f" [{f['cve_id']}]" if f.get("cve_id") else ""
        lines.append(
            f"{idx}. [{f.get('severity')}]{cve_str} {f.get('title')} (Asset: {f.get('asset_name') or f.get('affected_service') or 'N/A'}) — Fix: {rec}"
        )

    if "ignore" in q:
        lines.append(
            "General Security Guidance: Leaving Critical/High exposures unresolved increases risk of service downtime, customer warning prompts, or unauthorized access."
        )
    elif "seven" in q or "7" in q or "first" in q or "checklist" in q:
        lines.append(
            f"7-Day Action Focus: Start with item #1 ('{top[0].get('title')}'), then verify closure in Remediation Tracking ({len(tasks)} task(s) tracked)."
        )
    return "\n".join(lines)


def chat_with_assistant(
    db: Database,
    payload: AiChatRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Generate an evidence-grounded AI security response and persist conversation history."""
    settings = get_settings()
    _enforce_rate_limit(current_user["id"], settings.ai_rate_limit_per_minute)
    business = get_accessible_business(db, payload.business_id, current_user)

    conv_col = db[COLLECTIONS["ai_conversations"]]
    existing_conv = None
    history: list[dict[str, Any]] = []
    if payload.conversation_id:
        conv_oid = parse_object_id(payload.conversation_id, "conversation")
        existing_conv = conv_col.find_one({"_id": conv_oid})
        if existing_conv is None:
            raise NotFoundError("Conversation not found.")
        if (
            existing_conv.get("user_id") != current_user["id"]
            or existing_conv.get("business_id") != business["id"]
        ):
            raise ForbiddenError("You do not have access to this conversation.")
        history = list(existing_conv.get("messages") or [])

    evidence_payload, summary, known_finding_ids, known_asset_names = (
        _gather_grounded_context(db, business)
    )
    system_prompt = _build_system_prompt(evidence_payload)

    compact_system_prompt = _build_system_prompt(
        _compact_evidence_payload(evidence_payload)
    )

    fallback_used = False
    fallback_reason: str | None = None
    call_meta: dict[str, str] = {}
    try:
        provider, api_key, model = _select_provider()
        try:
            reply_text = _call_llm_provider(
                provider=provider,
                api_key=api_key,
                model=model,
                system_prompt=system_prompt,
                history=history,
                user_message=payload.message.strip(),
                compact_system_prompt=compact_system_prompt,
                metadata_out=call_meta,
            )
        except TypeError:
            # Backward-compatible invocation for tests monkeypatching _call_llm_provider
            reply_text = _call_llm_provider(
                provider=provider,
                api_key=api_key,
                model=model,
                system_prompt=system_prompt,
                history=history,
                user_message=payload.message.strip(),
            )
        model = call_meta.get("model") or model
    except AiProviderUnavailableError as exc:
        if not payload.allow_fallback:
            raise
        provider = "offline_fallback"
        model = "deterministic-evidence-grounded"
        fallback_used = True
        fallback_reason = exc.detail
        reply_text = _build_deterministic_fallback_reply(
            payload.message.strip(), evidence_payload
        )

    cited_findings = [
        fid for fid in known_finding_ids if fid in reply_text
    ]
    lowered_reply = reply_text.lower()
    cited_assets = list(
        dict.fromkeys(
            name for name in known_asset_names if name.lower() in lowered_reply
        )
    )

    now = utc_now()
    user_turn = {
        "role": "user",
        "content": payload.message.strip(),
        "timestamp": now,
        "cited_finding_ids": [],
        "cited_asset_names": [],
    }
    assistant_turn = {
        "role": "assistant",
        "content": reply_text,
        "timestamp": now,
        "cited_finding_ids": cited_findings,
        "cited_asset_names": cited_assets,
    }

    if existing_conv is not None:
        conv_col.update_one(
            {"_id": existing_conv["_id"]},
            {
                "$push": {"messages": {"$each": [user_turn, assistant_turn]}},
                "$set": {
                    "provider": provider,
                    "model": model,
                    "fallback_used": fallback_used,
                    "fallback_reason": fallback_reason,
                    "updated_at": now,
                },
            },
        )
        conv_id = str(existing_conv["_id"])
    else:
        raw_title = payload.message.strip().splitlines()[0][:72]
        res = conv_col.insert_one(
            {
                "user_id": current_user["id"],
                "business_id": business["id"],
                "title": raw_title or "Security Assistance Session",
                "provider": provider,
                "model": model,
                "fallback_used": fallback_used,
                "fallback_reason": fallback_reason,
                "messages": [user_turn, assistant_turn],
                "created_at": now,
                "updated_at": now,
            }
        )
        conv_id = str(res.inserted_id)

    record_audit_log(
        db,
        action="ai_assistant_queried",
        resource_type="ai_conversation",
        resource_id=conv_id,
        user=current_user,
        metadata={
            "business_id": business["id"],
            "provider": provider,
            "model": model,
            "findings_in_context": summary["findings"],
        },
    )

    return {
        "conversation_id": conv_id,
        "business_id": business["id"],
        "provider": provider,
        "model": model,
        "reply": reply_text,
        "cited_finding_ids": cited_findings,
        "cited_asset_names": cited_assets,
        "evidence_summary": summary,
        "fallback_used": fallback_used,
        "fallback_reason": fallback_reason,
        "created_at": now,
    }


def list_conversations(
    db: Database,
    current_user: dict[str, Any],
    *,
    business_id: str | None = None,
) -> list[dict[str, Any]]:
    query: dict[str, Any] = {"user_id": current_user["id"]}
    if business_id:
        biz = get_accessible_business(db, business_id, current_user)
        query["business_id"] = biz["id"]

    cursor = (
        db[COLLECTIONS["ai_conversations"]].find(query).sort("updated_at", -1)
    )
    items: list[dict[str, Any]] = []
    for raw in cursor:
        doc = serialize_document(raw)
        if not doc:
            continue
        msgs = doc.get("messages") or []
        items.append(
            {
                "id": doc["id"],
                "business_id": doc["business_id"],
                "title": doc.get("title", "Security Session"),
                "provider": doc.get("provider", ""),
                "model": doc.get("model", ""),
                "fallback_used": bool(doc.get("fallback_used", False)),
                "fallback_reason": doc.get("fallback_reason"),
                "message_count": len(msgs),
                "created_at": doc["created_at"],
                "updated_at": doc["updated_at"],
            }
        )
    return items


def get_conversation_detail(
    db: Database, conversation_id: str, current_user: dict[str, Any]
) -> dict[str, Any]:
    conv_oid = parse_object_id(conversation_id, "conversation")
    raw = db[COLLECTIONS["ai_conversations"]].find_one({"_id": conv_oid})
    if raw is None:
        raise NotFoundError("Conversation not found.")
    doc = serialize_document(raw)
    assert doc is not None
    if doc.get("user_id") != current_user["id"] and current_user.get("role") != "admin":
        raise ForbiddenError("You do not have access to this conversation.")
    get_accessible_business(db, doc["business_id"], current_user)
    msgs = doc.get("messages") or []
    return {
        "id": doc["id"],
        "business_id": doc["business_id"],
        "title": doc.get("title", "Security Session"),
        "provider": doc.get("provider", ""),
        "model": doc.get("model", ""),
        "fallback_used": bool(doc.get("fallback_used", False)),
        "fallback_reason": doc.get("fallback_reason"),
        "message_count": len(msgs),
        "created_at": doc["created_at"],
        "updated_at": doc["updated_at"],
        "messages": msgs,
    }


def delete_conversation(
    db: Database, conversation_id: str, current_user: dict[str, Any]
) -> None:
    conv_oid = parse_object_id(conversation_id, "conversation")
    col = db[COLLECTIONS["ai_conversations"]]
    raw = col.find_one({"_id": conv_oid})
    if raw is None:
        raise NotFoundError("Conversation not found.")
    if raw.get("user_id") != current_user["id"] and current_user.get("role") != "admin":
        raise ForbiddenError("You do not have permission to delete this conversation.")
    col.delete_one({"_id": conv_oid})
    record_audit_log(
        db,
        action="ai_conversation_deleted",
        resource_type="ai_conversation",
        resource_id=conversation_id,
        user=current_user,
        metadata={"business_id": raw.get("business_id")},
    )
