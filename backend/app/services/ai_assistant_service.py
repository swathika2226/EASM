from collections import deque
from datetime import datetime, timedelta, timezone
import json
import threading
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


def _gather_grounded_context(
    db: Database, business: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, int], list[str], list[str]]:
    """Query ONLY authorized MongoDB records for this specific business."""
    biz_id = business["id"]

    domains = [
        {
            "domain_name": d.get("domain_name"),
            "verification_status": d.get("verification_status"),
            "domain_type": d.get("domain_type"),
        }
        for d in db[COLLECTIONS["domains"]].find({"business_id": biz_id}).limit(30)
    ]

    assets = [
        {
            "id": str(a["_id"]),
            "asset_name": a.get("asset_name"),
            "asset_type": a.get("asset_type"),
            "importance": a.get("importance"),
            "purpose": a.get("purpose"),
            "authorization_status": a.get("authorization_status"),
        }
        for a in db[COLLECTIONS["asset_inventory"]]
        .find({"business_id": biz_id})
        .limit(40)
    ]

    shadow_assets = [
        {
            "hostname": s.get("discovered_hostname"),
            "parent_domain": s.get("parent_domain"),
            "review_status": s.get("review_status"),
            "authorization_status": s.get("authorization_status"),
            "exposed_services": s.get("exposed_services", []),
        }
        for s in db[COLLECTIONS["discovered_assets"]]
        .find({"business_id": biz_id, "in_asset_inventory": False})
        .limit(30)
    ]

    findings = [
        {
            "id": str(f["_id"]),
            "title": f.get("finding_title"),
            "severity": f.get("severity"),
            "cve_id": f.get("cve_id"),
            "affected_service": f.get("affected_service"),
            "validation_status": f.get("validation_status"),
            "remediation_recommendation": f.get("remediation_recommendation"),
            "asset_id": str(f.get("asset_id") or ""),
        }
        for f in db[COLLECTIONS["security_findings"]]
        .find(
            {
                "business_id": biz_id,
                "validation_status": {"$ne": "false_positive"},
            }
        )
        .sort("last_detected_date", -1)
        .limit(40)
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
        .limit(30)
    ]

    recent_scans = [
        {
            "id": str(sc["_id"]),
            "scan_type": sc.get("scan_type"),
            "status": sc.get("status"),
            "target": sc.get("target"),
            "completed_at": (
                sc["completed_at"].isoformat()
                if hasattr(sc.get("completed_at"), "isoformat")
                else sc.get("completed_at")
            ),
        }
        for sc in db[COLLECTIONS["scans"]]
        .find({"business_id": biz_id})
        .sort("created_at", -1)
        .limit(10)
    ]

    evidence_payload = {
        "business_profile": {
            "business_name": business.get("business_name"),
            "primary_domain": business.get("primary_domain"),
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
        "domains": domains,
        "approved_assets": assets,
        "shadow_assets": shadow_assets,
        "security_findings": findings,
        "remediation_tasks": remediation_tasks,
        "recent_scans": recent_scans,
    }
    summary = {
        "domains": len(domains),
        "approved_assets": len(assets),
        "shadow_assets": len(shadow_assets),
        "findings": len(findings),
        "remediation_tasks": len(remediation_tasks),
    }
    known_finding_ids = [f["id"] for f in findings]
    known_asset_names = [a["asset_name"] for a in assets if a.get("asset_name")] + [
        s["hostname"] for s in shadow_assets if s.get("hostname")
    ]
    return evidence_payload, summary, known_finding_ids, known_asset_names


def _build_system_prompt(evidence_payload: dict[str, Any]) -> str:
    serialized_evidence = json.dumps(evidence_payload, default=str)
    return (
        "You are SentinelScope AI Security Assistant, helping a small business understand and remediate its verified external attack surface.\n"
        "STRICT EVIDENCE GROUNDING RULES:\n"
        "1. Answer ONLY using facts, counts, assets, domains, shadow assets, security findings, CVEs, and remediation tasks present in the VERIFIED_EVIDENCE JSON below.\n"
        "2. NEVER invent vulnerabilities, CVEs, open ports, assets, scan results, or financial dollar loss figures.\n"
        "3. If a category (e.g., security_findings or shadow_assets) is empty in VERIFIED_EVIDENCE, clearly state that no records exist in SentinelScope yet rather than assuming risks.\n"
        "4. Explain technical risks in plain, small-business language suited to the organization's IT_team_availability, and cite exact finding titles or asset hostnames from the evidence.\n"
        "5. Never ask for or output secrets, passwords, API keys, or tokens.\n\n"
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


def _call_llm_provider(
    *,
    provider: str,
    api_key: str,
    model: str,
    system_prompt: str,
    history: list[dict[str, Any]],
    user_message: str,
) -> str:
    recent_turns = history[-6:]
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
                    f"Gemini AI provider returned HTTP {resp.status_code}. Please verify GEMINI_API_KEY and model configuration."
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
        messages = [{"role": "system", "content": system_prompt}]
        for turn in recent_turns:
            messages.append(
                {
                    "role": turn.get("role", "user"),
                    "content": str(turn.get("content", "")),
                }
            )
        messages.append({"role": "user", "content": user_message})

        with httpx.Client(timeout=30.0) as client:
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }
            payload_body = {
                "model": model,
                "messages": messages,
                "temperature": 0.2,
                "max_tokens": 1400,
            }
            resp = client.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers=headers,
                json=payload_body,
            )
            if resp.status_code == 404:
                models_resp = client.get(
                    "https://api.groq.com/openai/v1/models",
                    headers={"Authorization": f"Bearer {api_key}"},
                )
                if models_resp.status_code == 200:
                    available = {
                        m.get("id")
                        for m in models_resp.json().get("data", [])
                        if isinstance(m, dict) and m.get("id")
                    }
                    preferred = (
                        "openai/gpt-oss-120b",
                        "llama-3.3-70b-versatile",
                        "qwen/qwen3.8-27b",
                        "openai/gpt-oss-20b",
                    )
                    fallback_model = next(
                        (cand for cand in preferred if cand in available), None
                    )
                    if fallback_model and fallback_model != model:
                        payload_body["model"] = fallback_model
                        resp = client.post(
                            "https://api.groq.com/openai/v1/chat/completions",
                            headers=headers,
                            json=payload_body,
                        )
        if resp.status_code >= 400:
            raise AiProviderUnavailableError(
                f"Groq AI provider returned HTTP {resp.status_code}. Please verify GROQ_API_KEY and model configuration."
            )
        data = resp.json()
        choices = data.get("choices") or []
        text = (
            choices[0].get("message", {}).get("content", "").strip()
            if choices
            else ""
        )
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


def chat_with_assistant(
    db: Database,
    payload: AiChatRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Generate an evidence-grounded AI security response and persist conversation history."""
    settings = get_settings()
    _enforce_rate_limit(current_user["id"], settings.ai_rate_limit_per_minute)
    business = get_accessible_business(db, payload.business_id, current_user)
    provider, api_key, model = _select_provider()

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

    reply_text = _call_llm_provider(
        provider=provider,
        api_key=api_key,
        model=model,
        system_prompt=system_prompt,
        history=history,
        user_message=payload.message.strip(),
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
