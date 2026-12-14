from collections.abc import Generator
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import httpx
import mongomock
import pytest

from app.authentication.password_handler import hash_password
from app.database.connection import get_database
from app.main import app
from app.models.collections import COLLECTIONS, utc_now
from app.services import ai_assistant_service
from app.utils.config import get_settings


@pytest.fixture(autouse=True)
def isolated_ai_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Generator[mongomock.Database, None, None]:
    monkeypatch.setenv(
        "JWT_SECRET_KEY", "test-only-jwt-secret-key-for-sentinelscope-32bytes"
    )
    monkeypatch.setenv("DATABASE_NAME", "sentinelscope_db")
    monkeypatch.setenv("REPORTS_STORAGE_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.delenv("GROQ_MODEL", raising=False)
    get_settings.cache_clear()
    ai_assistant_service._USER_REQUEST_WINDOWS.clear()

    mock_client = mongomock.MongoClient()
    mock_db = mock_client["sentinelscope_db"]
    app.dependency_overrides[get_database] = lambda: mock_db

    yield mock_db

    app.dependency_overrides.clear()
    get_settings.cache_clear()
    mock_client.close()


def _seed_business_workspace(db: mongomock.Database) -> tuple[str, str]:
    now = utc_now()
    user_id = str(
        db[COLLECTIONS["users"]].insert_one(
            {
                "name": "Phase1 Client",
                "email": "phase1@example.com",
                "password_hash": hash_password("Sentinel123"),
                "role": "client",
                "is_active": True,
                "created_at": now,
            }
        ).inserted_id
    )
    biz_id = str(
        db[COLLECTIONS["businesses"]].insert_one(
            {
                "owner_id": user_id,
                "business_name": "Harbor Books & Press",
                "primary_domain": "harborbooks.example",
                "industry": "Retail & E-Commerce",
                "business_size": "11-50 employees (Small)",
                "country": "United States",
                "description": "Independent bookstore and online catalog.",
                "IT_team_availability": "Outsourced / Part-time IT support",
                "important_services": ["Online Storefront", "Order Email"],
                "downtime_sensitivity": "High",
                "customer_data_sensitivity": "High",
                "compliance_obligations": ["PCI-DSS"],
                "assigned_analyst_ids": [],
                "created_at": now,
                "updated_at": now,
            }
        ).inserted_id
    )
    db[COLLECTIONS["domains"]].insert_one(
        {
            "business_id": biz_id,
            "domain_name": "harborbooks.example",
            "domain_type": "primary",
            "verification_status": "verified",
            "verification_method": "dns_txt",
            "txt_record_name": "_sentinelscope-verify.harborbooks.example",
            "txt_record_value": "sentinelscope-site-verification=test",
            "created_at": now,
            "verified_at": now,
        }
    )
    asset_id = str(
        db[COLLECTIONS["asset_inventory"]].insert_one(
            {
                "business_id": biz_id,
                "asset_name": "shop.harborbooks.example",
                "asset_type": "Website",
                "purpose": "Customer Checkout",
                "importance": "Critical",
                "authorization_status": "Owned & Authorized",
                "exposed_services": [{"port": 443, "protocol": "tcp", "service_name": "https"}],
                "created_at": now,
                "updated_at": now,
            }
        ).inserted_id
    )
    db[COLLECTIONS["security_findings"]].insert_many(
        [
            {
                "business_id": biz_id,
                "asset_id": asset_id,
                "finding_title": "Missing DMARC Anti-Spoofing Policy",
                "severity": "High",
                "cvss_score": 7.4,
                "known_exploited": False,
                "affected_service": "DNS / Email",
                "validation_status": "confirmed",
                "remediation_recommendation": "Publish a _dmarc TXT record starting with p=quarantine.",
                "first_detected_date": now,
                "last_detected_date": now,
            },
            {
                "business_id": biz_id,
                "asset_id": asset_id,
                "finding_title": "Expired Staging TLS Certificate",
                "severity": "Medium",
                "cvss_score": 5.3,
                "known_exploited": False,
                "affected_service": "HTTPS:443",
                "validation_status": "pending_validation",
                "remediation_recommendation": "Renew TLS certificate via automated ACME client.",
                "first_detected_date": now,
                "last_detected_date": now,
            },
        ]
    )
    return user_id, biz_id


def test_groq_default_model_and_evidence_summarization(
    isolated_ai_env: mongomock.Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = isolated_ai_env
    _, biz_id = _seed_business_workspace(db)
    settings = get_settings()
    assert settings.groq_model == "qwen/qwen3.8-27b"

    monkeypatch.setenv("GROQ_MODEL", "llama-3.3-70b-versatile")
    get_settings.cache_clear()
    assert get_settings().groq_model == "llama-3.3-70b-versatile"

    # Insert 45 Low findings to confirm large DB datasets are summarized concisely
    now = utc_now()
    db[COLLECTIONS["security_findings"]].insert_many(
        [
            {
                "business_id": biz_id,
                "finding_title": f"Informational Banner Disclosure #{idx}",
                "severity": "Low",
                "affected_service": "HTTP:80",
                "validation_status": "pending_validation",
                "remediation_recommendation": "Suppress verbose Server response header. " * 10,
                "first_detected_date": now,
                "last_detected_date": now,
            }
            for idx in range(45)
        ]
    )

    business = {"id": biz_id, "business_name": "Harbor Books & Press", "primary_domain": "harborbooks.example"}
    evidence, summary, finding_ids, _ = ai_assistant_service._gather_grounded_context(db, business)
    assert summary["findings"] == 47
    assert evidence["evidence_counts"]["open_findings_total"] == 47
    assert len(evidence["security_findings"]) == 20
    # High-severity finding must survive prioritization ahead of Low items
    titles = [f["title"] for f in evidence["security_findings"]]
    assert "Missing DMARC Anti-Spoofing Policy" in titles
    assert len(finding_ids) == 47


def test_groq_empty_content_model_recovery_and_413_compact_retry(
    isolated_ai_env: mongomock.Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = isolated_ai_env
    _seed_business_workspace(db)
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_fake_key_never_leaked")
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-120b")
    get_settings.cache_clear()

    seen_calls: list[dict[str, Any]] = []

    class _FakeResp:
        def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
            self.status_code = status_code
            self._payload = payload
            self.text = str(payload)

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> "_FakeClient":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def get(self, url: str, headers: dict[str, str] | None = None) -> _FakeResp:
            return _FakeResp(
                200,
                {"data": [{"id": "openai/gpt-oss-120b"}, {"id": "qwen/qwen3.8-27b"}]},
            )

        def post(
            self,
            url: str,
            headers: dict[str, str] | None = None,
            json: dict[str, Any] | None = None,
        ) -> _FakeResp:
            body = json or {}
            seen_calls.append(body)
            model = body.get("model")
            sys_content = body.get("messages", [{}])[0].get("content", "")
            # 1st attempt: simulate HTTP 413 on full prompt
            if len(seen_calls) == 1:
                assert body.get("reasoning_effort") == "low"
                return _FakeResp(413, {"error": {"message": "Request too large"}})
            # 2nd attempt: compact prompt succeeds up to empty content from reasoning model
            if model == "openai/gpt-oss-120b":
                assert len(sys_content) > 0
                return _FakeResp(
                    200,
                    {"choices": [{"message": {"role": "assistant", "content": "", "reasoning": "budget used"}}]},
                )
            # 3rd attempt: recovers using qwen/qwen3.8-27b
            return _FakeResp(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "Live Groq response grounded on Harbor Books findings.",
                            }
                        }
                    ]
                },
            )

    monkeypatch.setattr(ai_assistant_service.httpx, "Client", _FakeClient)

    with TestClient(app) as tc:
        tc.post(
            "/api/auth/login",
            json={"email": "phase1@example.com", "password": "Sentinel123"},
        )
        biz_id = tc.get("/api/businesses").json()[0]["id"]
        res = tc.post(
            "/api/ai-assistant/chat",
            json={
                "business_id": biz_id,
                "message": "Summarize what is exposed on shop.harborbooks.example",
                "allow_fallback": True,
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["provider"] == "groq"
        assert data["model"] == "qwen/qwen3.8-27b"
        assert data["fallback_used"] is False
        assert data["fallback_reason"] is None
        assert len(seen_calls) == 3


def test_sanitized_fallback_reason_never_leaks_keys_and_supports_10_open_ended_questions(
    isolated_ai_env: mongomock.Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = isolated_ai_env
    _, biz_id = _seed_business_workspace(db)
    secret_key = "gsk_super_secret_key_value_999"

    with TestClient(app) as tc:
        tc.post(
            "/api/auth/login",
            json={"email": "phase1@example.com", "password": "Sentinel123"},
        )

        # 1. With no API key & allow_fallback=True, fallback returns explicit reason without secret leakage
        fb_res = tc.post(
            "/api/ai-assistant/chat",
            json={
                "business_id": biz_id,
                "message": "What are my active findings?",
                "allow_fallback": True,
            },
        )
        assert fb_res.status_code == 200
        fb_data = fb_res.json()
        assert fb_data["fallback_used"] is True
        assert fb_data["provider"] == "offline_fallback"
        assert "missing GEMINI_API_KEY or GROQ_API_KEY" in (fb_data["fallback_reason"] or "")

        # 2. Simulate 401 invalid key error and ensure secret is never leaked
        monkeypatch.setenv("GROQ_API_KEY", secret_key)
        get_settings.cache_clear()

        class _UnauthorizedClient:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def __enter__(self) -> "_UnauthorizedClient":
                return self

            def __exit__(self, *args: Any) -> None:
                return None

            def post(self, *args: Any, **kwargs: Any) -> Any:
                class _R:
                    status_code = 401
                    text = "invalid key"

                return _R()

        monkeypatch.setattr(ai_assistant_service.httpx, "Client", _UnauthorizedClient)
        err_fb = tc.post(
            "/api/ai-assistant/chat",
            json={
                "business_id": biz_id,
                "message": "Check authentication",
                "allow_fallback": True,
            },
        )
        assert err_fb.status_code == 200
        assert err_fb.json()["fallback_used"] is True
        assert secret_key not in (err_fb.json()["fallback_reason"] or "")
        assert "HTTP 401" in (err_fb.json()["fallback_reason"] or "")

        # 3. Verify 10 distinct open-ended questions (project + follow-up + general concepts) via mocked live Groq
        observed_histories: list[list[dict[str, Any]]] = []

        def _fake_open_ended_llm(**kwargs: Any) -> str:
            observed_histories.append(list(kwargs["history"]))
            q = kwargs["user_message"]
            if "XSS" in q:
                return "General Security Guidance: Cross-Site Scripting (XSS) lets attackers run scripts in users' browsers. Verified Database Records: no XSS findings logged for Harbor Books & Press."
            if "MFA" in q:
                return "General Security Guidance: MFA protects logins even if passwords leak. Verified Database Records: focus first on Missing DMARC Anti-Spoofing Policy."
            if "follow-up" in q.lower() or "that" in q.lower():
                return f"Follow-up based on {len(kwargs['history'])} prior turns: To verify the _dmarc fix on harborbooks.example, query DNS TXT records after publishing."
            return f"Live Groq answer for Harbor Books & Press ({q[:45]}): Missing DMARC Anti-Spoofing Policy on shop.harborbooks.example."

        monkeypatch.setattr(ai_assistant_service, "_call_llm_provider", _fake_open_ended_llm)

        questions = [
            "What is XSS and could it affect an online bookstore?",
            "How does MFA protect a small retail business?",
            "What are the biggest risks in my MongoDB findings right now?",
            "Do I have any ransomware CVEs stored in my findings?",
            "Why does missing DMARC matter for Harbor Books?",
            "How do I fix that and verify it worked?",
            "Explain DNSSEC in beginner-friendly terms.",
            "Compare my verified findings against general backup best practices.",
            "Which asset in my inventory is marked Critical?",
            "Give me a 7-day priority checklist for our part-time IT helper.",
        ]
        assert len(questions) == 10

        conv_id: str | None = None
        replies: list[str] = []
        for idx, question in enumerate(questions):
            resp = tc.post(
                "/api/ai-assistant/chat",
                json={
                    "business_id": biz_id,
                    "message": question,
                    "conversation_id": conv_id,
                    "allow_fallback": True,
                },
            )
            assert resp.status_code == 200
            payload = resp.json()
            assert payload["provider"] == "groq"
            assert payload["fallback_used"] is False
            assert payload["fallback_reason"] is None
            conv_id = payload["conversation_id"]
            replies.append(payload["reply"])
            assert len(observed_histories[idx]) == idx * 2

        assert len(set(replies)) == 10
        detail = tc.get(f"/api/ai-assistant/conversations/{conv_id}")
        assert detail.status_code == 200
        assert detail.json()["message_count"] == 20
