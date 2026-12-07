from collections.abc import Generator
from pathlib import Path
import socket

from fastapi.testclient import TestClient
import mongomock
import pytest

from app.authentication.password_handler import hash_password
from app.database.connection import get_database
from app.main import app
from app.models.collections import COLLECTIONS, parse_object_id, utc_now
from app.services import ai_assistant_service, scope_validator
from app.utils.config import get_settings


@pytest.fixture(autouse=True)
def isolated_part6_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Generator[mongomock.Database, None, None]:
    monkeypatch.setenv(
        "JWT_SECRET_KEY", "test-only-jwt-secret-key-for-sentinelscope-32bytes"
    )
    monkeypatch.setenv("DATABASE_NAME", "sentinelscope_db")
    monkeypatch.setenv("REPORTS_STORAGE_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    get_settings.cache_clear()
    ai_assistant_service._USER_REQUEST_WINDOWS.clear()
    monkeypatch.setattr(
        scope_validator.socket,
        "getaddrinfo",
        lambda host, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )

    mock_client = mongomock.MongoClient()
    mock_db = mock_client["sentinelscope_db"]
    app.dependency_overrides[get_database] = lambda: mock_db

    yield mock_db

    app.dependency_overrides.clear()
    get_settings.cache_clear()
    mock_client.close()


def _seed_user(
    db: mongomock.Database,
    *,
    name: str,
    email: str,
    role: str,
    password: str = "Sentinel123",
) -> str:
    res = db[COLLECTIONS["users"]].insert_one(
        {
            "name": name,
            "email": email.lower(),
            "password_hash": hash_password(password),
            "role": role,
            "is_active": True,
            "created_at": utc_now(),
        }
    )
    return str(res.inserted_id)


def _login(
    tc: TestClient, email: str, password: str = "Sentinel123"
) -> dict:
    res = tc.post(
        "/api/auth/login",
        json={"email": email, "password": password},
    )
    assert res.status_code == 200
    return res.json()["user"]


def _create_business_with_verified_domain(
    tc: TestClient,
    db: mongomock.Database,
    *,
    name: str = "Northstar Retail LLC",
    domain: str = "northstar.example",
) -> tuple[str, str]:
    biz = tc.post(
        "/api/businesses",
        json={
            "business_name": name,
            "primary_domain": domain,
            "industry": "Retail & E-Commerce",
            "business_size": "11-50 employees (Small)",
            "country": "United States",
            "description": "External e-commerce storefront and customer portal.",
            "IT_team_availability": "Outsourced / Part-time IT support",
            "important_services": ["Online Payments / Checkout", "Customer Portal"],
            "downtime_sensitivity": "High",
            "customer_data_sensitivity": "High",
            "compliance_obligations": ["PCI-DSS"],
        },
    )
    assert biz.status_code == 201
    biz_id = biz.json()["id"]
    dom_doc = db[COLLECTIONS["domains"]].find_one(
        {"business_id": biz_id, "domain_name": domain}
    )
    assert dom_doc is not None
    db[COLLECTIONS["domains"]].update_one(
        {"_id": dom_doc["_id"]},
        {"$set": {"verification_status": "verified", "verified_at": utc_now()}},
    )
    return biz_id, str(dom_doc["_id"])


def test_shadow_assets_detection_approval_rejection_and_tenant_isolation(
    isolated_part6_env: mongomock.Database,
) -> None:
    db = isolated_part6_env
    _seed_user(db, name="Client A", email="clienta@example.com", role="client")
    _seed_user(db, name="Client B", email="clientb@example.com", role="client")

    with TestClient(app) as tc_a, TestClient(app) as tc_b:
        _login(tc_a, "clienta@example.com")
        biz_id, _ = _create_business_with_verified_domain(tc_a, db)

        # Registered asset vs unmanaged shadow subdomains
        tc_a.post(
            "/api/assets",
            json={
                "business_id": biz_id,
                "asset_name": "shop.northstar.example",
                "asset_type": "Subdomain",
                "purpose": "Customer Storefront",
                "importance": "Critical",
                "authorization_status": "Owned & Authorized",
            },
        )

        db[COLLECTIONS["discovered_assets"]].insert_many(
            [
                {
                    "business_id": biz_id,
                    "parent_domain": "northstar.example",
                    "discovered_hostname": "shop.northstar.example",
                    "discovery_source": "owasp_amass_passive",
                    "discovery_date": utc_now(),
                    "last_seen_at": utc_now(),
                    "review_status": "approved",
                    "authorization_status": "authorized",
                    "in_asset_inventory": True,
                    "exposed_services": [],
                },
                {
                    "business_id": biz_id,
                    "parent_domain": "northstar.example",
                    "discovered_hostname": "admin-staging.northstar.example",
                    "discovery_source": "owasp_amass_passive",
                    "discovery_date": utc_now(),
                    "last_seen_at": utc_now(),
                    "review_status": "pending_review",
                    "authorization_status": "pending_authorization",
                    "in_asset_inventory": False,
                    "exposed_services": [{"port": 22, "protocol": "tcp", "service": "ssh"}],
                },
                {
                    "business_id": biz_id,
                    "parent_domain": "northstar.example",
                    "discovered_hostname": "old-dev.northstar.example",
                    "discovery_source": "owasp_amass_passive",
                    "discovery_date": utc_now(),
                    "last_seen_at": utc_now(),
                    "review_status": "pending_review",
                    "authorization_status": "pending_authorization",
                    "in_asset_inventory": False,
                    "exposed_services": [],
                },
            ]
        )

        res = tc_a.get(f"/api/shadow-assets/business/{biz_id}")
        assert res.status_code == 200
        body = res.json()
        assert body["summary"]["total_discovered"] == 3
        assert body["summary"]["total_shadow_assets"] == 2
        assert body["summary"]["in_inventory_count"] == 1
        assert body["summary"]["high_risk_shadow_count"] >= 1

        shadow_items = {x["discovered_hostname"]: x for x in body["items"]}
        admin_shadow = shadow_items["admin-staging.northstar.example"]
        assert admin_shadow["risk_indicator"] == "Critical"

        # Cross-tenant Client B must be blocked
        _login(tc_b, "clientb@example.com")
        assert tc_b.get(f"/api/shadow-assets/business/{biz_id}").status_code == 403
        assert (
            tc_b.post(
                f"/api/shadow-assets/{admin_shadow['id']}/approve",
                json={"add_to_inventory": True},
            ).status_code
            == 403
        )

        # Client A approves admin-staging -> promoted to inventory
        approve_res = tc_a.post(
            f"/api/shadow-assets/{admin_shadow['id']}/approve",
            json={
                "add_to_inventory": True,
                "importance": "High",
                "notes": "Verified internal staging admin host",
            },
        )
        assert approve_res.status_code == 200
        assert approve_res.json()["in_asset_inventory"] is True
        assert (
            db[COLLECTIONS["asset_inventory"]].find_one(
                {"business_id": biz_id, "asset_name": "admin-staging.northstar.example"}
            )
            is not None
        )

        # Client A marks old-dev decommissioned
        dev_shadow = shadow_items["old-dev.northstar.example"]
        rej_res = tc_a.post(
            f"/api/shadow-assets/{dev_shadow['id']}/reject",
            json={"classification": "decommissioned", "notes": "Retired host"},
        )
        assert rej_res.status_code == 200
        assert rej_res.json()["review_status"] == "decommissioned"
        assert rej_res.json()["authorization_status"] == "unauthorized"


def test_business_impact_priority_advisor_remediation_and_finding_validation(
    isolated_part6_env: mongomock.Database,
) -> None:
    db = isolated_part6_env
    _seed_user(db, name="Admin", email="admin@sentinelscope.com", role="admin")
    _seed_user(db, name="Client A", email="owner@northstar.io", role="client")
    analyst_id = _seed_user(
        db, name="Sam Analyst", email="analyst@sentinelscope.com", role="analyst"
    )

    with (
        TestClient(app) as tc_admin,
        TestClient(app) as tc_client,
        TestClient(app) as tc_analyst,
    ):
        _login(tc_client, "owner@northstar.io")
        biz_id, _ = _create_business_with_verified_domain(tc_client, db)

        # Assign analyst via admin
        _login(tc_admin, "admin@sentinelscope.com")
        assign = tc_admin.post(
            f"/api/admin/businesses/{biz_id}/assign-analyst",
            json={"analyst_ids": [analyst_id]},
        )
        assert assign.status_code == 200

        # Empty-data baseline returns 0 cleanly without fabrication
        empty_impact = tc_client.get(f"/api/business-impact/{biz_id}")
        assert empty_impact.status_code == 200
        assert empty_impact.json()["overall_impact_score"] == 0
        assert empty_impact.json()["active_findings_count"] == 0

        # Add critical asset + two real findings
        asset = tc_client.post(
            "/api/assets",
            json={
                "business_id": biz_id,
                "asset_name": "checkout.northstar.example",
                "asset_type": "Website",
                "purpose": "Online Payments / Checkout",
                "importance": "Critical",
                "authorization_status": "Owned & Authorized",
            },
        )
        asset_id = asset.json()["id"]
        f1 = str(
            db[COLLECTIONS["security_findings"]].insert_one(
                {
                    "business_id": biz_id,
                    "asset_id": asset_id,
                    "scan_id": "scan_1",
                    "finding_title": "Unauthenticated Database Admin Exposure",
                    "description": "Publicly accessible admin endpoint.",
                    "severity": "Critical",
                    "cve_id": "CVE-2024-1234",
                    "affected_service": "https/443",
                    "evidence": "HTTP 200 /admin",
                    "detection_source": "nuclei",
                    "first_detected_date": utc_now(),
                    "last_detected_date": utc_now(),
                    "validation_status": "confirmed",
                    "remediation_recommendation": "Restrict admin interface behind VPN and SSO.",
                }
            ).inserted_id
        )
        f2 = str(
            db[COLLECTIONS["security_findings"]].insert_one(
                {
                    "business_id": biz_id,
                    "asset_id": asset_id,
                    "scan_id": "scan_1",
                    "finding_title": "Missing HSTS Security Header",
                    "description": "Strict-Transport-Security missing.",
                    "severity": "Medium",
                    "cve_id": None,
                    "affected_service": "https/443",
                    "evidence": "Missing header",
                    "detection_source": "nuclei",
                    "first_detected_date": utc_now(),
                    "last_detected_date": utc_now(),
                    "validation_status": "pending_validation",
                    "remediation_recommendation": "Enable HSTS header in TLS server config.",
                }
            ).inserted_id
        )

        # Impact overview & simulation
        impact_res = tc_client.get(f"/api/business-impact/{biz_id}")
        assert impact_res.status_code == 200
        assert impact_res.json()["overall_impact_score"] >= 70
        assert impact_res.json()["active_findings_count"] == 2

        sim_res = tc_client.post(
            "/api/business-impact/simulate",
            json={
                "business_id": biz_id,
                "scenario_name": "Fix Critical Admin Exposure",
                "remediated_finding_ids": [f1],
            },
        )
        assert sim_res.status_code == 201
        sim_data = sim_res.json()
        assert sim_data["simulated_score"] < sim_data["baseline_score"]
        assert sim_data["risk_reduction_points"] > 0

        hist_res = tc_client.get(f"/api/business-impact/history/{biz_id}")
        assert hist_res.status_code == 200
        assert len(hist_res.json()) == 1

        # Priority Advisor ranks f1 above f2
        roadmap_res = tc_client.get(f"/api/priority-advisor/{biz_id}")
        assert roadmap_res.status_code == 200
        roadmap_items = roadmap_res.json()["items"]
        assert roadmap_items[0]["finding_id"] == f1
        assert roadmap_items[0]["priority_bucket"] == "Immediate Action"

        # Analyst marks f2 as requires_investigation with notes
        _login(tc_analyst, "analyst@sentinelscope.com")
        val_res = tc_analyst.patch(
            f"/api/findings/{f2}/validate",
            json={
                "validation_status": "requires_investigation",
                "validation_notes": "Checking CDN edge header override behavior.",
            },
        )
        assert val_res.status_code == 200
        assert val_res.json()["validation_status"] == "requires_investigation"
        assert "CDN edge header" in val_res.json()["validation_notes"]

        # Remediation tracking workflow + verification permission enforcement
        task_res = tc_client.post(
            "/api/remediation-tasks",
            json={"business_id": biz_id, "finding_id": f1, "assigned_to_name": "DevOps"},
        )
        assert task_res.status_code == 201
        task_id = task_res.json()["id"]

        # Client cannot self-verify resolved (403)
        self_verify = tc_client.patch(
            f"/api/remediation-tasks/{task_id}",
            json={"status": "verified_resolved"},
        )
        assert self_verify.status_code == 403

        # Client submits verification request
        req_ver = tc_client.post(
            f"/api/remediation-tasks/{task_id}/request-verification",
            json={"notes": "Applied firewall restriction", "trigger_scan": False},
        )
        assert req_ver.status_code == 200
        assert req_ver.json()["status"] == "fixed_pending_verification"

        # Analyst verifies resolved -> updates finding status to remediated
        analyst_verify = tc_analyst.patch(
            f"/api/remediation-tasks/{task_id}",
            json={
                "status": "verified_resolved",
                "verification_notes": "Confirmed admin path returns 403 externally.",
            },
        )
        assert analyst_verify.status_code == 200
        assert analyst_verify.json()["status"] == "verified_resolved"
        updated_f1 = db[COLLECTIONS["security_findings"]].find_one(
            {"_id": parse_object_id(f1, "finding")}
        )
        assert updated_f1["validation_status"] == "remediated"


def test_ai_assistant_grounding_provider_unavailable_and_isolation(
    isolated_part6_env: mongomock.Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = isolated_part6_env
    _seed_user(db, name="Owner A", email="ownera@example.com", role="client")
    _seed_user(db, name="Owner B", email="ownerb@example.com", role="client")

    with TestClient(app) as tc_a, TestClient(app) as tc_b:
        _login(tc_a, "ownera@example.com")
        biz_id, _ = _create_business_with_verified_domain(tc_a, db)

        # Fails honestly when no API key is configured (no fake AI reply)
        no_key = tc_a.post(
            "/api/ai-assistant/chat",
            json={"business_id": biz_id, "message": "What are my findings?"},
        )
        assert no_key.status_code == 503

        # Configure mock provider call and verify strict DB evidence grounding + persistence
        monkeypatch.setenv("GEMINI_API_KEY", "AIzaTestDummyKeyForUnitTestOnly")
        get_settings.cache_clear()
        captured_prompts: list[str] = []

        def fake_provider(**kwargs):
            captured_prompts.append(kwargs["system_prompt"])
            return "Based on verified evidence, portal.northstar.example currently has 1 High finding."

        monkeypatch.setattr(ai_assistant_service, "_call_llm_provider", fake_provider)

        db[COLLECTIONS["asset_inventory"]].insert_one(
            {
                "business_id": biz_id,
                "asset_name": "portal.northstar.example",
                "asset_type": "Subdomain",
                "purpose": "Portal",
                "importance": "High",
                "authorization_status": "Owned & Authorized",
                "created_at": utc_now(),
                "updated_at": utc_now(),
            }
        )

        chat_res = tc_a.post(
            "/api/ai-assistant/chat",
            json={"business_id": biz_id, "message": "Explain exposure on portal"},
        )
        assert chat_res.status_code == 200
        data = chat_res.json()
        assert "portal.northstar.example" in data["cited_asset_names"]
        assert "portal.northstar.example" in captured_prompts[0]
        assert "VERIFIED_EVIDENCE" in captured_prompts[0]
        conv_id = data["conversation_id"]

        # Cross-tenant user cannot read or delete conversation
        _login(tc_b, "ownerb@example.com")
        assert tc_b.get(f"/api/ai-assistant/conversations/{conv_id}").status_code == 403
        assert (
            tc_b.delete(f"/api/ai-assistant/conversations/{conv_id}").status_code == 403
        )

        # Owner can read and delete conversation
        detail = tc_a.get(f"/api/ai-assistant/conversations/{conv_id}")
        assert detail.status_code == 200
        assert len(detail.json()["messages"]) == 2
        assert (
            tc_a.delete(f"/api/ai-assistant/conversations/{conv_id}").status_code
            == 204
        )


def test_exposure_monitoring_schedules_admin_ops_and_pdf_reports(
    isolated_part6_env: mongomock.Database,
) -> None:
    db = isolated_part6_env
    _seed_user(db, name="Admin", email="root@sentinelscope.com", role="admin")
    _seed_user(db, name="Client", email="cli@northstar.example", role="client")
    _seed_user(db, name="Other", email="other@other.example", role="client")
    _seed_user(db, name="Analyst", email="ana@sentinelscope.com", role="analyst")

    with (
        TestClient(app) as tc_admin,
        TestClient(app) as tc_client,
        TestClient(app) as tc_other,
    ):
        _login(tc_client, "cli@northstar.example")
        biz_id, verified_domain_id = _create_business_with_verified_domain(tc_client, db)

        # Add unverified additional domain -> schedule creation must reject
        unver = tc_client.post(
            "/api/domains",
            json={"business_id": biz_id, "domain_name": "unverified.northstar.example"},
        )
        unver_id = unver.json()["id"]
        bad_sched = tc_client.post(
            "/api/exposure-monitoring/schedules",
            json={
                "business_id": biz_id,
                "scan_type": "discovery",
                "domain_id": unver_id,
                "frequency": "weekly",
            },
        )
        assert bad_sched.status_code == 403

        # Verified domain schedule succeeds and supports pause/resume
        ok_sched = tc_client.post(
            "/api/exposure-monitoring/schedules",
            json={
                "business_id": biz_id,
                "scan_type": "discovery",
                "domain_id": verified_domain_id,
                "frequency": "weekly",
            },
        )
        assert ok_sched.status_code == 201
        sched_id = ok_sched.json()["id"]

        # Duplicate prevented
        assert (
            tc_client.post(
                "/api/exposure-monitoring/schedules",
                json={
                    "business_id": biz_id,
                    "scan_type": "discovery",
                    "domain_id": verified_domain_id,
                    "frequency": "daily",
                },
            ).status_code
            == 409
        )

        paused = tc_client.patch(
            f"/api/exposure-monitoring/schedules/{sched_id}",
            json={"is_paused": True},
        )
        assert paused.status_code == 200
        assert paused.json()["status"] == "paused"

        mon_res = tc_client.get(f"/api/exposure-monitoring/{biz_id}")
        assert mon_res.status_code == 200
        assert mon_res.json()["verified_domains_count"] == 1

        # Generate and download real ReportLab PDFs for all 4 report types (including empty findings)
        for rtype in ("executive", "technical", "remediation", "asset_exposure"):
            gen = tc_client.post(
                "/api/reports/generate",
                json={"business_id": biz_id, "report_type": rtype},
            )
            assert gen.status_code == 201
            meta = gen.json()
            assert meta["file_size_bytes"] > 500
            assert "storage_key" not in meta
            dl = tc_client.get(f"/api/reports/{meta['id']}/download")
            assert dl.status_code == 200
            assert dl.headers["content-type"] == "application/pdf"
            assert dl.content.startswith(b"%PDF-")

            # Cross-tenant cannot download report PDF
            _login(tc_other, "other@other.example")
            assert tc_other.get(f"/api/reports/{meta['id']}/download").status_code == 403

        # Admin expanded overview, analysts workload, and audit log filtering
        _login(tc_admin, "root@sentinelscope.com")
        ov = tc_admin.get("/api/admin/overview")
        assert ov.status_code == 200
        ov_data = ov.json()
        assert ov_data["total_businesses"] == 1
        assert ov_data["verified_domains"] == 1
        assert ov_data["total_reports"] == 4

        analysts = tc_admin.get("/api/admin/analysts")
        assert analysts.status_code == 200
        assert len(analysts.json()) == 1

        logs = tc_admin.get("/api/admin/audit-logs?action=report_generated")
        assert logs.status_code == 200
        assert logs.json()["total"] == 4
