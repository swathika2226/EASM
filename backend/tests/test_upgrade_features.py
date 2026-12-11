from collections.abc import Generator
from datetime import timedelta
from pathlib import Path
import socket

from fastapi.testclient import TestClient
import mongomock
import pytest

from app.authentication.password_handler import hash_password
from app.database.connection import get_database
from app.main import app
from app.models.collections import COLLECTIONS, parse_object_id, utc_now
from app.services import (
    ai_assistant_service,
    priority_advisor_service,
    scope_validator,
    shadow_asset_service,
)
from app.utils.config import get_settings


@pytest.fixture(autouse=True)
def isolated_upgrade_env(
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


def _seed_and_login_client(tc: TestClient, db: mongomock.Database, email: str = "smb@example.com") -> str:
    db[COLLECTIONS["users"]].insert_one(
        {
            "name": "SMB Owner",
            "email": email,
            "password_hash": hash_password("Sentinel123"),
            "role": "client",
            "is_active": True,
            "created_at": utc_now(),
        }
    )
    res = tc.post("/api/auth/login", json={"email": email, "password": "Sentinel123"})
    assert res.status_code == 200
    biz = tc.post(
        "/api/businesses",
        json={
            "business_name": "Harbor Bakery & Cafe (Synthetic)",
            "primary_domain": "harborbakery.example",
            "industry": "Retail & E-Commerce",
            "business_size": "11-50 employees (Small)",
            "country": "United States",
            "description": "Synthetic test small business storefront.",
            "IT_team_availability": "Outsourced / Part-time IT support",
            "important_services": ["Online Ordering", "Customer Portal"],
            "downtime_sensitivity": "High",
            "customer_data_sensitivity": "High",
            "compliance_obligations": ["PCI-DSS"],
            "estimated_daily_revenue": 4000,
            "employee_count": 22,
            "customer_count": 1500,
            "downtime_tolerance_hours": 3,
        },
    )
    assert biz.status_code == 201
    biz_id = biz.json()["id"]
    dom = db[COLLECTIONS["domains"]].find_one(
        {"business_id": biz_id, "domain_name": "harborbakery.example"}
    )
    assert dom is not None
    db[COLLECTIONS["domains"]].update_one(
        {"_id": dom["_id"]},
        {"$set": {"verification_status": "verified", "verified_at": utc_now()}},
    )
    return biz_id


def test_shadow_asset_deep_analysis_confidence_classification_and_overlaps(
    isolated_upgrade_env: mongomock.Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = isolated_upgrade_env
    with TestClient(app) as tc:
        biz_id = _seed_and_login_client(tc, db)

        # Register approved inventory asset
        inv_res = tc.post(
            "/api/assets",
            json={
                "business_id": biz_id,
                "asset_name": "shop.harborbakery.example",
                "asset_type": "Subdomain",
                "purpose": "Online Ordering",
                "importance": "Critical",
                "authorization_status": "Owned & Authorized",
            },
        )
        assert inv_res.status_code == 201

        # Mock CT logs, DNS, SSL, HTTP inspection cleanly (synthetic deterministic outputs)
        monkeypatch.setattr(
            shadow_asset_service,
            "fetch_crtsh_subdomains",
            lambda domain: [
                "shop.harborbakery.example",
                "legacy-dev.harborbakery.example",
                "alias-portal.harborbakery.example",
            ],
        )

        def fake_dns(host: str) -> dict:
            if "legacy-dev" in host:
                return {
                    "a": [],
                    "aaaa": [],
                    "cname": ["old-app.herokudns.example"],
                    "mx": [],
                    "txt_count": 0,
                    "spf_present": False,
                    "dmarc_present": False,
                    "dangling_cname": True,
                    "resolves": True,
                }
            return {
                "a": ["93.184.216.34"],
                "aaaa": [],
                "cname": [],
                "mx": ["mail.harborbakery.example"],
                "txt_count": 1,
                "spf_present": True,
                "dmarc_present": False,
                "dangling_cname": False,
                "resolves": True,
            }

        monkeypatch.setattr(shadow_asset_service, "inspect_dns_records", fake_dns)
        monkeypatch.setattr(
            shadow_asset_service,
            "inspect_ssl_certificate",
            lambda host: (
                {"status": "expiring_soon", "days_remaining": 12, "issuer": "Let's Encrypt"}
                if "alias-portal" in host
                else {"status": "valid", "days_remaining": 75, "issuer": "Let's Encrypt"}
            ),
        )
        monkeypatch.setattr(
            shadow_asset_service,
            "inspect_http_headers",
            lambda host: {
                "reachable": True,
                "scheme": "https",
                "status_code": 200,
                "present_security_headers": ["x-content-type-options"],
                "missing_security_headers": ["strict-transport-security", "content-security-policy"],
            },
        )

        res = tc.post(
            f"/api/shadow-assets/business/{biz_id}/analyze",
            json={"business_id": biz_id, "include_ct_lookup": True, "include_ssl_check": True, "include_http_headers": True},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["summary"]["total_discovered"] >= 4
        assert body["summary"]["verified_assets_count"] >= 1
        assert body["summary"]["potentially_abandoned_count"] >= 1
        assert body["summary"]["expiring_ssl_count"] >= 1
        assert body["summary"]["duplicate_overlap_count"] >= 1

        by_host = {item["discovered_hostname"]: item for item in body["items"]}
        assert by_host["shop.harborbakery.example"]["asset_classification"] == "Verified Asset"
        assert by_host["legacy-dev.harborbakery.example"]["asset_classification"] == "Potentially Abandoned Asset"
        assert by_host["legacy-dev.harborbakery.example"]["risk_indicator"] == "Critical"
        assert 0 <= by_host["alias-portal.harborbakery.example"]["confidence_score"] <= 100
        assert by_host["alias-portal.harborbakery.example"]["recommended_action"]


def test_business_impact_scenarios_priority_advisor_and_remediation_verification(
    isolated_upgrade_env: mongomock.Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = isolated_upgrade_env
    with TestClient(app) as tc:
        biz_id = _seed_and_login_client(tc, db, email="ops@example.com")
        asset = tc.post(
            "/api/assets",
            json={
                "business_id": biz_id,
                "asset_name": "portal.harborbakery.example",
                "asset_type": "Website",
                "purpose": "Online Ordering",
                "importance": "Critical",
                "authorization_status": "Owned & Authorized",
            },
        ).json()

        # Insert synthetic findings (expired SSL + missing HSTS + overdue task)
        f_ssl = str(
            db[COLLECTIONS["security_findings"]].insert_one(
                {
                    "business_id": biz_id,
                    "asset_id": asset["id"],
                    "scan_id": "syn_1",
                    "finding_title": "Expired SSL Certificate on Portal",
                    "description": "TLS certificate expired 3 days ago.",
                    "severity": "High",
                    "cvss_score": 7.5,
                    "known_exploited": False,
                    "affected_service": "https/443",
                    "evidence": "notAfter expired",
                    "detection_source": "nuclei",
                    "first_detected_date": utc_now(),
                    "last_detected_date": utc_now(),
                    "validation_status": "confirmed",
                    "remediation_recommendation": "Renew TLS certificate immediately.",
                }
            ).inserted_id
        )
        f_hsts = str(
            db[COLLECTIONS["security_findings"]].insert_one(
                {
                    "business_id": biz_id,
                    "asset_id": asset["id"],
                    "scan_id": "syn_1",
                    "finding_title": "Missing HSTS Security Header",
                    "description": "Strict-Transport-Security missing.",
                    "severity": "Medium",
                    "affected_service": "https/443",
                    "evidence": "Missing header",
                    "detection_source": "nuclei",
                    "first_detected_date": utc_now(),
                    "last_detected_date": utc_now(),
                    "validation_status": "pending_validation",
                    "remediation_recommendation": "Add Strict-Transport-Security header.",
                }
            ).inserted_id
        )

        # Business Impact Simulator: 3 scenarios + financial assumptions + disclaimer
        sim = tc.post(
            "/api/business-impact/simulate",
            json={
                "business_id": biz_id,
                "scenario_name": "Renew SSL & Add HSTS",
                "remediated_finding_ids": [f_ssl],
                "estimated_daily_revenue": 5000,
                "employee_count": 25,
                "customer_count": 2000,
                "downtime_tolerance_hours": 2,
            },
        )
        assert sim.status_code == 201
        sim_body = sim.json()
        assert len(sim_body["scenario_levels"]) == 3
        assert sim_body["scenario_levels"][0]["scenario_level"] == "Low Impact Scenario"
        assert "illustrative" in sim_body["illustrative_disclaimer"].lower()
        assert len(sim_body["methodology_and_assumptions"]) >= 3

        # Overdue remediation task on f_ssl + Priority Advisor 7-part Q&A & 7/30/90 roadmap
        overdue_task = tc.post(
            "/api/remediation-tasks",
            json={
                "business_id": biz_id,
                "finding_id": f_ssl,
                "assigned_to_name": "IT Support",
                "due_date": (utc_now() - timedelta(days=2)).isoformat(),
            },
        )
        assert overdue_task.status_code == 201

        roadmap = tc.get(f"/api/priority-advisor/{biz_id}")
        assert roadmap.status_code == 200
        rm = roadmap.json()
        assert len(rm["quick_wins"]) >= 1
        assert len(rm["overdue_fixes"]) == 1
        assert "7_day" in rm["roadmap_7_30_90"]
        first_item = rm["items"][0]
        assert first_item["what_is_wrong"]
        assert first_item["why_it_matters"]
        assert first_item["how_to_fix"]
        assert first_item["how_to_verify"]

        # Create task for f_hsts & test Automated Remediation Verification (still_vulnerable -> verified_fixed)
        hsts_task_id = tc.post(
            "/api/remediation-tasks",
            json={"business_id": biz_id, "finding_id": f_hsts},
        ).json()["id"]

        monkeypatch.setattr(
            priority_advisor_service,
            "inspect_http_headers",
            lambda host: {
                "reachable": True,
                "present_security_headers": [],
                "missing_security_headers": ["strict-transport-security"],
            },
        )
        still_vuln = tc.post(f"/api/remediation-tasks/{hsts_task_id}/verify-check")
        assert still_vuln.status_code == 200
        assert still_vuln.json()["outcome"] == "still_vulnerable"

        monkeypatch.setattr(
            priority_advisor_service,
            "inspect_http_headers",
            lambda host: {
                "reachable": True,
                "present_security_headers": ["strict-transport-security"],
                "missing_security_headers": [],
            },
        )
        fixed = tc.post(f"/api/remediation-tasks/{hsts_task_id}/verify-check")
        assert fixed.status_code == 200
        assert fixed.json()["outcome"] == "verified_fixed"
        assert fixed.json()["task"]["status"] == "verified_resolved"
        assert len(fixed.json()["task"]["history"]) >= 3
        updated_finding = db[COLLECTIONS["security_findings"]].find_one(
            {"_id": parse_object_id(f_hsts, "finding")}
        )
        assert updated_finding["validation_status"] == "remediated"


def test_posture_change_detection_notifications_maturity_ai_fallback_and_pdf(
    isolated_upgrade_env: mongomock.Database,
) -> None:
    db = isolated_upgrade_env
    with TestClient(app) as tc:
        biz_id = _seed_and_login_client(tc, db, email="ciso@example.com")

        # Initial snapshot & posture
        p1 = tc.get(f"/api/security-posture/{biz_id}")
        assert p1.status_code == 200
        assert 0 <= p1.json()["current_score"] <= 100
        assert len(p1.json()["categories"]) == 7

        snap1 = tc.post(f"/api/exposure-monitoring/{biz_id}/snapshot")
        assert snap1.status_code == 200

        # Add a shadow asset + critical finding -> triggers notifications & snapshot diff
        db[COLLECTIONS["discovered_assets"]].insert_one(
            {
                "business_id": biz_id,
                "parent_domain": "harborbakery.example",
                "discovered_hostname": "vpn.harborbakery.example",
                "discovery_source": "owasp_amass_passive",
                "discovery_date": utc_now(),
                "last_seen_at": utc_now(),
                "review_status": "pending_review",
                "authorization_status": "pending_authorization",
                "in_asset_inventory": False,
                "exposed_services": [{"port": 22, "protocol": "tcp", "service_name": "ssh"}],
            }
        )
        db[COLLECTIONS["security_findings"]].insert_one(
            {
                "business_id": biz_id,
                "asset_id": "asset_x",
                "scan_id": "scan_x",
                "finding_title": "Exposed Admin Endpoint",
                "severity": "Critical",
                "cve_id": "CVE-2024-9999",
                "cvss_score": 9.8,
                "known_exploited": True,
                "affected_service": "https/443",
                "evidence": "HTTP 200",
                "detection_source": "nuclei",
                "first_detected_date": utc_now(),
                "last_detected_date": utc_now(),
                "validation_status": "confirmed",
                "remediation_recommendation": "Restrict admin endpoint.",
            }
        )

        snap2 = tc.post(f"/api/exposure-monitoring/{biz_id}/snapshot")
        assert snap2.status_code == 200

        diff = tc.get(f"/api/exposure-monitoring/{biz_id}/diff")
        assert diff.status_code == 200
        diff_data = diff.json()
        assert diff_data["has_previous_snapshot"] is True
        assert "vpn.harborbakery.example" in diff_data["newly_discovered_assets"]
        assert len(diff_data["new_security_findings"]) >= 1
        assert diff_data["risk_score_change"] < 0

        # Notifications auto-generated & status tracked
        notifs = tc.get(f"/api/notifications/{biz_id}")
        assert notifs.status_code == 200
        n_list = notifs.json()
        assert len(n_list) >= 3
        ack = tc.patch(
            f"/api/notifications/{n_list[0]['id']}",
            json={"status": "acknowledged"},
        )
        assert ack.status_code == 200
        assert ack.json()["status"] == "acknowledged"

        # Security Maturity Questionnaire
        mat = tc.post(
            "/api/security-maturity",
            json={
                "business_id": biz_id,
                "answers": [
                    {"domain_key": "domain_management", "score": 3},
                    {"domain_key": "website_security", "score": 2},
                    {"domain_key": "email_security", "score": 1},
                    {"domain_key": "asset_inventory", "score": 2},
                    {"domain_key": "vulnerability_management", "score": 2},
                    {"domain_key": "backup_practices", "score": 3},
                    {"domain_key": "incident_response", "score": 1},
                    {"domain_key": "security_monitoring", "score": 2},
                ],
            },
        )
        assert mat.status_code == 201
        assert mat.json()["maturity_level"] == "Developing"
        assert "self-reported" in mat.json()["technical_vs_questionnaire_note"].lower()

        # AI Assistant Offline Fallback Mode (grounded strictly in real DB records)
        ai_fb = tc.post(
            "/api/ai-assistant/chat",
            json={
                "business_id": biz_id,
                "message": "Do I have any forgotten internet-facing assets?",
                "allow_fallback": True,
            },
        )
        assert ai_fb.status_code == 200
        assert ai_fb.json()["fallback_used"] is True
        assert "vpn.harborbakery.example" in ai_fb.json()["reply"]

        # Executive Summary, Attack Surface Map & Upgraded PDF Report
        exec_sum = tc.get(f"/api/executive-summary/{biz_id}")
        assert exec_sum.status_code == 200
        assert exec_sum.json()["shadow_assets_identified"] >= 1

        amap = tc.get(f"/api/attack-surface-map/{biz_id}")
        assert amap.status_code == 200
        assert len(amap.json()["nodes"]) >= 3

        rep = tc.post(
            "/api/reports/generate",
            json={"business_id": biz_id, "report_type": "executive"},
        )
        assert rep.status_code == 201
        dl = tc.get(f"/api/reports/{rep.json()['id']}/download")
        assert dl.status_code == 200
        assert dl.content.startswith(b"%PDF-")
