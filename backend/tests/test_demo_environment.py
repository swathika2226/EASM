from collections.abc import Generator
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import mongomock
import pytest

from app.authentication.password_handler import hash_password
from app.database.connection import get_database
from app.main import app
from app.models.collections import COLLECTIONS, utc_now
from app.services import ai_assistant_service
from app.utils.config import get_settings


@pytest.fixture(autouse=True)
def isolated_demo_env(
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

    mock_client = mongomock.MongoClient()
    mock_db = mock_client["sentinelscope_db"]
    app.dependency_overrides[get_database] = lambda: mock_db

    yield mock_db

    app.dependency_overrides.clear()
    get_settings.cache_clear()
    mock_client.close()


def _seed_client(db: mongomock.Database, email: str, name: str) -> str:
    res = db[COLLECTIONS["users"]].insert_one(
        {
            "name": name,
            "email": email,
            "password_hash": hash_password("Sentinel123"),
            "role": "client",
            "is_active": True,
            "created_at": utc_now(),
        }
    )
    return str(res.inserted_id)


def test_five_demo_businesses_seed_idempotency_real_business_protection_and_isolation(
    isolated_demo_env: mongomock.Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = isolated_demo_env
    _seed_client(db, "alice@example.com", "Alice RealOwner")
    _seed_client(db, "bob@example.com", "Bob OtherOwner")

    with TestClient(app) as tc_a, TestClient(app) as tc_b:
        assert tc_a.post(
            "/api/auth/login",
            json={"email": "alice@example.com", "password": "Sentinel123"},
        ).status_code == 200
        assert tc_b.post(
            "/api/auth/login",
            json={"email": "bob@example.com", "password": "Sentinel123"},
        ).status_code == 200

        # Alice creates a REAL business BEFORE seeding demo environment
        real_res = tc_a.post(
            "/api/businesses",
            json={
                "business_name": "Alice Real Bakery",
                "primary_domain": "alicebakery.invalid",
                "industry": "Hospitality & Food Services",
                "business_size": "1–10 employees (Micro)",
                "country": "India",
                "description": "Real business workspace belonging strictly to Alice.",
                "IT_team_availability": "No dedicated IT staff",
                "important_services": ["Storefront Website"],
                "downtime_sensitivity": "Medium",
                "customer_data_sensitivity": "Moderate",
                "compliance_obligations": [],
                "daily_operating_hours": "Business Hours (8x5)",
            },
        )
        assert real_res.status_code == 201
        real_biz_id = real_res.json()["id"]
        assert real_res.json()["is_demo"] is False

        # Alice seeds the 5 demo businesses (1st run)
        seed1 = tc_a.post("/api/demo/seed")
        assert seed1.status_code == 200
        assert seed1.json()["businesses_count"] == 5

        # Idempotency: 2nd seed run creates 0 duplicate businesses or records
        seed2 = tc_a.post("/api/demo/seed")
        assert seed2.status_code == 200
        assert all(b["created_new"] is False for b in seed2.json()["businesses"])

        alice_businesses = tc_a.get("/api/businesses").json()
        assert len(alice_businesses) == 6  # 1 real + 5 demo

        real_check = next(b for b in alice_businesses if b["id"] == real_biz_id)
        assert real_check["business_name"] == "Alice Real Bakery"
        assert real_check["is_demo"] is False

        # Bob sees 0 of Alice's businesses and gets 403 accessing Alice's demo business
        assert tc_b.get("/api/businesses").json() == []
        beacon_biz = next(
            b for b in alice_businesses if b["business_name"] == "Beacon Clinic"
        )
        assert tc_b.get(f"/api/businesses/{beacon_biz['id']}").status_code == 403
        assert tc_b.get(f"/api/security-posture/{beacon_biz['id']}").status_code == 403

        # Verify every expected field across all 5 demo businesses
        expected_profiles = {
            "Beacon Clinic": ("Healthcare", "51–200 employees", "India", "Small IT team", "High", "High", "24x7", "beacon-clinic.example.com"),
            "GreenMart": ("Retail & E-Commerce", "51–200 employees", "India", "No dedicated IT staff", "High", "Moderate", "Business Hours (8x5)", "greenmart.example.org"),
            "QuickBite": ("Food Delivery", "11–50 employees", "India", "Small IT team", "High", "High", "24x7", "quickbite.example.net"),
            "EduBridge": ("Education", "51–200 employees", "India", "Dedicated IT team", "Medium", "High", "Business Hours (8x5)", "edubridge.example.com"),
            "FinTrust": ("Financial Services", "201–500 employees", "India", "Dedicated IT team", "Critical", "Critical", "24x7", "fintrust.example.org"),
        }

        posture_scores: dict[str, int] = {}
        for bname, exp in expected_profiles.items():
            biz = next(b for b in alice_businesses if b["business_name"] == bname)
            bid = biz["id"]
            assert biz["is_demo"] is True
            assert (
                biz["industry"],
                biz["business_size"],
                biz["country"],
                biz["IT_team_availability"],
                biz["downtime_sensitivity"],
                biz["customer_data_sensitivity"],
                biz["daily_operating_hours"],
                biz["primary_domain"],
            ) == exp

            # Verify every module has isolated records strictly belonging to bid
            domains = tc_a.get(f"/api/domains/business/{bid}").json()
            assert len(domains) >= 1
            assert domains[0]["verification_status"] == "unverified"
            # Cannot verify reserved demo domain
            assert tc_a.post(f"/api/domains/{domains[0]['id']}/verify").status_code == 403

            assets = tc_a.get(f"/api/assets/business/{bid}").json()["items"]
            assert len(assets) >= 5
            assert all(a["business_id"] == bid for a in assets)

            shadows = tc_a.get(f"/api/shadow-assets?business_id={bid}").json()["items"]
            assert len(shadows) >= 3
            assert all(s["business_id"] == bid for s in shadows)

            findings = tc_a.get(f"/api/findings?business_id={bid}").json()["items"]
            assert len(findings) >= 5
            assert all(f["business_id"] == bid for f in findings)
            cve_linked = [f["cve_id"] for f in findings if f.get("cve_id")]
            assert len(cve_linked) >= 2
            # Cached CVE resolves cleanly
            cve_res = tc_a.get(f"/api/cves/{cve_linked[0]}")
            assert cve_res.status_code == 200
            assert "DEMO REFERENCE" in cve_res.json()["description"]

            amap = tc_a.get(f"/api/attack-surface-map/{bid}").json()
            assert amap["summary"]["verified_assets"] >= 5
            assert amap["summary"]["shadow_assets"] >= 3

            impact = tc_a.get(f"/api/business-impact/{bid}").json()
            assert impact["active_findings_count"] >= 4
            assert len(tc_a.get(f"/api/business-impact/history/{bid}").json()) >= 1

            priority = tc_a.get(f"/api/priority-advisor/{bid}").json()
            assert len(priority["items"]) >= 4

            maturity = tc_a.get(f"/api/security-maturity/{bid}").json()
            assert len(maturity["domain_scores"]) == 8

            posture = tc_a.get(f"/api/security-posture/{bid}?record_snapshot=false").json()
            posture_scores[bname] = posture["current_score"]

            mon = tc_a.get(f"/api/exposure-monitoring/{bid}").json()
            assert mon["total_scans_completed"] >= 3
            diff = tc_a.get(f"/api/exposure-monitoring/{bid}/diff").json()
            assert diff["has_previous_snapshot"] is True

            tasks = tc_a.get(f"/api/remediation-tasks?business_id={bid}").json()
            assert len(tasks) >= 3
            assert all(t["business_id"] == bid for t in tasks)

            notifs = tc_a.get(f"/api/notifications/{bid}").json()
            assert len(notifs) >= 3
            assert all(n["business_id"] == bid for n in notifs)

            scans = tc_a.get(f"/api/scans/business/{bid}").json()
            assert len(scans) >= 3
            assert all(s["business_id"] == bid for s in scans)

            reports = tc_a.get(f"/api/reports?business_id={bid}").json()
            assert len(reports) >= 1
            dl = tc_a.get(f"/api/reports/{reports[0]['id']}/download")
            assert dl.status_code == 200
            assert dl.content.startswith(b"%PDF-1.")

            # Active scanning is blocked on demo businesses
            assert (
                tc_a.post(
                    "/api/scans/discovery",
                    json={"business_id": bid, "domain_id": domains[0]["id"]},
                ).status_code
                == 403
            )
            assert (
                tc_a.post(
                    "/api/scans/service-assessment",
                    json={
                        "business_id": bid,
                        "asset_id": assets[0]["id"],
                        "asset_source": "inventory",
                    },
                ).status_code
                == 403
            )

            # Deep shadow check runs in demo_simulated mode (no network calls)
            deep = tc_a.post(
                f"/api/shadow-assets/business/{bid}/analyze",
                json={"business_id": bid},
            )
            assert deep.status_code == 200
            assert deep.json().get("mode") == "demo_simulated"

            # AI Assistant uses only the selected business's DB evidence
            ai_res = tc_a.post(
                "/api/ai-assistant/chat",
                json={
                    "business_id": bid,
                    "message": "What are my biggest findings and shadow assets?",
                    "allow_fallback": True,
                },
            )
            assert ai_res.status_code == 200
            assert bname in ai_res.json()["reply"]
            for other_name in expected_profiles:
                if other_name != bname:
                    assert other_name not in ai_res.json()["reply"]

        # Bob seeds his own demo businesses and clears only his own; Alice's data remains intact
        assert tc_b.post("/api/demo/seed").status_code == 200
        assert len(tc_b.get("/api/businesses").json()) == 5
        assert tc_b.delete("/api/demo/seed").json()["removed_businesses"] == 5
        assert tc_b.get("/api/businesses").json() == []
        assert len(tc_a.get("/api/businesses").json()) == 6

        # Alice clears her demo businesses; her REAL business stays untouched
        clr = tc_a.delete("/api/demo/seed")
        assert clr.status_code == 200
        assert clr.json()["removed_businesses"] == 5
        remaining = tc_a.get("/api/businesses").json()
        assert len(remaining) == 1
        assert remaining[0]["id"] == real_biz_id
        assert remaining[0]["business_name"] == "Alice Real Bakery"
