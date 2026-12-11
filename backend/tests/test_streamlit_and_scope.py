from pathlib import Path
import socket

from fastapi.testclient import TestClient
import mongomock
import pytest
from streamlit.testing.v1 import AppTest

from app.authentication.password_handler import hash_password
from app.database.connection import get_database
from app.main import app
from app.models.collections import COLLECTIONS, utc_now
from app.services import scope_validator
from app.utils.config import get_settings


def test_streamlit_app_renders_demo_workspace_and_modules(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Verify Streamlit Community Cloud entrypoint renders and navigates all key modules cleanly."""
    monkeypatch.setenv("MONGODB_URI", "")
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-jwt-secret-key-for-sentinelscope-32bytes")
    monkeypatch.setenv("REPORTS_STORAGE_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    get_settings.cache_clear()

    streamlit_path = Path(__file__).resolve().parents[2] / "streamlit_app.py"
    at = AppTest.from_file(str(streamlit_path), default_timeout=20)
    at.run()
    assert not at.exception

    # Enter synthetic demo workspace
    enter_btn = next(
        b for b in at.button if "Synthetic Demo Workspace" in str(b.label)
    )
    enter_btn.click().run()
    assert not at.exception
    assert any("Security Posture Score" in str(m.label) for m in at.metric)

    # Walk key Streamlit modules and ensure zero runtime exceptions
    nav_radio = next(r for r in at.sidebar.radio if "Navigation" in str(r.label))
    for target in (
        "Shadow Asset Detection",
        "Business Impact Simulator",
        "Security Fix Priority Advisor",
        "AI Security Assistant",
        "Security Posture Score",
        "Change Detection",
        "Remediation Center",
        "Security Maturity Assessment",
        "Notifications",
        "Executive Reports",
    ):
        nav_radio.set_value(target).run()
        assert not at.exception, f"Streamlit raised exception on page '{target}': {at.exception}"

    # Verify ReportLab PDF generation button on Executive Reports
    gen_btn = next(b for b in at.button if "Generate PDF Report" in str(b.label))
    gen_btn.click().run()
    assert not at.exception


def test_scans_restricted_strictly_to_verified_authorized_assets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Confirm passive discovery and active scans reject unverified domains, unapproved assets, and private IPs."""
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-jwt-secret-key-for-sentinelscope-32bytes")
    monkeypatch.setenv("DATABASE_NAME", "sentinelscope_db")
    monkeypatch.setenv("REPORTS_STORAGE_DIR", str(tmp_path / "reports"))
    get_settings.cache_clear()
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

    try:
        mock_db[COLLECTIONS["users"]].insert_one(
            {
                "name": "Scope Tester",
                "email": "scope@example.com",
                "password_hash": hash_password("Sentinel123"),
                "role": "client",
                "is_active": True,
                "created_at": utc_now(),
            }
        )
        with TestClient(app) as tc:
            assert tc.post("/api/auth/login", json={"email": "scope@example.com", "password": "Sentinel123"}).status_code == 200
            biz = tc.post(
                "/api/businesses",
                json={
                    "business_name": "Scope Corp",
                    "primary_domain": "scopecorp.example",
                    "industry": "Technology",
                    "business_size": "1-10 employees",
                    "country": "United States",
                    "description": "Scope validation test company.",
                    "IT_team_availability": "Dedicated IT",
                    "important_services": ["Web"],
                },
            ).json()
            biz_id = biz["id"]

            unverified_dom = mock_db[COLLECTIONS["domains"]].find_one({"business_id": biz_id})
            assert unverified_dom is not None
            dom_id = str(unverified_dom["_id"])

            # 1. Discovery blocked on unverified domain
            r1 = tc.post("/api/scans/discovery", json={"business_id": biz_id, "domain_id": dom_id})
            assert r1.status_code == 403

            # Verify domain now
            mock_db[COLLECTIONS["domains"]].update_one(
                {"_id": unverified_dom["_id"]},
                {"$set": {"verification_status": "verified", "verified_at": utc_now()}},
            )

            # 2. Unapproved discovered asset blocked from active service/vuln scan
            disc_id = str(
                mock_db[COLLECTIONS["discovered_assets"]].insert_one(
                    {
                        "business_id": biz_id,
                        "parent_domain": "scopecorp.example",
                        "discovered_hostname": "unapproved.scopecorp.example",
                        "review_status": "pending_review",
                        "authorization_status": "pending_authorization",
                        "in_asset_inventory": False,
                        "discovery_date": utc_now(),
                    }
                ).inserted_id
            )
            r2 = tc.post(
                "/api/scans/service-assessment",
                json={"business_id": biz_id, "asset_id": disc_id, "asset_source": "discovered"},
            )
            assert r2.status_code == 403

            # 3. Private IP / out-of-scope domain blocked from active scan
            priv_asset = tc.post(
                "/api/assets",
                json={
                    "business_id": biz_id,
                    "asset_name": "192.168.1.50",
                    "asset_type": "IP address",
                    "purpose": "Internal",
                    "importance": "High",
                    "authorization_status": "Owned & Authorized",
                },
            ).json()
            r3 = tc.post(
                "/api/scans/vulnerability-assessment",
                json={"business_id": biz_id, "asset_id": priv_asset["id"], "asset_source": "inventory"},
            )
            assert r3.status_code == 403

            # 4. Out-of-scope domain in inventory blocked from active scan
            ext_asset = tc.post(
                "/api/assets",
                json={
                    "business_id": biz_id,
                    "asset_name": "unauthorized-other.example",
                    "asset_type": "Subdomain",
                    "purpose": "External",
                    "importance": "Low",
                    "authorization_status": "Owned & Authorized",
                },
            ).json()
            r4 = tc.post(
                "/api/scans/service-assessment",
                json={"business_id": biz_id, "asset_id": ext_asset["id"], "asset_source": "inventory"},
            )
            assert r4.status_code == 403
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()
        mock_client.close()
