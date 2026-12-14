from collections.abc import Generator
from datetime import timedelta

from fastapi.testclient import TestClient
import mongomock
import pytest

from app.authentication.jwt_handler import (
    ACCESS_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
    create_access_token,
    decode_token,
)
from app.authentication.password_handler import hash_password, verify_password
from app.database.connection import get_database
from app.main import app
from app.models.collections import COLLECTIONS, utc_now
from app.services import domain_service
from app.utils.bootstrap_admin import bootstrap_admin
from app.utils.config import get_settings
from app.utils.exceptions import UnauthorizedError


@pytest.fixture(autouse=True)
def isolated_backend(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[mongomock.Database, None, None]:
    monkeypatch.setenv(
        "JWT_SECRET_KEY", "test-only-jwt-secret-key-for-sentinelscope-32bytes"
    )
    monkeypatch.setenv("DATABASE_NAME", "sentinelscope_db")
    monkeypatch.setenv("JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30")
    get_settings.cache_clear()

    mock_client = mongomock.MongoClient()
    mock_db = mock_client["sentinelscope_db"]
    app.dependency_overrides[get_database] = lambda: mock_db

    yield mock_db

    app.dependency_overrides.clear()
    get_settings.cache_clear()
    mock_client.close()


def _new_client() -> TestClient:
    return TestClient(app)


def _register_and_login_client(
    tc: TestClient, *, name: str, email: str, password: str = "Sentinel123"
) -> dict:
    reg = tc.post(
        "/api/auth/register",
        json={
            "name": name,
            "email": email,
            "password": password,
            "organization_name": f"{name} Org",
        },
    )
    assert reg.status_code == 201
    reg_body = reg.json()
    assert reg_body["user"]["role"] == "client"
    assert "password_hash" not in reg_body["user"]

    login = tc.post(
        "/api/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200
    assert ACCESS_COOKIE_NAME in login.cookies
    assert REFRESH_COOKIE_NAME in login.cookies
    return login.json()["user"]


def test_password_hashing_and_jwt_expiration() -> None:
    hashed = hash_password("Sentinel123")
    assert hashed != "Sentinel123"
    assert verify_password("Sentinel123", hashed) is True
    assert verify_password("WrongPass123", hashed) is False

    valid_token = create_access_token(subject="user1", role="client")
    decoded = decode_token(valid_token, expected_type="access")
    assert decoded["sub"] == "user1"
    assert decoded["role"] == "client"

    expired_token = create_access_token(
        subject="user1",
        role="client",
        expires_delta=timedelta(seconds=-5),
    )
    with pytest.raises(UnauthorizedError):
        decode_token(expired_token, expected_type="access")


def test_auth_lifecycle_refresh_logout_and_role_escalation_prevention(
    isolated_backend: mongomock.Database,
) -> None:
    tc = _new_client()

    # Unauthenticated /api/auth/me returns 401
    assert tc.get("/api/auth/me").status_code == 401

    # Public registration ignores privileged role injection and creates client
    reg = tc.post(
        "/api/auth/register",
        json={
            "name": "Client One",
            "email": "client1@example.com",
            "password": "Password123",
            "role": "admin",
        },
    )
    assert reg.status_code == 201
    assert reg.json()["user"]["role"] == "client"
    assert ACCESS_COOKIE_NAME in reg.cookies
    assert REFRESH_COOKIE_NAME in reg.cookies
    reg_cookies_header = ";".join(reg.headers.get_list("set-cookie")).lower()
    assert "samesite=lax" in reg_cookies_header
    assert tc.get("/api/auth/me").status_code == 200

    from app.routes.auth import _cookie_samesite

    assert _cookie_samesite(False) == "lax"
    assert _cookie_samesite(True) == "none"

    # Duplicate email fails with 409
    dup = tc.post(
        "/api/auth/register",
        json={
            "name": "Client Clone",
            "email": "client1@example.com",
            "password": "Password123",
        },
    )
    assert dup.status_code == 409

    # Wrong password returns 401 and logs failed login without secrets
    bad_login = tc.post(
        "/api/auth/login",
        json={"email": "client1@example.com", "password": "WrongPassword123"},
    )
    assert bad_login.status_code == 401

    # Valid login sets HttpOnly cookies and /me works
    ok_login = tc.post(
        "/api/auth/login",
        json={"email": "client1@example.com", "password": "Password123"},
    )
    assert ok_login.status_code == 200
    me = tc.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == "client1@example.com"
    assert "password_hash" not in me.json()

    # Refresh token rotates access token
    refreshed = tc.post("/api/auth/refresh")
    assert refreshed.status_code == 200
    assert refreshed.json()["user"]["email"] == "client1@example.com"

    # Logout clears cookies and blocks subsequent /me
    logged_out = tc.post("/api/auth/logout")
    assert logged_out.status_code == 200
    assert tc.get("/api/auth/me").status_code == 401

    # Audit logs exist and contain no passwords/tokens
    logs = list(isolated_backend[COLLECTIONS["audit_logs"]].find({}))
    assert len(logs) >= 4
    for log_entry in logs:
        meta = log_entry.get("metadata", {})
        assert "password" not in meta
        assert "access_token" not in meta


def test_business_domain_dns_verification_and_asset_crud_with_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tc_a = _new_client()
    tc_b = _new_client()

    user_a = _register_and_login_client(
        tc_a, name="Client A", email="clienta@smb.io"
    )
    _register_and_login_client(tc_b, name="Client B", email="clientb@smb.io")

    # Self-read user profile works; cross-user read blocked
    assert tc_a.get(f'/api/users/{user_a["id"]}').status_code == 200
    assert tc_b.get(f'/api/users/{user_a["id"]}').status_code == 403

    # Client A creates business
    biz_res = tc_a.post(
        "/api/businesses",
        json={
            "business_name": "Northstar Retail LLC",
            "primary_domain": "northstarretail.com",
            "industry": "Retail & E-Commerce",
            "business_size": "11–50 employees (Small)",
            "country": "United States",
            "description": "Small business online retail storefront.",
            "IT_team_availability": "Outsourced / Part-time IT support",
            "important_services": ["Public Website / Storefront"],
        },
    )
    assert biz_res.status_code == 201
    biz = biz_res.json()
    biz_id = biz["id"]

    # Client B cannot read, update, or delete Client A's business
    assert tc_b.get(f"/api/businesses/{biz_id}").status_code == 403
    assert (
        tc_b.put(
            f"/api/businesses/{biz_id}", json={"business_name": "Hijack"}
        ).status_code
        == 403
    )
    assert tc_b.delete(f"/api/businesses/{biz_id}").status_code == 403
    assert tc_b.get("/api/businesses").json() == []

    # Invalid ObjectId & missing business return 400 and 404
    assert tc_a.get("/api/businesses/not-an-objectid").status_code == 400
    assert (
        tc_a.get("/api/businesses/507f1f77bcf86cd799439011").status_code == 404
    )

    # Client A updates business
    upd_biz = tc_a.put(
        f"/api/businesses/{biz_id}",
        json={"business_name": "Northstar Commerce Inc"},
    )
    assert upd_biz.status_code == 200
    assert upd_biz.json()["business_name"] == "Northstar Commerce Inc"

    # Domain workflow: starts unverified; failed DNS check stays pending_dns
    dom_add = tc_a.post(
        "/api/domains",
        json={
            "business_id": biz_id,
            "domain_name": "shop.northstarretail.com",
            "domain_type": "additional",
            "verification_method": "dns_txt",
        },
    )
    assert dom_add.status_code == 201
    dom = dom_add.json()
    assert dom["verification_status"] == "unverified"

    monkeypatch.setattr(
        domain_service, "_lookup_dns_txt_records", lambda _host: []
    )
    failed_verify = tc_a.post(f'/api/domains/{dom["id"]}/verify')
    assert failed_verify.status_code == 200
    assert failed_verify.json()["verified"] is False
    assert (
        failed_verify.json()["domain"]["verification_status"] == "pending_dns"
    )

    # Matching DNS TXT token marks domain verified
    monkeypatch.setattr(
        domain_service,
        "_lookup_dns_txt_records",
        lambda _host: [dom["txt_record_value"]],
    )
    ok_verify = tc_a.post(f'/api/domains/{dom["id"]}/verify')
    assert ok_verify.status_code == 200
    assert ok_verify.json()["verified"] is True
    assert ok_verify.json()["domain"]["verification_status"] == "verified"

    # Updating domain_name resets verification back to unverified
    upd_dom = tc_a.put(
        f'/api/domains/{dom["id"]}',
        json={"domain_name": "checkout.northstarretail.com"},
    )
    assert upd_dom.status_code == 200
    assert upd_dom.json()["verification_status"] == "unverified"

    # Client B cannot access or delete Client A's domain
    assert tc_b.get(f'/api/domains/{dom["id"]}').status_code == 403
    assert tc_b.delete(f'/api/domains/{dom["id"]}').status_code == 403

    # Delete non-primary domain succeeds
    assert tc_a.delete(f'/api/domains/{dom["id"]}').status_code == 200

    # Asset CRUD + search, filtering, and pagination
    a1 = tc_a.post(
        "/api/assets",
        json={
            "business_id": biz_id,
            "asset_name": "portal.northstarretail.com",
            "asset_type": "Subdomain",
            "purpose": "Customer login portal",
            "importance": "Critical",
            "authorization_status": "Owned & Authorized",
            "description": "Primary customer web portal",
        },
    )
    assert a1.status_code == 201
    a2 = tc_a.post(
        "/api/assets",
        json={
            "business_id": biz_id,
            "asset_name": "203.0.113.10",
            "asset_type": "IP address",
            "purpose": "Branch gateway IP",
            "importance": "Low",
            "authorization_status": "Authorized Third-Party",
            "description": "",
        },
    )
    assert a2.status_code == 201

    search_res = tc_a.get(
        f"/api/assets/business/{biz_id}?search=portal&importance=Critical&page=1&page_size=1"
    )
    assert search_res.status_code == 200
    assert search_res.json()["total"] == 1
    assert search_res.json()["items"][0]["asset_name"] == "portal.northstarretail.com"

    # Client B cannot read, edit, or delete Client A's assets
    asset_id = a1.json()["id"]
    assert tc_b.get(f"/api/assets/business/{biz_id}").status_code == 403
    assert tc_b.get(f"/api/assets/{asset_id}").status_code == 403
    assert tc_b.put(f"/api/assets/{asset_id}", json={"importance": "Low"}).status_code == 403
    assert tc_b.delete(f"/api/assets/{asset_id}").status_code == 403

    # Client A updates and deletes asset, then deletes business
    assert (
        tc_a.put(
            f"/api/assets/{asset_id}", json={"purpose": "Updated portal"}
        ).status_code
        == 200
    )
    assert tc_a.delete(f"/api/assets/{asset_id}").status_code == 200
    assert tc_a.delete(f"/api/businesses/{biz_id}").status_code == 200


def test_admin_rbac_analyst_assignment_and_scope_isolation(
    isolated_backend: mongomock.Database,
) -> None:
    # Bootstrap initial Admin securely (no hardcoded public credential route)
    isolated_backend[COLLECTIONS["users"]].insert_one(
        {
            "name": "Root Admin",
            "email": "admin@sentinelscope.com",
            "password_hash": hash_password("AdminPass123"),
            "role": "admin",
            "is_active": True,
            "created_at": utc_now(),
        }
    )

    tc_admin = _new_client()
    tc_client = _new_client()
    tc_analyst = _new_client()

    # Client cannot access Admin endpoints
    _register_and_login_client(tc_client, name="Owner", email="owner@biz.io")
    assert tc_client.get("/api/admin/overview").status_code == 403
    assert tc_client.get("/api/admin/audit-logs").status_code == 403

    # Admin logs in and provisions a Security Analyst
    admin_login = tc_admin.post(
        "/api/auth/login",
        json={"email": "admin@sentinelscope.com", "password": "AdminPass123"},
    )
    assert admin_login.status_code == 200

    analyst_create = tc_admin.post(
        "/api/admin/users",
        json={
            "name": "Sam Analyst",
            "email": "sam.analyst@sentinelscope.com",
            "password": "AnalystPass123",
            "role": "analyst",
        },
    )
    assert analyst_create.status_code == 201
    analyst_id = analyst_create.json()["id"]

    # Client creates a business
    biz = tc_client.post(
        "/api/businesses",
        json={
            "business_name": "Apex Bakery",
            "primary_domain": "apexbakery.com",
            "industry": "Hospitality & Food Services",
            "business_size": "1–10 employees (Micro)",
            "country": "Canada",
            "description": "Artisanal bakery online ordering.",
            "IT_team_availability": "No dedicated IT staff",
            "important_services": ["Public Website / Storefront"],
        },
    ).json()

    # Analyst logs in: before assignment, cannot access Apex Bakery
    assert (
        tc_analyst.post(
            "/api/auth/login",
            json={
                "email": "sam.analyst@sentinelscope.com",
                "password": "AnalystPass123",
            },
        ).status_code
        == 200
    )
    assert tc_analyst.get("/api/businesses").json() == []
    assert tc_analyst.get(f'/api/businesses/{biz["id"]}').status_code == 403
    assert tc_analyst.get("/api/admin/users").status_code == 403

    # Admin assigns Analyst to Apex Bakery
    assign = tc_admin.post(
        f'/api/admin/businesses/{biz["id"]}/assign-analyst',
        json={"analyst_ids": [analyst_id]},
    )
    assert assign.status_code == 200
    assert analyst_id in assign.json()["assigned_analyst_ids"]

    # Analyst can now read assigned business & domains, but CANNOT mutate client business/assets
    assert len(tc_analyst.get("/api/businesses").json()) == 1
    assert tc_analyst.get(f'/api/businesses/{biz["id"]}').status_code == 200
    assert (
        tc_analyst.get(f'/api/domains/business/{biz["id"]}').status_code == 200
    )
    assert (
        tc_analyst.put(
            f'/api/businesses/{biz["id"]}', json={"business_name": "Edited"}
        ).status_code
        == 403
    )

    # Admin overview & audit logs reflect real counts and events
    overview = tc_admin.get("/api/admin/overview").json()
    assert overview["total_users"] == 3
    assert overview["total_businesses"] == 1
    assert overview["total_analysts"] == 1
    assert overview["total_scans"] == 0

    audit_res = tc_admin.get("/api/admin/audit-logs?page=1&page_size=25")
    assert audit_res.status_code == 200
    actions = [item["action"] for item in audit_res.json()["items"]]
    assert "analysts_assigned" in actions
    assert "admin_user_created" in actions
