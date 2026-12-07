from collections.abc import Generator
import socket

from fastapi.testclient import TestClient
import mongomock
import pytest

from app.authentication.password_handler import hash_password
from app.database.connection import get_database
from app.main import app
from app.models.collections import COLLECTIONS, parse_object_id, utc_now
from app.services import nvd_service, scan_service, scope_validator
from app.services.scanners.amass_runner import parse_amass_output
from app.services.scanners.base import ScannerUnavailableError
from app.services.scanners.nmap_runner import parse_nmap_xml
from app.services.scanners.nuclei_runner import parse_nuclei_jsonl
from app.utils.config import get_settings


class _ImmediateExecutor:
    """Deterministic synchronous executor for unit/integration tests."""

    def submit(self, fn, *args, **kwargs):
        fn(*args, **kwargs)


@pytest.fixture(autouse=True)
def isolated_backend(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[mongomock.Database, None, None]:
    monkeypatch.setenv(
        "JWT_SECRET_KEY", "test-only-jwt-secret-key-for-sentinelscope-32bytes"
    )
    monkeypatch.setenv("DATABASE_NAME", "sentinelscope_db")
    get_settings.cache_clear()

    mock_client = mongomock.MongoClient()
    mock_db = mock_client["sentinelscope_db"]
    app.dependency_overrides[get_database] = lambda: mock_db
    monkeypatch.setattr(scan_service, "_get_executor", lambda: _ImmediateExecutor())

    yield mock_db

    app.dependency_overrides.clear()
    get_settings.cache_clear()
    mock_client.close()


def _register_and_login_client(
    tc: TestClient, *, name: str, email: str, password: str = "Sentinel123"
) -> dict:
    res = tc.post(
        "/api/auth/register",
        json={"name": name, "email": email, "password": password},
    )
    assert res.status_code == 201
    login = tc.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    return login.json()["user"]


def _seed_business_and_verified_domain(
    tc: TestClient, db: mongomock.Database, *, domain: str = "northstar.example"
) -> tuple[str, str]:
    biz = tc.post(
        "/api/businesses",
        json={
            "business_name": "Northstar Retail",
            "primary_domain": domain,
            "industry": "Retail & E-Commerce",
            "business_size": "11–50 employees (Small)",
            "country": "United States",
            "description": "Authorized test storefront.",
            "IT_team_availability": "Small internal IT team (1–3)",
            "important_services": ["Public Website / Storefront"],
        },
    ).json()
    domains = tc.get(f'/api/domains/business/{biz["id"]}').json()
    dom_id = domains[0]["id"]
    db[COLLECTIONS["domains"]].update_one(
        {"_id": parse_object_id(dom_id, "domain")},
        {"$set": {"verification_status": "verified", "verified_at": utc_now()}},
    )
    return biz["id"], dom_id


def test_scanner_parsers_handle_deduplication_xml_and_jsonl() -> None:
    amass_raw = """
    api.northstar.example
    API.NORTHSTAR.EXAMPLE.
    portal.northstar.example
    unrelated-attacker.com
    """
    hosts = parse_amass_output(amass_raw, "northstar.example")
    assert hosts == ["api.northstar.example", "portal.northstar.example"]

    nmap_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <ports>
          <port protocol="tcp" portid="443">
            <state state="open"/>
            <service name="https" product="nginx" version="1.18.0"/>
          </port>
          <port protocol="tcp" portid="22">
            <state state="closed"/>
            <service name="ssh"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    services = parse_nmap_xml(nmap_xml)
    assert len(services) == 1
    assert services[0]["port"] == 443
    assert services[0]["product"] == "nginx"
    assert services[0]["version"] == "1.18.0"

    nuclei_jsonl = (
        '{"template-id":"http-missing-security-headers","matched-at":"https://portal.northstar.example",'
        '"matcher-name":"x-frame-options","info":{"name":"Missing X-Frame-Options Header","severity":"info",'
        '"description":"Missing framing protection","metadata":{"version":"1.2.0"}}}\n'
    )
    parsed_findings = parse_nuclei_jsonl(nuclei_jsonl)
    assert len(parsed_findings) == 1
    assert parsed_findings[0]["severity"] == "Informational"
    assert parsed_findings[0]["template_version"] == "1.2.0"


def test_scope_validator_blocks_internal_metadata_and_unverified_targets(
    isolated_backend: mongomock.Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tc = TestClient(app)
    _register_and_login_client(tc, name="Client", email="owner@northstar.example")

    biz = tc.post(
        "/api/businesses",
        json={
            "business_name": "Northstar Retail",
            "primary_domain": "northstar.example",
            "industry": "Retail & E-Commerce",
            "business_size": "11–50 employees (Small)",
            "country": "United States",
            "description": "Authorized test storefront.",
            "IT_team_availability": "Small internal IT team (1–3)",
            "important_services": ["Public Website / Storefront"],
        },
    ).json()
    dom_id = tc.get(f'/api/domains/business/{biz["id"]}').json()[0]["id"]

    # Unverified domain blocked from discovery
    unverified_scan = tc.post(
        "/api/scans/discovery",
        json={"business_id": biz["id"], "domain_id": dom_id},
    )
    assert unverified_scan.status_code == 403

    # Verify domain now
    isolated_backend[COLLECTIONS["domains"]].update_one(
        {"_id": parse_object_id(dom_id, "domain")},
        {"$set": {"verification_status": "verified", "verified_at": utc_now()}},
    )

    # Block private IP, loopback, and cloud metadata IP
    for forbidden_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254"):
        bad_asset = tc.post(
            "/api/assets",
            json={
                "business_id": biz["id"],
                "asset_name": forbidden_ip,
                "asset_type": "IP address",
                "purpose": "Invalid internal target",
                "importance": "Low",
                "authorization_status": "Owned & Authorized",
            },
        ).json()
        res = tc.post(
            "/api/scans/service-assessment",
            json={
                "business_id": biz["id"],
                "asset_id": bad_asset["id"],
                "asset_source": "inventory",
            },
        )
        assert res.status_code == 403

    # Block DNS rebinding (domain resolving to private 192.168.1.10)
    monkeypatch.setattr(
        scope_validator.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 0))
        ],
    )
    sub_asset = tc.post(
        "/api/assets",
        json={
            "business_id": biz["id"],
            "asset_name": "rebind.northstar.example",
            "asset_type": "Subdomain",
            "purpose": "Test DNS rebinding guard",
            "importance": "High",
            "authorization_status": "Owned & Authorized",
        },
    ).json()
    rebind_scan = tc.post(
        "/api/scans/vulnerability-assessment",
        json={
            "business_id": biz["id"],
            "asset_id": sub_asset["id"],
            "asset_source": "inventory",
        },
    )
    assert rebind_scan.status_code == 403


def test_discovery_approval_nmap_nuclei_nvd_findings_and_rbac(
    isolated_backend: mongomock.Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Seed Admin and Analyst
    isolated_backend[COLLECTIONS["users"]].insert_one(
        {
            "name": "Admin User",
            "email": "admin@sentinelscope.com",
            "password_hash": hash_password("AdminPass123"),
            "role": "admin",
            "is_active": True,
            "created_at": utc_now(),
        }
    )
    analyst_id = str(
        isolated_backend[COLLECTIONS["users"]]
        .insert_one(
            {
                "name": "Analyst User",
                "email": "analyst@sentinelscope.com",
                "password_hash": hash_password("AnalystPass123"),
                "role": "analyst",
                "is_active": True,
                "created_at": utc_now(),
            }
        )
        .inserted_id
    )

    tc_client = TestClient(app)
    tc_other = TestClient(app)
    tc_analyst = TestClient(app)
    tc_admin = TestClient(app)

    _register_and_login_client(
        tc_client, name="Owner", email="owner@northstar.example"
    )
    _register_and_login_client(
        tc_other, name="Other", email="other@rival.example"
    )
    tc_admin.post(
        "/api/auth/login",
        json={"email": "admin@sentinelscope.com", "password": "AdminPass123"},
    )
    tc_analyst.post(
        "/api/auth/login",
        json={"email": "analyst@sentinelscope.com", "password": "AnalystPass123"},
    )

    biz_id, dom_id = _seed_business_and_verified_domain(
        tc_client, isolated_backend
    )

    # Assign analyst to business
    tc_admin.post(
        f"/api/admin/businesses/{biz_id}/assign-analyst",
        json={"analyst_ids": [analyst_id]},
    )

    # Mock public DNS resolution (93.184.216.34)
    monkeypatch.setattr(
        scope_validator.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )

    # Register existing asset to verify inventory comparison
    tc_client.post(
        "/api/assets",
        json={
            "business_id": biz_id,
            "asset_name": "www.northstar.example",
            "asset_type": "Subdomain",
            "purpose": "Main storefront",
            "importance": "Critical",
            "authorization_status": "Owned & Authorized",
        },
    )

    # Run passive Amass discovery (mocked output)
    monkeypatch.setattr(
        scan_service,
        "run_amass_passive_discovery",
        lambda _dom, **_kw: [
            "api.northstar.example",
            "www.northstar.example",
        ],
    )
    disc_scan = tc_client.post(
        "/api/scans/discovery",
        json={"business_id": biz_id, "domain_id": dom_id},
    )
    assert disc_scan.status_code == 202
    assert disc_scan.json()["status"] == "completed"
    assert disc_scan.json()["summary"]["total_discovered"] == 2
    assert disc_scan.json()["summary"]["matched_inventory"] == 1

    # Other client cannot view scans or discovered assets
    assert tc_other.get(f"/api/scans/business/{biz_id}").status_code == 403
    assert (
        tc_other.get(f"/api/discovered-assets/business/{biz_id}").status_code
        == 403
    )

    discovered_list = tc_client.get(
        f"/api/discovered-assets/business/{biz_id}"
    ).json()
    api_disc = next(
        d
        for d in discovered_list
        if d["discovered_hostname"] == "api.northstar.example"
    )
    assert api_disc["review_status"] == "pending_review"

    # Unapproved discovered asset CANNOT be scanned yet
    blocked_scan = tc_client.post(
        "/api/scans/service-assessment",
        json={
            "business_id": biz_id,
            "asset_id": api_disc["id"],
            "asset_source": "discovered",
        },
    )
    assert blocked_scan.status_code == 403

    # Approve discovered asset
    approved = tc_client.patch(
        f'/api/discovered-assets/{api_disc["id"]}/review',
        json={"action": "approve", "notes": "Verified public API host"},
    )
    assert approved.status_code == 200
    assert approved.json()["authorization_status"] == "authorized"

    # Mock Nmap + NVD API (also verify NVD caching avoids duplicate HTTP calls)
    nvd_calls = {"count": 0}

    def fake_nvd_query(_params):
        nvd_calls["count"] += 1
        return {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-23017",
                        "descriptions": [
                            {
                                "lang": "en",
                                "value": "1-byte memory overwrite in nginx resolver.",
                            }
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "cvssData": {
                                        "baseScore": 7.7,
                                        "baseSeverity": "HIGH",
                                    }
                                }
                            ]
                        },
                        "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"}],
                    }
                }
            ]
        }

    monkeypatch.setattr(nvd_service, "_query_nvd_api", fake_nvd_query)
    monkeypatch.setattr(
        scan_service,
        "run_nmap_service_scan",
        lambda _target, **_kw: [
            {
                "port": 443,
                "protocol": "tcp",
                "state": "open",
                "service_name": "https",
                "product": "nginx",
                "version": "1.18.0",
                "banner": "nginx 1.18.0",
            }
        ],
    )

    nmap_scan = tc_client.post(
        "/api/scans/service-assessment",
        json={
            "business_id": biz_id,
            "asset_id": api_disc["id"],
            "asset_source": "discovered",
        },
    )
    assert nmap_scan.status_code == 202
    assert nmap_scan.json()["status"] == "completed"
    assert nmap_scan.json()["summary"]["open_ports_count"] == 1
    assert nvd_calls["count"] == 1

    # Second NVD lookup uses MongoDB cache without hitting API again
    cached_cves = nvd_service.search_cves_for_software_version(
        isolated_backend, "nginx", "1.18.0"
    )
    assert len(cached_cves) == 1
    assert nvd_calls["count"] == 1

    # Mock Nuclei safe scan
    monkeypatch.setattr(
        scan_service,
        "run_nuclei_safe_scan",
        lambda _url, **_kw: [
            {
                "template_id": "http-missing-security-headers",
                "template_version": "1.0.0",
                "finding_title": "Missing Strict-Transport-Security Header",
                "description": "HSTS header is missing.",
                "severity": "Low",
                "cve_id": None,
                "affected_service": "https://api.northstar.example",
                "evidence": "Matched at: https://api.northstar.example",
                "remediation_recommendation": "Enable Strict-Transport-Security header.",
            }
        ],
    )
    nuclei_scan = tc_client.post(
        "/api/scans/vulnerability-assessment",
        json={
            "business_id": biz_id,
            "asset_id": api_disc["id"],
            "asset_source": "discovered",
        },
    )
    assert nuclei_scan.status_code == 202
    assert nuclei_scan.json()["summary"]["findings_count"] == 1

    # Findings retrieval & severity filtering
    findings_res = tc_client.get(f"/api/findings?business_id={biz_id}")
    assert findings_res.status_code == 200
    assert findings_res.json()["total"] == 2
    assert findings_res.json()["severity_counts"]["High"] == 1
    assert findings_res.json()["severity_counts"]["Low"] == 1

    low_finding = tc_client.get(
        f"/api/findings?business_id={biz_id}&severity=Low"
    ).json()["items"][0]

    # Client CANNOT validate findings (403)
    assert (
        tc_client.patch(
            f'/api/findings/{low_finding["id"]}/validate',
            json={"validation_status": "confirmed"},
        ).status_code
        == 403
    )

    # Assigned Analyst marks finding false positive (requires reason)
    bad_fp = tc_analyst.patch(
        f'/api/findings/{low_finding["id"]}/validate',
        json={"validation_status": "false_positive", "false_positive_reason": ""},
    )
    assert bad_fp.status_code == 422

    ok_fp = tc_analyst.patch(
        f'/api/findings/{low_finding["id"]}/validate',
        json={
            "validation_status": "false_positive",
            "false_positive_reason": "HSTS is enforced at upstream CDN edge.",
        },
    )
    assert ok_fp.status_code == 200
    assert ok_fp.json()["validation_status"] == "false_positive"


def test_missing_scanner_binary_fails_scan_gracefully_and_supports_cancel(
    isolated_backend: mongomock.Database,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tc = TestClient(app)
    _register_and_login_client(tc, name="Client", email="owner@northstar.example")
    biz_id, dom_id = _seed_business_and_verified_domain(tc, isolated_backend)

    monkeypatch.setattr(
        scope_validator.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ],
    )

    def missing_bin(*_args, **_kwargs):
        raise ScannerUnavailableError('Scanner executable "amass" is not installed.')

    monkeypatch.setattr(scan_service, "run_amass_passive_discovery", missing_bin)

    res = tc.post(
        "/api/scans/discovery",
        json={"business_id": biz_id, "domain_id": dom_id},
    )
    assert res.status_code == 202
    assert res.json()["status"] == "failed"
    assert "not installed" in res.json()["error_details"]

    # Queued scan cancellation & duplicate scan rejection
    queued_id = str(
        isolated_backend[COLLECTIONS["scans"]]
        .insert_one(
            {
                "business_id": biz_id,
                "scan_type": "passive_discovery",
                "target": "northstar.example",
                "initiated_by": "usr_1",
                "start_time": utc_now(),
                "status": "running",
                "progress": 10,
                "summary": {},
            }
        )
        .inserted_id
    )
    cancelled = tc.post(f"/api/scans/{queued_id}/cancel")
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
