r"""
Generate a clearly labeled SYNTHETIC demonstration assessment dataset (in-memory mongomock)
and produce a complete sample ReportLab PDF report at:
  backend/storage/reports/sample_synthetic_easm_report.pdf

Run from backend/:
  .\.venv\Scripts\python.exe scripts/generate_sample_assessment.py
"""
from datetime import timedelta
from pathlib import Path
import sys

import mongomock

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.authentication.password_handler import hash_password  # noqa: E402
from app.models.collections import COLLECTIONS, utc_now  # noqa: E402
from app.schemas.business import BusinessCreate  # noqa: E402
from app.schemas.posture_and_ops import MaturityDomainAnswer, SecurityMaturitySubmitRequest  # noqa: E402
from app.schemas.priority_advisor import RemediationTaskCreateRequest  # noqa: E402
from app.schemas.report import ReportGenerateRequest  # noqa: E402
from app.services import (  # noqa: E402
    business_service,
    maturity_service,
    notification_service,
    posture_service,
    priority_advisor_service,
    report_service,
)


def main() -> None:
    client = mongomock.MongoClient()
    db = client["sentinelscope_synthetic_demo"]
    now = utc_now()

    user_res = db[COLLECTIONS["users"]].insert_one(
        {
            "name": "Demo Owner (Synthetic)",
            "email": "demo-owner@synthetic-sample.invalid",
            "password_hash": hash_password("SyntheticDemo123!"),
            "role": "client",
            "is_active": True,
            "created_at": now,
        }
    )
    user = {
        "id": str(user_res.inserted_id),
        "name": "Demo Owner (Synthetic)",
        "email": "demo-owner@synthetic-sample.invalid",
        "role": "client",
    }

    biz = business_service.create_business(
        db,
        BusinessCreate(
            business_name="Oakwood Local Pharmacy (Synthetic Demo)",
            primary_domain="oakwood-demo.invalid",
            industry="Healthcare & Clinics",
            business_size="11-50 employees (Small)",
            country="United States",
            description="Clearly labeled synthetic demonstration dataset for EASM evaluation.",
            IT_team_availability="Outsourced / Part-time IT support",
            important_services=["Online Prescription Portal", "Patient Intake Form"],
            downtime_sensitivity="High",
            customer_data_sensitivity="High",
            compliance_obligations=["HIPAA"],
            estimated_daily_revenue=6500,
            employee_count=28,
            customer_count=3200,
            downtime_tolerance_hours=2,
        ),
        user,
    )
    biz_id = biz["id"]

    db[COLLECTIONS["domains"]].update_one(
        {"business_id": biz_id, "domain_name": "oakwood-demo.invalid"},
        {"$set": {"verification_status": "verified", "verified_at": now}},
    )

    portal_asset_id = str(
        db[COLLECTIONS["asset_inventory"]].insert_one(
            {
                "business_id": biz_id,
                "asset_name": "portal.oakwood-demo.invalid",
                "asset_type": "Website",
                "purpose": "Online Prescription Portal",
                "importance": "Critical",
                "authorization_status": "Owned & Authorized",
                "exposed_services": [{"port": 443, "protocol": "tcp", "service_name": "https"}],
                "created_at": now,
                "updated_at": now,
            }
        ).inserted_id
    )

    shadow_id = str(
        db[COLLECTIONS["discovered_assets"]].insert_one(
            {
                "business_id": biz_id,
                "parent_domain": "oakwood-demo.invalid",
                "discovered_hostname": "staging-admin.oakwood-demo.invalid",
                "discovery_source": "owasp_amass_passive",
                "discovery_sources": ["owasp_amass_passive", "certificate_transparency_crtsh"],
                "discovery_date": now - timedelta(days=2),
                "last_seen_at": now,
                "review_status": "pending_review",
                "authorization_status": "pending_authorization",
                "in_asset_inventory": False,
                "ip_addresses": ["198.51.100.42"],
                "dns_records": {"a": ["198.51.100.42"], "resolves": True, "spf_present": True, "dmarc_present": False},
                "ssl_info": {"status": "expiring_soon", "days_remaining": 11},
                "exposed_services": [{"port": 22, "protocol": "tcp", "service_name": "ssh"}],
            }
        ).inserted_id
    )

    f1_id = str(
        db[COLLECTIONS["security_findings"]].insert_one(
            {
                "business_id": biz_id,
                "asset_id": portal_asset_id,
                "scan_id": "synthetic_scan_1",
                "finding_title": "Expired / Expiring TLS Certificate on Patient Portal (Synthetic)",
                "description": "TLS certificate expires within 11 days and requires automated renewal.",
                "severity": "High",
                "cvss_score": 7.4,
                "affected_service": "https/443",
                "evidence": "Synthetic TLS inspection: days_remaining=11",
                "detection_source": "synthetic_demo",
                "first_detected_date": now - timedelta(days=1),
                "last_detected_date": now,
                "validation_status": "confirmed",
                "remediation_recommendation": "Renew TLS certificate and enable ACME auto-renewal.",
            }
        ).inserted_id
    )
    db[COLLECTIONS["security_findings"]].insert_one(
        {
            "business_id": biz_id,
            "asset_id": shadow_id,
            "scan_id": "synthetic_scan_1",
            "finding_title": "Exposed SSH Administration Service on Unmanaged Staging Host (Synthetic)",
            "description": "Port 22/TCP reachable on staging subdomain outside approved inventory.",
            "severity": "Critical",
            "affected_service": "22/tcp ssh",
            "evidence": "Synthetic Nmap observation: 22/tcp open ssh",
            "detection_source": "synthetic_demo",
            "first_detected_date": now,
            "last_detected_date": now,
            "validation_status": "confirmed",
            "remediation_recommendation": "Restrict SSH behind VPN or decommission staging-admin host.",
        }
    )

    priority_advisor_service.create_remediation_task(
        db,
        RemediationTaskCreateRequest(
            business_id=biz_id,
            finding_id=f1_id,
            assigned_to_name="Managed IT Partner",
            notes="Scheduled TLS automation renewal",
        ),
        user,
    )

    maturity_service.submit_maturity_assessment(
        db,
        SecurityMaturitySubmitRequest(
            business_id=biz_id,
            answers=[
                MaturityDomainAnswer(domain_key="domain_management", score=3),
                MaturityDomainAnswer(domain_key="website_security", score=2),
                MaturityDomainAnswer(domain_key="email_security", score=2),
                MaturityDomainAnswer(domain_key="asset_inventory", score=2),
                MaturityDomainAnswer(domain_key="vulnerability_management", score=2),
                MaturityDomainAnswer(domain_key="backup_practices", score=3),
                MaturityDomainAnswer(domain_key="incident_response", score=1),
                MaturityDomainAnswer(domain_key="security_monitoring", score=2),
            ],
        ),
        user,
    )

    posture_service.calculate_security_posture(db, biz_id, user, record_snapshot=True)
    notification_service.sync_notifications_for_business(db, biz_id)

    rep_meta = report_service.generate_pdf_report(
        db,
        ReportGenerateRequest(
            business_id=biz_id,
            report_type="executive",
            custom_title="Sample Synthetic EASM Executive Report — Oakwood Local Pharmacy",
        ),
        user,
    )

    generated_path = (BACKEND_DIR / "storage" / "reports" / rep_meta["file_name"]).resolve()
    sample_path = (BACKEND_DIR / "storage" / "reports" / "sample_synthetic_easm_report.pdf").resolve()
    sample_path.write_bytes(generated_path.read_bytes())
    print(f"Generated sample PDF at: {sample_path} ({sample_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
