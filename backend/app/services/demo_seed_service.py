"""
Idempotent 5-Business Synthetic Demo Environment Seeder (Phase 2).

Populates five isolated, clearly labeled DEMO DATA business workspaces scoped strictly
to the authenticated owner_id, reusing existing MongoDB collections and schemas.
Never modifies, overwrites, or deletes existing real business records.
"""
from datetime import timedelta
from typing import Any

from pymongo.database import Database

from app.models.collections import (
    COLLECTIONS,
    serialize_document,
    utc_now,
)
from app.services import (
    business_impact_service,
    maturity_service,
    posture_service,
    priority_advisor_service,
)
from app.services.audit_service import record_audit_log
from app.services.business_service import build_domain_document
from app.utils.exceptions import ForbiddenError


DEMO_BUSINESS_SPECS: list[dict[str, Any]] = [
    {
        "demo_key": "beacon_clinic",
        "business_name": "Beacon Clinic",
        "industry": "Healthcare",
        "business_size": "51–200 employees",
        "country": "India",
        "IT_team_availability": "Small IT team",
        "downtime_sensitivity": "High",
        "customer_data_sensitivity": "High",
        "daily_operating_hours": "24x7",
        "compliance_obligations": ["Healthcare privacy controls (demo scenario)"],
        "primary_domain": "beacon-clinic.example.com",
        "description": "Healthcare clinic managing appointments and patient-related information.",
        "important_services": [
            "Patient Appointment Portal",
            "Electronic Health Intake",
            "Telehealth Video Gateway",
            "Clinic Email",
        ],
        "estimated_daily_revenue": 18000.0,
        "employee_count": 125,
        "customer_count": 14500,
        "downtime_tolerance_hours": 2.0,
        "assets": [
            ("portal.beacon-clinic.example.com", "Website", "Critical", "Patient appointment scheduling & lab reports", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("api.beacon-clinic.example.com", "API endpoint", "Critical", "FHIR appointment & prescription sync API", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("telehealth.beacon-clinic.example.com", "Subdomain", "High", "Remote doctor consultation endpoint", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("mail.beacon-clinic.example.com", "Server", "High", "Patient notification & clinic mail relay", [{"port": 25, "protocol": "tcp", "service_name": "smtp"}, {"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("beacon-clinic.example.com", "Domain", "High", "Primary clinic informational storefront", [{"port": 80, "protocol": "tcp", "service_name": "http"}, {"port": 443, "protocol": "tcp", "service_name": "https"}]),
        ],
        "shadows": [
            ("legacy-records.beacon-clinic.example.com", "Potentially Abandoned Asset", "pending_review", "High", 78, "198.51.100.21", [{"port": 8080, "protocol": "tcp", "service_name": "http-proxy"}], "expired", -14, ["strict-transport-security", "content-security-policy"]),
            ("staging-intake.beacon-clinic.example.com", "Potential Shadow Asset", "pending_review", "Critical", 86, "198.51.100.22", [{"port": 22, "protocol": "tcp", "service_name": "ssh"}, {"port": 443, "protocol": "tcp", "service_name": "https"}], "expiring_soon", 11, ["content-security-policy"]),
            ("cdn-assets.beacon-clinic.example.com", "Newly Discovered Asset", "pending_review", "Medium", 69, "198.51.100.23", [{"port": 443, "protocol": "tcp", "service_name": "https"}], "valid", 140, ["x-frame-options"]),
        ],
        "findings": [
            ("DEMO: Exposed Administrative Debug Endpoint on Staging Intake", "Critical", 9.1, True, "CVE-2023-22515", "HTTPS:443 (staging-intake)", "confirmed", "Restrict staging-intake behind VPN/IP allowlist and disable debug mode.", 1),
            ("DEMO: Missing DMARC Enforcement Policy for Clinic Domain", "High", 7.4, False, "CVE-2021-23017", "DNS / Email (mail)", "confirmed", "Publish _dmarc TXT policy with p=quarantine to prevent patient phishing.", 3),
            ("DEMO: Expired TLS Certificate on Legacy Patient Records Host", "High", 7.2, False, None, "HTTPS:8080 (legacy-records)", "pending_validation", "Renew certificate via automated ACME or decommission legacy-records.", 0),
            ("DEMO: Missing Strict-Transport-Security & CSP Headers on Portal", "Medium", 5.4, False, "CVE-2022-31813", "HTTPS:443 (portal)", "confirmed", "Enable HSTS and Content-Security-Policy on the patient portal reverse proxy.", 0),
            ("DEMO: Public SSH Port 22 Exposed on Staging Server", "Medium", 5.8, False, None, "SSH:22 (staging-intake)", "remediated", "Restricted SSH ingress to clinic bastion subnet.", 1),
        ],
        "cves": [
            ("CVE-2023-22515", 9.1, "Critical", "Broken access control scenario allowing unauthorized administrative configuration exposure on web application portals."),
            ("CVE-2021-23017", 7.4, "High", "DNS resolver memory handling flaw in legacy proxy builds; patch to hardened release branch."),
            ("CVE-2022-31813", 5.4, "Medium", "Reverse proxy X-Forwarded header handling weakness in unpatched HTTP gateway deployments."),
        ],
        "maturity_scores": {
            "domain_management": 2, "website_security": 2, "email_security": 1, "asset_inventory": 2,
            "vulnerability_management": 2, "backup_practices": 3, "incident_response": 2, "security_monitoring": 2,
        },
        "posture_prev": 56,
    },
    {
        "demo_key": "greenmart",
        "business_name": "GreenMart",
        "industry": "Retail & E-Commerce",
        "business_size": "51–200 employees",
        "country": "India",
        "IT_team_availability": "No dedicated IT staff",
        "downtime_sensitivity": "High",
        "customer_data_sensitivity": "Moderate",
        "daily_operating_hours": "Business Hours (8x5)",
        "compliance_obligations": [],
        "primary_domain": "greenmart.example.org",
        "description": "Retail business providing online and offline shopping services.",
        "important_services": [
            "Online Storefront",
            "POS Inventory Sync",
            "Customer Loyalty Portal",
        ],
        "estimated_daily_revenue": 12000.0,
        "employee_count": 95,
        "customer_count": 22000,
        "downtime_tolerance_hours": 4.0,
        "assets": [
            ("shop.greenmart.example.org", "Website", "Critical", "Primary online grocery & retail checkout", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("pos-sync.greenmart.example.org", "API endpoint", "High", "In-store point-of-sale inventory API", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("offers.greenmart.example.org", "Subdomain", "Medium", "Seasonal promotions landing site", [{"port": 80, "protocol": "tcp", "service_name": "http"}, {"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("vendor.greenmart.example.org", "Website", "High", "Supplier fulfillment portal", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("greenmart.example.org", "Domain", "Medium", "Corporate brand domain", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
        ],
        "shadows": [
            ("promo-2024.greenmart.example.org", "Potentially Abandoned Asset", "pending_review", "High", 81, "198.51.100.41", [{"port": 80, "protocol": "tcp", "service_name": "http"}], "expired", -30, ["strict-transport-security", "x-frame-options"]),
            ("test-shop.greenmart.example.org", "Potential Shadow Asset", "pending_review", "High", 84, "198.51.100.42", [{"port": 3306, "protocol": "tcp", "service_name": "mysql"}, {"port": 80, "protocol": "tcp", "service_name": "http"}], "expiring_soon", 8, ["content-security-policy"]),
            ("wholesale.greenmart.example.org", "Newly Discovered Asset", "pending_review", "Low", 64, "198.51.100.43", [{"port": 443, "protocol": "tcp", "service_name": "https"}], "valid", 190, []),
        ],
        "findings": [
            ("DEMO: Unencrypted MySQL Database Port 3306 Exposed on Test Shop", "Critical", 9.4, False, "CVE-2023-21980", "MySQL:3306 (test-shop)", "confirmed", "Close port 3306 to the public internet immediately and bind to localhost/VPC.", 1),
            ("DEMO: Outdated E-Commerce Plugin Stack on Promotional Microsite", "High", 7.8, True, "CVE-2023-38606", "HTTP:80 (promo-2024)", "confirmed", "Upgrade storefront plugin or decommission expired promo-2024 DNS record.", 0),
            ("DEMO: HTTP Without Automatic HTTPS Redirect on Offers Subdomain", "Medium", 5.3, False, None, "HTTP:80 (offers)", "pending_validation", "Enforce 301 redirect from HTTP:80 to HTTPS:443.", 2),
            ("DEMO: Missing SPF Strict Rejection (-all) for Retail Email", "Medium", 4.9, False, None, "DNS / Email", "confirmed", "Publish v=spf1 include:_spf.mail-provider.invalid -all on root domain.", 0),
            ("DEMO: Missing X-Frame-Options Clickjacking Protection on Storefront", "Low", 3.5, False, "CVE-2021-44228", "HTTPS:443 (shop)", "remediated", "Added X-Frame-Options: SAMEORIGIN header via managed WAF.", 0),
        ],
        "cves": [
            ("CVE-2023-21980", 9.4, "Critical", "Database server exposure vulnerability allowing remote privilege escalation when port 3306 is reachable."),
            ("CVE-2023-38606", 7.8, "High", "Outdated CMS plugin template injection pattern affecting unmaintained campaign microsites."),
            ("CVE-2021-44228", 3.5, "Low", "Reference dependency audit entry tracked for legacy logging library verification."),
        ],
        "maturity_scores": {
            "domain_management": 1, "website_security": 2, "email_security": 1, "asset_inventory": 1,
            "vulnerability_management": 1, "backup_practices": 2, "incident_response": 1, "security_monitoring": 1,
        },
        "posture_prev": 48,
    },
    {
        "demo_key": "quickbite",
        "business_name": "QuickBite",
        "industry": "Food Delivery",
        "business_size": "11–50 employees",
        "country": "India",
        "IT_team_availability": "Small IT team",
        "downtime_sensitivity": "High",
        "customer_data_sensitivity": "High",
        "daily_operating_hours": "24x7",
        "compliance_obligations": [],
        "primary_domain": "quickbite.example.net",
        "description": "Food delivery platform managing customer orders and delivery information.",
        "important_services": [
            "Order Dispatch API",
            "Customer Checkout App",
            "Rider Tracking Gateway",
        ],
        "estimated_daily_revenue": 9500.0,
        "employee_count": 38,
        "customer_count": 18500,
        "downtime_tolerance_hours": 1.5,
        "assets": [
            ("orders.quickbite.example.net", "API endpoint", "Critical", "Live customer food ordering & cart API", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("app.quickbite.example.net", "Website", "Critical", "Mobile web ordering portal", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("riders.quickbite.example.net", "API endpoint", "High", "Delivery partner location & status feed", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("partners.quickbite.example.net", "Website", "Medium", "Restaurant partner onboarding dashboard", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("quickbite.example.net", "Domain", "High", "Root platform domain", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
        ],
        "shadows": [
            ("dev-api.quickbite.example.net", "Potential Shadow Asset", "pending_review", "Critical", 89, "198.51.100.61", [{"port": 6379, "protocol": "tcp", "service_name": "redis"}, {"port": 443, "protocol": "tcp", "service_name": "https"}], "expiring_soon", 6, ["strict-transport-security", "content-security-policy"]),
            ("beta-riders.quickbite.example.net", "Newly Discovered Asset", "pending_review", "High", 76, "198.51.100.62", [{"port": 8080, "protocol": "tcp", "service_name": "http-alt"}], "expired", -5, ["x-frame-options"]),
            ("menus-old.quickbite.example.net", "Potentially Abandoned Asset", "pending_review", "Medium", 71, "198.51.100.63", [{"port": 443, "protocol": "tcp", "service_name": "https"}], "valid", 95, []),
        ],
        "findings": [
            ("DEMO: Unauthenticated Redis Cache Port 6379 Exposed on Dev API", "Critical", 9.8, True, "CVE-2022-24735", "Redis:6379 (dev-api)", "confirmed", "Block port 6379 publicly via security group rules and require Redis ACL auth.", 0),
            ("DEMO: Permissive CORS Origin Reflection on Order Dispatch API", "High", 7.6, False, "CVE-2023-29491", "HTTPS:443 (orders)", "confirmed", "Restrict Access-Control-Allow-Origin exclusively to app.quickbite.example.net.", 1),
            ("DEMO: TLS Certificate Expiring in 6 Days on Dev API Host", "Medium", 5.9, False, None, "HTTPS:443 (dev-api)", "pending_validation", "Enable automatic TLS renewal before certificate expiry.", 0),
            ("DEMO: Verbose API Error Stack Trace Leakage on Rider Endpoint", "Medium", 5.2, False, "CVE-2023-26136", "HTTPS:443 (riders)", "confirmed", "Disable debug trace responses in production FastAPI/Node middleware.", 2),
            ("DEMO: Legacy TLS 1.1 Supported on Partner Portal", "Low", 3.9, False, None, "HTTPS:443 (partners)", "remediated", "Disabled TLS 1.0/1.1 at CDN edge; TLS 1.2+ enforced.", 3),
        ],
        "cves": [
            ("CVE-2022-24735", 9.8, "Critical", "Unprotected in-memory cache service exposure permitting arbitrary key extraction or command execution."),
            ("CVE-2023-29491", 7.6, "High", "API gateway header parsing weakness allowing cross-origin request bypass in misconfigured origins."),
            ("CVE-2023-26136", 5.2, "Medium", "Middleware exception handling leak exposing backend framework version and trace paths."),
        ],
        "maturity_scores": {
            "domain_management": 2, "website_security": 2, "email_security": 2, "asset_inventory": 2,
            "vulnerability_management": 2, "backup_practices": 2, "incident_response": 1, "security_monitoring": 2,
        },
        "posture_prev": 52,
    },
    {
        "demo_key": "edubridge",
        "business_name": "EduBridge",
        "industry": "Education",
        "business_size": "51–200 employees",
        "country": "India",
        "IT_team_availability": "Dedicated IT team",
        "downtime_sensitivity": "Medium",
        "customer_data_sensitivity": "High",
        "daily_operating_hours": "Business Hours (8x5)",
        "compliance_obligations": ["Student data privacy controls (demo scenario)"],
        "primary_domain": "edubridge.example.com",
        "description": "Educational institution managing student records and online learning services.",
        "important_services": [
            "Student LMS Portal",
            "Admissions & Exam Portal",
            "Campus Email System",
        ],
        "estimated_daily_revenue": 7500.0,
        "employee_count": 110,
        "customer_count": 6400,
        "downtime_tolerance_hours": 6.0,
        "assets": [
            ("lms.edubridge.example.com", "Website", "Critical", "Online courses, assignments & student grades", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("admissions.edubridge.example.com", "Website", "High", "Prospective student intake & document upload", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("api.edubridge.example.com", "API endpoint", "High", "Student attendance & timetable mobile API", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("library.edubridge.example.com", "Subdomain", "Medium", "Digital library repository", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("edubridge.example.com", "Domain", "Medium", "Public university homepage", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
        ],
        "shadows": [
            ("archive-2022.edubridge.example.com", "Potentially Abandoned Asset", "pending_review", "High", 79, "198.51.100.81", [{"port": 80, "protocol": "tcp", "service_name": "http"}], "expired", -45, ["strict-transport-security", "content-security-policy"]),
            ("exam-sandbox.edubridge.example.com", "Potential Shadow Asset", "pending_review", "Medium", 75, "198.51.100.82", [{"port": 443, "protocol": "tcp", "service_name": "https"}], "expiring_soon", 18, ["content-security-policy"]),
            ("alumni-blog.edubridge.example.com", "Newly Discovered Asset", "pending_review", "Low", 68, "198.51.100.83", [{"port": 443, "protocol": "tcp", "service_name": "https"}], "valid", 210, []),
        ],
        "findings": [
            ("DEMO: Outdated LMS File Upload Module Vulnerability", "High", 8.1, True, "CVE-2023-40028", "HTTPS:443 (lms)", "confirmed", "Apply official LMS security patch and enforce MIME allowlist on student uploads.", 0),
            ("DEMO: Dangling CNAME Risk on Decommissioned Archive Subdomain", "High", 7.1, False, None, "DNS (archive-2022)", "confirmed", "Remove stale CNAME DNS entry for archive-2022.edubridge.example.com.", 1),
            ("DEMO: Missing Content-Security-Policy Header on Admissions Portal", "Medium", 5.0, False, "CVE-2022-22965", "HTTPS:443 (admissions)", "pending_validation", "Add restrictive Content-Security-Policy header on admissions web server.", 0),
            ("DEMO: Weak DMARC Policy (p=none) Monitoring Only", "Medium", 4.7, False, None, "DNS / Email", "confirmed", "Upgrade _dmarc policy from p=none to p=quarantine after reviewing reports.", 4),
            ("DEMO: Directory Indexing Previously Enabled on Library Static Path", "Low", 3.1, False, "CVE-2021-41773", "HTTPS:443 (library)", "remediated", "Disabled Apache AutoIndex directory listing across library path.", 2),
        ],
        "cves": [
            ("CVE-2023-40028", 8.1, "High", "Authenticated file-upload path traversal scenario in legacy learning management systems."),
            ("CVE-2022-22965", 5.0, "Medium", "Web framework binding hardening advisory tracked in campus Java services."),
            ("CVE-2021-41773", 3.1, "Low", "HTTP path normalization vulnerability remediated via web server upgrade."),
        ],
        "maturity_scores": {
            "domain_management": 3, "website_security": 3, "email_security": 2, "asset_inventory": 3,
            "vulnerability_management": 3, "backup_practices": 3, "incident_response": 2, "security_monitoring": 3,
        },
        "posture_prev": 69,
    },
    {
        "demo_key": "fintrust",
        "business_name": "FinTrust",
        "industry": "Financial Services",
        "business_size": "201–500 employees",
        "country": "India",
        "IT_team_availability": "Dedicated IT team",
        "downtime_sensitivity": "Critical",
        "customer_data_sensitivity": "Critical",
        "daily_operating_hours": "24x7",
        "compliance_obligations": ["PCI DSS-style payment security controls (demo scenario)"],
        "primary_domain": "fintrust.example.org",
        "description": "Financial services company handling customer accounts and payment-related information.",
        "important_services": [
            "Customer Account Portal",
            "Payment Gateway API",
            "Identity SSO Gateway",
            "Partner Webhook Service",
        ],
        "estimated_daily_revenue": 45000.0,
        "employee_count": 310,
        "customer_count": 54000,
        "downtime_tolerance_hours": 0.5,
        "assets": [
            ("pay.fintrust.example.org", "API endpoint", "Critical", "Real-time payment tokenization & settlement API", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("accounts.fintrust.example.org", "Website", "Critical", "Customer banking & statement dashboard", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("sso.fintrust.example.org", "Server", "Critical", "OAuth2 / OIDC single sign-on identity provider", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("webhooks.fintrust.example.org", "API endpoint", "High", "Merchant settlement webhook delivery node", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
            ("fintrust.example.org", "Domain", "High", "Primary corporate financial portal", [{"port": 443, "protocol": "tcp", "service_name": "https"}]),
        ],
        "shadows": [
            ("sandbox-pay.fintrust.example.org", "Potential Shadow Asset", "pending_review", "Critical", 92, "198.51.100.101", [{"port": 8443, "protocol": "tcp", "service_name": "https-alt"}, {"port": 22, "protocol": "tcp", "service_name": "ssh"}], "expiring_soon", 4, ["strict-transport-security"]),
            ("uat-sso.fintrust.example.org", "Potentially Abandoned Asset", "pending_review", "High", 85, "198.51.100.102", [{"port": 443, "protocol": "tcp", "service_name": "https"}], "expired", -2, ["content-security-policy", "x-frame-options"]),
            ("status-cdn.fintrust.example.org", "Newly Discovered Asset", "pending_review", "Low", 72, "198.51.100.103", [{"port": 443, "protocol": "tcp", "service_name": "https"}], "valid", 280, []),
        ],
        "findings": [
            ("DEMO: Unmanaged Payment Sandbox Exposing Alternate Admin Port 8443", "Critical", 9.6, True, "CVE-2024-3094", "HTTPS:8443 (sandbox-pay)", "confirmed", "Isolate sandbox-pay behind mutual TLS / VPN and close external SSH/8443.", 0),
            ("DEMO: Expired TLS Certificate on UAT Identity SSO Subdomain", "High", 7.9, False, "CVE-2023-44487", "HTTPS:443 (uat-sso)", "confirmed", "Decommission uat-sso DNS record or enforce short-lived automated certificates.", 1),
            ("DEMO: Missing Strict-Transport-Security Preload Flag on Payment API", "Medium", 5.5, False, "CVE-2023-38545", "HTTPS:443 (pay)", "pending_validation", "Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.", 0),
            ("DEMO: Webhook Endpoint Missing Rate-Limit Burst Headers", "Medium", 5.1, False, None, "HTTPS:443 (webhooks)", "confirmed", "Configure WAF rate limiting and signed HMAC timestamp tolerance on /webhooks.", 3),
            ("DEMO: TLS 1.2 Weak CBC Cipher Suite Removed on Account Portal", "Low", 3.7, False, None, "HTTPS:443 (accounts)", "remediated", "Enforced AEAD GCM/ChaCha20 cipher suites only on accounts portal.", 2),
        ],
        "cves": [
            ("CVE-2024-3094", 9.6, "Critical", "Supply-chain SSH authentication bypass advisory requiring isolation of exposed remote admin endpoints."),
            ("CVE-2023-44487", 7.9, "High", "HTTP/2 Rapid Reset denial-of-service vector mitigated via updated reverse proxy limits."),
            ("CVE-2023-38545", 5.5, "Medium", "Client transfer library heap overflow advisory patched in gateway container baseline."),
        ],
        "maturity_scores": {
            "domain_management": 4, "website_security": 3, "email_security": 4, "asset_inventory": 3,
            "vulnerability_management": 3, "backup_practices": 4, "incident_response": 3, "security_monitoring": 3,
        },
        "posture_prev": 67,
    },
]


def _upsert_demo_doc(
    col: Any,
    filter_query: dict[str, Any],
    doc: dict[str, Any],
) -> tuple[str, bool]:
    """Idempotently find or insert a demo document without overwriting user-edited state."""
    existing = col.find_one(filter_query)
    if existing is not None:
        return str(existing["_id"]), False
    res = col.insert_one(doc)
    return str(res.inserted_id), True


def _seed_single_demo_business(
    db: Database,
    spec: dict[str, Any],
    current_user: dict[str, Any],
) -> dict[str, Any]:
    owner_id = str(current_user["id"])
    now = utc_now()
    demo_slug = spec["demo_key"]

    biz_col = db[COLLECTIONS["businesses"]]
    existing_biz = biz_col.find_one(
        {"owner_id": owner_id, "is_demo": True, "demo_key": demo_slug}
    )
    if existing_biz is None:
        biz_doc = {
            "owner_id": owner_id,
            "is_demo": True,
            "demo_key": demo_slug,
            "business_name": spec["business_name"],
            "primary_domain": spec["primary_domain"],
            "industry": spec["industry"],
            "business_size": spec["business_size"],
            "country": spec["country"],
            "description": spec["description"],
            "IT_team_availability": spec["IT_team_availability"],
            "important_services": list(spec["important_services"]),
            "downtime_sensitivity": spec["downtime_sensitivity"],
            "customer_data_sensitivity": spec["customer_data_sensitivity"],
            "compliance_obligations": list(spec["compliance_obligations"]),
            "daily_operating_hours": spec["daily_operating_hours"],
            "estimated_daily_revenue": spec["estimated_daily_revenue"],
            "employee_count": spec["employee_count"],
            "customer_count": spec["customer_count"],
            "downtime_tolerance_hours": spec["downtime_tolerance_hours"],
            "assigned_analyst_ids": [],
            "created_at": now - timedelta(days=20),
            "updated_at": now,
        }
        biz_id = str(biz_col.insert_one(biz_doc).inserted_id)
        created_new = True
    else:
        biz_id = str(existing_biz["_id"])
        created_new = False

    # 1. Domain record (strictly unverified — never bypass real DNS verification)
    dom_doc = build_domain_document(
        biz_id, spec["primary_domain"], domain_type="primary"
    )
    dom_doc["is_demo"] = True
    dom_doc["demo_record_key"] = f"{demo_slug}:primary_domain"
    _upsert_demo_doc(
        db[COLLECTIONS["domains"]],
        {"business_id": biz_id, "is_demo": True, "demo_record_key": dom_doc["demo_record_key"]},
        dom_doc,
    )

    # 2. Asset Inventory (5 records per business)
    asset_ids: list[str] = []
    for idx, (aname, atype, imp, purp, svcs) in enumerate(spec["assets"]):
        rkey = f"{demo_slug}:asset:{idx}"
        aid, _ = _upsert_demo_doc(
            db[COLLECTIONS["asset_inventory"]],
            {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": rkey,
                "asset_name": aname,
                "asset_type": atype,
                "purpose": f"[DEMO DATA] {purp}",
                "importance": imp,
                "authorization_status": "Owned & Authorized",
                "description": f"DEMO DATA synthetic asset for {spec['business_name']}.",
                "exposed_services": svcs,
                "source": "demo_synthetic",
                "created_at": now - timedelta(days=14 - idx),
                "updated_at": now,
            },
        )
        asset_ids.append(aid)

    # 3 & 4. Discovered Assets + Shadow Assets + Evidence (2 inventory matches + 3 shadow records)
    disc_col = db[COLLECTIONS["discovered_assets"]]
    ev_col = db[COLLECTIONS["asset_discovery_evidence"]]
    for idx in range(2):
        aname, _, _, _, svcs = spec["assets"][idx]
        rkey = f"{demo_slug}:disc_known:{idx}"
        did, _ = _upsert_demo_doc(
            disc_col,
            {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": rkey,
                "discovered_hostname": aname,
                "parent_domain": spec["primary_domain"],
                "discovery_source": "demo_synthetic_passive",
                "in_asset_inventory": True,
                "matched_inventory_asset_id": asset_ids[idx],
                "review_status": "approved",
                "authorization_status": "authorized",
                "ip_addresses": [f"198.51.100.{idx + 10}"],
                "dns_records": {"resolves": True, "a": [f"198.51.100.{idx + 10}"], "aaaa": [], "cname": [], "mx": [], "txt": [], "dangling_cname": False, "spf_present": True, "dmarc_present": False},
                "ssl_info": {"status": "valid", "days_remaining": 180},
                "http_headers_summary": {"reachable": True, "status_code": 200, "missing_security_headers": ["content-security-policy"]},
                "exposed_services": svcs,
                "discovery_date": now - timedelta(days=12),
                "first_discovered_at": now - timedelta(days=12),
                "last_seen_at": now,
            },
        )
        _upsert_demo_doc(
            ev_col,
            {"business_id": biz_id, "is_demo": True, "demo_record_key": f"{rkey}:ev"},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": f"{rkey}:ev",
                "discovered_asset_id": did,
                "hostname": aname,
                "source": "demo_synthetic_passive",
                "evidence_summary": f"DEMO DATA: Matches registered inventory asset {aname}.",
                "recorded_at": now - timedelta(days=12),
            },
        )

    for idx, (shost, sclass, rstatus, rlevel, conf, sip, ssvcs, ssl_st, ssl_days, miss_hdrs) in enumerate(spec["shadows"]):
        rkey = f"{demo_slug}:shadow:{idx}"
        did, _ = _upsert_demo_doc(
            disc_col,
            {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": rkey,
                "discovered_hostname": shost,
                "parent_domain": spec["primary_domain"],
                "discovery_source": "demo_synthetic_ct_log",
                "in_asset_inventory": False,
                "matched_inventory_asset_id": None,
                "asset_classification": sclass,
                "review_status": rstatus,
                "authorization_status": "pending_authorization",
                "ip_addresses": [sip],
                "dns_records": {"resolves": True, "a": [sip], "aaaa": [], "cname": [], "mx": [], "txt": [], "dangling_cname": False, "spf_present": True, "dmarc_present": False},
                "ssl_info": {"status": ssl_st, "days_remaining": ssl_days},
                "http_headers_summary": {"reachable": True, "status_code": 200, "missing_security_headers": miss_hdrs},
                "exposed_services": ssvcs,
                "confidence_score": conf,
                "risk_indicator": rlevel,
                "discovery_date": now - timedelta(days=7 - idx),
                "first_discovered_at": now - timedelta(days=7 - idx),
                "last_seen_at": now,
            },
        )
        _upsert_demo_doc(
            ev_col,
            {"business_id": biz_id, "is_demo": True, "demo_record_key": f"{rkey}:ev"},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": f"{rkey}:ev",
                "discovered_asset_id": did,
                "hostname": shost,
                "source": "demo_synthetic_ct_log",
                "evidence_summary": f"DEMO DATA: Observed in synthetic CT log outside approved inventory (TLS: {ssl_st}).",
                "recorded_at": now - timedelta(days=7 - idx),
            },
        )

    # 16. Scan History (3 simulated scans per business — seeded before findings for valid scan_id links)
    scan_specs = [
        ("passive_discovery", spec["primary_domain"], "completed", {"total_discovered": 5, "new_subdomains": 3, "demo_simulated": True}, f"DEMO DATA (Simulated): Synthetic passive discovery for {spec['primary_domain']}.", 10),
        ("service_assessment", spec["assets"][0][0], "completed", {"open_ports_count": 2, "cve_candidates_logged": 2, "demo_simulated": True}, f"DEMO DATA (Simulated): Synthetic service baseline for {spec['assets'][0][0]}.", 8),
        ("vulnerability_assessment", spec["assets"][1][0], "completed", {"findings_count": 3, "demo_simulated": True}, f"DEMO DATA (Simulated): Synthetic vulnerability scenario check for {spec['assets'][1][0]}.", 5),
    ]
    scan_ids: list[str] = []
    for idx, (stype, starget, sstat, ssum, smsg, age_days) in enumerate(scan_specs):
        rkey = f"{demo_slug}:scan:{idx}"
        sid, _ = _upsert_demo_doc(
            db[COLLECTIONS["scans"]],
            {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": rkey,
                "scan_type": stype,
                "target": starget,
                "status": sstat,
                "progress": 100,
                "summary": ssum,
                "summary_message": smsg,
                "initiated_by": owner_id,
                "start_time": now - timedelta(days=age_days, minutes=5),
                "completion_time": now - timedelta(days=age_days),
                "created_at": now - timedelta(days=age_days, minutes=5),
            },
        )
        scan_ids.append(sid)

    # 6. Security Findings (5 per business)
    finding_ids: list[str] = []
    for idx, (ftitle, fsev, cvss, kev, cve_id, fsvc, vstatus, rec, aidx) in enumerate(spec["findings"]):
        rkey = f"{demo_slug}:finding:{idx}"
        fid, _ = _upsert_demo_doc(
            db[COLLECTIONS["security_findings"]],
            {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": rkey,
                "asset_id": asset_ids[aidx],
                "scan_id": scan_ids[min(2, 1 + (idx % 2))],
                "finding_title": ftitle,
                "severity": fsev,
                "cvss_score": cvss,
                "known_exploited": kev,
                "cve_id": cve_id,
                "affected_service": fsvc,
                "detection_source": "demo_synthetic",
                "evidence": f"[DEMO DATA — Synthetic Scenario] Simulated finding evidence for {spec['business_name']} on {fsvc}.",
                "description": f"Synthetic demonstration risk scenario tailored for {spec['industry']} ({spec['business_name']}).",
                "remediation_recommendation": rec,
                "validation_status": vstatus,
                "first_detected_date": now - timedelta(days=10 - idx),
                "last_detected_date": now - timedelta(days=idx),
            },
        )
        finding_ids.append(fid)

    # 7. Vulnerability Intelligence Cache (3 CVEs per business)
    for cve_id, cvss, csev, cdesc in spec["cves"]:
        ckey = f"cve:{cve_id.upper()}"
        _upsert_demo_doc(
            db[COLLECTIONS["cve_cache"]],
            {"cache_key": ckey},
            {
                "cache_key": ckey,
                "is_demo": True,
                "payload": {
                    "cve_id": cve_id,
                    "cvss_score": cvss,
                    "severity": csev,
                    "description": f"[DEMO REFERENCE] {cdesc}",
                    "affected_versions": [f"{spec['business_name']} Demo Service Baseline"],
                    "reference_links": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                },
                "cached_at": now,
            },
        )

    # 14. Remediation Tracking (3 tasks + verification records per business)
    rem_specs = [
        (0, "open", "pending_verification", "Immediate Action", "IT Security Lead", "DEMO DATA: Prioritized critical/high remediation task.", 2),
        (1, "in_progress", "pending_verification", "Short-Term Priority", "Infrastructure Admin", "DEMO DATA: Configuration update scheduled in change window.", 5),
        (4, "verified_resolved", "verified_fixed", "Scheduled Maintenance", "Platform Ops", "DEMO DATA: Verified resolved in synthetic baseline.", 14),
    ]
    for idx, (fidx, rstat, vout, bucket, assignee, rnote, due_days) in enumerate(rem_specs):
        rkey = f"{demo_slug}:rem:{idx}"
        tid, t_created = _upsert_demo_doc(
            db[COLLECTIONS["remediation_tasks"]],
            {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
            {
                "business_id": biz_id,
                "business_name": spec["business_name"],
                "is_demo": True,
                "demo_record_key": rkey,
                "finding_id": finding_ids[fidx],
                "finding_title": spec["findings"][fidx][0],
                "severity": spec["findings"][fidx][1],
                "asset_name": spec["assets"][spec["findings"][fidx][8]][0],
                "asset_id": asset_ids[spec["findings"][fidx][8]],
                "priority_bucket": bucket,
                "priority_score": 92 if idx == 0 else (76 if idx == 1 else 34),
                "estimated_effort": "Quick (< 1 hour)" if idx != 1 else "Moderate (1–4 hours)",
                "status": rstat,
                "verification_outcome": vout,
                "assigned_to_name": assignee,
                "due_date": now + timedelta(days=due_days),
                "notes": rnote,
                "verification_notes": "Synthetic demo baseline entry." if rstat == "verified_resolved" else "",
                "created_by": owner_id,
                "history": [
                    {
                        "timestamp": now - timedelta(days=4 - idx),
                        "actor_id": owner_id,
                        "status": rstat,
                        "outcome": vout,
                        "note": rnote,
                    }
                ],
                "created_at": now - timedelta(days=4 - idx),
                "updated_at": now,
            },
        )
        if t_created:
            db[COLLECTIONS["remediation_verifications"]].insert_one(
                {
                    "business_id": biz_id,
                    "is_demo": True,
                    "demo_record_key": f"{rkey}:ver",
                    "task_id": tid,
                    "finding_id": finding_ids[fidx],
                    "asset_name": spec["assets"][spec["findings"][fidx][8]][0],
                    "check_type": "demo_simulated",
                    "outcome": vout,
                    "original_evidence": f"[DEMO DATA] Initial evidence for {spec['findings'][fidx][0]}",
                    "latest_evidence": f"DEMO DATA (Simulated): Current verification state is {vout}.",
                    "checked_by": owner_id,
                    "checked_at": now - timedelta(days=1),
                }
            )

    # 8. Business Impact Assessment (1 per business)
    if (
        db[COLLECTIONS["business_impact_assessments"]].find_one(
            {"business_id": biz_id, "is_demo": True}
        )
        is None
    ):
        from app.schemas.business_impact import BusinessImpactSimulateRequest

        sim_doc = business_impact_service.simulate_business_impact(
            db,
            BusinessImpactSimulateRequest(
                business_id=biz_id,
                scenario_name=f"DEMO: Mitigate Top Critical/High Risks ({spec['business_name']})",
                remediated_finding_ids=[finding_ids[0], finding_ids[1]],
                estimated_daily_revenue=spec["estimated_daily_revenue"],
                employee_count=spec["employee_count"],
                customer_count=spec["customer_count"],
                downtime_tolerance_hours=spec["downtime_tolerance_hours"],
                critical_business_services=spec["important_services"][:2],
            ),
            current_user,
        )
        db[COLLECTIONS["business_impact_assessments"]].update_one(
            {"_id": db[COLLECTIONS["business_impact_assessments"]].find_one({"business_id": biz_id})["_id"]},
            {"$set": {"is_demo": True, "demo_record_key": f"{demo_slug}:impact:0"}},
        )

    # 9. Priority & Risk Assessment persistence (1 record each per business)
    roadmap = priority_advisor_service.get_priority_roadmap(db, biz_id, current_user)
    _upsert_demo_doc(
        db[COLLECTIONS["priority_assessments"]],
        {"business_id": biz_id, "is_demo": True, "demo_record_key": f"{demo_slug}:priority:0"},
        {
            "business_id": biz_id,
            "is_demo": True,
            "demo_record_key": f"{demo_slug}:priority:0",
            "top_finding_id": finding_ids[0],
            "top_finding_title": spec["findings"][0][0],
            "bucket_counts": roadmap.get("bucket_counts", {}),
            "summary": f"DEMO DATA: Prioritized {len(roadmap.get('items', []))} open findings for {spec['business_name']}.",
            "assessed_at": now,
        },
    )
    _upsert_demo_doc(
        db[COLLECTIONS["risk_assessments"]],
        {"business_id": biz_id, "is_demo": True, "demo_record_key": f"{demo_slug}:risk:0"},
        {
            "business_id": biz_id,
            "is_demo": True,
            "demo_record_key": f"{demo_slug}:risk:0",
            "downtime_sensitivity": spec["downtime_sensitivity"],
            "customer_data_sensitivity": spec["customer_data_sensitivity"],
            "open_findings_count": 4,
            "assessed_at": now,
        },
    )

    # 11. Security Maturity Assessment (1 per business)
    if (
        db[COLLECTIONS["security_maturity_assessments"]].find_one(
            {"business_id": biz_id, "is_demo": True}
        )
        is None
    ):
        from app.schemas.posture_and_ops import (
            MaturityDomainAnswer,
            SecurityMaturitySubmitRequest,
        )

        mat_doc = maturity_service.submit_maturity_assessment(
            db,
            SecurityMaturitySubmitRequest(
                business_id=biz_id,
                answers=[
                    MaturityDomainAnswer(
                        domain_key=k,
                        score=v,
                        notes=f"DEMO DATA baseline self-assessment for {spec['business_name']}.",
                    )
                    for k, v in spec["maturity_scores"].items()
                ],
            ),
            current_user,
        )
        db[COLLECTIONS["security_maturity_assessments"]].update_one(
            {"business_id": biz_id},
            {"$set": {"is_demo": True, "demo_record_key": f"{demo_slug}:maturity:0"}},
        )

    # 12. Exposure Monitoring Events (3) + Paused Demo Schedule (1)
    evt_specs = [
        ("shadow_asset_discovered", f"DEMO: Unmanaged subdomain spotted ({spec['shadows'][0][0]})", f"Simulated CT detection on {spec['primary_domain']}.", "High", spec["shadows"][0][0], 6),
        ("ssl_expiring_warning", f"DEMO: Certificate expiry alert on {spec['shadows'][1][0]}", f"Synthetic TLS check flagged certificate status '{spec['shadows'][1][7]}'.", "Medium", spec["shadows"][1][0], 4),
        ("critical_finding_logged", f"DEMO: {spec['findings'][0][0]}", f"Simulated assessment finding affecting {spec['findings'][0][5]}.", "Critical", spec["assets"][spec["findings"][0][8]][0], 2),
    ]
    for idx, (etype, etitle, edesc, esev, ehost, age_days) in enumerate(evt_specs):
        rkey = f"{demo_slug}:evt:{idx}"
        _upsert_demo_doc(
            db[COLLECTIONS["exposure_events"]],
            {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": rkey,
                "event_type": etype,
                "title": etitle,
                "description": edesc,
                "severity": esev,
                "hostname": ehost,
                "detected_at": now - timedelta(days=age_days),
            },
        )

    _upsert_demo_doc(
        db[COLLECTIONS["monitoring_schedules"]],
        {"business_id": biz_id, "is_demo": True, "demo_record_key": f"{demo_slug}:sched:0"},
        {
            "business_id": biz_id,
            "is_demo": True,
            "demo_record_key": f"{demo_slug}:sched:0",
            "scan_type": "discovery",
            "target_id": biz_id,
            "domain_id": None,
            "target_label": f"{spec['primary_domain']} (DEMO — Paused/Simulated)",
            "asset_source": "demo",
            "frequency": "weekly",
            "status": "paused",
            "is_paused": True,
            "next_run_at": now + timedelta(days=7),
            "last_run_at": now - timedelta(days=7),
            "notes": "DEMO DATA (Simulated): Recurring external scans are disabled for synthetic example domains.",
            "created_by": owner_id,
            "created_at": now - timedelta(days=7),
            "updated_at": now,
        },
    )

    # 13. Security Posture History & Attack Surface Change Detection (3 snapshots per business)
    posture_now = posture_service.calculate_security_posture(
        db, biz_id, current_user, record_snapshot=False
    )
    _upsert_demo_doc(
        db[COLLECTIONS["security_posture_history"]],
        {"business_id": biz_id, "is_demo": True, "demo_record_key": f"{demo_slug}:posture:prev"},
        {
            "business_id": biz_id,
            "is_demo": True,
            "demo_record_key": f"{demo_slug}:posture:prev",
            "score": spec["posture_prev"],
            "grade": "C" if spec["posture_prev"] >= 60 else "D",
            "categories": posture_now["categories"],
            "calculated_at": now - timedelta(days=7),
        },
    )
    _upsert_demo_doc(
        db[COLLECTIONS["security_posture_history"]],
        {"business_id": biz_id, "is_demo": True, "demo_record_key": f"{demo_slug}:posture:curr"},
        {
            "business_id": biz_id,
            "is_demo": True,
            "demo_record_key": f"{demo_slug}:posture:curr",
            "score": posture_now["current_score"],
            "grade": posture_now["posture_grade"],
            "categories": posture_now["categories"],
            "calculated_at": now - timedelta(hours=1),
        },
    )

    base_hosts = sorted([a[0] for a in spec["assets"][:4]])
    mid_hosts = sorted([a[0] for a in spec["assets"]] + [spec["shadows"][0][0]])
    curr_hosts = sorted([a[0] for a in spec["assets"]] + [s[0] for s in spec["shadows"]])

    snap_specs = [
        (0, base_hosts, {}, {}, {}, spec["posture_prev"] - 4, 14),
        (1, mid_hosts, {spec["shadows"][0][0]: [spec["shadows"][0][5]]}, {spec["shadows"][0][0]: "valid"}, {finding_ids[0]: {"id": finding_ids[0], "title": spec["findings"][0][0], "severity": spec["findings"][0][1], "service": spec["findings"][0][5]}}, spec["posture_prev"], 7),
        (2, curr_hosts, {s[0]: [s[5]] for s in spec["shadows"]}, {s[0]: s[7] for s in spec["shadows"]}, {finding_ids[i]: {"id": finding_ids[i], "title": spec["findings"][i][0], "severity": spec["findings"][i][1], "service": spec["findings"][i][5]} for i in range(4)}, posture_now["current_score"], 1),
    ]
    for idx, shosts, dns_map, ssl_map, open_f, pscore, age_days in snap_specs:
        rkey = f"{demo_slug}:change:{idx}"
        _upsert_demo_doc(
            db[COLLECTIONS["attack_surface_changes"]],
            {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": rkey,
                "hostnames": shosts,
                "ports_map": {f"{spec['assets'][0][0]}:443/tcp": {"hostname": spec["assets"][0][0], "port": 443, "protocol": "tcp", "service": "https"}},
                "dns_map": dns_map,
                "ssl_map": ssl_map,
                "open_findings": open_f,
                "resolved_findings": {finding_ids[4]: {"id": finding_ids[4], "title": spec["findings"][4][0], "severity": spec["findings"][4][1]}},
                "posture_score": pscore,
                "detected_at": now - timedelta(days=age_days),
            },
        )

    # 15. Security Alert Notifications (3 per business)
    notif_specs = [
        ("shadow_asset", "High", f"DEMO: Shadow Asset Detected ({spec['shadows'][0][0]})", f"Synthetic discovery surfaced {spec['shadows'][0][0]} outside inventory for {spec['business_name']}.", "unread"),
        ("critical_finding", "Critical", f"DEMO: {spec['findings'][0][0]}", f"Synthetic {spec['findings'][0][1]} finding on {spec['findings'][0][5]}.", "unread"),
        ("ssl_expiry", "Medium", f"DEMO: TLS Warning on {spec['shadows'][1][0]}", f"Synthetic certificate state '{spec['shadows'][1][7]}' requires attention.", "acknowledged"),
    ]
    for idx, (ncat, nsev, ntitle, nmsg, nstat) in enumerate(notif_specs):
        rkey = f"{demo_slug}:notif:{idx}"
        _upsert_demo_doc(
            db[COLLECTIONS["notifications"]],
            {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
            {
                "business_id": biz_id,
                "is_demo": True,
                "demo_record_key": rkey,
                "dedupe_key": f"demo:{biz_id}:{rkey}",
                "alert_type": ncat,
                "category": ncat,
                "severity": nsev,
                "title": ntitle,
                "message": nmsg,
                "status": nstat,
                "created_at": now - timedelta(days=3 - idx),
                "updated_at": now - timedelta(days=3 - idx),
            },
        )

    # 17. Pre-seeded Executive Report metadata (PDF renders dynamically on download)
    rkey = f"{demo_slug}:report:exec"
    rep_fname = f"sentinelscope_demo_{demo_slug}_executive.pdf"
    _upsert_demo_doc(
        db[COLLECTIONS["reports"]],
        {"business_id": biz_id, "is_demo": True, "demo_record_key": rkey},
        {
            "business_id": biz_id,
            "is_demo": True,
            "demo_record_key": rkey,
            "business_name": spec["business_name"],
            "report_type": "executive",
            "title": f"[DEMO DATA] Executive Security Summary — {spec['business_name']}",
            "file_name": rep_fname,
            "storage_key": rep_fname,
            "file_size_bytes": 6144,
            "status": "ready",
            "generated_by": owner_id,
            "generated_by_name": current_user.get("name") or current_user.get("email", "Demo"),
            "generated_at": now - timedelta(hours=2),
            "summary_metrics": {
                "domains_count": 1,
                "inventory_assets_count": 5,
                "shadow_assets_count": 3,
                "findings_count": 5,
                "remediation_tasks_count": 3,
                "posture_score": posture_now["current_score"],
                "posture_grade": posture_now["posture_grade"],
            },
        },
    )

    return {
        "id": biz_id,
        "demo_key": demo_slug,
        "business_name": spec["business_name"],
        "primary_domain": spec["primary_domain"],
        "created_new": created_new,
    }


def seed_demo_environment(
    db: Database, current_user: dict[str, Any]
) -> dict[str, Any]:
    """Idempotently seed all 5 synthetic demo businesses for the authenticated user."""
    if current_user.get("role") not in ("client", "admin"):
        raise ForbiddenError(
            "Only Client or Admin accounts can initialize the demo workspace."
        )

    seeded = [
        _seed_single_demo_business(db, spec, current_user)
        for spec in DEMO_BUSINESS_SPECS
    ]

    record_audit_log(
        db,
        action="demo_environment_seeded",
        resource_type="demo_workspace",
        resource_id=str(current_user["id"]),
        user=current_user,
        metadata={"seeded_keys": [s["demo_key"] for s in seeded]},
    )

    return {
        "message": "5-business synthetic demo environment is ready (idempotent).",
        "is_demo": True,
        "businesses_count": len(seeded),
        "businesses": seeded,
    }


def clear_demo_environment(
    db: Database, current_user: dict[str, Any]
) -> dict[str, Any]:
    """Safely remove ONLY the caller's own is_demo=True records (never touches real data)."""
    if current_user.get("role") not in ("client", "admin"):
        raise ForbiddenError(
            "Only Client or Admin accounts can clear their demo environment."
        )

    owner_id = str(current_user["id"])
    demo_businesses = list(
        db[COLLECTIONS["businesses"]].find({"owner_id": owner_id, "is_demo": True})
    )
    if not demo_businesses:
        return {"message": "No demo businesses found for this user.", "removed_businesses": 0}

    demo_biz_ids = [str(b["_id"]) for b in demo_businesses]
    demo_biz_oids = [b["_id"] for b in demo_businesses]

    child_collections = (
        "domains",
        "asset_inventory",
        "discovered_assets",
        "asset_discovery_evidence",
        "scans",
        "security_findings",
        "risk_assessments",
        "business_impact_assessments",
        "priority_assessments",
        "remediation_tasks",
        "remediation_verifications",
        "ai_conversations",
        "exposure_events",
        "attack_surface_changes",
        "security_posture_history",
        "notifications",
        "security_maturity_assessments",
        "monitoring_schedules",
        "reports",
    )
    for key in child_collections:
        db[COLLECTIONS[key]].delete_many(
            {"business_id": {"$in": demo_biz_ids}}
        )

    res = db[COLLECTIONS["businesses"]].delete_many(
        {"_id": {"$in": demo_biz_oids}, "owner_id": owner_id, "is_demo": True}
    )

    record_audit_log(
        db,
        action="demo_environment_cleared",
        resource_type="demo_workspace",
        resource_id=owner_id,
        user=current_user,
        metadata={"removed_businesses": res.deleted_count},
    )
    return {
        "message": "Cleared your demo businesses without touching real business records.",
        "removed_businesses": res.deleted_count,
    }
