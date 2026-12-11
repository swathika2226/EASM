"""
SentinelScope — Streamlit Community Cloud Entrypoint.

Reuses the real backend service layer (`backend/app/services/*`) with MongoDB
(via `st.secrets` or environment variables) and includes a clearly labeled
in-memory synthetic demonstration mode when no MongoDB URI is configured.
"""
from datetime import timedelta
import os
from pathlib import Path
import sys
from typing import Any

import mongomock
import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _sync_secrets_to_env() -> None:
    """Propagate Streamlit Cloud secrets to environment variables without exposing them."""
    secret_keys = (
        "MONGODB_URI",
        "DATABASE_NAME",
        "JWT_SECRET_KEY",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "GROQ_MODEL",
        "GEMINI_MODEL",
        "NVD_API_KEY",
        "REPORTS_STORAGE_DIR",
    )
    try:
        secrets_obj = st.secrets
        for key in secret_keys:
            if key in secrets_obj and not os.environ.get(key):
                os.environ[key] = str(secrets_obj[key])
    except Exception:
        return


_sync_secrets_to_env()

from app.authentication.password_handler import hash_password  # noqa: E402
from app.database.connection import db_connection  # noqa: E402
from app.models.collections import COLLECTIONS, utc_now  # noqa: E402
from app.schemas.ai_assistant import AiChatRequest  # noqa: E402
from app.schemas.asset import AssetCreate  # noqa: E402
from app.schemas.auth import LoginRequest, RegisterRequest  # noqa: E402
from app.schemas.business import BusinessCreate  # noqa: E402
from app.schemas.business_impact import BusinessImpactSimulateRequest  # noqa: E402
from app.schemas.domain import DomainCreate  # noqa: E402
from app.schemas.posture_and_ops import (  # noqa: E402
    MaturityDomainAnswer,
    SecurityMaturitySubmitRequest,
)
from app.schemas.priority_advisor import RemediationTaskCreateRequest  # noqa: E402
from app.schemas.report import ReportGenerateRequest  # noqa: E402
from app.schemas.shadow_asset import ShadowDeepCheckRequest  # noqa: E402
from app.services import (  # noqa: E402
    ai_assistant_service,
    asset_service,
    auth_service,
    business_impact_service,
    business_service,
    discovery_service,
    domain_service,
    exposure_monitoring_service,
    finding_service,
    maturity_service,
    notification_service,
    nvd_service,
    posture_service,
    priority_advisor_service,
    report_service,
    scan_service,
    shadow_asset_service,
)
from app.utils.config import get_settings  # noqa: E402
from app.utils.exceptions import AppException  # noqa: E402


@st.cache_resource
def _get_synthetic_demo_db() -> Any:
    """Build an isolated in-memory synthetic dataset for cloud preview when MongoDB is unset."""
    client = mongomock.MongoClient()
    db = client["sentinelscope_synthetic_demo"]
    now = utc_now()
    user_res = db[COLLECTIONS["users"]].insert_one(
        {
            "name": "Demo Business Owner (Synthetic)",
            "email": "demo@synthetic-preview.invalid",
            "password_hash": hash_password("SyntheticDemo123!"),
            "role": "client",
            "is_active": True,
            "created_at": now,
        }
    )
    user = {
        "id": str(user_res.inserted_id),
        "name": "Demo Business Owner (Synthetic)",
        "email": "demo@synthetic-preview.invalid",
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
            description="Synthetic demonstration workspace for Streamlit Community Cloud preview.",
            IT_team_availability="Outsourced / Part-time IT support",
            important_services=["Online Prescription Portal", "Customer Checkout"],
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
    asset_id = str(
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
    f1 = str(
        db[COLLECTIONS["security_findings"]].insert_one(
            {
                "business_id": biz_id,
                "asset_id": asset_id,
                "scan_id": "synthetic_1",
                "finding_title": "Expiring SSL Certificate on Patient Portal (Synthetic)",
                "description": "TLS certificate expires within 11 days.",
                "severity": "High",
                "cvss_score": 7.4,
                "affected_service": "https/443",
                "evidence": "Synthetic TLS inspection: 11 days remaining",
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
            "scan_id": "synthetic_1",
            "finding_title": "Exposed SSH on Unmanaged Staging Host (Synthetic)",
            "description": "Port 22/TCP reachable externally outside approved inventory.",
            "severity": "Critical",
            "affected_service": "22/tcp ssh",
            "evidence": "Synthetic Nmap observation: 22/tcp open ssh",
            "detection_source": "synthetic_demo",
            "first_detected_date": now,
            "last_detected_date": now,
            "validation_status": "confirmed",
            "remediation_recommendation": "Restrict SSH behind VPN or decommission staging host.",
        }
    )
    priority_advisor_service.create_remediation_task(
        db,
        RemediationTaskCreateRequest(
            business_id=biz_id,
            finding_id=f1,
            assigned_to_name="Managed IT Partner",
            notes="Renew TLS certificate",
        ),
        user,
    )
    posture_service.calculate_security_posture(db, biz_id, user, record_snapshot=True)
    exposure_monitoring_service.capture_attack_surface_snapshot(db, biz_id, user)
    notification_service.sync_notifications_for_business(db, biz_id)
    return db


def _resolve_database() -> tuple[Any, bool]:
    """Connect to configured MongoDB or fall back to clearly labeled synthetic demo DB."""
    settings = get_settings()
    if settings.mongodb_uri:
        connected = db_connection.connect()
        if connected is not None:
            return connected, False
    return _get_synthetic_demo_db(), True


def main() -> None:
    st.set_page_config(
        page_title="SentinelScope — External Attack Surface Intelligence",
        page_icon="🛡️",
        layout="wide",
    )

    db, is_synthetic_mode = _resolve_database()

    if "st_user" not in st.session_state:
        st.session_state.st_user = None

    st.title("🛡️ SentinelScope — External Attack Surface Intelligence")
    if is_synthetic_mode:
        st.info(
            "Running in **Synthetic Demonstration Mode** (in-memory database). "
            "Configure `MONGODB_URI` in Streamlit Secrets to connect a live MongoDB Atlas cluster."
        )

    # Authentication sidebar
    with st.sidebar:
        st.header("Workspace Access")
        if st.session_state.st_user is None:
            if is_synthetic_mode and st.button("Enter Synthetic Demo Workspace", type="primary", use_container_width=True):
                demo_user = db[COLLECTIONS["users"]].find_one(
                    {"email": "demo@synthetic-preview.invalid"}
                )
                if demo_user:
                    st.session_state.st_user = {
                        "id": str(demo_user["_id"]),
                        "name": demo_user["name"],
                        "email": demo_user["email"],
                        "role": demo_user["role"],
                    }
                    st.rerun()

            auth_tab = st.radio("Account", ["Sign In", "Register"], horizontal=True)
            email = st.text_input("Work Email")
            password = st.text_input("Password", type="password")
            if auth_tab == "Register":
                full_name = st.text_input("Full Name")
                org_name = st.text_input("Organization Name")
                if st.button("Create Client Account", use_container_width=True):
                    try:
                        created_user, _, _ = auth_service.register_client(
                            db,
                            RegisterRequest(
                                name=full_name,
                                email=email,
                                password=password,
                                organization_name=org_name,
                            ),
                        )
                        st.session_state.st_user = created_user
                        st.success("Account created.")
                        st.rerun()
                    except Exception as exc:
                        st.error(getattr(exc, "detail", str(exc)))
            else:
                if st.button("Sign In", use_container_width=True):
                    try:
                        auth_user, _, _ = auth_service.authenticate_user(
                            db, LoginRequest(email=email, password=password)
                        )
                        st.session_state.st_user = auth_user
                        st.rerun()
                    except Exception as exc:
                        st.error(getattr(exc, "detail", str(exc)))
            return

        current_user = st.session_state.st_user
        st.caption(f"Signed in: {current_user['email']} ({current_user['role']})")
        if st.button("Sign Out", use_container_width=True):
            st.session_state.st_user = None
            st.rerun()

        nav_options = [
            "Overview Dashboard",
            "Business Profile & Domains",
            "Asset Inventory",
            "Asset Discovery",
            "Shadow Asset Detection",
            "Attack Surface Map",
            "Security Assessment",
            "Vulnerability Intelligence",
            "Business Impact Simulator",
            "Security Fix Priority Advisor",
            "AI Security Assistant",
            "Security Posture Score",
            "Change Detection",
            "Remediation Center",
            "Security Maturity Assessment",
            "Notifications",
            "Executive Reports",
            "Scan History",
        ]
        page = st.sidebar.radio("Navigation", nav_options)

    current_user = st.session_state.st_user
    businesses = business_service.list_businesses(db, current_user)
    if not businesses and page != "Business Profile & Domains":
        st.warning("Create a Business Profile first to unlock all security intelligence modules.")
        page = "Business Profile & Domains"

    biz = businesses[0] if businesses else None
    biz_id = biz["id"] if biz else None

    if page == "Overview Dashboard" and biz_id:
        posture = posture_service.calculate_security_posture(
            db, biz_id, current_user, record_snapshot=False
        )
        exec_sum = posture_service.get_executive_summary(db, biz_id, current_user)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Security Posture Score", f"{posture['current_score']}/100", f"{posture['score_delta']:+d}")
        c2.metric("Approved Assets", exec_sum["approved_inventory_count"])
        c3.metric("Shadow Assets", exec_sum["shadow_assets_identified"])
        c4.metric("Open Findings", exec_sum["total_security_findings"])
        st.subheader("Automated Executive Summary")
        st.write(f"**Status:** {exec_sum['overall_security_status']}")
        st.write(exec_sum["business_impact_summary"])
        st.write("**Top Recommended Actions:**")
        for act in exec_sum["top_five_actions"]:
            st.markdown(f"- {act}")

    elif page == "Business Profile & Domains":
        st.subheader("Business Profile & Authorized Domains")
        if not biz:
            with st.form("create_biz_form"):
                b_name = st.text_input("Business Name")
                b_dom = st.text_input("Primary Domain (e.g., example.com)")
                b_ind = st.text_input("Industry", value="Retail & E-Commerce")
                b_size = st.text_input("Business Size", value="11-50 employees (Small)")
                b_country = st.text_input("Country", value="United States")
                b_desc = st.text_area("Description", value="Small business external web presence.")
                b_it = st.text_input("IT Team Availability", value="Outsourced / Part-time IT support")
                b_svc = st.text_input("Important Services (comma-separated)", value="Public Website, Checkout")
                if st.form_submit_button("Save Business Profile"):
                    try:
                        business_service.create_business(
                            db,
                            BusinessCreate(
                                business_name=b_name,
                                primary_domain=b_dom,
                                industry=b_ind,
                                business_size=b_size,
                                country=b_country,
                                description=b_desc,
                                IT_team_availability=b_it,
                                important_services=[s.strip() for s in b_svc.split(",") if s.strip()],
                            ),
                            current_user,
                        )
                        st.success("Business profile created.")
                        st.rerun()
                    except Exception as exc:
                        st.error(getattr(exc, "detail", str(exc)))
        else:
            st.json({k: biz[k] for k in ("business_name", "primary_domain", "industry", "business_size", "downtime_sensitivity")})
            domains = domain_service.list_domains_by_business(db, biz_id, current_user)
            for d in domains:
                col1, col2, col3 = st.columns([3, 2, 2])
                col1.write(f"**{d['domain_name']}** ({d['domain_type']})")
                col2.write(f"Status: `{d['verification_status']}` | TXT: `{d['txt_record_value']}`")
                if d["verification_status"] != "verified" and col3.button("Verify DNS TXT", key=f"ver_{d['id']}"):
                    res = domain_service.verify_domain_dns_txt(db, d["id"], current_user)
                    st.info(res["message"])
                    st.rerun()
            with st.form("add_domain_form"):
                new_dom = st.text_input("Add Additional Domain")
                if st.form_submit_button("Register Domain") and new_dom:
                    try:
                        domain_service.create_domain(
                            db,
                            DomainCreate(business_id=biz_id, domain_name=new_dom),
                            current_user,
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(getattr(exc, "detail", str(exc)))

    elif page == "Asset Inventory" and biz_id:
        st.subheader("Authorized Asset Inventory")
        inv = asset_service.list_assets(db, biz_id, current_user)
        st.dataframe(inv.get("items", []), use_container_width=True)
        with st.form("add_asset_form"):
            a_name = st.text_input("Asset Hostname / URL")
            a_type = st.selectbox("Asset Type", ["Subdomain", "Domain", "Website", "API endpoint", "Server"])
            a_imp = st.selectbox("Importance", ["Critical", "High", "Medium", "Low"])
            a_purp = st.text_input("Purpose", value="External Web Service")
            if st.form_submit_button("Add Authorized Asset") and a_name:
                try:
                    asset_service.create_asset(
                        db,
                        AssetCreate(
                            business_id=biz_id,
                            asset_name=a_name,
                            asset_type=a_type,
                            purpose=a_purp,
                            importance=a_imp,
                            authorization_status="Owned & Authorized",
                        ),
                        current_user,
                    )
                    st.success("Asset registered.")
                    st.rerun()
                except Exception as exc:
                    st.error(getattr(exc, "detail", str(exc)))

    elif page == "Asset Discovery" and biz_id:
        st.subheader("Passive Subdomain Discovery (Verified Domains Only)")
        domains = [d for d in domain_service.list_domains_by_business(db, biz_id, current_user) if d["verification_status"] == "verified"]
        if not domains:
            st.warning("Verify at least one domain via DNS TXT before running passive discovery.")
        else:
            sel_dom = st.selectbox("Verified Domain", domains, format_func=lambda d: d["domain_name"])
            if st.button("Start Passive Discovery Scan"):
                try:
                    scan = scan_service.start_discovery_scan(
                        db, business_id=biz_id, domain_id=sel_dom["id"], current_user=current_user
                    )
                    st.success(f"Discovery scan queued: {scan['id']}")
                except AppException as exc:
                    st.error(exc.detail)
        disc = discovery_service.list_discovered_assets(db, biz_id, current_user)
        st.dataframe(disc, use_container_width=True)

    elif page == "Shadow Asset Detection" and biz_id:
        st.subheader("Shadow Asset Detection Engine")
        if st.button("Run Deep CT / DNS / SSL / Header Check"):
            try:
                shadow_asset_service.run_deep_shadow_analysis(
                    db, biz_id, ShadowDeepCheckRequest(business_id=biz_id), current_user
                )
                st.success("Deep shadow asset analysis complete.")
            except Exception as exc:
                st.error(getattr(exc, "detail", str(exc)))
        inc_inv = st.checkbox("Include Verified Inventory Assets", value=True)
        res = shadow_asset_service.list_shadow_assets(
            db, current_user, business_id=biz_id, include_inventory_assets=inc_inv
        )
        st.json(res["summary"])
        st.dataframe(res["items"], use_container_width=True)

    elif page == "Attack Surface Map" and biz_id:
        st.subheader("Attack Surface Relationship Map")
        amap = posture_service.get_attack_surface_map(db, biz_id, current_user)
        st.json(amap["summary"])
        st.dataframe(amap["nodes"], use_container_width=True)

    elif page == "Security Assessment" and biz_id:
        st.subheader("Security Assessment & Open Findings")
        f_res = finding_service.list_findings(db, current_user, business_id=biz_id)
        st.dataframe(f_res.get("items", []), use_container_width=True)

    elif page == "Vulnerability Intelligence" and biz_id:
        st.subheader("CVE & Vulnerability Intelligence")
        cve_q = st.text_input("Lookup CVE (NIST NVD 2.0)", placeholder="CVE-2021-23017")
        if st.button("Query NVD") and cve_q:
            details = nvd_service.get_cve_details(db, cve_q.strip().upper())
            if details:
                st.json(details)
            else:
                st.warning("CVE not found or NVD API unavailable.")
        f_res = finding_service.list_findings(db, current_user, business_id=biz_id)
        st.dataframe(f_res.get("items", []), use_container_width=True)

    elif page == "Business Impact Simulator" and biz_id:
        st.subheader("Interactive Business Impact Simulator")
        ov = business_impact_service.get_business_impact_overview(db, biz_id, current_user)
        st.write(ov["plain_language_summary"])
        with st.form("sim_form"):
            rev = st.number_input("Estimated Daily Revenue (USD)", min_value=0, value=int(ov.get("estimated_daily_revenue") or 5000))
            emps = st.number_input("Employees", min_value=1, value=int(ov.get("employee_count") or 20))
            custs = st.number_input("Customers", min_value=0, value=int(ov.get("customer_count") or 1000))
            tol = st.number_input("Downtime Tolerance (Hours)", min_value=0.5, value=float(ov.get("downtime_tolerance_hours") or 4.0))
            if st.form_submit_button("Run Impact Simulation"):
                sim = business_impact_service.simulate_business_impact(
                    db,
                    BusinessImpactSimulateRequest(
                        business_id=biz_id,
                        scenario_name="Interactive Streamlit Simulation",
                        estimated_daily_revenue=float(rev),
                        employee_count=int(emps),
                        customer_count=int(custs),
                        downtime_tolerance_hours=float(tol),
                    ),
                    current_user,
                )
                st.info(sim["simulation_notes"])
                st.caption(sim["illustrative_disclaimer"])
                st.dataframe(sim["scenario_levels"], use_container_width=True)

    elif page == "Security Fix Priority Advisor" and biz_id:
        st.subheader("Security Fix Priority Advisor & 7/30/90-Day Roadmap")
        rm = priority_advisor_service.get_priority_roadmap(db, biz_id, current_user)
        st.json(rm["before_after_comparison"])
        st.dataframe(rm["items"], use_container_width=True)

    elif page == "AI Security Assistant" and biz_id:
        st.subheader("Evidence-Based AI Security Assistant")
        st.caption("Uses configured Gemini/Groq API keys with automatic grounded offline fallback.")
        q = st.text_input("Ask a question about your security posture, shadow assets, or fixes")
        if st.button("Send Question") and q:
            ans = ai_assistant_service.chat_with_assistant(
                db,
                AiChatRequest(business_id=biz_id, message=q, allow_fallback=True),
                current_user,
            )
            st.markdown(ans["reply"])
            st.caption(f"Provider: {ans['provider']} | Model: {ans['model']}")

    elif page == "Security Posture Score" and biz_id:
        st.subheader("Security Posture Score (0-100)")
        posture = posture_service.calculate_security_posture(
            db, biz_id, current_user, record_snapshot=False
        )
        st.metric("Posture Score", f"{posture['current_score']}/100", f"Grade {posture['posture_grade']}")
        st.caption(posture["non_certification_disclaimer"])
        st.dataframe(posture["categories"], use_container_width=True)

    elif page == "Change Detection" and biz_id:
        st.subheader("Attack Surface Change Detection")
        if st.button("Capture Snapshot"):
            exposure_monitoring_service.capture_attack_surface_snapshot(db, biz_id, current_user)
            st.success("Snapshot captured.")
        diff = exposure_monitoring_service.get_attack_surface_diff(db, biz_id, current_user)
        st.json(diff)

    elif page == "Remediation Center" and biz_id:
        st.subheader("Remediation Tracking & Verification")
        tasks = priority_advisor_service.list_remediation_tasks(db, current_user, business_id=biz_id)
        st.dataframe(tasks, use_container_width=True)
        for t in tasks:
            if t["status"] != "verified_resolved" and st.button(f"Run Verify Check: {t['finding_title']}", key=f"chk_{t['id']}"):
                ver = priority_advisor_service.run_automated_remediation_verification(db, t["id"], current_user)
                st.info(f"Outcome: {ver['outcome']} — {ver['latest_evidence']}")

    elif page == "Security Maturity Assessment" and biz_id:
        st.subheader("Business Security Maturity Assessment (Questionnaire)")
        with st.form("maturity_form"):
            vals = {}
            for key, meta in maturity_service.MATURITY_DOMAINS.items():
                vals[key] = st.slider(meta["label"], 0, 4, 2)
            if st.form_submit_button("Evaluate Maturity Level"):
                saved = maturity_service.submit_maturity_assessment(
                    db,
                    SecurityMaturitySubmitRequest(
                        business_id=biz_id,
                        answers=[MaturityDomainAnswer(domain_key=k, score=v) for k, v in vals.items()],
                    ),
                    current_user,
                )
                st.success(f"Maturity Level: {saved['maturity_level']} ({saved['overall_score']}/100)")
                st.caption(saved["technical_vs_questionnaire_note"])

    elif page == "Notifications" and biz_id:
        st.subheader("Security Alert Notifications")
        alerts = notification_service.list_notifications(db, biz_id, current_user)
        st.dataframe(alerts, use_container_width=True)

    elif page == "Executive Reports" and biz_id:
        st.subheader("Executive & Technical PDF Reports (ReportLab)")
        rtype = st.selectbox("Report Type", ["executive", "technical", "remediation", "asset_exposure"])
        if st.button("Generate PDF Report"):
            rep = report_service.generate_pdf_report(
                db, ReportGenerateRequest(business_id=biz_id, report_type=rtype), current_user
            )
            file_path, download_name = report_service.get_report_pdf_file(db, rep["id"], current_user)
            st.download_button(
                "Download Generated PDF",
                data=file_path.read_bytes(),
                file_name=download_name,
                mime="application/pdf",
            )

    elif page == "Scan History" and biz_id:
        st.subheader("Scan History")
        scans = scan_service.list_scans(db, current_user, business_id=biz_id)
        st.dataframe(scans, use_container_width=True)


if __name__ == "__main__":
    main()
