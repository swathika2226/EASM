from io import BytesIO
from pathlib import Path
from typing import Any
from uuid import uuid4
from xml.sax.saxutils import escape

from pymongo.database import Database
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.authorization.permissions import get_accessible_business
from app.models.collections import (
    COLLECTIONS,
    parse_object_id,
    serialize_document,
    utc_now,
)
from app.schemas.report import ReportGenerateRequest
from app.services import (
    business_impact_service,
    maturity_service,
    posture_service,
    priority_advisor_service,
)
from app.services.audit_service import record_audit_log
from app.utils.config import get_settings
from app.utils.exceptions import BadRequestError, NotFoundError

REPORT_TITLES = {
    "executive": "Executive Security Summary Report",
    "technical": "Technical Vulnerability Assessment Report",
    "remediation": "Remediation Progress Report",
    "asset_exposure": "Asset & Shadow Exposure Report",
}


def _safe_p(text: Any, style: ParagraphStyle) -> Paragraph:
    cleaned = escape(str(text if text is not None else ""))
    return Paragraph(cleaned.replace("\n", "<br/>"), style)


def _styled_table(
    rows: list[list[Any]],
    col_widths: list[float],
    header_bg: colors.Color = colors.HexColor("#0F172A"),
) -> Table:
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), header_bg),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 9),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 7),
                ("TOPPADDING", (0, 0), (-1, 0), 7),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTSIZE", (0, 1), (-1, -1), 8.5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 1), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 1), (-1, -1), 5),
            ]
        )
    )
    return table


def _draw_page_chrome(canvas: Any, doc: Any, *, business_name: str, report_title: str) -> None:
    canvas.saveState()
    page_w, page_h = letter
    # Top confidentiality / branding strip
    canvas.setFillColor(colors.HexColor("#0F172A"))
    canvas.rect(0, page_h - 34, page_w, 34, stroke=0, fill=1)
    canvas.setFillColor(colors.HexColor("#38BDF8"))
    canvas.setFont("Helvetica-Bold", 9)
    canvas.drawString(42, page_h - 21, "SENTINELSCOPE  |  EXTERNAL ATTACK SURFACE INTELLIGENCE")
    canvas.setFillColor(colors.HexColor("#E2E8F0"))
    canvas.setFont("Helvetica", 8)
    canvas.drawRightString(page_w - 42, page_h - 21, business_name[:42])

    # Footer
    canvas.setStrokeColor(colors.HexColor("#CBD5E1"))
    canvas.line(42, 36, page_w - 42, 36)
    canvas.setFillColor(colors.HexColor("#64748B"))
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(
        42,
        22,
        f"CONFIDENTIAL — Prepared exclusively for {business_name} | {report_title[:45]}",
    )
    canvas.drawRightString(page_w - 42, 22, f"Page {doc.page}")
    canvas.restoreState()


def _gather_report_dataset(
    db: Database,
    business: dict[str, Any],
    current_user: dict[str, Any],
    *,
    include_remediated: bool,
) -> dict[str, Any]:
    biz_id = business["id"]
    domains = [
        serialize_document(d)
        for d in db[COLLECTIONS["domains"]].find({"business_id": biz_id})
        if d is not None
    ]
    inventory = [
        serialize_document(a)
        for a in db[COLLECTIONS["asset_inventory"]].find({"business_id": biz_id})
        if a is not None
    ]
    discovered = [
        serialize_document(d)
        for d in db[COLLECTIONS["discovered_assets"]].find({"business_id": biz_id})
        if d is not None
    ]
    shadow_assets = [d for d in discovered if not d.get("in_asset_inventory", False)]

    finding_query: dict[str, Any] = {
        "business_id": biz_id,
        "validation_status": {"$ne": "false_positive"},
    }
    if not include_remediated:
        finding_query["validation_status"] = {"$nin": ["false_positive", "remediated"]}

    findings = [
        serialize_document(f)
        for f in db[COLLECTIONS["security_findings"]]
        .find(finding_query)
        .sort("last_detected_date", -1)
        if f is not None
    ]
    tasks = [
        serialize_document(t)
        for t in db[COLLECTIONS["remediation_tasks"]]
        .find({"business_id": biz_id})
        .sort("priority_score", -1)
        if t is not None
    ]
    scans = [
        serialize_document(s)
        for s in db[COLLECTIONS["scans"]]
        .find({"business_id": biz_id})
        .sort("created_at", -1)
        .limit(15)
        if s is not None
    ]
    impact = business_impact_service.get_business_impact_overview(
        db, biz_id, current_user
    )
    priority = priority_advisor_service.get_priority_roadmap(
        db, biz_id, current_user
    )
    posture = posture_service.calculate_security_posture(
        db, biz_id, current_user, record_snapshot=False
    )
    exec_summary = posture_service.get_executive_summary(db, biz_id, current_user)
    maturity = maturity_service.get_latest_maturity_assessment(
        db, biz_id, current_user
    )
    return {
        "domains": domains,
        "inventory": inventory,
        "discovered": discovered,
        "shadow_assets": shadow_assets,
        "findings": findings,
        "tasks": tasks,
        "scans": scans,
        "impact": impact,
        "priority": priority,
        "posture": posture,
        "exec_summary": exec_summary,
        "maturity": maturity,
    }


def _render_pdf_bytes(
    *,
    business: dict[str, Any],
    report_type: str,
    title: str,
    generated_by_name: str,
    generated_at: Any,
    dataset: dict[str, Any],
) -> bytes:
    buffer = BytesIO()
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "SentinelTitle",
        parent=styles["Heading1"],
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "SentinelH2",
        parent=styles["Heading2"],
        fontSize=12.5,
        leading=16,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "SentinelBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1E293B"),
    )
    cell_style = ParagraphStyle(
        "SentinelCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=10.5,
        textColor=colors.HexColor("#0F172A"),
    )
    muted_style = ParagraphStyle(
        "SentinelMuted",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#475569"),
    )

    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=42,
        rightMargin=42,
        topMargin=52,
        bottomMargin=50,
        title=title,
        author="SentinelScope EASM Platform",
    )

    story: list[Any] = []
    if business.get("is_demo"):
        demo_banner_style = ParagraphStyle(
            "SentinelDemoBanner",
            parent=styles["Normal"],
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#92400E"),
            backColor=colors.HexColor("#FEF3C7"),
            borderPadding=6,
            spaceAfter=10,
        )
        story.append(
            _safe_p(
                "DEMO DATA — SYNTHETIC SCENARIO: Generated from synthetic demonstration records for evaluation only. Not verified live vulnerabilities.",
                demo_banner_style,
            )
        )
    story.append(_safe_p(title, title_style))
    story.append(
        _safe_p(
            f"Organization: {business.get('business_name', '')} ({business.get('primary_domain', '')}) | "
            f"Report Type: {REPORT_TITLES.get(report_type, report_type)} | "
            f"Generated by: {generated_by_name} on {generated_at.strftime('%Y-%m-%d %H:%M UTC')}",
            muted_style,
        )
    )
    story.append(Spacer(1, 0.16 * inch))

    # Business Context Section
    story.append(_safe_p("1. Business & Scope Overview", h2_style))
    domains = dataset["domains"]
    verified_domains = [
        d for d in domains if d.get("verification_status") == "verified"
    ]
    findings = dataset["findings"]
    shadow_assets = dataset["shadow_assets"]
    tasks = dataset["tasks"]
    impact = dataset["impact"]
    posture = dataset["posture"]
    exec_summary = dataset["exec_summary"]
    maturity = dataset.get("maturity")

    overview_rows = [
        [_safe_p("Metric", cell_style), _safe_p("Observed Value", cell_style)],
        [_safe_p("Industry / Size", cell_style), _safe_p(f"{business.get('industry')} ({business.get('business_size')})", cell_style)],
        [_safe_p("Security Posture Score", cell_style), _safe_p(f"{posture['current_score']}/100 (Grade {posture['posture_grade']}, Delta {posture['score_delta']:+d})", cell_style)],
        [_safe_p("Verified / Total Domains", cell_style), _safe_p(f"{len(verified_domains)} verified / {len(domains)} registered", cell_style)],
        [_safe_p("Approved Inventory / Shadow Assets", cell_style), _safe_p(f"{len(dataset['inventory'])} approved / {len(shadow_assets)} unmanaged shadow", cell_style)],
        [_safe_p("Active Evidence-Based Findings", cell_style), _safe_p(str(len(findings)), cell_style)],
        [_safe_p("Qualitative Business Impact Score", cell_style), _safe_p(f"{impact['overall_impact_score']}/100 ({impact['overall_impact_level']})", cell_style)],
        [_safe_p("Remediation Tasks Tracked", cell_style), _safe_p(str(len(tasks)), cell_style)],
        [
            _safe_p("Questionnaire Maturity (Self-Reported)", cell_style),
            _safe_p(
                f"{maturity['maturity_level']} ({maturity['overall_score']}/100)"
                if maturity
                else "Not yet submitted",
                cell_style,
            ),
        ],
    ]
    story.append(_styled_table(overview_rows, [2.4 * inch, 4.7 * inch]))
    story.append(Spacer(1, 0.08 * inch))
    story.append(
        _safe_p(
            posture.get(
                "non_certification_disclaimer",
                "Security Posture Score is an internal technical risk indicator, not a formal security certification.",
            ),
            muted_style,
        )
    )
    story.append(Spacer(1, 0.14 * inch))

    # Executive Summary / Impact Context
    if report_type in ("executive", "technical"):
        story.append(_safe_p("2. Executive Posture, Impact Scenarios & Top Actions", h2_style))
        story.append(_safe_p(f"Status: {exec_summary['overall_security_status']} — {exec_summary['comparison_with_previous']}", body_style))
        story.append(Spacer(1, 0.06 * inch))
        story.append(_safe_p(impact["plain_language_summary"], body_style))
        story.append(Spacer(1, 0.08 * inch))
        dims = impact["dimensions"]
        dim_rows = [
            [_safe_p("Impact Dimension", cell_style), _safe_p("Qualitative Level", cell_style)],
            [_safe_p("Operational Impact", cell_style), _safe_p(dims["operational_impact"], cell_style)],
            [_safe_p("Service Disruption Risk", cell_style), _safe_p(dims["service_disruption_risk"], cell_style)],
            [_safe_p("Data Exposure Risk", cell_style), _safe_p(dims["data_exposure_risk"], cell_style)],
            [_safe_p("Reputational Risk", cell_style), _safe_p(dims["reputational_risk"], cell_style)],
            [_safe_p("Compliance / Governance Risk", cell_style), _safe_p(dims["compliance_governance_risk"], cell_style)],
        ]
        story.append(_styled_table(dim_rows, [3.2 * inch, 3.9 * inch]))
        story.append(Spacer(1, 0.1 * inch))
        scenarios = impact.get("scenario_levels") or []
        if scenarios:
            sc_rows = [
                [
                    _safe_p("Scenario Level", cell_style),
                    _safe_p("Est. Downtime", cell_style),
                    _safe_p("Illustrative Financial Exposure", cell_style),
                    _safe_p("Customer & Operational Summary", cell_style),
                ]
            ]
            for sc in scenarios:
                sc_rows.append(
                    [
                        _safe_p(sc["scenario_level"], cell_style),
                        _safe_p(sc["estimated_downtime_hours"], cell_style),
                        _safe_p(sc["illustrative_financial_exposure"], cell_style),
                        _safe_p(sc["operational_impact"], cell_style),
                    ]
                )
            story.append(
                _styled_table(
                    sc_rows, [1.45 * inch, 1.15 * inch, 1.9 * inch, 2.6 * inch]
                )
            )
            story.append(Spacer(1, 0.06 * inch))
            story.append(_safe_p(impact.get("illustrative_disclaimer", ""), muted_style))
        top_actions = exec_summary.get("top_five_actions") or []
        if top_actions:
            story.append(Spacer(1, 0.08 * inch))
            story.append(_safe_p("Top Recommended Management Actions:", body_style))
            for idx, act in enumerate(top_actions[:5], start=1):
                story.append(_safe_p(f"{idx}. {act}", cell_style))
        story.append(Spacer(1, 0.14 * inch))

    # Security Findings Section
    if report_type in ("executive", "technical"):
        story.append(_safe_p("3. Verified & Observed Security Findings", h2_style))
        if not findings:
            story.append(
                _safe_p(
                    "No active security findings were recorded in the database for this organization.",
                    muted_style,
                )
            )
        else:
            f_rows = [
                [
                    _safe_p("Severity", cell_style),
                    _safe_p("Finding Title", cell_style),
                    _safe_p("Service / CVE", cell_style),
                    _safe_p("Validation", cell_style),
                    _safe_p("Guidance / Evidence", cell_style),
                ]
            ]
            max_rows = 40 if report_type == "technical" else 15
            for item in findings[:max_rows]:
                svc_cve = " | ".join(
                    p for p in [item.get("affected_service"), item.get("cve_id")] if p
                ) or "N/A"
                detail_col = (
                    item.get("evidence") or item.get("remediation_recommendation") or "Recorded by scanner"
                    if report_type == "technical"
                    else item.get("remediation_recommendation") or "Review technical finding details"
                )
                f_rows.append(
                    [
                        _safe_p(item.get("severity", "Informational"), cell_style),
                        _safe_p(item.get("finding_title", ""), cell_style),
                        _safe_p(svc_cve, cell_style),
                        _safe_p(str(item.get("validation_status", "")).replace("_", " "), cell_style),
                        _safe_p(detail_col[:180], cell_style),
                    ]
                )
            story.append(
                _styled_table(
                    f_rows,
                    [0.85 * inch, 1.8 * inch, 1.35 * inch, 1.0 * inch, 2.1 * inch],
                )
            )
        story.append(Spacer(1, 0.14 * inch))

    # Asset & Shadow Exposure Section
    if report_type in ("asset_exposure", "executive", "technical"):
        section_title = (
            "2. Approved Assets & Unmanaged Shadow Exposure"
            if report_type == "asset_exposure"
            else "4. External Assets & Shadow Infrastructure"
        )
        story.append(_safe_p(section_title, h2_style))
        if not dataset["inventory"] and not shadow_assets:
            story.append(
                _safe_p(
                    "No registered inventory assets or discovered shadow assets are recorded yet.",
                    muted_style,
                )
            )
        else:
            if shadow_assets:
                s_rows = [
                    [
                        _safe_p("Shadow Hostname", cell_style),
                        _safe_p("Parent Domain", cell_style),
                        _safe_p("Review Status", cell_style),
                        _safe_p("Authorization", cell_style),
                    ]
                ]
                for sh in shadow_assets[:35]:
                    s_rows.append(
                        [
                            _safe_p(sh.get("discovered_hostname", ""), cell_style),
                            _safe_p(sh.get("parent_domain", ""), cell_style),
                            _safe_p(str(sh.get("review_status", "")).replace("_", " "), cell_style),
                            _safe_p(str(sh.get("authorization_status", "")).replace("_", " "), cell_style),
                        ]
                    )
                story.append(
                    _styled_table(
                        s_rows, [2.4 * inch, 1.8 * inch, 1.45 * inch, 1.45 * inch]
                    )
                )
                story.append(Spacer(1, 0.1 * inch))
            if dataset["inventory"] and report_type == "asset_exposure":
                inv_rows = [
                    [
                        _safe_p("Approved Asset", cell_style),
                        _safe_p("Type", cell_style),
                        _safe_p("Importance", cell_style),
                        _safe_p("Authorization", cell_style),
                    ]
                ]
                for inv in dataset["inventory"][:40]:
                    inv_rows.append(
                        [
                            _safe_p(inv.get("asset_name", ""), cell_style),
                            _safe_p(inv.get("asset_type", ""), cell_style),
                            _safe_p(inv.get("importance", ""), cell_style),
                            _safe_p(inv.get("authorization_status", ""), cell_style),
                        ]
                    )
                story.append(
                    _styled_table(
                        inv_rows, [2.5 * inch, 1.3 * inch, 1.1 * inch, 2.2 * inch]
                    )
                )
        story.append(Spacer(1, 0.14 * inch))

    # Remediation & Priority Section
    if report_type in ("remediation", "executive", "technical"):
        sec_title = (
            "2. Prioritized Fix Sequence & Remediation Tracking"
            if report_type == "remediation"
            else "5. Prioritized Remediation Roadmap"
        )
        story.append(_safe_p(sec_title, h2_style))
        priority_items = dataset["priority"].get("items") or []
        if not priority_items and not tasks:
            story.append(
                _safe_p(
                    "No open remediation tasks or prioritized vulnerabilities exist at this time.",
                    muted_style,
                )
            )
        else:
            if tasks:
                t_rows = [
                    [
                        _safe_p("Finding", cell_style),
                        _safe_p("Severity", cell_style),
                        _safe_p("Priority Bucket", cell_style),
                        _safe_p("Status", cell_style),
                        _safe_p("Owner", cell_style),
                    ]
                ]
                for t in tasks[:35]:
                    t_rows.append(
                        [
                            _safe_p(t.get("finding_title", ""), cell_style),
                            _safe_p(t.get("severity", ""), cell_style),
                            _safe_p(t.get("priority_bucket", ""), cell_style),
                            _safe_p(str(t.get("status", "")).replace("_", " "), cell_style),
                            _safe_p(t.get("assigned_to_name", "Unassigned"), cell_style),
                        ]
                    )
                story.append(
                    _styled_table(
                        t_rows,
                        [2.2 * inch, 0.85 * inch, 1.5 * inch, 1.35 * inch, 1.2 * inch],
                    )
                )
            elif priority_items:
                p_rows = [
                    [
                        _safe_p("Rank", cell_style),
                        _safe_p("Finding", cell_style),
                        _safe_p("Asset", cell_style),
                        _safe_p("Bucket", cell_style),
                        _safe_p("Effort", cell_style),
                    ]
                ]
                for p in priority_items[:20]:
                    p_rows.append(
                        [
                            _safe_p(f"#{p['rank']}", cell_style),
                            _safe_p(p["finding_title"], cell_style),
                            _safe_p(p["asset_name"], cell_style),
                            _safe_p(p["priority_bucket"], cell_style),
                            _safe_p(p["estimated_effort"], cell_style),
                        ]
                    )
                story.append(
                    _styled_table(
                        p_rows,
                        [0.55 * inch, 2.35 * inch, 1.5 * inch, 1.5 * inch, 1.2 * inch],
                    )
                )

    biz_name = str(business.get("business_name", "Client Organization"))
    doc.build(
        story,
        onFirstPage=lambda c, d: _draw_page_chrome(
            c, d, business_name=biz_name, report_title=title
        ),
        onLaterPages=lambda c, d: _draw_page_chrome(
            c, d, business_name=biz_name, report_title=title
        ),
    )
    return buffer.getvalue()


def generate_pdf_report(
    db: Database,
    payload: ReportGenerateRequest,
    current_user: dict[str, Any],
) -> dict[str, Any]:
    """Generate a ReportLab PDF report from real DB state, save on disk, and record metadata."""
    business = get_accessible_business(db, payload.business_id, current_user)
    now = utc_now()
    title = (
        payload.custom_title.strip()
        if payload.custom_title and payload.custom_title.strip()
        else f"{REPORT_TITLES[payload.report_type]} — {business.get('business_name', '')}"
    )

    dataset = _gather_report_dataset(
        db,
        business,
        current_user,
        include_remediated=payload.include_remediated,
    )
    pdf_bytes = _render_pdf_bytes(
        business=business,
        report_type=payload.report_type,
        title=title,
        generated_by_name=current_user.get("name") or current_user.get("email", "User"),
        generated_at=now,
        dataset=dataset,
    )

    settings = get_settings()
    storage_dir: Path = settings.reports_storage_dir
    storage_dir.mkdir(parents=True, exist_ok=True)
    safe_filename = f"sentinelscope_{payload.report_type}_{uuid4().hex}.pdf"
    target_path = (storage_dir / safe_filename).resolve()
    if storage_dir.resolve() not in target_path.parents:
        raise BadRequestError("Invalid report storage destination.")
    target_path.write_bytes(pdf_bytes)

    summary_metrics = {
        "domains_count": len(dataset["domains"]),
        "inventory_assets_count": len(dataset["inventory"]),
        "shadow_assets_count": len(dataset["shadow_assets"]),
        "findings_count": len(dataset["findings"]),
        "remediation_tasks_count": len(dataset["tasks"]),
        "overall_impact_score": dataset["impact"]["overall_impact_score"],
        "overall_impact_level": dataset["impact"]["overall_impact_level"],
        "posture_score": dataset["posture"]["current_score"],
        "posture_grade": dataset["posture"]["posture_grade"],
    }

    doc = {
        "business_id": business["id"],
        "business_name": business.get("business_name", ""),
        "report_type": payload.report_type,
        "title": title,
        "file_name": safe_filename,
        "storage_key": safe_filename,
        "file_size_bytes": len(pdf_bytes),
        "status": "ready",
        "generated_by": current_user["id"],
        "generated_by_name": current_user.get("name") or current_user.get("email", ""),
        "generated_at": now,
        "summary_metrics": summary_metrics,
    }
    res = db[COLLECTIONS["reports"]].insert_one(doc)
    saved = serialize_document(
        db[COLLECTIONS["reports"]].find_one({"_id": res.inserted_id})
    )
    assert saved is not None

    record_audit_log(
        db,
        action="report_generated",
        resource_type="report",
        resource_id=saved["id"],
        user=current_user,
        metadata={
            "business_id": business["id"],
            "report_type": payload.report_type,
            "file_size_bytes": len(pdf_bytes),
        },
    )
    return saved


def list_reports(
    db: Database,
    current_user: dict[str, Any],
    *,
    business_id: str | None = None,
) -> list[dict[str, Any]]:
    if business_id:
        biz = get_accessible_business(db, business_id, current_user)
        query: dict[str, Any] = {"business_id": biz["id"]}
    else:
        role = current_user.get("role")
        uid = str(current_user.get("id"))
        if role == "admin":
            query = {}
        elif role == "client":
            biz_ids = [
                str(b["_id"])
                for b in db[COLLECTIONS["businesses"]].find({"owner_id": uid}, {"_id": 1})
            ]
            query = {"business_id": {"$in": biz_ids}}
        else:
            biz_ids = [
                str(b["_id"])
                for b in db[COLLECTIONS["businesses"]].find(
                    {"assigned_analyst_ids": uid}, {"_id": 1}
                )
            ]
            query = {"business_id": {"$in": biz_ids}}

    cursor = db[COLLECTIONS["reports"]].find(query).sort("generated_at", -1)
    return [serialize_document(d) for d in cursor if d is not None]  # type: ignore[misc]


def get_report_metadata(
    db: Database, report_id: str, current_user: dict[str, Any]
) -> dict[str, Any]:
    report_oid = parse_object_id(report_id, "report")
    raw = db[COLLECTIONS["reports"]].find_one({"_id": report_oid})
    if raw is None:
        raise NotFoundError("Report not found.")
    get_accessible_business(db, raw["business_id"], current_user)
    return serialize_document(raw)  # type: ignore[return-value]


def get_report_pdf_file(
    db: Database, report_id: str, current_user: dict[str, Any]
) -> tuple[Path, str]:
    """Verify access and return the safe disk path + download filename for a report PDF."""
    meta = get_report_metadata(db, report_id, current_user)
    storage_key = Path(meta.get("storage_key") or meta.get("file_name") or "").name
    if not storage_key:
        raise NotFoundError("Report file reference missing.")

    settings = get_settings()
    storage_dir = settings.reports_storage_dir.resolve()
    file_path = (storage_dir / storage_key).resolve()
    if storage_dir not in file_path.parents:
        raise NotFoundError("Invalid report file reference.")

    if not file_path.is_file():
        # Regenerate PDF from MongoDB records for seeded demo reports or ephemeral disks
        business = get_accessible_business(db, meta["business_id"], current_user)
        dataset = _gather_report_dataset(
            db,
            business,
            current_user,
            include_remediated=True,
        )
        pdf_bytes = _render_pdf_bytes(
            business=business,
            report_type=meta.get("report_type", "executive"),
            title=meta.get("title", "SentinelScope Report"),
            generated_by_name=meta.get("generated_by_name")
            or current_user.get("name")
            or "User",
            generated_at=meta.get("generated_at") or utc_now(),
            dataset=dataset,
        )
        storage_dir.mkdir(parents=True, exist_ok=True)
        file_path.write_bytes(pdf_bytes)
        db[COLLECTIONS["reports"]].update_one(
            {"_id": parse_object_id(report_id, "report")},
            {"$set": {"file_size_bytes": len(pdf_bytes)}},
        )

    record_audit_log(
        db,
        action="report_downloaded",
        resource_type="report",
        resource_id=report_id,
        user=current_user,
        metadata={
            "business_id": meta["business_id"],
            "report_type": meta.get("report_type"),
        },
    )
    return file_path, meta.get("file_name", storage_key)
