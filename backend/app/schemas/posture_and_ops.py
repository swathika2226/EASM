from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

MaturityLevel = Literal["Beginner", "Developing", "Intermediate", "Advanced"]
NotificationStatus = Literal["unread", "read", "acknowledged", "resolved"]
NotificationSeverity = Literal["Critical", "High", "Medium", "Low", "Informational"]


class PostureCategoryScore(BaseModel):
    """Individual weighted category contributing to the 0-100 Security Posture Score."""

    category: str
    score: int
    weight_percent: int
    status: str
    summary: str


class SecurityPostureResponse(BaseModel):
    """Overall Security Posture Score (0-100) with historical comparison and methodology."""

    business_id: str
    business_name: str
    current_score: int
    previous_score: int | None = None
    score_delta: int = 0
    posture_grade: str
    trend: Literal["improved", "declined", "unchanged", "baseline"] = "baseline"
    categories: list[PostureCategoryScore] = Field(default_factory=list)
    main_factors: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    methodology_note: str
    non_certification_disclaimer: str = (
        "This Security Posture Score is an internal technical risk indicator derived from "
        "authorized external checks and remediation records. It is not a formal security certification."
    )
    history: list[dict[str, Any]] = Field(default_factory=list)
    calculated_at: datetime


class ExecutiveSummaryResponse(BaseModel):
    """Management-friendly executive summary compiled from live assessment records."""

    business_id: str
    business_name: str
    overall_security_status: str
    posture_score: int
    posture_delta: int = 0
    total_assets_discovered: int
    approved_inventory_count: int
    shadow_assets_identified: int
    total_security_findings: int
    severity_breakdown: dict[str, int] = Field(default_factory=dict)
    highest_risk_issues: list[dict[str, Any]] = Field(default_factory=list)
    business_impact_summary: str
    top_five_actions: list[str] = Field(default_factory=list)
    comparison_with_previous: str
    generated_at: datetime


class AttackSurfaceDiffResponse(BaseModel):
    """Comparison of latest attack surface assessment snapshot with previous snapshot."""

    business_id: str
    business_name: str
    has_previous_snapshot: bool
    latest_snapshot_at: datetime | None = None
    previous_snapshot_at: datetime | None = None
    newly_discovered_assets: list[str] = Field(default_factory=list)
    removed_assets: list[str] = Field(default_factory=list)
    newly_exposed_ports: list[dict[str, Any]] = Field(default_factory=list)
    new_security_findings: list[dict[str, Any]] = Field(default_factory=list)
    resolved_security_findings: list[dict[str, Any]] = Field(default_factory=list)
    dns_changes: list[dict[str, Any]] = Field(default_factory=list)
    ssl_changes: list[dict[str, Any]] = Field(default_factory=list)
    risk_score_change: int = 0
    current_posture_score: int = 100
    previous_posture_score: int | None = None
    change_timeline: list[dict[str, Any]] = Field(default_factory=list)


class NotificationResponse(BaseModel):
    """In-app security alert notification with status tracking."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    alert_type: str
    title: str
    message: str
    severity: NotificationSeverity = "Medium"
    status: NotificationStatus = "unread"
    related_resource_type: str = ""
    related_resource_id: str = ""
    created_at: datetime
    updated_at: datetime | None = None


class NotificationStatusUpdateRequest(BaseModel):
    """Update notification status."""

    status: NotificationStatus


class MaturityDomainAnswer(BaseModel):
    """Single domain answer in the 8-part security maturity questionnaire (0-4 scale)."""

    domain_key: Literal[
        "domain_management",
        "website_security",
        "email_security",
        "asset_inventory",
        "vulnerability_management",
        "backup_practices",
        "incident_response",
        "security_monitoring",
    ]
    score: int = Field(..., ge=0, le=4)
    notes: str = Field(default="", max_length=500)


class SecurityMaturitySubmitRequest(BaseModel):
    """Submit or update a questionnaire-based security maturity assessment."""

    business_id: str = Field(..., min_length=1)
    answers: list[MaturityDomainAnswer] = Field(..., min_length=1)


class SecurityMaturityResponse(BaseModel):
    """Evaluated security maturity assessment clearly separated from technical scans."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    business_name: str = ""
    overall_score: int
    maturity_level: MaturityLevel
    domain_scores: list[dict[str, Any]] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    technical_vs_questionnaire_note: str = (
        "Self-reported questionnaire maturity reflects governance & operational practices "
        "and is evaluated separately from technically verified external scan findings."
    )
    assessed_by: str
    assessed_at: datetime
