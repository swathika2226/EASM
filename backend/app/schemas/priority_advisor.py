from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

PriorityBucket = Literal[
    "Immediate Action",
    "Short-Term Priority",
    "Scheduled Maintenance",
    "Monitor / Informational",
]
RemediationEffort = Literal["Quick Win", "Moderate", "Substantial"]
RemediationStatus = Literal[
    "open",
    "in_progress",
    "fixed_pending_verification",
    "verified_resolved",
    "reopened",
    "deferred",
]


class PriorityFindingItem(BaseModel):
    """Ranked remediation recommendation derived from a real security finding."""

    rank: int
    finding_id: str
    finding_title: str
    severity: str
    cve_id: str | None = None
    cvss_score: float | None = None
    internet_exposure: str = "External"
    known_exploitation_evidence: bool = False
    business_impact_score: int = 0
    finding_confidence: int = 75
    remediation_available: bool = True
    validation_status: str
    asset_id: str
    asset_name: str
    asset_importance: str
    priority_score: int
    priority_bucket: PriorityBucket
    priority_classification: str = "High Priority"
    timeline_bucket: Literal["7_day", "30_day", "90_day"] = "30_day"
    estimated_effort: RemediationEffort
    why_fix_first: str
    what_is_wrong: str = ""
    why_it_matters: str = ""
    affected_asset: str = ""
    what_to_fix_first: str = ""
    how_to_fix: str = ""
    how_to_verify: str = ""
    expected_improvement: str = ""
    actionable_steps: list[str]
    has_remediation_task: bool = False
    remediation_task_id: str | None = None
    remediation_task_status: str | None = None
    is_overdue: bool = False


class PriorityAdvisorResponse(BaseModel):
    """Business-wide prioritized remediation roadmap grounded in real DB findings."""

    business_id: str
    business_name: str
    total_actionable_findings: int
    bucket_counts: dict[str, int]
    classification_counts: dict[str, int] = Field(default_factory=dict)
    items: list[PriorityFindingItem]
    quick_wins: list[PriorityFindingItem] = Field(default_factory=list)
    critical_issues: list[PriorityFindingItem] = Field(default_factory=list)
    overdue_fixes: list[dict[str, Any]] = Field(default_factory=list)
    roadmap_7_30_90: dict[str, list[PriorityFindingItem]] = Field(default_factory=dict)
    before_after_comparison: dict[str, Any] = Field(default_factory=dict)
    data_availability_note: str = ""
    generated_at: datetime


class RemediationTaskCreateRequest(BaseModel):
    """Create a tracked remediation task for an existing finding."""

    business_id: str = Field(..., min_length=1)
    finding_id: str = Field(..., min_length=1)
    assigned_to_name: str = Field(default="IT / Engineering Owner", max_length=120)
    due_date: datetime | None = None
    notes: str = Field(default="", max_length=2000)


class RemediationTaskUpdateRequest(BaseModel):
    """Update remediation progress, notes, owner, or analyst verification decision."""

    status: RemediationStatus | None = None
    assigned_to_name: str | None = Field(default=None, max_length=120)
    due_date: datetime | None = None
    notes: str | None = Field(default=None, max_length=2000)
    verification_notes: str | None = Field(default=None, max_length=2000)


class VerificationRequestPayload(BaseModel):
    """Client/Analyst request to verify remediation and optionally trigger a re-scan."""

    notes: str = Field(default="", max_length=2000)
    trigger_scan: bool = False


class RemediationTaskResponse(BaseModel):
    """Persisted remediation tracking record."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    business_name: str = ""
    finding_id: str
    finding_title: str
    severity: str
    asset_id: str
    asset_name: str = ""
    priority_bucket: str
    priority_score: int
    estimated_effort: str
    status: RemediationStatus
    assigned_to_name: str = ""
    due_date: datetime | None = None
    notes: str = ""
    verification_notes: str = ""
    verification_outcome: str = "pending_verification"
    verification_scan_id: str | None = None
    verification_scan_note: str = ""
    history: list[dict[str, Any]] = Field(default_factory=list)
    created_by: str
    verified_by: str | None = None
    verified_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
