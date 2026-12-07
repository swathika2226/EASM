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
    validation_status: str
    asset_id: str
    asset_name: str
    asset_importance: str
    priority_score: int
    priority_bucket: PriorityBucket
    estimated_effort: RemediationEffort
    why_fix_first: str
    actionable_steps: list[str]
    has_remediation_task: bool = False
    remediation_task_id: str | None = None
    remediation_task_status: str | None = None


class PriorityAdvisorResponse(BaseModel):
    """Business-wide prioritized remediation roadmap grounded in real DB findings."""

    business_id: str
    business_name: str
    total_actionable_findings: int
    bucket_counts: dict[str, int]
    items: list[PriorityFindingItem]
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
    verification_scan_id: str | None = None
    verification_scan_note: str = ""
    created_by: str
    verified_by: str | None = None
    verified_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
