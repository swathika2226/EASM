from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AnalystAssignmentRequest(BaseModel):
    """Input schema for assigning security analysts to a business."""

    analyst_ids: list[str] = Field(default_factory=list)


class AdminOverviewResponse(BaseModel):
    """Live collection count summary for Admin Dashboard."""

    total_users: int
    total_clients: int
    total_analysts: int
    total_admins: int
    total_businesses: int
    total_domains: int
    verified_domains: int = 0
    total_registered_assets: int
    total_discovered_assets: int = 0
    shadow_assets_count: int = 0
    total_scans: int
    active_scans: int = 0
    failed_scans: int = 0
    completed_scans: int = 0
    total_findings: int = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    open_remediation_tasks: int = 0
    total_reports: int = 0


class AnalystSummaryResponse(BaseModel):
    """Analyst account paired with assignment workload counts."""

    id: str
    name: str
    email: str
    is_active: bool
    assigned_business_count: int
    assigned_businesses: list[dict[str, str]] = Field(default_factory=list)
    pending_validation_findings: int = 0
    open_remediation_tasks: int = 0


class AuditLogResponse(BaseModel):
    """Output schema for non-sensitive audit log entries."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: str | None = None
    actor_email: str | None = None
    actor_role: str | None = None
    action: str
    resource_type: str
    resource_id: str | None = None
    timestamp: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)


class PaginatedAuditLogsResponse(BaseModel):
    """Paginated audit log response."""

    items: list[AuditLogResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
