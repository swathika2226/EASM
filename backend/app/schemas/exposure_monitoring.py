from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ScheduleFrequency = Literal["daily", "weekly", "monthly"]
ScheduledScanType = Literal[
    "discovery",
    "service_assessment",
    "vulnerability_assessment",
]


class MonitoringScheduleCreateRequest(BaseModel):
    """Create a recurring authorized monitoring schedule."""

    business_id: str = Field(..., min_length=1)
    scan_type: ScheduledScanType = "discovery"
    domain_id: str | None = None
    asset_id: str | None = None
    asset_source: Literal["inventory", "discovered"] = "inventory"
    frequency: ScheduleFrequency = "weekly"
    notes: str = Field(default="", max_length=500)


class MonitoringScheduleUpdateRequest(BaseModel):
    """Pause, resume, or adjust frequency of an existing schedule."""

    frequency: ScheduleFrequency | None = None
    is_paused: bool | None = None
    notes: str | None = Field(default=None, max_length=500)


class MonitoringScheduleResponse(BaseModel):
    """Persisted scheduled monitoring rule."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    scan_type: ScheduledScanType
    target_id: str
    target_label: str
    asset_source: str | None = None
    frequency: ScheduleFrequency
    status: Literal["active", "paused"]
    is_paused: bool
    next_run_at: datetime
    last_run_at: datetime | None = None
    notes: str = ""
    created_by: str
    created_at: datetime
    updated_at: datetime


class ExposureEventItem(BaseModel):
    """Real chronological exposure or surface-change event."""

    id: str
    business_id: str
    event_type: str
    title: str
    description: str
    severity: str
    timestamp: datetime
    source: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class ExposureChangesSummary(BaseModel):
    """Real surface delta summary between baseline and latest scans."""

    business_id: str
    business_name: str
    verified_domains_count: int
    total_discovered_subdomains: int
    shadow_assets_count: int
    total_scans_completed: int
    open_findings_count: int
    critical_high_findings_count: int
    remediated_findings_count: int
    active_schedules_count: int
    new_subdomains_last_7_days: int
    new_findings_last_7_days: int
    exposed_ports_observed: list[dict[str, Any]]
    recent_changes: list[ExposureEventItem]
    data_availability_note: str = ""
