from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ScanType = Literal[
    "passive_discovery",
    "service_assessment",
    "vulnerability_assessment",
]
ScanStatus = Literal[
    "queued",
    "running",
    "completed",
    "failed",
    "cancelled",
]


class DiscoveryScanRequest(BaseModel):
    """Request to launch passive OWASP Amass discovery on a verified domain."""

    business_id: str = Field(..., min_length=1)
    domain_id: str = Field(..., min_length=1)


class AssetScanRequest(BaseModel):
    """Request to launch controlled Nmap or Nuclei assessment on an approved asset."""

    business_id: str = Field(..., min_length=1)
    asset_id: str = Field(..., min_length=1)
    asset_source: Literal["inventory", "discovered"] = "inventory"


class ScanResponse(BaseModel):
    """Output schema for scan job tracking and summary results."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    scan_type: ScanType
    target: str
    target_asset_id: str | None = None
    target_domain_id: str | None = None
    initiated_by: str
    start_time: datetime
    completion_time: datetime | None = None
    status: ScanStatus
    progress: int = 0
    error_details: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
