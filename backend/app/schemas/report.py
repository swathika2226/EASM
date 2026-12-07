from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ReportType = Literal[
    "executive",
    "technical",
    "remediation",
    "asset_exposure",
]


class ReportGenerateRequest(BaseModel):
    """Input payload for generating a ReportLab PDF security report."""

    business_id: str = Field(..., min_length=1)
    report_type: ReportType = "executive"
    custom_title: str | None = Field(default=None, max_length=180)
    include_remediated: bool = True


class ReportMetadataResponse(BaseModel):
    """Report metadata persisted in MongoDB (never exposes internal disk paths)."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    business_name: str
    report_type: ReportType
    title: str
    file_name: str
    file_size_bytes: int
    status: str = "ready"
    generated_by: str
    generated_by_name: str = ""
    generated_at: datetime
    summary_metrics: dict[str, Any] = Field(default_factory=dict)
