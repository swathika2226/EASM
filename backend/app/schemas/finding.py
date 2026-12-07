from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

FindingSeverity = Literal[
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational",
]
ValidationStatus = Literal[
    "pending_validation",
    "confirmed",
    "false_positive",
    "requires_investigation",
    "remediated",
]


class FindingValidationRequest(BaseModel):
    """Analyst/Admin validation update for a security finding."""

    validation_status: ValidationStatus
    false_positive_reason: str = Field(default="", max_length=1000)
    validation_notes: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def require_reason_for_false_positive(self) -> "FindingValidationRequest":
        self.false_positive_reason = self.false_positive_reason.strip()
        self.validation_notes = self.validation_notes.strip()
        if (
            self.validation_status == "false_positive"
            and len(self.false_positive_reason) < 5
        ):
            raise ValueError(
                "A reason of at least 5 characters is required when marking a finding as a false positive."
            )
        return self


class FindingResponse(BaseModel):
    """Output schema for evidence-based security findings."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    asset_id: str
    scan_id: str
    finding_title: str
    description: str
    severity: FindingSeverity
    cve_id: str | None = None
    affected_service: str = ""
    evidence: str = ""
    detection_source: str
    template_id: str | None = None
    template_version: str | None = None
    first_detected_date: datetime
    last_detected_date: datetime
    validation_status: ValidationStatus
    false_positive_reason: str = ""
    validation_notes: str = ""
    remediation_recommendation: str = ""
    validated_by: str | None = None
    validated_at: datetime | None = None


class FindingListResponse(BaseModel):
    """Paginated security findings response with severity breakdown."""

    items: list[FindingResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
    severity_counts: dict[str, int]
