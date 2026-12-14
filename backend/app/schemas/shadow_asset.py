from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ShadowReviewStatus = Literal[
    "pending_review",
    "under_review",
    "confirmed_shadow",
    "approved",
    "rejected",
    "false_positive",
    "decommissioned",
]
ShadowRiskLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
AssetImportance = Literal["Critical", "High", "Medium", "Low"]


class ShadowAssetApproveRequest(BaseModel):
    """Input payload to approve a discovered/shadow asset into authorized inventory."""

    add_to_inventory: bool = True
    asset_type: Literal["Subdomain", "Domain", "Website", "API endpoint", "Server"] = (
        "Subdomain"
    )
    importance: AssetImportance = "Medium"
    purpose: str = Field(
        default="Discovered external asset approved via shadow asset review",
        min_length=2,
        max_length=300,
    )
    notes: str = Field(default="", max_length=1000)


class ShadowAssetRejectRequest(BaseModel):
    """Input payload to reject or classify a shadow asset as non-authorized."""

    classification: Literal["rejected", "false_positive", "decommissioned"] = "rejected"
    notes: str = Field(default="", max_length=1000)


class ShadowAssetReviewRequest(BaseModel):
    """Input payload for analyst/client shadow asset status updates."""

    status: Literal[
        "under_review",
        "confirmed_shadow",
        "false_positive",
        "decommissioned",
        "approved",
        "rejected",
    ]
    notes: str = Field(default="", max_length=1000)


class ShadowAssetResponse(BaseModel):
    """Shadow asset record combining discovered metadata and observed risk indicators."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    business_name: str = ""
    parent_domain: str
    discovered_hostname: str
    discovery_source: str
    discovery_date: datetime
    first_discovered_at: datetime | None = None
    last_seen_at: datetime | None = None
    review_status: str
    authorization_status: str
    in_asset_inventory: bool = False
    inventory_asset_id: str | None = None
    is_shadow_asset: bool = True
    shadow_classification: str = "unmanaged_exposure"
    asset_classification: str = "Potential Shadow Asset"
    confidence_score: int = 50
    confidence_factors: list[str] = Field(default_factory=list)
    ip_addresses: list[str] = Field(default_factory=list)
    dns_records: dict[str, Any] = Field(default_factory=dict)
    ssl_info: dict[str, Any] = Field(default_factory=dict)
    http_headers_summary: dict[str, Any] = Field(default_factory=dict)
    evidence_items: list[str] = Field(default_factory=list)
    recommended_action: str = ""
    duplicate_of: str | None = None
    uncertain: bool = False
    risk_indicator: ShadowRiskLevel = "Low"
    risk_reason: str = ""
    exposed_services_count: int = 0
    exposed_services: list[dict[str, Any]] = Field(default_factory=list)
    linked_findings_count: int = 0
    review_notes: str = ""
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None


class ShadowAssetSummary(BaseModel):
    """Real summary counts for shadow assets in scope."""

    total_discovered: int
    total_shadow_assets: int
    in_inventory_count: int
    pending_review_count: int
    confirmed_shadow_count: int
    approved_count: int
    rejected_or_decommissioned_count: int
    high_risk_shadow_count: int
    verified_assets_count: int = 0
    potential_shadow_count: int = 0
    unverified_assets_count: int = 0
    potentially_abandoned_count: int = 0
    newly_discovered_count: int = 0
    expiring_ssl_count: int = 0
    duplicate_overlap_count: int = 0


class ShadowAssetListResponse(BaseModel):
    """Shadow asset list and summary counts."""

    items: list[ShadowAssetResponse]
    summary: ShadowAssetSummary
    mode: str | None = None
    notice: str | None = None


class ShadowDeepCheckRequest(BaseModel):
    """Trigger authorized non-invasive DNS/CT/SSL/HTTP enrichment on verified scope."""

    business_id: str = Field(..., min_length=1)
    include_ct_lookup: bool = True
    include_ssl_check: bool = True
    include_http_headers: bool = True
