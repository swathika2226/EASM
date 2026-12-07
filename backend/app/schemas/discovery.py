from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ReviewStatus = Literal["pending_review", "approved", "rejected"]
DiscoveredAuthorizationStatus = Literal[
    "pending_authorization",
    "authorized",
    "unauthorized",
]


class DiscoveredAssetReviewRequest(BaseModel):
    """Approve or reject a passively discovered asset."""

    action: Literal["approve", "reject"]
    notes: str = Field(default="", max_length=500)


class DiscoveredAssetResponse(BaseModel):
    """Output schema for a discovered subdomain record."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    parent_domain: str
    discovered_hostname: str
    discovery_source: str
    discovery_date: datetime
    review_status: ReviewStatus
    authorization_status: DiscoveredAuthorizationStatus
    associated_scan_id: str | None = None
    in_asset_inventory: bool = False
    inventory_asset_id: str | None = None
    exposed_services: list[dict] = Field(default_factory=list)
    last_assessed_at: datetime | None = None
    review_notes: str = ""
