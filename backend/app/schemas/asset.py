from datetime import datetime
import ipaddress
from typing import Literal
from urllib.parse import urlparse

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.business import DOMAIN_REGEX, normalize_domain_value

AssetType = Literal[
    "Domain",
    "Subdomain",
    "IP address",
    "Website",
    "API endpoint",
    "Server",
]
AssetImportance = Literal["Critical", "High", "Medium", "Low"]
AuthorizationStatus = Literal[
    "Owned & Authorized",
    "Authorized Third-Party",
    "Pending Domain Verification",
]


def validate_asset_name_for_type(asset_name: str, asset_type: str) -> str:
    cleaned = asset_name.strip()
    if not cleaned:
        raise ValueError("Asset name / value is required.")

    if asset_type in ("Domain", "Subdomain"):
        host = normalize_domain_value(cleaned)
        if not DOMAIN_REGEX.match(host):
            raise ValueError(f"Enter a valid {asset_type.lower()} hostname.")
        return host

    if asset_type == "IP address":
        try:
            ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise ValueError("Enter a valid IPv4/IPv6 address or CIDR.") from exc
        return cleaned

    if asset_type in ("Website", "API endpoint"):
        candidate = (
            cleaned
            if cleaned.lower().startswith(("http://", "https://"))
            else f"https://{cleaned}"
        )
        parsed = urlparse(candidate)
        if not parsed.hostname or "." not in parsed.hostname:
            raise ValueError(f"Enter a valid {asset_type.lower()} URL.")
        return cleaned

    if len(cleaned) < 2:
        raise ValueError("Enter a valid server identifier.")
    return cleaned


class AssetCreate(BaseModel):
    """Input schema for adding a client-registered authorized asset."""

    business_id: str = Field(..., min_length=1)
    asset_name: str = Field(
        ...,
        min_length=2,
        max_length=500,
        validation_alias=AliasChoices("asset_name", "asset_value"),
    )
    asset_type: AssetType
    purpose: str = Field(
        ...,
        min_length=2,
        max_length=300,
        validation_alias=AliasChoices("purpose", "business_purpose"),
    )
    importance: AssetImportance
    authorization_status: AuthorizationStatus
    description: str = Field(default="", max_length=2000)

    @field_validator("purpose", "description")
    @classmethod
    def strip_strings(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def validate_name_matches_type(self) -> "AssetCreate":
        self.asset_name = validate_asset_name_for_type(
            self.asset_name, self.asset_type
        )
        return self


class AssetUpdate(BaseModel):
    """Input schema for updating a client-registered asset."""

    asset_name: str | None = Field(
        default=None,
        min_length=2,
        max_length=500,
        validation_alias=AliasChoices("asset_name", "asset_value"),
    )
    asset_type: AssetType | None = None
    purpose: str | None = Field(
        default=None,
        min_length=2,
        max_length=300,
        validation_alias=AliasChoices("purpose", "business_purpose"),
    )
    importance: AssetImportance | None = None
    authorization_status: AuthorizationStatus | None = None
    description: str | None = Field(default=None, max_length=2000)

    @field_validator("purpose", "description")
    @classmethod
    def strip_optional_strings(cls, value: str | None) -> str | None:
        return value.strip() if value is not None else None


class AssetResponse(BaseModel):
    """Output schema for a client-registered asset."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    asset_name: str
    asset_type: AssetType
    purpose: str
    importance: AssetImportance
    authorization_status: AuthorizationStatus
    description: str = ""
    source: Literal["client_provided", "demo_synthetic"] = "client_provided"
    created_at: datetime
    updated_at: datetime


class AssetListResponse(BaseModel):
    """Paginated response for asset inventory queries."""

    items: list[AssetResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
