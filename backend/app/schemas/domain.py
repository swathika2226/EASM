from datetime import datetime
from typing import Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

from app.schemas.business import DOMAIN_REGEX, normalize_domain_value

DomainType = Literal["primary", "additional"]
VerificationStatus = Literal["unverified", "pending_dns", "verified"]
VerificationMethod = Literal["dns_txt"]


class DomainCreate(BaseModel):
    """Input schema for adding a business domain."""

    business_id: str = Field(..., min_length=1)
    domain_name: str = Field(
        ...,
        min_length=3,
        max_length=253,
        validation_alias=AliasChoices("domain_name", "domain"),
    )
    domain_type: DomainType = "additional"
    verification_method: VerificationMethod = "dns_txt"

    @field_validator("domain_name")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        cleaned = normalize_domain_value(value)
        if not DOMAIN_REGEX.match(cleaned):
            raise ValueError("Enter a valid domain name (e.g., example.com).")
        return cleaned


class DomainUpdate(BaseModel):
    """Input schema for updating a domain record."""

    domain_name: str | None = Field(
        default=None,
        min_length=3,
        max_length=253,
        validation_alias=AliasChoices("domain_name", "domain"),
    )
    domain_type: DomainType | None = None

    @field_validator("domain_name")
    @classmethod
    def validate_optional_domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = normalize_domain_value(value)
        if not DOMAIN_REGEX.match(cleaned):
            raise ValueError("Enter a valid domain name (e.g., example.com).")
        return cleaned


class DomainResponse(BaseModel):
    """Output schema for a registered domain."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    domain_name: str
    domain_type: DomainType
    verification_status: VerificationStatus
    verification_method: VerificationMethod
    txt_record_name: str
    txt_record_value: str
    created_at: datetime
    verified_at: datetime | None = None
    last_check_attempt_at: datetime | None = None


class DomainVerifyResponse(BaseModel):
    """Result of a live DNS TXT verification check."""

    verified: bool
    message: str
    domain: DomainResponse
