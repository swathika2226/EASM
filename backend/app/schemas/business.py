from datetime import datetime
import re

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)


def normalize_domain_value(raw: str) -> str:
    cleaned = raw.strip().lower()
    cleaned = re.sub(r"^https?://", "", cleaned)
    cleaned = re.sub(r"/.*$", "", cleaned)
    return cleaned.rstrip(".")


class BusinessCreate(BaseModel):
    """Input schema for creating a client business profile."""

    business_name: str = Field(..., min_length=2, max_length=160)
    primary_domain: str = Field(..., min_length=3, max_length=253)
    industry: str = Field(..., min_length=2, max_length=120)
    business_size: str = Field(
        ...,
        min_length=2,
        max_length=80,
        validation_alias=AliasChoices("business_size", "company_size"),
    )
    country: str = Field(..., min_length=2, max_length=100)
    description: str = Field(..., min_length=5, max_length=2000)
    IT_team_availability: str = Field(..., min_length=2, max_length=120)
    important_services: list[str] = Field(..., min_length=1)
    downtime_sensitivity: str = Field(default="Medium", max_length=40)
    customer_data_sensitivity: str = Field(default="Moderate", max_length=40)
    compliance_obligations: list[str] = Field(default_factory=list)
    daily_operating_hours: str = Field(default="Business Hours (8x5)", max_length=120)
    estimated_daily_revenue: float | None = Field(default=None, ge=0)
    employee_count: int | None = Field(default=None, ge=1)
    customer_count: int | None = Field(default=None, ge=0)
    downtime_tolerance_hours: float | None = Field(default=None, ge=0)
    owner_id: str | None = None

    @field_validator(
        "business_name",
        "industry",
        "business_size",
        "country",
        "description",
        "IT_team_availability",
    )
    @classmethod
    def strip_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank.")
        return cleaned

    @field_validator("primary_domain")
    @classmethod
    def validate_primary_domain(cls, value: str) -> str:
        cleaned = normalize_domain_value(value)
        if not DOMAIN_REGEX.match(cleaned):
            raise ValueError("Enter a valid primary domain (e.g., example.com).")
        return cleaned

    @field_validator("important_services")
    @classmethod
    def validate_services(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value if item and item.strip()]
        if not cleaned:
            raise ValueError("At least one important business service is required.")
        return list(dict.fromkeys(cleaned))


class BusinessUpdate(BaseModel):
    """Input schema for updating a business profile."""

    business_name: str | None = Field(default=None, min_length=2, max_length=160)
    primary_domain: str | None = Field(default=None, min_length=3, max_length=253)
    industry: str | None = Field(default=None, min_length=2, max_length=120)
    business_size: str | None = Field(
        default=None,
        min_length=2,
        max_length=80,
        validation_alias=AliasChoices("business_size", "company_size"),
    )
    country: str | None = Field(default=None, min_length=2, max_length=100)
    description: str | None = Field(default=None, min_length=5, max_length=2000)
    IT_team_availability: str | None = Field(
        default=None, min_length=2, max_length=120
    )
    important_services: list[str] | None = None
    downtime_sensitivity: str | None = Field(default=None, max_length=40)
    customer_data_sensitivity: str | None = Field(default=None, max_length=40)
    compliance_obligations: list[str] | None = None
    daily_operating_hours: str | None = Field(default=None, max_length=120)
    estimated_daily_revenue: float | None = Field(default=None, ge=0)
    employee_count: int | None = Field(default=None, ge=1)
    customer_count: int | None = Field(default=None, ge=0)
    downtime_tolerance_hours: float | None = Field(default=None, ge=0)

    @field_validator("primary_domain")
    @classmethod
    def validate_optional_domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = normalize_domain_value(value)
        if not DOMAIN_REGEX.match(cleaned):
            raise ValueError("Enter a valid primary domain (e.g., example.com).")
        return cleaned

    @field_validator("important_services")
    @classmethod
    def validate_optional_services(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned = [item.strip() for item in value if item and item.strip()]
        if not cleaned:
            raise ValueError("At least one important business service is required.")
        return list(dict.fromkeys(cleaned))


class BusinessResponse(BaseModel):
    """Output schema for a business profile."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    owner_id: str
    business_name: str
    primary_domain: str
    industry: str
    business_size: str
    country: str
    description: str
    IT_team_availability: str
    important_services: list[str]
    downtime_sensitivity: str = "Medium"
    customer_data_sensitivity: str = "Moderate"
    compliance_obligations: list[str] = Field(default_factory=list)
    daily_operating_hours: str = "Business Hours (8x5)"
    estimated_daily_revenue: float | None = None
    employee_count: int | None = None
    customer_count: int | None = None
    downtime_tolerance_hours: float | None = None
    is_demo: bool = False
    demo_key: str | None = None
    assigned_analyst_ids: list[str] = []
    created_at: datetime
    updated_at: datetime
