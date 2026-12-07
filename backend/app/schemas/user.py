from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

UserRole = Literal["admin", "client", "analyst"]


class UserCreate(BaseModel):
    """Admin-side user creation schema."""

    name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = "client"
    organization_name: str | None = Field(default=None, max_length=160)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Name must be at least 2 characters.")
        return cleaned

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        if not any(ch.isalpha() for ch in value) or not any(
            ch.isdigit() for ch in value
        ):
            raise ValueError(
                "Password must include at least one letter and one number."
            )
        return value


class UserUpdate(BaseModel):
    """Self-service or admin user profile update schema."""

    name: str | None = Field(default=None, min_length=2, max_length=120)
    organization_name: str | None = Field(default=None, max_length=160)

    @field_validator("name")
    @classmethod
    def validate_optional_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError("Name must be at least 2 characters.")
        return cleaned


class UserRoleUpdate(BaseModel):
    """Admin-only role change schema."""

    role: UserRole


class UserStatusUpdate(BaseModel):
    """Admin-only user active status toggle schema."""

    is_active: bool


class UserResponse(BaseModel):
    """Safe user response excluding password_hash and secrets."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    email: EmailStr
    role: UserRole
    is_active: bool = True
    organization_name: str | None = None
    created_at: datetime
