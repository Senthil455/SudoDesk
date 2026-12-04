from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.core.security import validate_password_strength
from app.schemas.common import APIModel, Message
from app.schemas.validators import EmailAddress


class RegisterRequest(BaseModel):
    email: EmailAddress
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=256)

    @field_validator("full_name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("Full name is required")
        return value

    @field_validator("password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        errors = validate_password_strength(value)
        if errors:
            raise ValueError("; ".join(errors))
        return value


class LoginRequest(BaseModel):
    email: EmailAddress
    password: str = Field(min_length=1, max_length=256)
    remember: bool = False


class ForgotPasswordRequest(BaseModel):
    email: EmailAddress


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    new_password: str = Field(min_length=10, max_length=256)

    @field_validator("new_password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        errors = validate_password_strength(value)
        if errors:
            raise ValueError("; ".join(errors))
        return value


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=10, max_length=256)

    @field_validator("new_password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        errors = validate_password_strength(value)
        if errors:
            raise ValueError("; ".join(errors))
        return value


class UserOut(APIModel):
    id: str
    email: EmailAddress
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None


class UserPreferences(APIModel):
    preferences: dict[str, Any] = Field(default_factory=dict)


class MeOut(APIModel):
    user: UserOut
    csrf_token: str
    preferences: dict[str, Any] = Field(default_factory=dict)
    permissions: list[str] = Field(default_factory=list)


class AuthResponse(APIModel):
    user: UserOut
    csrf_token: str
    message: str = "Authenticated"


class RegisterResponse(APIModel):
    message: str
    user: UserOut


class ForgotResponse(APIModel):
    message: str
    reset_token: str | None = None


class SessionOut(APIModel):
    id: str
    ip_address: str | None = None
    user_agent: str | None = None
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    current: bool = False


class ProfileUpdate(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)

    @field_validator("full_name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value:
            raise ValueError("Full name is required")
        return value


class PreferencesUpdate(BaseModel):
    preferences: dict[str, Any]


class SetupStatus(BaseModel):
    needs_setup: bool
    registration_enabled: bool


class LogoutResponse(Message):
    pass
