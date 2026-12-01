"""Strict Pydantic v2 schemas for VOLTNEXA AI API endpoints.

Security controls:
- `extra="forbid"` prevents mass-assignment / unexpected field injection.
- All free-text inputs pass through `sanitize_text()` to block XSS & control chars.
- Response schemas explicitly whitelist fields so password hashes & encrypted HMAC keys never leak.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.security import sanitize_text, validate_password_strength


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# --- Authentication & Users ---

class LoginRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class RegisterRequest(StrictModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("full_name")
    @classmethod
    def clean_name(cls, v: str) -> str:
        cleaned = sanitize_text(v, max_length=120)
        if len(cleaned) < 2:
            raise ValueError("Full name contains invalid characters")
        return cleaned

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        validate_password_strength(v)
        return v


class ChangePasswordRequest(StrictModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_new_password(cls, v: str) -> str:
        validate_password_strength(v)
        return v


class UserPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    role: str
    assigned_feeder_id: Optional[int] = None
    is_active: bool
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    csrf_token: str
    user: UserPublic


# --- Telemetry Ingestion (HMAC Signed) ---

class TelemetryPayload(StrictModel):
    supplied_kw: float = Field(ge=0.0, le=5000.0)
    metered_kw: float = Field(ge=0.0, le=5000.0)
    voltage_v: float = Field(ge=0.0, le=600.0)
    current_a: float = Field(ge=0.0, le=2000.0)
    leakage_ma: float = Field(ge=0.0, le=1000.0)
    temperature_c: float = Field(ge=-40.0, le=200.0)
    power_factor: float = Field(default=0.95, ge=0.0, le=1.0)


class TelemetryIngestRequest(StrictModel):
    device_id: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    timestamp: int = Field(gt=0)
    nonce: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_\-]+$")
    signature: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-fA-F]{64}$")
    payload: TelemetryPayload
    is_synthetic: bool = True


# --- Fair Power Allocation ---

class AllocationOptimizeRequest(StrictModel):
    available_supply_kw: float = Field(gt=0.0, le=5000.0)
    protect_critical: bool = True
    shortage_equity_weight: float = Field(default=0.25, ge=0.0, le=1.0)


class AllocationApproveRequest(StrictModel):
    note: str = Field(default="Operator reviewed and approved constraint-aware distribution plan.", max_length=400)

    @field_validator("note")
    @classmethod
    def clean_note(cls, v: str) -> str:
        return sanitize_text(v, max_length=400)


# --- Alerts & Anomalies ---

class AlertStatusUpdateRequest(StrictModel):
    status: Literal["acknowledged", "resolved"]
    resolution_note: str = Field(min_length=3, max_length=400)

    @field_validator("resolution_note")
    @classmethod
    def clean_note(cls, v: str) -> str:
        cleaned = sanitize_text(v, max_length=400)
        if len(cleaned) < 3:
            raise ValueError("Resolution note must contain readable text")
        return cleaned


# --- Consumer Consent ---

class ConsentUpdateRequest(StrictModel):
    smart_meter_analytics: bool
    outage_notifications: bool
    anonymized_research_sharing: bool


# --- Admin Controls ---

class AdminUserCreateRequest(StrictModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    role: Literal["admin", "operator", "consumer"]
    assigned_feeder_id: Optional[int] = Field(default=None, ge=1)

    @field_validator("full_name")
    @classmethod
    def clean_name(cls, v: str) -> str:
        return sanitize_text(v, max_length=120)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        validate_password_strength(v)
        return v


class AdminUserRoleUpdateRequest(StrictModel):
    role: Literal["admin", "operator", "consumer"]
    is_active: bool = True
    assigned_feeder_id: Optional[int] = Field(default=None, ge=1)


class AdminDeviceCreateRequest(StrictModel):
    device_id: str = Field(min_length=4, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    feeder_id: int = Field(ge=1)
    hardware_type: str = Field(default="ESP32-S3 Smart Node", max_length=64)
    firmware_version: str = Field(default="1.2.4-secure-hmac", max_length=32)

    @field_validator("hardware_type", "firmware_version")
    @classmethod
    def clean_hw(cls, v: str) -> str:
        return sanitize_text(v, max_length=64)


class SimulationRequest(StrictModel):
    scenario: Literal[
        "normal_reading",
        "power_theft",
        "safety_fault",
        "hmac_tamper_attack",
        "replay_attack",
    ]
    feeder_code: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_\-]+$")
