"""Relational data models for VOLTNEXA AI.

Covers:
- Identity, RBAC, session revocation & lockout protection (User, RefreshToken, RevokedAccessToken)
- Grid topology & IoT hardware registry (Feeder, IoTDevice, UsedNonce)
- Verified telemetry & AI detections (TelemetryReading, AnomalyEvent, SafetyAlert)
- Constraint-aware fair allocation plans (AllocationPlan)
- Cybersecurity & tamper-evident audit transparency (SecurityEvent, AuditLog, ConsentRecord)
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="consumer")  # admin | operator | consumer
    assigned_feeder_id: Mapped[Optional[int]] = mapped_column(ForeignKey("feeders.id"), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    consent: Mapped[Optional["ConsentRecord"]] = relationship(back_populates="user", uselist=False)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    jti_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class RevokedAccessToken(Base):
    __tablename__ = "revoked_access_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    jti_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Feeder(Base):
    __tablename__ = "feeders"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    zone: Mapped[str] = mapped_column(String(80), nullable=False)
    priority_tier: Mapped[int] = mapped_column(Integer, nullable=False, default=2)  # 1=Critical Institution, 2=Mixed, 3=Residential
    critical_facility: Mapped[Optional[str]] = mapped_column(String(140), nullable=True)
    rated_capacity_kw: Mapped[float] = mapped_column(Float, nullable=False, default=120.0)
    min_essential_kw: Mapped[float] = mapped_column(Float, nullable=False, default=30.0)
    current_demand_kw: Mapped[float] = mapped_column(Float, nullable=False, default=50.0)
    current_allocated_kw: Mapped[float] = mapped_column(Float, nullable=False, default=50.0)
    shortage_hours_7d: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    consumers_count: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="normal")  # normal | warning | critical | shed
    data_source: Mapped[str] = mapped_column(String(32), nullable=False, default="simulated")


class IoTDevice(Base):
    __tablename__ = "iot_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    device_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    feeder_id: Mapped[int] = mapped_column(ForeignKey("feeders.id", ondelete="CASCADE"), nullable=False, index=True)
    hardware_type: Mapped[str] = mapped_column(String(64), nullable=False, default="ESP32-S3 Smart Node")
    firmware_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.2.0-lv")
    hmac_secret_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class UsedNonce(Base):
    __tablename__ = "used_nonces"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        Index("ix_used_nonce_device_nonce", "device_id", "nonce", unique=True),
    )


class TelemetryReading(Base):
    __tablename__ = "telemetry_readings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    feeder_id: Mapped[int] = mapped_column(ForeignKey("feeders.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    # Power & metering metrics (low-voltage prototype scaled to feeder kW)
    supplied_kw: Mapped[float] = mapped_column(Float, nullable=False)
    metered_kw: Mapped[float] = mapped_column(Float, nullable=False)
    loss_kw: Mapped[float] = mapped_column(Float, nullable=False)
    loss_ratio: Mapped[float] = mapped_column(Float, nullable=False)

    # Electrical safety metrics
    voltage_v: Mapped[float] = mapped_column(Float, nullable=False)
    current_a: Mapped[float] = mapped_column(Float, nullable=False)
    leakage_ma: Mapped[float] = mapped_column(Float, nullable=False)
    temperature_c: Mapped[float] = mapped_column(Float, nullable=False)
    power_factor: Mapped[float] = mapped_column(Float, nullable=False, default=0.95)

    # AI analysis outputs
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    is_anomalous: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verified_hmac: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    processing_ms: Mapped[float] = mapped_column(Float, nullable=False, default=4.2)


class AnomalyEvent(Base):
    __tablename__ = "anomaly_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    feeder_id: Mapped[int] = mapped_column(ForeignKey("feeders.id", ondelete="CASCADE"), nullable=False, index=True)
    reading_id: Mapped[Optional[int]] = mapped_column(ForeignKey("telemetry_readings.id"), nullable=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False)  # power_theft | abnormal_loss | meter_tampering
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # low | medium | high | critical
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    estimated_loss_kw: Mapped[float] = mapped_column(Float, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")  # open | acknowledged | resolved
    resolved_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    resolution_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class SafetyAlert(Base):
    __tablename__ = "safety_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    feeder_id: Mapped[int] = mapped_column(ForeignKey("feeders.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_type: Mapped[str] = mapped_column(String(64), nullable=False)  # leakage | overheating | overvoltage | undervoltage | overcurrent
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # warning | high | critical
    metric_value: Mapped[float] = mapped_column(Float, nullable=False)
    threshold_value: Mapped[float] = mapped_column(Float, nullable=False)
    unit: Mapped[str] = mapped_column(String(16), nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")
    resolved_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    resolution_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AllocationPlan(Base):
    __tablename__ = "allocation_plans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    total_supply_kw: Mapped[float] = mapped_column(Float, nullable=False)
    total_demand_kw: Mapped[float] = mapped_column(Float, nullable=False)
    fairness_index: Mapped[float] = mapped_column(Float, nullable=False)  # Jain's fairness index (0..1)
    critical_fulfillment_pct: Mapped[float] = mapped_column(Float, nullable=False)
    plan_json: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="recommended")  # recommended | approved
    approved_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)  # invalid_hmac | replay_attack | unknown_device | stale_timestamp | auth_lockout | unauthorized_access
    severity: Mapped[str] = mapped_column(String(16), nullable=False)  # medium | high | critical
    source_id: Mapped[str] = mapped_column(String(128), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    blocked: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    actor_email: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource: Mapped[str] = mapped_column(String(160), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class ConsentRecord(Base):
    __tablename__ = "consent_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    smart_meter_analytics: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    outage_notifications: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    anonymized_research_sharing: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    user: Mapped["User"] = relationship(back_populates="consent")
