"""Cybersecurity Monitoring & Tamper-Evident Audit Transparency routes."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.audit import verify_audit_chain
from app.db.database import get_db
from app.db.models import AuditLog, Feeder, IoTDevice, SecurityEvent, User

router = APIRouter(prefix="/security", tags=["Cybersecurity & Data Trust"])


@router.get("/events")
def list_security_events(
    _user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    events = db.execute(
        select(SecurityEvent).order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc()).limit(60)
    ).scalars().all()
    return [
        {
            "id": e.id,
            "event_type": e.event_type,
            "severity": e.severity,
            "source_id": e.source_id,
            "details": e.details,
            "blocked": e.blocked,
            "created_at": e.created_at.isoformat(),
        }
        for e in events
    ]


@router.get("/devices")
def list_iot_devices(
    _user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    """Return registered ESP32 device status — NEVER returns HMAC secrets or ciphertexts."""
    rows = db.execute(
        select(IoTDevice, Feeder.code, Feeder.name)
        .join(Feeder, IoTDevice.feeder_id == Feeder.id)
        .order_by(IoTDevice.device_id.asc())
    ).all()
    return [
        {
            "id": d.id,
            "device_id": d.device_id,
            "feeder_id": d.feeder_id,
            "feeder_code": code,
            "feeder_name": name,
            "hardware_type": d.hardware_type,
            "firmware_version": d.firmware_version,
            "is_active": d.is_active,
            "hmac_protected": True,
            "last_seen_at": d.last_seen_at.isoformat() if d.last_seen_at else None,
            "created_at": d.created_at.isoformat(),
        }
        for d, code, name in rows
    ]


@router.get("/audit-logs")
def get_audit_logs(
    _user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Return recent tamper-evident audit entries alongside live cryptographic chain verification."""
    chain_status = verify_audit_chain(db)
    logs = db.execute(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(50)
    ).scalars().all()
    return {
        "integrity": chain_status,
        "entries": [
            {
                "id": entry.id,
                "actor_email": entry.actor_email,
                "actor_role": entry.actor_role,
                "action": entry.action,
                "resource": entry.resource,
                "details": entry.details,
                "prev_hash": entry.prev_hash[:16] + "…",
                "entry_hash": entry.entry_hash[:16] + "…",
                "created_at": entry.created_at.isoformat(),
            }
            for entry in logs
        ],
    }
