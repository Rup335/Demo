"""Strictly Protected Admin Routes (RBAC: admin ONLY).

Provides:
- User listing, creation, and role/status management
- IoT ESP32 device provisioning, HMAC secret rotation (displayed once), and revocation
- Live grid & cyberattack scenario simulator
"""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.audit import record_audit_event
from app.core.security import encrypt_secret, generate_device_secret, hash_password
from app.db.database import get_db
from app.db.models import ConsentRecord, Feeder, IoTDevice, User
from app.schemas.schemas import (
    AdminDeviceCreateRequest,
    AdminUserCreateRequest,
    AdminUserRoleUpdateRequest,
    SimulationRequest,
    UserPublic,
)
from app.services.simulator import run_simulation_scenario

router = APIRouter(prefix="/admin", tags=["Admin Control"])


@router.get("/users", response_model=List[UserPublic])
def list_users(
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> List[UserPublic]:
    users = db.execute(select(User).order_by(User.id.asc())).scalars().all()
    return [UserPublic.model_validate(u) for u in users]


@router.post("/users", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def create_user(
    body: AdminUserCreateRequest,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> UserPublic:
    email_norm = body.email.strip().lower()
    if db.execute(select(User).where(User.email == email_norm)).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered.")

    if body.assigned_feeder_id is not None:
        feeder = db.execute(select(Feeder).where(Feeder.id == body.assigned_feeder_id)).scalar_one_or_none()
        if feeder is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assigned feeder not found.")

    user = User(
        email=email_norm,
        full_name=body.full_name,
        password_hash=hash_password(body.password),
        role=body.role,
        assigned_feeder_id=body.assigned_feeder_id,
        is_active=True,
    )
    db.add(user)
    db.flush()
    db.add(ConsentRecord(user_id=user.id))
    record_audit_event(
        db,
        actor_email=admin.email,
        actor_role="admin",
        action="admin_user_created",
        resource=f"user/{user.id}",
        details=f"Provisioned user {user.email} with role '{user.role}'.",
    )
    db.commit()
    return UserPublic.model_validate(user)


@router.patch("/users/{user_id}", response_model=UserPublic)
def update_user_role(
    user_id: int,
    body: AdminUserRoleUpdateRequest,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> UserPublic:
    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if user.id == admin.id and (body.role != "admin" or not body.is_active):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Admins cannot demote or deactivate their own active account.",
        )

    user.role = body.role
    user.is_active = body.is_active
    user.assigned_feeder_id = body.assigned_feeder_id

    record_audit_event(
        db,
        actor_email=admin.email,
        actor_role="admin",
        action="admin_user_updated",
        resource=f"user/{user.id}",
        details=f"Updated {user.email}: role={body.role}, active={body.is_active}.",
    )
    db.commit()
    return UserPublic.model_validate(user)


@router.post("/devices", status_code=status.HTTP_201_CREATED)
def provision_iot_device(
    body: AdminDeviceCreateRequest,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Provision a new ESP32 sensor node and return its one-time HMAC-SHA256 key."""
    if db.execute(select(IoTDevice).where(IoTDevice.device_id == body.device_id)).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Device ID already exists.")

    feeder = db.execute(select(Feeder).where(Feeder.id == body.feeder_id)).scalar_one_or_none()
    if feeder is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target feeder not found.")

    raw_secret = generate_device_secret()
    device = IoTDevice(
        device_id=body.device_id,
        feeder_id=feeder.id,
        hardware_type=body.hardware_type,
        firmware_version=body.firmware_version,
        hmac_secret_encrypted=encrypt_secret(raw_secret),
        is_active=True,
    )
    db.add(device)
    db.flush()

    record_audit_event(
        db,
        actor_email=admin.email,
        actor_role="admin",
        action="iot_device_provisioned",
        resource=f"device/{device.device_id}",
        details=f"Provisioned {device.hardware_type} on feeder {feeder.code} with encrypted 256-bit HMAC key.",
    )
    db.commit()

    return {
        "id": device.id,
        "device_id": device.device_id,
        "feeder_code": feeder.code,
        "is_active": device.is_active,
        "one_time_hmac_secret": raw_secret,
        "notice": "Store this 256-bit HMAC secret securely in ESP32 NVS flash now. It will never be shown again.",
    }


@router.post("/devices/{device_id}/revoke")
def revoke_iot_device(
    device_id: str,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    device = db.execute(select(IoTDevice).where(IoTDevice.device_id == device_id)).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")

    device.is_active = False
    record_audit_event(
        db,
        actor_email=admin.email,
        actor_role="admin",
        action="iot_device_revoked",
        resource=f"device/{device.device_id}",
        details=f"Revoked IoT node {device.device_id}. Future packets from this device will be blocked.",
    )
    db.commit()
    return {"device_id": device.device_id, "is_active": False}


@router.post("/devices/{device_id}/activate")
def activate_iot_device(
    device_id: str,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    device = db.execute(select(IoTDevice).where(IoTDevice.device_id == device_id)).scalar_one_or_none()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")

    device.is_active = True
    record_audit_event(
        db,
        actor_email=admin.email,
        actor_role="admin",
        action="iot_device_activated",
        resource=f"device/{device.device_id}",
        details=f"Re-activated IoT node {device.device_id}.",
    )
    db.commit()
    return {"device_id": device.device_id, "is_active": True}


@router.post("/simulate")
def trigger_simulation(
    body: SimulationRequest,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Run a live end-to-end grid fault, theft, or cyberattack scenario."""
    try:
        return run_simulation_scenario(
            db=db,
            scenario=body.scenario,
            feeder_code=body.feeder_code,
            actor_email=admin.email,
            actor_role=admin.role,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
