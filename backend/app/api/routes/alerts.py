"""Power-loss anomaly and electrical safety alert management routes (Operator & Admin only)."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.audit import record_audit_event
from app.db.database import get_db
from app.db.models import AnomalyEvent, Feeder, SafetyAlert, User
from app.schemas.schemas import AlertStatusUpdateRequest

router = APIRouter(prefix="/alerts", tags=["Alerts & Anomalies"])


@router.get("/anomalies")
def list_anomalies(
    _user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    rows = db.execute(
        select(AnomalyEvent, Feeder.code, Feeder.name)
        .join(Feeder, AnomalyEvent.feeder_id == Feeder.id)
        .order_by(AnomalyEvent.detected_at.desc(), AnomalyEvent.id.desc())
        .limit(50)
    ).all()
    return [
        {
            "id": a.id,
            "feeder_code": code,
            "feeder_name": name,
            "category": a.category,
            "severity": a.severity,
            "confidence": a.confidence,
            "estimated_loss_kw": a.estimated_loss_kw,
            "explanation": a.explanation,
            "status": a.status,
            "resolved_by": a.resolved_by,
            "resolution_note": a.resolution_note,
            "detected_at": a.detected_at.isoformat(),
        }
        for a, code, name in rows
    ]


@router.patch("/anomalies/{anomaly_id}")
def update_anomaly_status(
    anomaly_id: int,
    body: AlertStatusUpdateRequest,
    current_user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    anomaly = db.execute(select(AnomalyEvent).where(AnomalyEvent.id == anomaly_id)).scalar_one_or_none()
    if anomaly is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Anomaly event not found.")

    anomaly.status = body.status
    anomaly.resolved_by = current_user.email
    anomaly.resolution_note = body.resolution_note

    record_audit_event(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action=f"anomaly_{body.status}",
        resource=f"anomaly/{anomaly.id}",
        details=f"Marked anomaly #{anomaly.id} ({anomaly.category}) as {body.status}: {body.resolution_note}",
    )
    db.commit()
    return {"id": anomaly.id, "status": anomaly.status, "resolution_note": anomaly.resolution_note}


@router.get("/safety")
def list_safety_alerts(
    _user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    rows = db.execute(
        select(SafetyAlert, Feeder.code, Feeder.name)
        .join(Feeder, SafetyAlert.feeder_id == Feeder.id)
        .order_by(SafetyAlert.detected_at.desc(), SafetyAlert.id.desc())
        .limit(50)
    ).all()
    return [
        {
            "id": s.id,
            "feeder_code": code,
            "feeder_name": name,
            "alert_type": s.alert_type,
            "severity": s.severity,
            "metric_value": s.metric_value,
            "threshold_value": s.threshold_value,
            "unit": s.unit,
            "recommended_action": s.recommended_action,
            "status": s.status,
            "resolved_by": s.resolved_by,
            "resolution_note": s.resolution_note,
            "detected_at": s.detected_at.isoformat(),
        }
        for s, code, name in rows
    ]


@router.patch("/safety/{alert_id}")
def update_safety_alert_status(
    alert_id: int,
    body: AlertStatusUpdateRequest,
    current_user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    alert = db.execute(select(SafetyAlert).where(SafetyAlert.id == alert_id)).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Safety alert not found.")

    alert.status = body.status
    alert.resolved_by = current_user.email
    alert.resolution_note = body.resolution_note

    record_audit_event(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action=f"safety_alert_{body.status}",
        resource=f"safety_alert/{alert.id}",
        details=f"Marked safety alert #{alert.id} ({alert.alert_type}) as {body.status}: {body.resolution_note}",
    )
    db.commit()
    return {"id": alert.id, "status": alert.status, "resolution_note": alert.resolution_note}
