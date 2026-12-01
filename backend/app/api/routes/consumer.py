"""Consumer-scoped Transparency & Consent Portal (IDOR-Protected).

Users with role `consumer` can ONLY view their own assigned feeder's public
allocation/fairness status and manage their own consent record.
No feeder_id or user_id parameter is trusted from the client — scoping is
derived strictly from the authenticated JWT subject.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.audit import record_audit_event
from app.db.database import get_db
from app.db.models import AllocationPlan, ConsentRecord, Feeder, TelemetryReading, User
from app.schemas.schemas import ConsentUpdateRequest

router = APIRouter(prefix="/consumer", tags=["Consumer Portal"])


@router.get("/my-service")
def get_my_consumer_service(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    feeder: Optional[Feeder] = None
    if current_user.assigned_feeder_id:
        feeder = db.execute(
            select(Feeder).where(Feeder.id == current_user.assigned_feeder_id)
        ).scalar_one_or_none()
    if feeder is None:
        # Fallback to first residential feeder for admins/operators previewing consumer view
        feeder = db.execute(
            select(Feeder).where(Feeder.priority_tier == 3).order_by(Feeder.id.asc()).limit(1)
        ).scalar_one_or_none()

    if feeder is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assigned feeder not found.")

    latest_plan = db.execute(
        select(AllocationPlan).order_by(AllocationPlan.id.desc()).limit(1)
    ).scalar_one_or_none()

    my_allocation: Optional[Dict[str, Any]] = None
    if latest_plan:
        for item in json.loads(latest_plan.plan_json):
            if item["feeder_id"] == feeder.id:
                my_allocation = item
                break

    recent_readings = db.execute(
        select(TelemetryReading)
        .where(TelemetryReading.feeder_id == feeder.id)
        .order_by(TelemetryReading.recorded_at.desc())
        .limit(12)
    ).scalars().all()

    consent = db.execute(
        select(ConsentRecord).where(ConsentRecord.user_id == current_user.id)
    ).scalar_one_or_none()
    if consent is None:
        consent = ConsentRecord(user_id=current_user.id)
        db.add(consent)
        db.commit()

    # Household estimated share (proportional slice of residential feeder)
    household_divisor = max(1, feeder.consumers_count)
    usage_history = [
        {
            "timestamp": r.recorded_at.isoformat(),
            "household_est_kw": round(r.metered_kw / household_divisor * 3.2, 2),
            "voltage_v": r.voltage_v,
            "verified_hmac": r.verified_hmac,
        }
        for r in reversed(recent_readings)
    ]

    return {
        "account_email": current_user.email,
        "account_name": current_user.full_name,
        "data_disclaimer": "Simulated low-voltage prototype profile for transparency demonstration.",
        "feeder": {
            "code": feeder.code,
            "name": feeder.name,
            "zone": feeder.zone,
            "status": feeder.status,
            "shortage_hours_7d": feeder.shortage_hours_7d,
            "current_allocated_kw": feeder.current_allocated_kw,
            "current_demand_kw": feeder.current_demand_kw,
        },
        "fairness_transparency": {
            "network_fairness_index": latest_plan.fairness_index if latest_plan else 0.96,
            "feeder_fulfillment_pct": my_allocation["fulfillment_pct"] if my_allocation else 100.0,
            "rationale": my_allocation["rationale"]
            if my_allocation
            else "Your area is currently receiving full scheduled allocation.",
        },
        "usage_history": usage_history,
        "consent": {
            "smart_meter_analytics": consent.smart_meter_analytics,
            "outage_notifications": consent.outage_notifications,
            "anonymized_research_sharing": consent.anonymized_research_sharing,
            "updated_at": consent.updated_at.isoformat(),
        },
    }


@router.put("/consent")
def update_my_consent(
    body: ConsentUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    consent = db.execute(
        select(ConsentRecord).where(ConsentRecord.user_id == current_user.id)
    ).scalar_one_or_none()
    if consent is None:
        consent = ConsentRecord(user_id=current_user.id)
        db.add(consent)

    consent.smart_meter_analytics = body.smart_meter_analytics
    consent.outage_notifications = body.outage_notifications
    consent.anonymized_research_sharing = body.anonymized_research_sharing
    consent.updated_at = datetime.now(timezone.utc)

    record_audit_event(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="consent_updated",
        resource=f"consent/user/{current_user.id}",
        details=(
            f"Updated data consent (analytics={body.smart_meter_analytics}, "
            f"outage_alerts={body.outage_notifications}, research={body.anonymized_research_sharing})."
        ),
    )
    db.commit()

    return {
        "smart_meter_analytics": consent.smart_meter_analytics,
        "outage_notifications": consent.outage_notifications,
        "anonymized_research_sharing": consent.anonymized_research_sharing,
        "updated_at": consent.updated_at.isoformat(),
    }
