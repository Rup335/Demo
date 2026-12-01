"""Fair Power Allocation endpoints (Operator & Admin only)."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.audit import record_audit_event
from app.db.database import get_db
from app.db.models import AllocationPlan, Feeder, User
from app.schemas.schemas import AllocationApproveRequest, AllocationOptimizeRequest
from app.services.allocator import FeederInput, optimize_fair_allocation

router = APIRouter(prefix="/allocation", tags=["Fair Power Allocation"])


@router.post("/optimize")
def create_fair_allocation_plan(
    body: AllocationOptimizeRequest,
    current_user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    feeders = db.execute(select(Feeder).order_by(Feeder.priority_tier.asc(), Feeder.code.asc())).scalars().all()
    inputs = [
        FeederInput(
            feeder_id=f.id,
            code=f.code,
            name=f.name,
            zone=f.zone,
            priority_tier=f.priority_tier,
            critical_facility=f.critical_facility,
            rated_capacity_kw=f.rated_capacity_kw,
            min_essential_kw=f.min_essential_kw,
            demand_kw=f.current_demand_kw,
            shortage_hours_7d=f.shortage_hours_7d,
            consumers_count=f.consumers_count,
        )
        for f in feeders
    ]
    result = optimize_fair_allocation(
        feeders=inputs,
        available_supply_kw=body.available_supply_kw,
        protect_critical=body.protect_critical,
        shortage_equity_weight=body.shortage_equity_weight,
    )

    plan = AllocationPlan(
        created_by=current_user.email,
        total_supply_kw=float(result["total_supply_kw"]),
        total_demand_kw=float(result["total_demand_kw"]),
        fairness_index=float(result["fairness_index"]),
        critical_fulfillment_pct=float(result["critical_fulfillment_pct"]),
        plan_json=json.dumps(result["allocations"]),
        status="recommended",
    )
    db.add(plan)
    db.flush()

    record_audit_event(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="allocation_plan_generated",
        resource=f"allocation_plan/{plan.id}",
        details=(
            f"Generated fair allocation plan for {body.available_supply_kw:.1f} kW supply "
            f"(Jain fairness={plan.fairness_index:.3f}, critical={plan.critical_fulfillment_pct:.1f}%)."
        ),
    )
    db.commit()

    return {
        "plan_id": plan.id,
        "status": plan.status,
        "created_at": plan.created_at.isoformat(),
        **result,
    }


@router.post("/plans/{plan_id}/approve")
def approve_allocation_plan(
    plan_id: int,
    body: AllocationApproveRequest,
    current_user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    plan = db.execute(select(AllocationPlan).where(AllocationPlan.id == plan_id)).scalar_one_or_none()
    if plan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Allocation plan not found.")

    allocations = json.loads(plan.plan_json)
    feeder_map = {f.id: f for f in db.execute(select(Feeder)).scalars().all()}
    for item in allocations:
        f = feeder_map.get(item["feeder_id"])
        if f is not None:
            f.current_allocated_kw = float(item["allocated_kw"])

    plan.status = "approved"
    plan.approved_by = current_user.email

    record_audit_event(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="allocation_plan_approved",
        resource=f"allocation_plan/{plan.id}",
        details=f"Approved plan #{plan.id} ({plan.total_supply_kw:.1f} kW). Note: {body.note}",
    )
    db.commit()

    return {
        "plan_id": plan.id,
        "status": plan.status,
        "approved_by": plan.approved_by,
        "fairness_index": plan.fairness_index,
        "critical_fulfillment_pct": plan.critical_fulfillment_pct,
    }


@router.get("/plans")
def list_allocation_plans(
    _user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    plans = db.execute(select(AllocationPlan).order_by(AllocationPlan.id.desc()).limit(15)).scalars().all()
    return [
        {
            "id": p.id,
            "created_by": p.created_by,
            "total_supply_kw": p.total_supply_kw,
            "total_demand_kw": p.total_demand_kw,
            "fairness_index": p.fairness_index,
            "critical_fulfillment_pct": p.critical_fulfillment_pct,
            "status": p.status,
            "approved_by": p.approved_by,
            "created_at": p.created_at.isoformat(),
            "allocations": json.loads(p.plan_json),
        }
        for p in plans
    ]
