"""IoT Telemetry Ingestion (HMAC-SHA256 + Replay Protected) & History endpoints."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.config import get_settings
from app.core.rate_limit import rate_limit_dependency
from app.db.database import get_db
from app.db.models import Feeder, TelemetryReading, User
from app.schemas.schemas import TelemetryIngestRequest
from app.services.telemetry_pipeline import (
    TelemetryVerificationError,
    ingest_verified_telemetry,
)

router = APIRouter(prefix="/telemetry", tags=["Telemetry"])


@router.post("/ingest")
def ingest_telemetry(
    body: TelemetryIngestRequest,
    db: Session = Depends(get_db),
    _rl: None = Depends(
        rate_limit_dependency("iot_ingest", get_settings().RATE_LIMIT_IOT_PER_MINUTE, 60)
    ),
) -> Dict[str, Any]:
    """Authenticate ESP32/smart-meter telemetry via HMAC-SHA256 and nonce replay checks."""
    try:
        return ingest_verified_telemetry(
            db=db,
            device_id=body.device_id,
            timestamp=body.timestamp,
            nonce=body.nonce,
            signature=body.signature,
            payload=body.payload.model_dump(),
            is_synthetic=body.is_synthetic,
        )
    except TelemetryVerificationError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
        ) from exc


@router.get("/recent")
def get_recent_telemetry(
    feeder_code: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=30, ge=1, le=100),
    _user: User = Depends(require_roles("admin", "operator")),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    stmt = (
        select(TelemetryReading, Feeder.code, Feeder.name)
        .join(Feeder, TelemetryReading.feeder_id == Feeder.id)
        .order_by(TelemetryReading.recorded_at.desc(), TelemetryReading.id.desc())
        .limit(limit)
    )
    if feeder_code:
        stmt = stmt.where(Feeder.code == feeder_code)

    rows = db.execute(stmt).all()
    return [
        {
            "id": r.id,
            "feeder_code": code,
            "feeder_name": name,
            "device_id": r.device_id,
            "recorded_at": r.recorded_at.isoformat(),
            "supplied_kw": r.supplied_kw,
            "metered_kw": r.metered_kw,
            "loss_kw": r.loss_kw,
            "loss_pct": round(r.loss_ratio * 100.0, 1),
            "voltage_v": r.voltage_v,
            "current_a": r.current_a,
            "leakage_ma": r.leakage_ma,
            "temperature_c": r.temperature_c,
            "power_factor": r.power_factor,
            "anomaly_score": r.anomaly_score,
            "is_anomalous": r.is_anomalous,
            "verified_hmac": r.verified_hmac,
            "is_synthetic": r.is_synthetic,
            "processing_ms": r.processing_ms,
        }
        for r, code, name in rows
    ]
