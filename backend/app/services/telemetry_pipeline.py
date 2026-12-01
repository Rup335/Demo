"""Verified Telemetry Ingestion Pipeline for VOLTNEXA AI.

Guarantees: "Data is checked before it is used."
Every incoming smart-meter / ESP32 packet passes through:
1. Device authentication (active registered device check)
2. Timestamp freshness check (anti-stale / anti-replay)
3. Nonce uniqueness check (strict replay-attack prevention)
4. Constant-time HMAC-SHA256 verification using Fernet-decrypted device key
5. Hybrid Isolation Forest + rule-based power-loss & theft detection
6. Electrical safety monitor (leakage, overheating, voltage, overcurrent)
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.config import get_settings
from app.core.security import decrypt_secret, verify_iot_hmac
from app.db.models import (
    AnomalyEvent,
    Feeder,
    IoTDevice,
    SafetyAlert,
    SecurityEvent,
    TelemetryReading,
    UsedNonce,
)
from app.services.ai_engine import anomaly_detector
from app.services.safety_monitor import evaluate_electrical_safety


def canonicalize_telemetry_payload(payload: Dict[str, Any]) -> str:
    """Create deterministic canonical JSON string for HMAC signing."""
    fields = {
        "supplied_kw": round(float(payload["supplied_kw"]), 3),
        "metered_kw": round(float(payload["metered_kw"]), 3),
        "voltage_v": round(float(payload["voltage_v"]), 2),
        "current_a": round(float(payload["current_a"]), 2),
        "leakage_ma": round(float(payload["leakage_ma"]), 2),
        "temperature_c": round(float(payload["temperature_c"]), 2),
        "power_factor": round(float(payload.get("power_factor", 0.95)), 3),
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":"))


class TelemetryVerificationError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def ingest_verified_telemetry(
    db: Session,
    device_id: str,
    timestamp: int,
    nonce: str,
    signature: str,
    payload: Dict[str, Any],
    is_synthetic: bool = True,
) -> Dict[str, Any]:
    """Authenticate, verify integrity, analyze with AI + safety engine, and persist telemetry."""
    started = time.perf_counter()
    settings = get_settings()

    # 1. Verify registered & active IoT device
    device = db.execute(
        select(IoTDevice).where(IoTDevice.device_id == device_id)
    ).scalar_one_or_none()
    if device is None or not device.is_active:
        event = SecurityEvent(
            event_type="unknown_device" if device is None else "revoked_device",
            severity="high",
            source_id=device_id[:64],
            details=f"Rejected telemetry from unregistered or revoked IoT node '{device_id[:64]}'.",
            blocked=True,
        )
        db.add(event)
        record_audit_event(
            db,
            actor_email=f"device:{device_id[:48]}",
            actor_role="iot_node",
            action="telemetry_rejected",
            resource=f"device/{device_id[:48]}",
            details="Blocked unauthenticated or revoked device ingestion attempt.",
        )
        db.commit()
        raise TelemetryVerificationError(
            401, "DEVICE_UNAUTHENTICATED", "Device authentication failed."
        )

    # 2. Timestamp freshness check
    now_ts = int(time.time())
    skew = abs(now_ts - int(timestamp))
    if skew > settings.IOT_REPLAY_WINDOW_SECONDS:
        db.add(
            SecurityEvent(
                event_type="stale_timestamp",
                severity="high",
                source_id=device_id,
                details=f"Rejected packet with timestamp skew of {skew}s (window ±{settings.IOT_REPLAY_WINDOW_SECONDS}s).",
                blocked=True,
            )
        )
        db.commit()
        raise TelemetryVerificationError(
            401, "STALE_TIMESTAMP", "Packet timestamp outside freshness window."
        )

    # 3. Verify HMAC-SHA256 BEFORE consuming nonce so attackers cannot DoS nonce table
    canonical = canonicalize_telemetry_payload(payload)
    device_secret = decrypt_secret(device.hmac_secret_encrypted)
    if not verify_iot_hmac(
        device_secret=device_secret,
        device_id=device_id,
        timestamp=timestamp,
        nonce=nonce,
        canonical_payload=canonical,
        provided_signature=signature,
    ):
        db.add(
            SecurityEvent(
                event_type="invalid_hmac",
                severity="critical",
                source_id=device_id,
                details="HMAC-SHA256 signature mismatch — packet payload tampered or forged.",
                blocked=True,
            )
        )
        record_audit_event(
            db,
            actor_email=f"device:{device_id}",
            actor_role="iot_node",
            action="hmac_verification_failed",
            resource=f"device/{device_id}",
            details="Blocked tampered telemetry packet due to invalid HMAC-SHA256 signature.",
        )
        db.commit()
        raise TelemetryVerificationError(
            401, "INVALID_SIGNATURE", "HMAC signature verification failed."
        )

    # 4. Nonce uniqueness check (replay-attack prevention)
    db.add(UsedNonce(device_id=device_id, nonce=nonce))
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        db.add(
            SecurityEvent(
                event_type="replay_attack",
                severity="critical",
                source_id=device_id,
                details=f"Detected and blocked replayed telemetry packet (duplicate nonce '{nonce[:24]}').",
                blocked=True,
            )
        )
        record_audit_event(
            db,
            actor_email=f"device:{device_id}",
            actor_role="iot_node",
            action="replay_attack_blocked",
            resource=f"device/{device_id}",
            details="Blocked replayed telemetry packet reusing previously accepted nonce.",
        )
        db.commit()
        raise TelemetryVerificationError(
            409, "REPLAY_DETECTED", "Replay attack detected: nonce already used."
        )

    # 5. Load feeder & run AI + Safety checks on verified data
    feeder = db.execute(select(Feeder).where(Feeder.id == device.feeder_id)).scalar_one()

    supplied_kw = float(payload["supplied_kw"])
    metered_kw = float(payload["metered_kw"])
    voltage_v = float(payload["voltage_v"])
    current_a = float(payload["current_a"])
    leakage_ma = float(payload["leakage_ma"])
    temperature_c = float(payload["temperature_c"])
    power_factor = float(payload.get("power_factor", 0.95))

    loss_kw = round(max(0.0, supplied_kw - metered_kw), 2)
    loss_ratio = round((loss_kw / supplied_kw), 4) if supplied_kw > 0.1 else 0.0

    ai_eval = anomaly_detector.evaluate(
        supplied_kw=supplied_kw,
        metered_kw=metered_kw,
        voltage_v=voltage_v,
        power_factor=power_factor,
    )
    safety_signals = evaluate_electrical_safety(
        voltage_v=voltage_v,
        current_a=current_a,
        leakage_ma=leakage_ma,
        temperature_c=temperature_c,
        rated_capacity_kw=feeder.rated_capacity_kw,
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

    reading = TelemetryReading(
        feeder_id=feeder.id,
        device_id=device_id,
        supplied_kw=supplied_kw,
        metered_kw=metered_kw,
        loss_kw=loss_kw,
        loss_ratio=loss_ratio,
        voltage_v=voltage_v,
        current_a=current_a,
        leakage_ma=leakage_ma,
        temperature_c=temperature_c,
        power_factor=power_factor,
        anomaly_score=ai_eval.anomaly_score,
        is_anomalous=ai_eval.is_anomalous,
        verified_hmac=True,
        is_synthetic=is_synthetic,
        processing_ms=elapsed_ms,
    )
    db.add(reading)
    db.flush()

    created_anomalies: List[int] = []
    if ai_eval.is_anomalous and ai_eval.category and ai_eval.severity:
        anomaly = AnomalyEvent(
            feeder_id=feeder.id,
            reading_id=reading.id,
            category=ai_eval.category,
            severity=ai_eval.severity,
            confidence=ai_eval.confidence,
            estimated_loss_kw=ai_eval.estimated_loss_kw,
            explanation=ai_eval.explanation,
            status="open",
        )
        db.add(anomaly)
        db.flush()
        created_anomalies.append(anomaly.id)

    created_alerts: List[int] = []
    has_critical_safety = False
    for sig in safety_signals:
        if sig.severity == "critical":
            has_critical_safety = True
        alert = SafetyAlert(
            feeder_id=feeder.id,
            alert_type=sig.alert_type,
            severity=sig.severity,
            metric_value=sig.metric_value,
            threshold_value=sig.threshold_value,
            unit=sig.unit,
            recommended_action=sig.recommended_action,
            status="open",
        )
        db.add(alert)
        db.flush()
        created_alerts.append(alert.id)

    # Update feeder live status
    feeder.current_demand_kw = round(supplied_kw, 2)
    if has_critical_safety or ai_eval.severity == "critical":
        feeder.status = "critical"
    elif safety_signals or ai_eval.is_anomalous:
        feeder.status = "warning"
    else:
        feeder.status = "normal"

    device.last_seen_at = datetime.now(timezone.utc)
    db.commit()

    return {
        "reading_id": reading.id,
        "feeder_code": feeder.code,
        "verified_hmac": True,
        "processing_ms": elapsed_ms,
        "anomaly_detected": ai_eval.is_anomalous,
        "anomaly_score": ai_eval.anomaly_score,
        "anomaly_explanation": ai_eval.explanation,
        "created_anomaly_ids": created_anomalies,
        "created_safety_alert_ids": created_alerts,
    }
