"""Controlled Grid & Cyber-Attack Scenario Simulator.

Allows admins/operators to test every VOLTNEXA AI pipeline component end-to-end
using genuine HMAC signing (or intentional tamper/replay faults) against the
live verification, AI anomaly detection, and electrical safety pipelines.
"""

from __future__ import annotations

import secrets
import time
from typing import Any, Dict

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.security import compute_iot_hmac, decrypt_secret
from app.db.models import Feeder, IoTDevice
from app.services.telemetry_pipeline import (
    TelemetryVerificationError,
    canonicalize_telemetry_payload,
    ingest_verified_telemetry,
)


def run_simulation_scenario(
    db: Session,
    scenario: str,
    feeder_code: str,
    actor_email: str,
    actor_role: str,
) -> Dict[str, Any]:
    """Execute a named low-voltage grid or cybersecurity simulation scenario."""
    feeder = db.execute(select(Feeder).where(Feeder.code == feeder_code)).scalar_one_or_none()
    if feeder is None:
        raise ValueError(f"Unknown feeder code: {feeder_code}")

    device = db.execute(
        select(IoTDevice).where(IoTDevice.feeder_id == feeder.id, IoTDevice.is_active.is_(True))
    ).scalar_one_or_none()
    if device is None:
        raise ValueError(f"No active ESP32 sensor node assigned to {feeder_code}")

    device_secret = decrypt_secret(device.hmac_secret_encrypted)
    now_ts = int(time.time())
    nonce = secrets.token_hex(12)

    if scenario == "normal_reading":
        payload = {
            "supplied_kw": round(feeder.rated_capacity_kw * 0.62, 2),
            "metered_kw": round(feeder.rated_capacity_kw * 0.59, 2),
            "voltage_v": 231.2,
            "current_a": round((feeder.rated_capacity_kw * 0.62 * 1000) / (231.2 * 1.732), 1),
            "leakage_ma": 4.2,
            "temperature_c": 46.5,
            "power_factor": 0.96,
        }
        sig = compute_iot_hmac(
            device_secret, device.device_id, now_ts, nonce, canonicalize_telemetry_payload(payload)
        )
        res = ingest_verified_telemetry(db, device.device_id, now_ts, nonce, sig, payload, is_synthetic=True)
        record_audit_event(db, actor_email, actor_role, "simulate_normal", f"feeder/{feeder_code}", "Injected verified normal reading.")
        db.commit()
        return {"scenario": scenario, "accepted": True, "result": res}

    if scenario == "power_theft":
        supplied = round(feeder.rated_capacity_kw * 0.78, 2)
        metered = round(supplied * 0.63, 2)  # 37% unaccounted illegal tap / bypass
        payload = {
            "supplied_kw": supplied,
            "metered_kw": metered,
            "voltage_v": 222.5,
            "current_a": round((supplied * 1000) / (222.5 * 1.732), 1),
            "leakage_ma": 8.1,
            "temperature_c": 57.4,
            "power_factor": 0.84,
        }
        sig = compute_iot_hmac(
            device_secret, device.device_id, now_ts, nonce, canonicalize_telemetry_payload(payload)
        )
        res = ingest_verified_telemetry(db, device.device_id, now_ts, nonce, sig, payload, is_synthetic=True)
        record_audit_event(
            db, actor_email, actor_role, "simulate_power_theft", f"feeder/{feeder_code}",
            f"Simulated 37% unaccounted loss on {feeder_code} through Isolation Forest pipeline.",
        )
        db.commit()
        return {"scenario": scenario, "accepted": True, "result": res}

    if scenario == "safety_fault":
        supplied = round(feeder.rated_capacity_kw * 0.96, 2)
        payload = {
            "supplied_kw": supplied,
            "metered_kw": round(supplied * 0.94, 2),
            "voltage_v": 201.4,
            "current_a": round((supplied * 1000) / (201.4 * 1.732), 1),
            "leakage_ma": 36.8,  # Exceeds 30 mA critical RCD threshold
            "temperature_c": 87.3,  # Exceeds 82 C thermal limit
            "power_factor": 0.89,
        }
        sig = compute_iot_hmac(
            device_secret, device.device_id, now_ts, nonce, canonicalize_telemetry_payload(payload)
        )
        res = ingest_verified_telemetry(db, device.device_id, now_ts, nonce, sig, payload, is_synthetic=True)
        record_audit_event(
            db, actor_email, actor_role, "simulate_safety_fault", f"feeder/{feeder_code}",
            f"Simulated leakage (36.8 mA) & overheating (87.3°C) fault on {feeder_code}.",
        )
        db.commit()
        return {"scenario": scenario, "accepted": True, "result": res}

    if scenario == "hmac_tamper_attack":
        payload = {
            "supplied_kw": 90.0,
            "metered_kw": 88.0,
            "voltage_v": 230.0,
            "current_a": 225.0,
            "leakage_ma": 3.0,
            "temperature_c": 44.0,
            "power_factor": 0.96,
        }
        forged_sig = "0" * 64
        try:
            ingest_verified_telemetry(db, device.device_id, now_ts, nonce, forged_sig, payload, is_synthetic=True)
        except TelemetryVerificationError as exc:
            return {
                "scenario": scenario,
                "accepted": False,
                "blocked_reason": exc.code,
                "detail": exc.message,
            }

    if scenario == "replay_attack":
        payload = {
            "supplied_kw": round(feeder.rated_capacity_kw * 0.55, 2),
            "metered_kw": round(feeder.rated_capacity_kw * 0.52, 2),
            "voltage_v": 230.4,
            "current_a": 145.0,
            "leakage_ma": 3.5,
            "temperature_c": 45.2,
            "power_factor": 0.95,
        }
        sig = compute_iot_hmac(
            device_secret, device.device_id, now_ts, nonce, canonicalize_telemetry_payload(payload)
        )
        # First packet succeeds
        ingest_verified_telemetry(db, device.device_id, now_ts, nonce, sig, payload, is_synthetic=True)
        # Immediate replay of exact same signed packet MUST be rejected
        try:
            ingest_verified_telemetry(db, device.device_id, now_ts, nonce, sig, payload, is_synthetic=True)
        except TelemetryVerificationError as exc:
            return {
                "scenario": scenario,
                "accepted": False,
                "blocked_reason": exc.code,
                "detail": exc.message,
            }

    raise ValueError(f"Unsupported simulation scenario: {scenario}")
