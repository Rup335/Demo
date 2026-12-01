"""Idempotent database bootstrap seeder for VOLTNEXA AI prototype.

Creates:
- 6 simulated low-voltage distribution feeders across priority tiers
- 6 ESP32-S3 smart sensor nodes with Fernet-encrypted HMAC-SHA256 secrets
- Baseline synthetic telemetry history, initial AI anomaly, safety warning, and blocked cyber events
- Initial RBAC accounts (passwords read from env; never weak defaults in production)
"""

from __future__ import annotations

import json
import logging
import random
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.config import get_settings
from app.core.security import encrypt_secret, generate_device_secret, hash_password
from app.db.models import (
    AllocationPlan,
    AnomalyEvent,
    ConsentRecord,
    Feeder,
    IoTDevice,
    SafetyAlert,
    SecurityEvent,
    TelemetryReading,
    User,
)
from app.services.ai_engine import anomaly_detector
from app.services.allocator import FeederInput, optimize_fair_allocation

logger = logging.getLogger("voltnexa.seed")


INITIAL_FEEDERS = [
    {
        "code": "FDR-01",
        "name": "District General Hospital Feeder",
        "zone": "Central Medical Zone",
        "priority_tier": 1,
        "critical_facility": "District General Hospital & ICU Wing",
        "rated_capacity_kw": 140.0,
        "min_essential_kw": 85.0,
        "current_demand_kw": 96.4,
        "current_allocated_kw": 96.4,
        "shortage_hours_7d": 0.5,
        "consumers_count": 48,
        "status": "normal",
    },
    {
        "code": "FDR-02",
        "name": "Municipal Water & Emergency Hub",
        "zone": "Civic Utilities Sector",
        "priority_tier": 1,
        "critical_facility": "Primary Water Pumping & Fire Control",
        "rated_capacity_kw": 110.0,
        "min_essential_kw": 62.0,
        "current_demand_kw": 74.2,
        "current_allocated_kw": 74.2,
        "shortage_hours_7d": 1.0,
        "consumers_count": 32,
        "status": "normal",
    },
    {
        "code": "FDR-03",
        "name": "Central Commercial & Market Ring",
        "zone": "Downtown Corridor",
        "priority_tier": 2,
        "critical_facility": "Cold-Storage Vaccine Depot",
        "rated_capacity_kw": 130.0,
        "min_essential_kw": 40.0,
        "current_demand_kw": 108.5,
        "current_allocated_kw": 95.0,
        "shortage_hours_7d": 3.5,
        "consumers_count": 215,
        "status": "warning",
    },
    {
        "code": "FDR-04",
        "name": "North Residential Block A",
        "zone": "North Suburb",
        "priority_tier": 3,
        "critical_facility": None,
        "rated_capacity_kw": 115.0,
        "min_essential_kw": 25.0,
        "current_demand_kw": 89.0,
        "current_allocated_kw": 76.0,
        "shortage_hours_7d": 7.5,
        "consumers_count": 340,
        "status": "normal",
    },
    {
        "code": "FDR-05",
        "name": "East Community Housing Feeder",
        "zone": "East Ward",
        "priority_tier": 3,
        "critical_facility": "Community Primary Clinic",
        "rated_capacity_kw": 100.0,
        "min_essential_kw": 28.0,
        "current_demand_kw": 82.6,
        "current_allocated_kw": 71.0,
        "shortage_hours_7d": 9.2,
        "consumers_count": 410,
        "status": "warning",
    },
    {
        "code": "FDR-06",
        "name": "University & Tech Innovation Park",
        "zone": "West Campus",
        "priority_tier": 2,
        "critical_facility": "Campus Research Lab & Data Node",
        "rated_capacity_kw": 125.0,
        "min_essential_kw": 38.0,
        "current_demand_kw": 88.3,
        "current_allocated_kw": 82.4,
        "shortage_hours_7d": 2.8,
        "consumers_count": 185,
        "status": "normal",
    },
]


def _resolve_seed_password(configured: str, role_label: str, env: str) -> str | None:
    if configured and "change_me" not in configured.lower() and len(configured) >= 10:
        return configured
    if env in {"development", "test"}:
        # Local sandbox / hackathon demo passwords (strictly non-production)
        demo_defaults = {
            "admin": "VoltNexa!Admin2026",
            "operator": "VoltNexa!Oper2026",
            "consumer": "VoltNexa!User2026",
        }
        return demo_defaults[role_label]
    return None


def seed_database(db: Session) -> None:
    """Populate initial prototype grid topology, telemetry, and RBAC accounts if empty."""
    settings = get_settings()
    if not settings.SEED_DEMO_DATA:
        return

    existing_feeders = db.execute(select(Feeder)).scalars().all()
    if existing_feeders:
        return

    feeders: list[Feeder] = []
    for item in INITIAL_FEEDERS:
        f = Feeder(**item, data_source="simulated")
        db.add(f)
        feeders.append(f)
    db.flush()

    # Provision 6 ESP32 sensor nodes with Fernet-encrypted HMAC secrets
    devices: list[IoTDevice] = []
    for idx, feeder in enumerate(feeders, start=1):
        dev = IoTDevice(
            device_id=f"ESP32-NODE-{idx:02d}",
            feeder_id=feeder.id,
            hardware_type="ESP32-S3 LV Smart Meter & Safety Node",
            firmware_version="1.2.4-secure-hmac",
            hmac_secret_encrypted=encrypt_secret(generate_device_secret()),
            is_active=True,
            last_seen_at=datetime.now(timezone.utc) - timedelta(seconds=15 * idx),
        )
        db.add(dev)
        devices.append(dev)
    db.flush()

    # Seed users (Admin, Operator, Consumer scoped to FDR-04)
    account_specs = [
        ("admin", settings.SEED_ADMIN_EMAIL, "Md. Mohtasim Billah Zim (Admin)", None),
        ("operator", settings.SEED_OPERATOR_EMAIL, "Control Room Operator", None),
        ("consumer", settings.SEED_CONSUMER_EMAIL, "Rup Poddar (Household Consumer)", feeders[3].id),
    ]
    for role, email, full_name, assigned_feeder_id in account_specs:
        pwd = _resolve_seed_password(
            getattr(settings, f"SEED_{role.upper()}_PASSWORD", ""),
            role,
            settings.ENVIRONMENT,
        )
        if pwd is None:
            logger.warning("Skipping seed user %s in %s mode (no strong password in env)", role, settings.ENVIRONMENT)
            continue
        user = User(
            email=email.lower(),
            full_name=full_name,
            password_hash=hash_password(pwd),
            role=role,
            assigned_feeder_id=assigned_feeder_id,
            is_active=True,
        )
        db.add(user)
        db.flush()
        db.add(
            ConsentRecord(
                user_id=user.id,
                smart_meter_analytics=True,
                outage_notifications=True,
                anonymized_research_sharing=False,
            )
        )

    # Seed 12 hours of realistic synthetic telemetry per feeder
    rng = random.Random(2026)
    now = datetime.now(timezone.utc)
    for feeder, dev in zip(feeders, devices):
        for hours_ago in range(11, -1, -1):
            ts = now - timedelta(hours=hours_ago)
            load_factor = 0.85 + 0.18 * rng.random()
            supplied = round(feeder.current_demand_kw * load_factor, 2)
            # Inject a realistic power-theft spike on FDR-05 at most recent interval
            if feeder.code == "FDR-05" and hours_ago == 0:
                loss_ratio = 0.275
            else:
                loss_ratio = round(0.042 + rng.uniform(-0.012, 0.018), 4)
            metered = round(supplied * (1.0 - loss_ratio), 2)
            loss_kw = round(supplied - metered, 2)
            voltage = round(230.0 + rng.uniform(-4.5, 4.2), 1)
            current = round((supplied * 1000.0) / (voltage * 1.732), 1)
            leakage = round(rng.uniform(2.5, 6.8), 1)
            temp = round(44.0 + rng.uniform(0.0, 11.5), 1)
            if feeder.code == "FDR-03" and hours_ago == 0:
                temp = 74.6  # Realistic transformer overheating warning
                leakage = 21.4

            pf = round(rng.uniform(0.92, 0.98), 2)
            ai_eval = anomaly_detector.evaluate(supplied, metered, voltage, pf)
            reading = TelemetryReading(
                feeder_id=feeder.id,
                device_id=dev.device_id,
                recorded_at=ts,
                supplied_kw=supplied,
                metered_kw=metered,
                loss_kw=loss_kw,
                loss_ratio=loss_ratio,
                voltage_v=voltage,
                current_a=current,
                leakage_ma=leakage,
                temperature_c=temp,
                power_factor=pf,
                anomaly_score=ai_eval.anomaly_score,
                is_anomalous=ai_eval.is_anomalous,
                verified_hmac=True,
                is_synthetic=True,
                processing_ms=round(rng.uniform(3.1, 6.8), 2),
            )
            db.add(reading)
            db.flush()

            if feeder.code == "FDR-05" and hours_ago == 0 and ai_eval.is_anomalous:
                db.add(
                    AnomalyEvent(
                        feeder_id=feeder.id,
                        reading_id=reading.id,
                        category=ai_eval.category or "power_theft",
                        severity=ai_eval.severity or "high",
                        confidence=ai_eval.confidence,
                        estimated_loss_kw=ai_eval.estimated_loss_kw,
                        explanation=ai_eval.explanation,
                        status="open",
                    )
                )

    # Seed realistic initial electrical safety alerts on FDR-03
    db.add(
        SafetyAlert(
            feeder_id=feeders[2].id,
            alert_type="overheating",
            severity="high",
            metric_value=74.6,
            threshold_value=68.0,
            unit="°C",
            recommended_action="Feeder transformer trending above 68°C. Inspect cooling fins and cap peak load below 85%.",
            status="open",
        )
    )
    db.add(
        SafetyAlert(
            feeder_id=feeders[2].id,
            alert_type="leakage",
            severity="high",
            metric_value=21.4,
            threshold_value=18.0,
            unit="mA",
            recommended_action="Elevated earth leakage detected near junction box #3B. Schedule insulation resistance test.",
            status="open",
        )
    )

    # Seed initial blocked cybersecurity events to demonstrate active firewall
    db.add_all(
        [
            SecurityEvent(
                event_type="replay_attack",
                severity="critical",
                source_id="ESP32-NODE-05",
                details="Blocked replayed telemetry packet reusing nonce from 42s earlier before AI pipeline ingestion.",
                blocked=True,
                created_at=now - timedelta(minutes=38),
            ),
            SecurityEvent(
                event_type="invalid_hmac",
                severity="critical",
                source_id="ESP32-NODE-03",
                details="Rejected tampered payload where metered_kw was altered in transit (HMAC-SHA256 mismatch).",
                blocked=True,
                created_at=now - timedelta(minutes=19),
            ),
            SecurityEvent(
                event_type="unknown_device",
                severity="high",
                source_id="ROGUE-ESP32-99",
                details="Blocked unauthenticated device attempting to inject false low-voltage readings.",
                blocked=True,
                created_at=now - timedelta(minutes=7),
            ),
        ]
    )

    # Seed initial fair allocation plan under a simulated 495 kW supply ceiling (demand ~539 kW)
    feeder_inputs = [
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
    initial_plan = optimize_fair_allocation(feeder_inputs, available_supply_kw=495.0)
    db.add(
        AllocationPlan(
            created_by="system@voltnexa.ai",
            total_supply_kw=float(initial_plan["total_supply_kw"]),
            total_demand_kw=float(initial_plan["total_demand_kw"]),
            fairness_index=float(initial_plan["fairness_index"]),
            critical_fulfillment_pct=float(initial_plan["critical_fulfillment_pct"]),
            plan_json=json.dumps(initial_plan["allocations"]),
            status="approved",
            approved_by="operator@voltnexa.ai",
        )
    )

    record_audit_event(
        db,
        actor_email="system@voltnexa.ai",
        actor_role="system",
        action="platform_initialized",
        resource="grid/low-voltage-prototype",
        details="Initialized VOLTNEXA AI simulated low-voltage network (6 feeders, 6 HMAC-secured ESP32 nodes).",
    )
    db.commit()
