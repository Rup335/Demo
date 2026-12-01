"""Electrical Safety Monitoring service for VOLTNEXA AI.

Evaluates verified sensor telemetry for:
- Earth/residual leakage current (electrocution / insulation failure risk)
- Transformer / conductor overheating (fire risk)
- Voltage sag / overvoltage (equipment damage risk)
- Feeder overcurrent (thermal overload risk)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List


@dataclass
class SafetySignal:
    alert_type: str
    severity: str  # warning | high | critical
    metric_value: float
    threshold_value: float
    unit: str
    recommended_action: str


def evaluate_electrical_safety(
    voltage_v: float,
    current_a: float,
    leakage_ma: float,
    temperature_c: float,
    rated_capacity_kw: float,
) -> List[SafetySignal]:
    """Inspect electrical telemetry and return any triggered safety signals."""
    signals: List[SafetySignal] = []

    # 1. Residual Leakage Current (IEC 60479 / RCD thresholds: 30 mA critical)
    if leakage_ma >= 30.0:
        signals.append(
            SafetySignal(
                alert_type="leakage",
                severity="critical",
                metric_value=round(leakage_ma, 1),
                threshold_value=30.0,
                unit="mA",
                recommended_action=(
                    "CRITICAL earth leakage above 30 mA RCD limit. Immediately isolate feeder section and dispatch insulation inspection team."
                ),
            )
        )
    elif leakage_ma >= 18.0:
        signals.append(
            SafetySignal(
                alert_type="leakage",
                severity="high",
                metric_value=round(leakage_ma, 1),
                threshold_value=18.0,
                unit="mA",
                recommended_action=(
                    "Elevated leakage current detected. Schedule preventive insulation resistance test and inspect damp junction boxes."
                ),
            )
        )

    # 2. Conductor / Transformer Overheating
    if temperature_c >= 82.0:
        signals.append(
            SafetySignal(
                alert_type="overheating",
                severity="critical",
                metric_value=round(temperature_c, 1),
                threshold_value=82.0,
                unit="°C",
                recommended_action=(
                    "CRITICAL thermal overload (>82°C). Shed non-essential load on this feeder immediately and trigger Fair Power Allocator."
                ),
            )
        )
    elif temperature_c >= 68.0:
        signals.append(
            SafetySignal(
                alert_type="overheating",
                severity="high",
                metric_value=round(temperature_c, 1),
                threshold_value=68.0,
                unit="°C",
                recommended_action=(
                    "Feeder temperature trending above 68°C. Inspect transformer cooling and cap peak load below 85% rated capacity."
                ),
            )
        )

    # 3. Voltage Quality (nominal 230V +/- 10% = 207V .. 253V)
    if voltage_v >= 253.0:
        signals.append(
            SafetySignal(
                alert_type="overvoltage",
                severity="critical" if voltage_v >= 262.0 else "high",
                metric_value=round(voltage_v, 1),
                threshold_value=253.0,
                unit="V",
                recommended_action=(
                    "Overvoltage exceeds +10% tolerance. Step down substation tap changer and verify neutral earthing continuity."
                ),
            )
        )
    elif voltage_v <= 205.0:
        signals.append(
            SafetySignal(
                alert_type="undervoltage",
                severity="high" if voltage_v <= 195.0 else "warning",
                metric_value=round(voltage_v, 1),
                threshold_value=205.0,
                unit="V",
                recommended_action=(
                    "Sustained voltage sag below 205V. Rebalance phase loading or engage fair load redistribution to protect motors."
                ),
            )
        )

    # 4. Overcurrent relative to feeder rating (3-phase equivalent approximation for LV demo)
    rated_current_a = max(60.0, (rated_capacity_kw * 1000.0) / (230.0 * 1.732))
    if current_a >= rated_current_a * 1.05:
        signals.append(
            SafetySignal(
                alert_type="overcurrent",
                severity="critical",
                metric_value=round(current_a, 1),
                threshold_value=round(rated_current_a, 1),
                unit="A",
                recommended_action=(
                    "Feeder current exceeds 105% thermal rating. Check for phase-to-phase fault or unauthorized surge load."
                ),
            )
        )

    return signals
