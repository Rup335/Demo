"""AI & Machine Learning Engine for VOLTNEXA AI.

Implements two proposal-specified AI modules:
1. Unusual Usage & Power-Theft Detection:
   Combines a Scikit-learn Isolation Forest with electrical-engineering rule checks
   to distinguish technical line losses (typically 3-7%) from illegal tapping,
   meter bypass, or tampering while keeping false alarms low.
2. Time-Series Demand Forecasting:
   Uses diurnal load-curve harmonics blended with recent observed feeder demand
   to project 12-hour network demand and highlight impending supply deficits.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import numpy as np
from sklearn.ensemble import IsolationForest


@dataclass
class AnomalyEvaluation:
    anomaly_score: float
    is_anomalous: bool
    category: Optional[str]
    severity: Optional[str]
    confidence: float
    estimated_loss_kw: float
    explanation: str


class PowerLossAnomalyDetector:
    """Hybrid Isolation Forest + rule-based power-loss and theft detector."""

    def __init__(self) -> None:
        self._model = IsolationForest(
            n_estimators=120,
            contamination=0.05,
            random_state=42,
        )
        self._train_baseline()

    def _train_baseline(self) -> None:
        """Fit baseline on realistic normal low-voltage distribution profiles."""
        rng = np.random.default_rng(42)
        n = 600
        supplied = rng.uniform(25.0, 125.0, size=n)
        # Normal technical losses in LV distribution: 3% - 7.5%
        loss_ratio = rng.normal(loc=0.052, scale=0.014, size=n).clip(0.015, 0.095)
        metered = supplied * (1.0 - loss_ratio)
        voltage = rng.normal(loc=230.0, scale=4.0, size=n).clip(218.0, 242.0)
        pf = rng.normal(loc=0.95, scale=0.02, size=n).clip(0.88, 0.99)
        features = np.column_stack([supplied, metered, loss_ratio, voltage, pf])
        self._model.fit(features)

    def evaluate(
        self,
        supplied_kw: float,
        metered_kw: float,
        voltage_v: float,
        power_factor: float,
    ) -> AnomalyEvaluation:
        loss_kw = max(0.0, supplied_kw - metered_kw)
        loss_ratio = (loss_kw / supplied_kw) if supplied_kw > 0.1 else 0.0

        features = np.array([[supplied_kw, metered_kw, loss_ratio, voltage_v, power_factor]])
        # decision_function > 0 means inlier; < 0 means outlier
        raw_decision = float(self._model.decision_function(features)[0])
        # Convert to normalized 0..1 risk score (higher = more anomalous)
        if_risk = float(np.clip(0.5 - raw_decision * 2.2, 0.0, 1.0))

        # Rule-based engineering checks (prevents false alarms from normal load swings)
        rule_flag = False
        category: Optional[str] = None
        severity: Optional[str] = None
        reasons: List[str] = []

        if metered_kw > supplied_kw * 1.05:
            rule_flag = True
            category = "meter_tampering"
            severity = "high"
            reasons.append(
                f"Metered load ({metered_kw:.1f} kW) exceeds feeder supply ({supplied_kw:.1f} kW), indicating possible sensor or meter manipulation."
            )
        elif loss_ratio >= 0.22 and loss_kw >= 8.0:
            rule_flag = True
            category = "power_theft"
            severity = "critical" if loss_ratio >= 0.30 else "high"
            reasons.append(
                f"Unaccounted feeder loss reached {loss_ratio * 100:.1f}% ({loss_kw:.1f} kW), far above the 8% technical-loss ceiling — probable illegal tapping or meter bypass."
            )
        elif loss_ratio >= 0.13 and loss_kw >= 4.5:
            rule_flag = True
            category = "abnormal_loss"
            severity = "medium"
            reasons.append(
                f"Elevated unaccounted loss of {loss_ratio * 100:.1f}% ({loss_kw:.1f} kW) detected between feeder supply and aggregated smart meters."
            )

        if power_factor < 0.78 and loss_ratio >= 0.11:
            rule_flag = True
            if category is None:
                category = "meter_tampering"
                severity = "medium"
            reasons.append(
                f"Severely degraded power factor ({power_factor:.2f}) accompanied by line loss suggests unauthorized inductive load or CT bypass."
            )

        # Hybrid decision: require either clear rule trigger OR strong Isolation Forest outlier with meaningful loss
        is_anomalous = rule_flag or (if_risk >= 0.74 and loss_ratio >= 0.11)

        if is_anomalous and category is None:
            category = "abnormal_loss"
            severity = "medium"
            reasons.append(
                f"Isolation Forest flagged multivariate consumption deviation (risk score {if_risk:.2f}) with {loss_ratio * 100:.1f}% feeder discrepancy."
            )

        if is_anomalous:
            confidence = round(float(np.clip(0.55 * if_risk + 0.45 * min(1.0, loss_ratio * 3.0), 0.58, 0.99)), 2)
            explanation = " ".join(reasons) + f" [Isolation Forest score: {if_risk:.2f}; hybrid rule verification: active]"
        else:
            confidence = round(float(np.clip(1.0 - if_risk, 0.5, 0.99)), 2)
            explanation = (
                f"Within normal technical-loss envelope ({loss_ratio * 100:.1f}% loss; Isolation Forest risk {if_risk:.2f})."
            )

        return AnomalyEvaluation(
            anomaly_score=round(if_risk, 3),
            is_anomalous=is_anomalous,
            category=category,
            severity=severity,
            confidence=confidence,
            estimated_loss_kw=round(loss_kw, 2),
            explanation=explanation,
        )


def forecast_network_demand(
    current_total_demand_kw: float,
    available_supply_kw: float,
    horizon_hours: int = 12,
) -> List[Dict[str, object]]:
    """Forecast grid demand over the next N hours using a diurnal time-series load profile."""
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    points: List[Dict[str, object]] = []

    base = max(40.0, current_total_demand_kw)
    for step in range(1, horizon_hours + 1):
        target_time = now + timedelta(hours=step)
        hour = target_time.hour
        # Realistic dual-peak urban distribution curve (morning peak ~10h, evening peak ~19h)
        evening_peak = 0.24 * math.exp(-((hour - 19.5) ** 2) / 14.0)
        morning_peak = 0.12 * math.exp(-((hour - 10.5) ** 2) / 12.0)
        night_valley = -0.22 * math.exp(-((hour - 3.5) ** 2) / 10.0)
        seasonal_factor = 1.0 + evening_peak + morning_peak + night_valley

        # Smooth anchor toward current demand at near horizon
        blend = min(1.0, step / 4.0)
        predicted = base * (1.0 - blend) + (base * seasonal_factor) * blend
        ci_margin = predicted * (0.03 + 0.004 * step)

        points.append(
            {
                "timestamp": target_time.isoformat(),
                "hour_label": target_time.strftime("%H:%M UTC"),
                "predicted_demand_kw": round(predicted, 1),
                "lower_bound_kw": round(max(0.0, predicted - ci_margin), 1),
                "upper_bound_kw": round(predicted + ci_margin, 1),
                "available_supply_kw": round(available_supply_kw, 1),
                "deficit_kw": round(max(0.0, predicted - available_supply_kw), 1),
            }
        )
    return points


anomaly_detector = PowerLossAnomalyDetector()
