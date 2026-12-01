"""Fair Power Allocation Engine using Constrained Mathematical Optimization.

Distributes limited electricity supply across feeders by jointly considering:
1. Real-time feeder demand and rated capacity constraints.
2. Critical institution protection (Tier 1: hospitals, emergency, water pumps).
3. Historical shortage equity (areas that suffered more outage hours over the
   past 7 days receive higher fairness weight).
4. Explainability: every feeder receives a clear rationale stating why it was
   allocated its exact kW share, plus network-wide Jain's Fairness Index.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

import numpy as np
from scipy.optimize import minimize


@dataclass
class FeederInput:
    feeder_id: int
    code: str
    name: str
    zone: str
    priority_tier: int
    critical_facility: str | None
    rated_capacity_kw: float
    min_essential_kw: float
    demand_kw: float
    shortage_hours_7d: float
    consumers_count: int


def compute_jains_fairness_index(fulfillment_ratios: List[float]) -> float:
    """Compute Jain's Fairness Index in [0, 1] across feeder fulfillment ratios."""
    if not fulfillment_ratios:
        return 1.0
    arr = np.array(fulfillment_ratios, dtype=float)
    denom = len(arr) * float(np.sum(arr ** 2))
    if denom <= 1e-12:
        return 1.0
    return round(float((np.sum(arr) ** 2) / denom), 4)


def optimize_fair_allocation(
    feeders: List[FeederInput],
    available_supply_kw: float,
    protect_critical: bool = True,
    shortage_equity_weight: float = 0.25,
) -> Dict[str, object]:
    """Solve constrained fair power allocation using SLSQP convex optimization."""
    if not feeders:
        return {
            "total_supply_kw": available_supply_kw,
            "total_demand_kw": 0.0,
            "total_allocated_kw": 0.0,
            "fairness_index": 1.0,
            "critical_fulfillment_pct": 100.0,
            "allocations": [],
        }

    n = len(feeders)
    demands = np.array([max(0.1, min(f.demand_kw, f.rated_capacity_kw)) for f in feeders], dtype=float)
    total_demand = float(np.sum(demands))
    effective_supply = max(0.0, min(available_supply_kw, total_demand))

    # Case 1: Sufficient supply to satisfy 100% of capped demand
    if available_supply_kw >= total_demand - 1e-6:
        allocated = demands.copy()
    else:
        # Determine hard floor bounds for Tier-1 critical institutions when supply permits
        lower_bounds = np.zeros(n, dtype=float)
        if protect_critical:
            tier1_indices = [i for i, f in enumerate(feeders) if f.priority_tier == 1]
            tier1_essential = sum(min(demands[i], feeders[i].min_essential_kw) for i in tier1_indices)
            if tier1_essential <= effective_supply:
                for i in tier1_indices:
                    lower_bounds[i] = min(demands[i], feeders[i].min_essential_kw)
            elif tier1_essential > 0:
                scale = effective_supply / tier1_essential
                for i in tier1_indices:
                    lower_bounds[i] = min(demands[i], feeders[i].min_essential_kw) * scale

        # Priority + historical shortage equity weights
        tier_base_weight = {1: 4.0, 2: 1.5, 3: 1.0}
        weights = np.array(
            [
                tier_base_weight.get(f.priority_tier, 1.0)
                * (1.0 + shortage_equity_weight * min(f.shortage_hours_7d, 24.0) / 4.0)
                for f in feeders
            ],
            dtype=float,
        )

        # Objective: minimize weighted squared relative shortfall (strictly convex -> unique global optimum)
        def objective(x: np.ndarray) -> float:
            shortfall_ratio = (demands - x) / demands
            return float(np.sum(weights * (shortfall_ratio ** 2)))

        def gradient(x: np.ndarray) -> np.ndarray:
            return -2.0 * weights * (demands - x) / (demands ** 2)

        bounds = [(float(lower_bounds[i]), float(demands[i])) for i in range(n)]
        constraints = [
            {
                "type": "eq",
                "fun": lambda x: float(np.sum(x) - effective_supply),
                "jac": lambda x: np.ones(n, dtype=float),
            }
        ]

        # Feasible proportional initial guess
        remaining_supply = max(0.0, effective_supply - float(np.sum(lower_bounds)))
        headroom = np.maximum(0.0, demands - lower_bounds)
        headroom_sum = float(np.sum(headroom))
        if headroom_sum > 1e-9:
            x0 = lower_bounds + headroom * (remaining_supply / headroom_sum)
        else:
            x0 = lower_bounds.copy()

        res = minimize(
            objective,
            x0=x0,
            jac=gradient,
            method="SLSQP",
            bounds=bounds,
            constraints=constraints,
            options={"ftol": 1e-9, "maxiter": 300},
        )
        allocated = np.clip(res.x if res.success else x0, lower_bounds, demands)

        # Normalize minor floating-point residual to strictly respect supply cap
        alloc_sum = float(np.sum(allocated))
        if alloc_sum > effective_supply and alloc_sum > 0:
            allocated *= effective_supply / alloc_sum

    # Build explainable per-feeder recommendations
    allocations: List[Dict[str, object]] = []
    ratios: List[float] = []
    crit_demand = 0.0
    crit_alloc = 0.0

    for i, f in enumerate(feeders):
        alloc_kw = round(float(allocated[i]), 2)
        dem_kw = round(float(demands[i]), 2)
        ratio = min(1.0, alloc_kw / dem_kw) if dem_kw > 0 else 1.0
        ratios.append(ratio)

        if f.priority_tier == 1:
            crit_demand += dem_kw
            crit_alloc += alloc_kw

        shortfall_kw = round(max(0.0, dem_kw - alloc_kw), 2)
        rationale_parts: List[str] = []
        if f.priority_tier == 1:
            facility = f.critical_facility or "critical public infrastructure"
            rationale_parts.append(f"Tier-1 priority protection applied for {facility} (essential floor {f.min_essential_kw:.0f} kW).")
        elif f.priority_tier == 2:
            rationale_parts.append("Tier-2 mixed civic/commercial feeder balanced against supply cap.")
        else:
            rationale_parts.append("Tier-3 residential feeder optimized via proportional shortfall equity.")

        if f.shortage_hours_7d >= 3.0 and shortfall_kw > 0:
            rationale_parts.append(
                f"Equity boost applied due to {f.shortage_hours_7d:.1f}h cumulative shortages in the past 7 days."
            )

        if shortfall_kw == 0:
            rationale_parts.append("100% of current demand satisfied.")
        else:
            rationale_parts.append(
                f"Controlled curtailment of {shortfall_kw:.1f} kW ({(1.0 - ratio) * 100:.1f}%) to maintain grid stability."
            )

        allocations.append(
            {
                "feeder_id": f.feeder_id,
                "code": f.code,
                "name": f.name,
                "zone": f.zone,
                "priority_tier": f.priority_tier,
                "critical_facility": f.critical_facility,
                "demand_kw": dem_kw,
                "allocated_kw": alloc_kw,
                "shortfall_kw": shortfall_kw,
                "fulfillment_pct": round(ratio * 100.0, 1),
                "shortage_hours_7d": f.shortage_hours_7d,
                "rationale": " ".join(rationale_parts),
            }
        )

    critical_pct = round((crit_alloc / crit_demand) * 100.0, 1) if crit_demand > 0 else 100.0
    fairness = compute_jains_fairness_index(ratios)

    return {
        "total_supply_kw": round(available_supply_kw, 2),
        "total_demand_kw": round(total_demand, 2),
        "total_allocated_kw": round(float(np.sum(allocated)), 2),
        "deficit_kw": round(max(0.0, total_demand - available_supply_kw), 2),
        "fairness_index": fairness,
        "critical_fulfillment_pct": critical_pct,
        "allocations": allocations,
    }
