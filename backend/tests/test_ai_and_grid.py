"""Functional tests for AI power-theft detection, electrical safety, fair allocation, and hash-chain audit."""

from __future__ import annotations

from tests.conftest import login_as


def test_hybrid_isolation_forest_theft_and_safety_simulations(client):
    admin = login_as(client, "admin@voltnexa.ai", "VoltNexa!Admin2026")
    headers = {"Authorization": f"Bearer {admin['access_token']}"}

    # 1. Simulate power theft -> Isolation Forest + rules must flag anomaly
    theft = client.post(
        "/api/v1/admin/simulate",
        json={"scenario": "power_theft", "feeder_code": "FDR-04"},
        headers=headers,
    )
    assert theft.status_code == 200
    theft_data = theft.json()
    assert theft_data["accepted"] is True
    assert theft_data["result"]["anomaly_detected"] is True
    assert len(theft_data["result"]["created_anomaly_ids"]) == 1

    # 2. Simulate electrical safety fault -> leakage + overheating alerts created
    fault = client.post(
        "/api/v1/admin/simulate",
        json={"scenario": "safety_fault", "feeder_code": "FDR-06"},
        headers=headers,
    )
    assert fault.status_code == 200
    fault_data = fault.json()
    assert fault_data["accepted"] is True
    assert len(fault_data["result"]["created_safety_alert_ids"]) >= 2

    # 3. Simulate HMAC tamper attack -> blocked cleanly
    tamper = client.post(
        "/api/v1/admin/simulate",
        json={"scenario": "hmac_tamper_attack", "feeder_code": "FDR-02"},
        headers=headers,
    )
    assert tamper.status_code == 200
    assert tamper.json()["accepted"] is False
    assert tamper.json()["blocked_reason"] == "INVALID_SIGNATURE"

    # 4. Simulate replay attack -> blocked cleanly
    replay = client.post(
        "/api/v1/admin/simulate",
        json={"scenario": "replay_attack", "feeder_code": "FDR-02"},
        headers=headers,
    )
    assert replay.status_code == 200
    assert replay.json()["accepted"] is False
    assert replay.json()["blocked_reason"] == "REPLAY_DETECTED"


def test_fair_power_allocation_respects_supply_cap_and_critical_priority(client):
    op = login_as(client, "operator@voltnexa.ai", "VoltNexa!Oper2026")
    headers = {"Authorization": f"Bearer {op['access_token']}"}

    # Simulate significant shortage (supply = 380 kW vs ~539 kW demand)
    resp = client.post(
        "/api/v1/allocation/optimize",
        json={
            "available_supply_kw": 380.0,
            "protect_critical": True,
            "shortage_equity_weight": 0.35,
        },
        headers=headers,
    )
    assert resp.status_code == 200
    plan = resp.json()
    assert plan["total_allocated_kw"] <= 380.05
    assert plan["fairness_index"] >= 0.85

    # Tier-1 critical feeders (Hospital & Water Hub) must receive >= their essential floor
    tier1 = [a for a in plan["allocations"] if a["priority_tier"] == 1]
    assert len(tier1) == 2
    for f in tier1:
        assert f["fulfillment_pct"] >= 85.0
        assert "Tier-1 priority protection" in f["rationale"]

    # Operator approves plan and verifies hash-chained audit trail remains valid
    approve = client.post(
        f"/api/v1/allocation/plans/{plan['plan_id']}/approve",
        json={"note": "Approved peak shortage fairness plan <script>bad</script>"},
        headers=headers,
    )
    assert approve.status_code == 200
    assert approve.json()["status"] == "approved"

    audit = client.get("/api/v1/security/audit-logs", headers=headers)
    assert audit.status_code == 200
    audit_data = audit.json()
    assert audit_data["integrity"]["valid"] is True
    assert audit_data["integrity"]["broken_at_id"] is None
    # Verify XSS tag was stripped in audit log
    assert "<script>" not in str(audit_data["entries"])
