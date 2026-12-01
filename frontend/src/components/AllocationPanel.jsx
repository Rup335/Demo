import React, { useState } from 'react';
import { CheckCircle2, Scale, SlidersHorizontal } from 'lucide-react';
import { apiRequest } from '../api/client';

export default function AllocationPanel({ initialTotalDemand, plans, onRefresh }) {
  const defaultSupply = Math.max(250, Math.round((initialTotalDemand || 530) * 0.82));
  const [supplyKw, setSupplyKw] = useState(defaultSupply);
  const [protectCritical, setProtectCritical] = useState(true);
  const [equityWeight, setEquityWeight] = useState(0.3);
  const [activePlan, setActivePlan] = useState(plans?.[0] || null);
  const [running, setRunning] = useState(false);
  const [approving, setApproving] = useState(false);
  const [message, setMessage] = useState('');

  const handleOptimize = async (e) => {
    e.preventDefault();
    setRunning(true);
    setMessage('');
    try {
      const res = await apiRequest('/allocation/optimize', {
        method: 'POST',
        body: JSON.stringify({
          available_supply_kw: Number(supplyKw),
          protect_critical: protectCritical,
          shortage_equity_weight: Number(equityWeight),
        }),
      });
      setActivePlan({ ...res, id: res.plan_id });
      setMessage(
        `Optimized allocation for ${res.total_supply_kw} kW supply — Jain Fairness ${(res.fairness_index * 100).toFixed(1)}%, Critical Load ${res.critical_fulfillment_pct}%.`,
      );
      await onRefresh();
    } catch (err) {
      setMessage(`Error: ${err.message}`);
    } finally {
      setRunning(false);
    }
  };

  const handleApprove = async () => {
    const planId = activePlan?.plan_id || activePlan?.id;
    if (!planId) return;
    setApproving(true);
    setMessage('');
    try {
      await apiRequest(`/allocation/plans/${planId}/approve`, {
        method: 'POST',
        body: JSON.stringify({
          note: `Operator approved ${activePlan.total_supply_kw} kW fair distribution schedule.`,
        }),
      });
      setActivePlan({ ...activePlan, status: 'approved' });
      setMessage(`Plan #${planId} approved & dispatched to feeders (logged in SHA-256 audit chain).`);
      await onRefresh();
    } catch (err) {
      setMessage(`Error: ${err.message}`);
    } finally {
      setApproving(false);
    }
  };

  const displayPlan = activePlan || plans?.[0] || null;

  return (
    <>
      {message && (
        <div
          className={`alert-banner ${message.startsWith('Error') ? 'error' : 'success'}`}
          role="status"
        >
          <CheckCircle2 size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{message}</span>
        </div>
      )}

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <SlidersHorizontal size={18} style={{ color: 'var(--accent-primary)' }} />
              Constraint-Aware Fair Power Allocation Optimizer
            </h2>
            <p className="panel-desc">
              Simulates supply shortages and computes an explainable convex optimization plan
              protecting critical facilities and historically underserved communities.
            </p>
          </div>
        </div>
        <div className="panel-body">
          <form onSubmit={handleOptimize} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div className="form-grid">
              <div className="field">
                <label htmlFor="supply-slider">
                  Available Grid Supply: <strong className="tabular">{supplyKw} kW</strong> (Current
                  Demand: {initialTotalDemand || 539} kW)
                </label>
                <input
                  id="supply-slider"
                  className="range-slider"
                  type="range"
                  min={220}
                  max={620}
                  step={5}
                  value={supplyKw}
                  onChange={(e) => setSupplyKw(Number(e.target.value))}
                />
              </div>

              <div className="field">
                <label htmlFor="equity-slider">
                  7-Day Shortage Equity Weight: <strong className="tabular">{equityWeight}</strong>
                </label>
                <input
                  id="equity-slider"
                  className="range-slider"
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  value={equityWeight}
                  onChange={(e) => setEquityWeight(Number(e.target.value))}
                />
              </div>

              <div className="field" style={{ justifyContent: 'center' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
                  <input
                    id="protect-critical"
                    type="checkbox"
                    checked={protectCritical}
                    onChange={(e) => setProtectCritical(e.target.checked)}
                  />
                  <span>Enforce Tier-1 Critical Institution Essential Floor</span>
                </label>
                <span style={{ fontSize: '0.75rem', color: 'var(--ink-muted)' }}>
                  Hospitals &amp; emergency water pumps guaranteed essential kW first.
                </span>
              </div>
            </div>

            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              <button
                id="btn-run-optimizer"
                type="submit"
                className="btn btn-primary"
                disabled={running}
              >
                <Scale size={15} />
                <span>{running ? 'Solving Constraints…' : 'Compute Fair Allocation Plan'}</span>
              </button>

              {displayPlan && displayPlan.status !== 'approved' && (
                <button
                  id="btn-approve-plan"
                  type="button"
                  className="btn btn-secondary"
                  disabled={approving}
                  onClick={handleApprove}
                >
                  <CheckCircle2 size={15} />
                  <span>{approving ? 'Dispatching…' : 'Approve & Apply Plan'}</span>
                </button>
              )}
            </div>
          </form>
        </div>
      </section>

      {displayPlan && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">
                Recommended Distribution Schedule &amp; Explainability Rationale
              </h2>
              <p className="panel-desc">
                Supply {displayPlan.total_supply_kw} kW vs Demand {displayPlan.total_demand_kw} kW ·
                Jain&apos;s Fairness Index:{' '}
                <strong>{(displayPlan.fairness_index * 100).toFixed(1)}%</strong> · Critical Load
                Fulfillment: <strong>{displayPlan.critical_fulfillment_pct}%</strong>
              </p>
            </div>
            <span
              className={`badge ${
                displayPlan.status === 'approved' ? 'badge-ok' : 'badge-warn'
              }`}
            >
              {displayPlan.status === 'approved' ? 'Approved & Active' : 'Pending Operator Review'}
            </span>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Feeder</th>
                  <th>Tier</th>
                  <th>Demand</th>
                  <th>Allocated</th>
                  <th>Fulfillment</th>
                  <th>Explainable Decision Rationale</th>
                </tr>
              </thead>
              <tbody>
                {(displayPlan.allocations || []).map((row) => (
                  <tr key={row.feeder_id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>
                        <span className="mono">{row.code}</span> · {row.name}
                      </div>
                      <div style={{ fontSize: '0.74rem', color: 'var(--ink-muted)' }}>
                        7d Shortage History: {row.shortage_hours_7d}h
                      </div>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          row.priority_tier === 1 ? 'badge-info' : 'badge-neutral'
                        }`}
                      >
                        Tier {row.priority_tier}
                      </span>
                    </td>
                    <td className="tabular">{row.demand_kw} kW</td>
                    <td className="tabular" style={{ fontWeight: 700 }}>
                      {row.allocated_kw} kW
                    </td>
                    <td style={{ minWidth: 130 }}>
                      <div
                        className="tabular"
                        style={{ fontSize: '0.78rem', fontWeight: 600, marginBottom: 4 }}
                      >
                        {row.fulfillment_pct}%
                      </div>
                      <div className="meter-bar">
                        <div
                          className={`meter-fill ${
                            row.fulfillment_pct < 70
                              ? 'danger'
                              : row.fulfillment_pct < 90
                                ? 'warn'
                                : ''
                          }`}
                          style={{ width: `${Math.min(100, row.fulfillment_pct)}%` }}
                        />
                      </div>
                    </td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--ink-secondary)', maxWidth: 360 }}>
                      {row.rationale}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}
