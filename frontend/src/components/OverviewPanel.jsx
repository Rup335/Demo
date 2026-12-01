import React from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, AlertTriangle, Gauge, Scale, ShieldCheck, Zap } from 'lucide-react';

function statusBadge(status) {
  if (status === 'critical') return <span className="badge badge-danger">Critical</span>;
  if (status === 'warning') return <span className="badge badge-warn">Attention</span>;
  return <span className="badge badge-ok">Healthy</span>;
}

function tierBadge(tier) {
  if (tier === 1) return <span className="badge badge-info">Tier 1 · Critical</span>;
  if (tier === 2) return <span className="badge badge-neutral">Tier 2 · Civic</span>;
  return <span className="badge badge-neutral">Tier 3 · Residential</span>;
}

export default function OverviewPanel({ data }) {
  if (!data) return null;
  const { kpis, feeders, demand_forecast, data_disclaimer } = data;

  return (
    <>
      <div className="notice-strip">
        <span>
          <strong>Prototype Scope Notice:</strong> {data_disclaimer}
        </span>
        <span className="badge badge-info">HMAC-SHA256 Verified Pipeline</span>
      </div>

      <section className="kpi-grid" aria-label="Key Performance Indicators">
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Demand vs Supply</span>
            <Zap size={15} style={{ color: 'var(--accent-primary)' }} />
          </div>
          <div className="kpi-value">
            {kpis.total_demand_kw} <span style={{ fontSize: '0.9rem', fontWeight: 500 }}>kW</span>
          </div>
          <div className="kpi-sub">
            Available supply: <strong>{kpis.available_supply_kw} kW</strong> · Capacity{' '}
            {kpis.total_capacity_kw} kW
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Unaccounted Loss</span>
            <Activity size={15} style={{ color: 'var(--status-warn)' }} />
          </div>
          <div className="kpi-value">
            {kpis.estimated_loss_kw} <span style={{ fontSize: '0.9rem', fontWeight: 500 }}>kW</span>
          </div>
          <div className="kpi-sub">
            {kpis.open_anomalies} active AI theft/loss anomaly flag(s)
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Electrical Safety</span>
            <AlertTriangle size={15} style={{ color: 'var(--status-danger)' }} />
          </div>
          <div className="kpi-value">{kpis.open_safety_alerts}</div>
          <div className="kpi-sub">
            Open leakage, thermal &amp; voltage alerts · Avg latency {kpis.avg_response_ms} ms
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Data Integrity</span>
            <ShieldCheck size={15} style={{ color: 'var(--status-info)' }} />
          </div>
          <div className="kpi-value">{kpis.data_integrity_rejection_rate_pct}%</div>
          <div className="kpi-sub">
            {kpis.blocked_cyber_threats} tampered/replayed packets blocked · {kpis.verified_packets}{' '}
            verified
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Allocation Fairness</span>
            <Scale size={15} style={{ color: 'var(--accent-primary)' }} />
          </div>
          <div className="kpi-value">{(kpis.allocation_fairness_index * 100).toFixed(1)}%</div>
          <div className="kpi-sub">
            Jain&apos;s Index · Tier-1 critical load fulfilled:{' '}
            <strong>{kpis.critical_fulfillment_pct}%</strong>
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Detection Latency</span>
            <Gauge size={15} style={{ color: 'var(--ink-secondary)' }} />
          </div>
          <div className="kpi-value">
            {kpis.avg_response_ms} <span style={{ fontSize: '0.9rem', fontWeight: 500 }}>ms</span>
          </div>
          <div className="kpi-sub">End-to-end verify → Isolation Forest → safety check</div>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">12-Hour Time-Series Demand Forecast vs Available Supply</h2>
            <p className="panel-desc">
              Diurnal load projection highlights upcoming deficit windows so operators can prepare
              fair allocation schedules proactively.
            </p>
          </div>
          <span className="badge badge-neutral">Simulated LV Network</span>
        </div>
        <div className="panel-body" style={{ height: 280 }}>
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={demand_forecast} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
              <XAxis dataKey="hour_label" tick={{ fontSize: 11, fill: '#64748b' }} />
              <YAxis tick={{ fontSize: 11, fill: '#64748b' }} unit=" kW" width={68} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#ffffff',
                  border: '1px solid #cbd5e1',
                  borderRadius: '8px',
                  fontSize: '12px',
                }}
              />
              <Area
                type="monotone"
                dataKey="predicted_demand_kw"
                name="Predicted Demand (kW)"
                stroke="#0f766e"
                fill="#ccfbf1"
                strokeWidth={2}
              />
              <Area
                type="monotone"
                dataKey="available_supply_kw"
                name="Available Supply (kW)"
                stroke="#b45309"
                fill="transparent"
                strokeDasharray="6 4"
                strokeWidth={2}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Live Feeder Telemetry Matrix</h2>
            <p className="panel-desc">
              Unified view combining supply vs metered consumption, electrical safety metrics, and
              ESP32 node trust state.
            </p>
          </div>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Feeder</th>
                <th>Priority Tier</th>
                <th>Demand / Alloc</th>
                <th>Unaccounted Loss</th>
                <th>Voltage / Temp / Leakage</th>
                <th>7d Shortage</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {feeders.map((f) => {
                const t = f.latest_telemetry;
                const highLoss = t && t.loss_pct >= 13;
                const highTemp = t && t.temperature_c >= 68;
                const highLeak = t && t.leakage_ma >= 18;
                return (
                  <tr key={f.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>
                        <span className="mono">{f.code}</span> · {f.name}
                      </div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--ink-muted)' }}>
                        {f.zone}
                        {f.critical_facility ? ` · ${f.critical_facility}` : ''}
                      </div>
                    </td>
                    <td>{tierBadge(f.priority_tier)}</td>
                    <td className="tabular">
                      <strong>{f.current_demand_kw}</strong> / {f.current_allocated_kw} kW
                    </td>
                    <td className="tabular">
                      {t ? (
                        <span className={highLoss ? 'badge badge-danger' : 'badge badge-ok'}>
                          {t.loss_pct}% ({t.loss_kw} kW)
                        </span>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td className="tabular mono" style={{ fontSize: '0.78rem' }}>
                      {t ? (
                        <>
                          {t.voltage_v}V ·{' '}
                          <span style={{ color: highTemp ? 'var(--status-danger)' : 'inherit', fontWeight: highTemp ? 700 : 400 }}>
                            {t.temperature_c}°C
                          </span>{' '}
                          ·{' '}
                          <span style={{ color: highLeak ? 'var(--status-danger)' : 'inherit', fontWeight: highLeak ? 700 : 400 }}>
                            {t.leakage_ma}mA
                          </span>
                        </>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td className="tabular">{f.shortage_hours_7d}h</td>
                    <td>{statusBadge(f.status)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
