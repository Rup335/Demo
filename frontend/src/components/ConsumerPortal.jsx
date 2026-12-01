import React, { useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { CheckCircle2, Lock, Scale, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../api/client';

export default function ConsumerPortal() {
  const [data, setData] = useState(null);
  const [consent, setConsent] = useState(null);
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');

  useEffect(() => {
    apiRequest('/consumer/my-service')
      .then((res) => {
        setData(res);
        setConsent(res.consent);
      })
      .catch((err) => setStatusMsg(`Error: ${err.message}`));
  }, []);

  const handleSaveConsent = async () => {
    setSaving(true);
    setStatusMsg('');
    try {
      const updated = await apiRequest('/consumer/consent', {
        method: 'PUT',
        body: JSON.stringify({
          smart_meter_analytics: consent.smart_meter_analytics,
          outage_notifications: consent.outage_notifications,
          anonymized_research_sharing: consent.anonymized_research_sharing,
        }),
      });
      setConsent(updated);
      setStatusMsg('Data privacy & consent preferences updated and recorded in the audit log.');
    } catch (err) {
      setStatusMsg(`Error: ${err.message}`);
    } finally {
      setSaving(false);
    }
  };

  if (!data) {
    return (
      <div className="panel">
        <div className="panel-body">Loading your scoped consumer portal…</div>
      </div>
    );
  }

  return (
    <>
      <div className="notice-strip">
        <span>
          <strong>Scoped Consumer Access (IDOR-Protected):</strong> You can view only your assigned
          neighborhood feeder (<span className="mono">{data.feeder.code}</span>) and personal data
          consent controls.
        </span>
        <span className="badge badge-ok">
          <Lock size={12} /> Privacy Scoped
        </span>
      </div>

      {statusMsg && (
        <div
          className={`alert-banner ${statusMsg.startsWith('Error') ? 'error' : 'success'}`}
          role="status"
        >
          <CheckCircle2 size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{statusMsg}</span>
        </div>
      )}

      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Assigned Feeder</div>
          <div className="kpi-value" style={{ fontSize: '1.25rem' }}>
            {data.feeder.code}
          </div>
          <div className="kpi-sub">
            {data.feeder.name} ({data.feeder.zone})
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Feeder Fulfillment</span>
            <Scale size={15} style={{ color: 'var(--accent-primary)' }} />
          </div>
          <div className="kpi-value">{data.fairness_transparency.feeder_fulfillment_pct}%</div>
          <div className="kpi-sub">
            Network Fairness Index:{' '}
            {(data.fairness_transparency.network_fairness_index * 100).toFixed(1)}%
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">7-Day Shortage History</div>
          <div className="kpi-value">{data.feeder.shortage_hours_7d}h</div>
          <div className="kpi-sub">Automatically increases equity priority during shortages</div>
        </div>
      </section>

      <div className="split-grid">
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Why Your Area Received This Allocation</h2>
              <p className="panel-desc">
                Transparent, explainable scheduling under VOLTNEXA AI&apos;s Fair Allocation Engine.
              </p>
            </div>
            <span className="badge badge-info">
              <ShieldCheck size={12} /> Verified
            </span>
          </div>
          <div className="panel-body">
            <p style={{ fontSize: '0.9rem', color: 'var(--ink-primary)', marginBottom: 16 }}>
              {data.fairness_transparency.rationale}
            </p>
            <div style={{ height: 220 }}>
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.usage_history}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis
                    dataKey="timestamp"
                    tickFormatter={(v) => v.slice(11, 16)}
                    tick={{ fontSize: 11, fill: '#64748b' }}
                  />
                  <YAxis tick={{ fontSize: 11, fill: '#64748b' }} unit=" kW" width={58} />
                  <Tooltip />
                  <Area
                    type="monotone"
                    dataKey="household_est_kw"
                    name="Household Est. Load (kW)"
                    stroke="#0f766e"
                    fill="#ccfbf1"
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Your Data Trust &amp; Consent Controls</h2>
              <p className="panel-desc">
                Control how your smart meter readings are processed. Changes take effect
                immediately and are cryptographically audited.
              </p>
            </div>
          </div>
          <div className="panel-body">
            {consent && (
              <>
                <div className="toggle-row">
                  <div>
                    <div style={{ fontWeight: 600 }}>Smart Meter Reliability Analytics</div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--ink-muted)' }}>
                      Allow aggregated voltage &amp; load signals to detect neighborhood outages.
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={consent.smart_meter_analytics}
                    onChange={(e) =>
                      setConsent({ ...consent, smart_meter_analytics: e.target.checked })
                    }
                  />
                </div>

                <div className="toggle-row">
                  <div>
                    <div style={{ fontWeight: 600 }}>Proactive Shortage &amp; Safety Alerts</div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--ink-muted)' }}>
                      Receive advance warnings before scheduled fair curtailment windows.
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={consent.outage_notifications}
                    onChange={(e) =>
                      setConsent({ ...consent, outage_notifications: e.target.checked })
                    }
                  />
                </div>

                <div className="toggle-row">
                  <div>
                    <div style={{ fontWeight: 600 }}>Anonymized Grid Research Sharing</div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--ink-muted)' }}>
                      Opt in to share anonymized load profiles for clean-energy forecasting research.
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={consent.anonymized_research_sharing}
                    onChange={(e) =>
                      setConsent({ ...consent, anonymized_research_sharing: e.target.checked })
                    }
                  />
                </div>

                <button
                  id="btn-save-consent"
                  type="button"
                  className="btn btn-primary"
                  style={{ marginTop: 16 }}
                  disabled={saving}
                  onClick={handleSaveConsent}
                >
                  {saving ? 'Saving Preferences…' : 'Save Consent Preferences'}
                </button>
              </>
            )}
          </div>
        </section>
      </div>
    </>
  );
}
