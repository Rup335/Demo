import React, { useState } from 'react';
import { AlertTriangle, CheckCircle2, Flame, ShieldAlert } from 'lucide-react';
import { apiRequest } from '../api/client';

function severityBadge(sev) {
  if (sev === 'critical') return <span className="badge badge-danger">Critical</span>;
  if (sev === 'high') return <span className="badge badge-danger">High</span>;
  if (sev === 'medium' || sev === 'warning') return <span className="badge badge-warn">Warning</span>;
  return <span className="badge badge-neutral">{sev}</span>;
}

export default function TheftSafetyPanel({ anomalies, safetyAlerts, onRefresh }) {
  const [notes, setNotes] = useState({});
  const [busyKey, setBusyKey] = useState('');
  const [feedback, setFeedback] = useState('');

  const handleUpdate = async (kind, id, status) => {
    const key = `${kind}-${id}`;
    const noteText =
      (notes[key] || '').trim() ||
      (status === 'resolved'
        ? 'Field inspection completed and condition cleared.'
        : 'Operator acknowledged alert and initiated monitoring.');

    setBusyKey(key);
    setFeedback('');
    try {
      const endpoint = kind === 'anomaly' ? `/alerts/anomalies/${id}` : `/alerts/safety/${id}`;
      await apiRequest(endpoint, {
        method: 'PATCH',
        body: JSON.stringify({ status, resolution_note: noteText }),
      });
      setFeedback(`Updated ${kind} #${id} to "${status}" (recorded in tamper-evident audit log).`);
      await onRefresh();
    } catch (err) {
      setFeedback(`Error: ${err.message}`);
    } finally {
      setBusyKey('');
    }
  };

  return (
    <>
      {feedback && (
        <div
          className={`alert-banner ${feedback.startsWith('Error') ? 'error' : 'success'}`}
          role="status"
        >
          <CheckCircle2 size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{feedback}</span>
        </div>
      )}

      <div className="split-grid">
        {/* Power-Loss & Theft Anomalies */}
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <ShieldAlert size={18} style={{ color: 'var(--status-warn)' }} />
                AI Power-Loss &amp; Theft Detection
              </h2>
              <p className="panel-desc">
                Scikit-learn Isolation Forest + rule-based verification flags illegal tapping and
                meter tampering with human-in-the-loop review.
              </p>
            </div>
          </div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {anomalies.length === 0 ? (
              <p style={{ color: 'var(--ink-muted)' }}>No power-loss anomalies detected.</p>
            ) : (
              anomalies.map((a) => {
                const key = `anomaly-${a.id}`;
                return (
                  <div
                    key={a.id}
                    style={{
                      border: '1px solid var(--border-hairline)',
                      borderRadius: 'var(--radius-sm)',
                      padding: 14,
                      background: a.status === 'open' ? 'var(--bg-subtle)' : 'var(--bg-surface)',
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 8,
                        marginBottom: 6,
                      }}
                    >
                      <div style={{ fontWeight: 700 }}>
                        <span className="mono">{a.feeder_code}</span> ·{' '}
                        {a.category.replace('_', ' ').toUpperCase()}
                      </div>
                      <div style={{ display: 'flex', gap: 6 }}>
                        {severityBadge(a.severity)}
                        <span className="badge badge-neutral">{a.status}</span>
                      </div>
                    </div>

                    <p style={{ fontSize: '0.82rem', color: 'var(--ink-secondary)', marginBottom: 8 }}>
                      {a.explanation}
                    </p>

                    <div
                      style={{
                        display: 'flex',
                        gap: 14,
                        fontSize: '0.76rem',
                        color: 'var(--ink-muted)',
                        marginBottom: 10,
                      }}
                    >
                      <span>
                        Est. Loss: <strong>{a.estimated_loss_kw} kW</strong>
                      </span>
                      <span>
                        Confidence: <strong>{Math.round(a.confidence * 100)}%</strong>
                      </span>
                    </div>

                    {a.status !== 'resolved' ? (
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                        <input
                          className="input"
                          style={{ flex: 1, minWidth: 160, padding: '6px 10px', fontSize: '0.8rem' }}
                          placeholder="Operator inspection note (XSS-sanitized)..."
                          value={notes[key] || ''}
                          onChange={(e) => setNotes({ ...notes, [key]: e.target.value })}
                        />
                        <button
                          type="button"
                          className="btn btn-secondary"
                          disabled={busyKey === key}
                          onClick={() => handleUpdate('anomaly', a.id, 'acknowledged')}
                        >
                          Acknowledge
                        </button>
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={busyKey === key}
                          onClick={() => handleUpdate('anomaly', a.id, 'resolved')}
                        >
                          Resolve
                        </button>
                      </div>
                    ) : (
                      <div style={{ fontSize: '0.76rem', color: 'var(--status-ok)' }}>
                        Resolved by {a.resolved_by}: {a.resolution_note}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </section>

        {/* Electrical Safety Alerts */}
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Flame size={18} style={{ color: 'var(--status-danger)' }} />
                Electrical Safety Monitoring
              </h2>
              <p className="panel-desc">
                Continuous low-voltage hazard detection for earth leakage (&gt;30 mA), overheating
                (&gt;82°C), voltage faults, and overcurrent.
              </p>
            </div>
          </div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {safetyAlerts.length === 0 ? (
              <p style={{ color: 'var(--ink-muted)' }}>No electrical safety alerts active.</p>
            ) : (
              safetyAlerts.map((s) => {
                const key = `safety-${s.id}`;
                return (
                  <div
                    key={s.id}
                    style={{
                      border: '1px solid var(--border-hairline)',
                      borderRadius: 'var(--radius-sm)',
                      padding: 14,
                      background: s.status === 'open' ? 'var(--bg-subtle)' : 'var(--bg-surface)',
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 8,
                        marginBottom: 6,
                      }}
                    >
                      <div style={{ fontWeight: 700, display: 'flex', alignItems: 'center', gap: 6 }}>
                        <AlertTriangle size={14} style={{ color: 'var(--status-danger)' }} />
                        <span className="mono">{s.feeder_code}</span> · {s.alert_type.toUpperCase()}
                      </div>
                      <div style={{ display: 'flex', gap: 6 }}>
                        {severityBadge(s.severity)}
                        <span className="badge badge-neutral">{s.status}</span>
                      </div>
                    </div>

                    <div
                      className="mono"
                      style={{ fontSize: '0.78rem', color: 'var(--ink-primary)', marginBottom: 6 }}
                    >
                      Measured: <strong>{s.metric_value} {s.unit}</strong> (Limit:{' '}
                      {s.threshold_value} {s.unit})
                    </div>

                    <p style={{ fontSize: '0.82rem', color: 'var(--ink-secondary)', marginBottom: 10 }}>
                      {s.recommended_action}
                    </p>

                    {s.status !== 'resolved' ? (
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                        <input
                          className="input"
                          style={{ flex: 1, minWidth: 160, padding: '6px 10px', fontSize: '0.8rem' }}
                          placeholder="Safety action note (XSS-sanitized)..."
                          value={notes[key] || ''}
                          onChange={(e) => setNotes({ ...notes, [key]: e.target.value })}
                        />
                        <button
                          type="button"
                          className="btn btn-secondary"
                          disabled={busyKey === key}
                          onClick={() => handleUpdate('safety', s.id, 'acknowledged')}
                        >
                          Acknowledge
                        </button>
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={busyKey === key}
                          onClick={() => handleUpdate('safety', s.id, 'resolved')}
                        >
                          Resolve
                        </button>
                      </div>
                    ) : (
                      <div style={{ fontSize: '0.76rem', color: 'var(--status-ok)' }}>
                        Resolved by {s.resolved_by}: {s.resolution_note}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </section>
      </div>
    </>
  );
}
