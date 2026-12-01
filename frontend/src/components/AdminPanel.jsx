import React, { useEffect, useState } from 'react';
import { CheckCircle2, Cpu, KeyRound, Play, ShieldAlert, UserPlus } from 'lucide-react';
import { apiRequest } from '../api/client';

const SCENARIOS = [
  {
    id: 'power_theft',
    label: 'Simulate Illegal Tap / Theft (37% loss)',
    desc: 'Signed packet triggers Isolation Forest + rule-based theft alert.',
  },
  {
    id: 'safety_fault',
    label: 'Simulate Leakage (36.8mA) & Overheating (87°C)',
    desc: 'Triggers critical electrical safety alerts on selected feeder.',
  },
  {
    id: 'hmac_tamper_attack',
    label: 'Simulate HMAC Payload Tamper Attack',
    desc: 'Forged signature rejected (401) before entering AI pipeline.',
  },
  {
    id: 'replay_attack',
    label: 'Simulate Packet Replay Attack',
    desc: 'Duplicate nonce blocked (409) and logged in Cybersecurity Firewall.',
  },
  {
    id: 'normal_reading',
    label: 'Inject Verified Healthy Reading',
    desc: 'Confirms zero false alarms under normal low-voltage operation.',
  },
];

export default function AdminPanel({ feeders, devices, onRefresh }) {
  const [users, setUsers] = useState([]);
  const [feederCode, setFeederCode] = useState(feeders?.[3]?.code || 'FDR-04');
  const [simResult, setSimResult] = useState(null);
  const [busySim, setBusySim] = useState('');

  // Device provisioning form
  const [newDevId, setNewDevId] = useState('');
  const [newDevFeeder, setNewDevFeeder] = useState(feeders?.[0]?.id || 1);
  const [provisionedSecret, setProvisionedSecret] = useState(null);
  const [statusMsg, setStatusMsg] = useState('');

  const loadUsers = async () => {
    try {
      const list = await apiRequest('/admin/users');
      setUsers(list);
    } catch (err) {
      setStatusMsg(`Error loading users: ${err.message}`);
    }
  };

  useEffect(() => {
    loadUsers();
  }, []);

  const handleSimulate = async (scenario) => {
    setBusySim(scenario);
    setStatusMsg('');
    try {
      const res = await apiRequest('/admin/simulate', {
        method: 'POST',
        body: JSON.stringify({ scenario, feeder_code: feederCode }),
      });
      setSimResult(res);
      await onRefresh();
    } catch (err) {
      setStatusMsg(`Error: ${err.message}`);
    } finally {
      setBusySim('');
    }
  };

  const handleProvisionDevice = async (e) => {
    e.preventDefault();
    setStatusMsg('');
    setProvisionedSecret(null);
    try {
      const res = await apiRequest('/admin/devices', {
        method: 'POST',
        body: JSON.stringify({
          device_id: newDevId.trim(),
          feeder_id: Number(newDevFeeder),
        }),
      });
      setProvisionedSecret(res);
      setNewDevId('');
      await onRefresh();
    } catch (err) {
      setStatusMsg(`Error: ${err.message}`);
    }
  };

  const handleToggleDevice = async (deviceId, isActive) => {
    setStatusMsg('');
    try {
      await apiRequest(`/admin/devices/${deviceId}/${isActive ? 'revoke' : 'activate'}`, {
        method: 'POST',
      });
      setStatusMsg(`Device ${deviceId} ${isActive ? 'revoked' : 're-activated'}.`);
      await onRefresh();
    } catch (err) {
      setStatusMsg(`Error: ${err.message}`);
    }
  };

  return (
    <>
      {statusMsg && (
        <div
          className={`alert-banner ${statusMsg.startsWith('Error') ? 'error' : 'success'}`}
          role="status"
        >
          <CheckCircle2 size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Live Grid & Cyber-Attack Simulator */}
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <ShieldAlert size={18} style={{ color: 'var(--accent-primary)' }} />
              Live Low-Voltage Grid &amp; Cyber-Attack Simulator (Admin Only)
            </h2>
            <p className="panel-desc">
              Execute real HMAC-signed readings or intentional cyber-attacks through the live
              ingestion, Isolation Forest, and electrical safety pipelines.
            </p>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <label htmlFor="sim-feeder" style={{ fontSize: '0.8rem', fontWeight: 600 }}>
              Target Feeder:
            </label>
            <select
              id="sim-feeder"
              className="select"
              style={{ width: 'auto' }}
              value={feederCode}
              onChange={(e) => setFeederCode(e.target.value)}
            >
              {(feeders || []).map((f) => (
                <option key={f.id} value={f.code}>
                  {f.code} — {f.name}
                </option>
              ))}
            </select>
          </div>
        </div>
        <div className="panel-body">
          <div className="form-grid">
            {SCENARIOS.map((sc) => (
              <div
                key={sc.id}
                style={{
                  border: '1px solid var(--border-hairline)',
                  borderRadius: 'var(--radius-sm)',
                  padding: 14,
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  gap: 10,
                }}
              >
                <div>
                  <div style={{ fontWeight: 700, fontSize: '0.86rem' }}>{sc.label}</div>
                  <div style={{ fontSize: '0.76rem', color: 'var(--ink-muted)', marginTop: 4 }}>
                    {sc.desc}
                  </div>
                </div>
                <button
                  type="button"
                  className={sc.id.includes('attack') ? 'btn btn-danger' : 'btn btn-secondary'}
                  disabled={busySim === sc.id}
                  onClick={() => handleSimulate(sc.id)}
                >
                  <Play size={14} />
                  <span>{busySim === sc.id ? 'Executing…' : 'Run Scenario'}</span>
                </button>
              </div>
            ))}
          </div>

          {simResult && (
            <div
              className={`alert-banner ${simResult.accepted ? 'info' : 'success'}`}
              style={{ marginTop: 16 }}
            >
              <div>
                <strong>Simulation Result ({simResult.scenario}):</strong>{' '}
                {simResult.accepted
                  ? `Packet authenticated (${simResult.result.processing_ms} ms). Anomaly detected: ${
                      simResult.result.anomaly_detected ? 'YES' : 'NO'
                    }. Safety alerts raised: ${simResult.result.created_safety_alert_ids.length}.`
                  : `ATTACK BLOCKED [${simResult.blocked_reason}] — ${simResult.detail}`}
              </div>
            </div>
          )}
        </div>
      </section>

      <div className="split-grid">
        {/* IoT Device Provisioning */}
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Cpu size={18} style={{ color: 'var(--accent-primary)' }} />
                Provision &amp; Revoke ESP32 Nodes
              </h2>
              <p className="panel-desc">
                Generates a cryptographically random 256-bit HMAC key (shown once, stored Fernet
                encrypted).
              </p>
            </div>
          </div>
          <div className="panel-body">
            <form onSubmit={handleProvisionDevice} style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 16 }}>
              <input
                className="input"
                style={{ flex: 1, minWidth: 160 }}
                placeholder="ESP32-NODE-07"
                required
                pattern="[A-Za-z0-9_\-]+"
                value={newDevId}
                onChange={(e) => setNewDevId(e.target.value)}
              />
              <select
                className="select"
                style={{ width: 'auto' }}
                value={newDevFeeder}
                onChange={(e) => setNewDevFeeder(Number(e.target.value))}
              >
                {(feeders || []).map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.code}
                  </option>
                ))}
              </select>
              <button type="submit" className="btn btn-primary">
                <KeyRound size={15} />
                <span>Provision</span>
              </button>
            </form>

            {provisionedSecret && (
              <div className="alert-banner info" style={{ marginBottom: 16, wordBreak: 'break-all' }}>
                <div>
                  <strong>One-Time HMAC Secret for {provisionedSecret.device_id}:</strong>
                  <div className="mono" style={{ marginTop: 4 }}>
                    {provisionedSecret.one_time_hmac_secret}
                  </div>
                  <div style={{ fontSize: '0.75rem', marginTop: 4 }}>{provisionedSecret.notice}</div>
                </div>
              </div>
            )}

            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Feeder</th>
                    <th>State</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {(devices || []).map((d) => (
                    <tr key={d.id}>
                      <td className="mono">{d.device_id}</td>
                      <td className="mono">{d.feeder_code}</td>
                      <td>
                        <span className={`badge ${d.is_active ? 'badge-ok' : 'badge-danger'}`}>
                          {d.is_active ? 'Active' : 'Revoked'}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className={d.is_active ? 'btn btn-danger' : 'btn btn-secondary'}
                          style={{ padding: '5px 10px', fontSize: '0.76rem' }}
                          onClick={() => handleToggleDevice(d.device_id, d.is_active)}
                        >
                          {d.is_active ? 'Revoke' : 'Activate'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* RBAC User Directory */}
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <UserPlus size={18} style={{ color: 'var(--status-info)' }} />
                RBAC Account Directory
              </h2>
              <p className="panel-desc">
                Server-side role isolation ensures consumers never reach control-room APIs.
              </p>
            </div>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name &amp; Email</th>
                  <th>Role</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{u.full_name}</div>
                      <div style={{ fontSize: '0.76rem', color: 'var(--ink-muted)' }}>{u.email}</div>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          u.role === 'admin'
                            ? 'badge-info'
                            : u.role === 'operator'
                              ? 'badge-ok'
                              : 'badge-neutral'
                        }`}
                      >
                        {u.role}
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${u.is_active ? 'badge-ok' : 'badge-danger'}`}>
                        {u.is_active ? 'Active' : 'Disabled'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </>
  );
}
