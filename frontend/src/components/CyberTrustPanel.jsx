import React from 'react';
import { CheckCircle2, Cpu, FileLock2, ShieldAlert, ShieldCheck } from 'lucide-react';

export default function CyberTrustPanel({ securityEvents, devices, auditData }) {
  const chainValid = auditData?.integrity?.valid;

  return (
    <>
      <div className="split-grid">
        {/* Blocked Cybersecurity Events */}
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <ShieldAlert size={18} style={{ color: 'var(--status-danger)' }} />
                IoT &amp; API Cybersecurity Firewall
              </h2>
              <p className="panel-desc">
                Tampered HMAC payloads, replayed nonces, stale timestamps, and unauthorized RBAC
                probes are rejected before touching AI analytics.
              </p>
            </div>
            <span className="badge badge-ok">100% Blocked</span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Threat Type</th>
                  <th>Source</th>
                  <th>Details</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {securityEvents.map((ev) => (
                  <tr key={ev.id}>
                    <td>
                      <span className="badge badge-danger">
                        {ev.event_type.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="mono">{ev.source_id}</td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--ink-secondary)' }}>
                      {ev.details}
                    </td>
                    <td>
                      <span className="badge badge-ok">Blocked</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Registered ESP32 Sensor Nodes */}
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Cpu size={18} style={{ color: 'var(--accent-primary)' }} />
                Authenticated ESP32 Sensor Registry
              </h2>
              <p className="panel-desc">
                256-bit HMAC keys are encrypted at rest (Fernet AES-CBC + HMAC) and never exposed
                in API responses.
              </p>
            </div>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Device ID</th>
                  <th>Feeder</th>
                  <th>Firmware</th>
                  <th>Auth Status</th>
                </tr>
              </thead>
              <tbody>
                {devices.map((d) => (
                  <tr key={d.id}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {d.device_id}
                    </td>
                    <td>
                      <span className="mono">{d.feeder_code}</span>
                    </td>
                    <td className="mono" style={{ fontSize: '0.76rem' }}>
                      {d.firmware_version}
                    </td>
                    <td>
                      {d.is_active ? (
                        <span className="badge badge-ok">
                          <ShieldCheck size={12} /> HMAC Active
                        </span>
                      ) : (
                        <span className="badge badge-danger">Revoked</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Tamper-Evident Hash-Chained Audit Log */}
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <FileLock2 size={18} style={{ color: 'var(--status-info)' }} />
              Tamper-Evident SHA-256 Hash-Chained Audit Ledger
            </h2>
            <p className="panel-desc">
              Every operator action, plan approval, security block, and consent update is
              cryptographically linked to the previous entry for full accountability.
            </p>
          </div>
          {chainValid ? (
            <span className="badge badge-ok">
              <CheckCircle2 size={13} /> Chain Verified ({auditData.integrity.checked_entries}{' '}
              entries intact)
            </span>
          ) : (
            <span className="badge badge-danger">Integrity Warning</span>
          )}
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Details</th>
                <th>SHA-256 Entry Hash</th>
              </tr>
            </thead>
            <tbody>
              {(auditData?.entries || []).map((entry) => (
                <tr key={entry.id}>
                  <td className="mono">#{entry.id}</td>
                  <td>
                    <div style={{ fontWeight: 600, fontSize: '0.8rem' }}>{entry.actor_email}</div>
                    <div style={{ fontSize: '0.72rem', color: 'var(--ink-muted)' }}>
                      {entry.actor_role}
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-neutral">{entry.action}</span>
                  </td>
                  <td style={{ fontSize: '0.8rem', color: 'var(--ink-secondary)' }}>
                    {entry.details}
                  </td>
                  <td className="mono" style={{ fontSize: '0.74rem', color: 'var(--status-info)' }}>
                    {entry.entry_hash}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
