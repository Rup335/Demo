import React, { useState } from 'react';
import { ShieldCheck, Zap, Activity, Scale, Lock, AlertCircle, CheckCircle2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function LoginView() {
  const { login, register } = useAuth();
  const [mode, setMode] = useState('login'); // 'login' | 'register'
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(email.trim(), password);
      } else {
        await register(fullName.trim(), email.trim(), password);
        setSuccess('Consumer account created securely. You may now sign in.');
        setMode('login');
        setPassword('');
      }
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-page">
      <section className="auth-hero">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div className="brand-mark">
              <Zap size={20} />
            </div>
            <div>
              <div className="brand-title">VOLTNEXA AI</div>
              <div className="brand-subtitle">Team_Wizards · Unified Grid Intelligence</div>
            </div>
          </div>

          <h1>Smart, Secure &amp; Fair Electricity Distribution</h1>
          <p className="auth-hero-lead">
            One transparent control-room platform connecting AI power-loss detection, real-time
            electrical safety monitoring, HMAC-verified IoT telemetry, and constraint-aware fair
            power allocation.
          </p>

          <div className="pillar-list">
            <div className="pillar-item">
              <ShieldCheck size={18} style={{ color: '#5eead4', flexShrink: 0, marginTop: 2 }} />
              <div>
                <div className="pillar-title">Verify Before Analyzing</div>
                <div className="pillar-copy">
                  Every ESP32 reading is checked for device identity, HMAC-SHA256 integrity, and
                  nonce replay freshness before entering AI models.
                </div>
              </div>
            </div>
            <div className="pillar-item">
              <Activity size={18} style={{ color: '#5eead4', flexShrink: 0, marginTop: 2 }} />
              <div>
                <div className="pillar-title">Hybrid Loss &amp; Electrical Safety Detection</div>
                <div className="pillar-copy">
                  Isolation Forest paired with engineering thresholds catches illegal tapping,
                  earth leakage (&gt;30 mA), and overheating (&gt;82°C).
                </div>
              </div>
            </div>
            <div className="pillar-item">
              <Scale size={18} style={{ color: '#5eead4', flexShrink: 0, marginTop: 2 }} />
              <div>
                <div className="pillar-title">Explainable Fair Power Allocation</div>
                <div className="pillar-copy">
                  Constrained optimization protects hospitals &amp; water pumps first while balancing
                  limited supply across historically underserved zones.
                </div>
              </div>
            </div>
          </div>
        </div>

        <div style={{ fontSize: '0.76rem', color: '#94a3b8', marginTop: 32 }}>
          <div style={{ fontWeight: 600, color: '#e2e8f0', marginBottom: 4 }}>
            Team_Wizards Architecture
          </div>
          Md. Mohtasim Billah Zim · Farhad Ali · Rup Poddar · Joy Karmoker
        </div>
      </section>

      <section className="auth-form-panel">
        <div className="auth-card">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
            <Lock size={16} style={{ color: 'var(--accent-primary)' }} />
            <span style={{ fontSize: '0.76rem', fontWeight: 600, color: 'var(--accent-primary)' }}>
              RBAC PROTECTED ACCESS
            </span>
          </div>
          <h2 style={{ fontSize: '1.35rem' }}>
            {mode === 'login' ? 'Sign in to Control Portal' : 'Create Consumer Account'}
          </h2>
          <p style={{ fontSize: '0.82rem', color: 'var(--ink-secondary)', marginTop: 4 }}>
            {mode === 'login'
              ? 'Argon2id verified sessions with HttpOnly cookies and CSRF protection.'
              : 'Self-registration provisions a scoped Consumer Transparency Portal account.'}
          </p>

          <div className="auth-tabs" role="tablist">
            <button
              id="tab-login"
              type="button"
              className={`auth-tab ${mode === 'login' ? 'active' : ''}`}
              onClick={() => {
                setMode('login');
                setError('');
              }}
            >
              Sign In
            </button>
            <button
              id="tab-register"
              type="button"
              className={`auth-tab ${mode === 'register' ? 'active' : ''}`}
              onClick={() => {
                setMode('register');
                setError('');
              }}
            >
              Consumer Sign Up
            </button>
          </div>

          {error && (
            <div className="alert-banner error" style={{ marginBottom: 14 }} role="alert">
              <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{error}</span>
            </div>
          )}

          {success && (
            <div className="alert-banner success" style={{ marginBottom: 14 }} role="status">
              <CheckCircle2 size={16} style={{ flexShrink: 0, marginTop: 2 }} />
              <span>{success}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {mode === 'register' && (
              <div className="field">
                <label htmlFor="auth-fullname">Full Name</label>
                <input
                  id="auth-fullname"
                  className="input"
                  type="text"
                  required
                  minLength={2}
                  maxLength={120}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="e.g., Rup Poddar"
                  autoComplete="name"
                />
              </div>
            )}

            <div className="field">
              <label htmlFor="auth-email">Email Address</label>
              <input
                id="auth-email"
                className="input"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@voltnexa.ai"
                autoComplete="email"
              />
            </div>

            <div className="field">
              <label htmlFor="auth-password">Password</label>
              <input
                id="auth-password"
                className="input"
                type="password"
                required
                minLength={mode === 'register' ? 10 : 1}
                maxLength={128}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === 'register' ? 'Min 10 chars (upper, lower, digit, symbol)' : 'Enter your password'}
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              />
            </div>

            <button
              id="auth-submit-btn"
              type="submit"
              className="btn btn-primary"
              disabled={submitting}
              style={{ width: '100%', padding: '11px 16px', marginTop: 4 }}
            >
              {submitting
                ? 'Verifying credentials…'
                : mode === 'login'
                  ? 'Sign In Securely'
                  : 'Create Consumer Account'}
            </button>
          </form>

          {mode === 'login' && (
            <div className="demo-box">
              <div className="demo-box-title">Quick Email Fill (Local Sandbox Accounts)</div>
              <div className="demo-roles">
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ fontSize: '0.75rem', padding: '6px 8px' }}
                  onClick={() => setEmail('admin@voltnexa.ai')}
                >
                  Admin
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ fontSize: '0.75rem', padding: '6px 8px' }}
                  onClick={() => setEmail('operator@voltnexa.ai')}
                >
                  Operator
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ fontSize: '0.75rem', padding: '6px 8px' }}
                  onClick={() => setEmail('consumer@voltnexa.ai')}
                >
                  Consumer
                </button>
              </div>
              <p style={{ fontSize: '0.74rem', color: 'var(--ink-muted)', marginTop: 10 }}>
                Passwords are never embedded in client code. See <span className="mono">README.md</span>{' '}
                or your local <span className="mono">.env</span> configuration for seeded credentials.
              </p>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
