import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { apiRequest } from './api/client';
import { useAuth } from './context/AuthContext';
import LoginView from './components/LoginView';
import Sidebar from './components/Sidebar';
import OverviewPanel from './components/OverviewPanel';
import TheftSafetyPanel from './components/TheftSafetyPanel';
import AllocationPanel from './components/AllocationPanel';
import CyberTrustPanel from './components/CyberTrustPanel';
import ConsumerPortal from './components/ConsumerPortal';
import AdminPanel from './components/AdminPanel';

const TAB_TITLES = {
  overview: {
    title: 'Unified Grid Control Room',
    subtitle: 'Real-time metering, AI power-loss analytics, electrical safety & demand forecasting',
  },
  alerts: {
    title: 'Power-Loss Detection & Electrical Safety',
    subtitle: 'Hybrid Isolation Forest anomalies and low-voltage hazard resolution workflow',
  },
  allocation: {
    title: 'Fair Power Allocation Engine',
    subtitle: 'Constrained mathematical optimization protecting critical infrastructure and equity',
  },
  cyber: {
    title: 'Cybersecurity & Data Trust Ledger',
    subtitle: 'HMAC-SHA256 telemetry firewall, replay protection, and SHA-256 hash-chained audit logs',
  },
  consumer: {
    title: 'Consumer Transparency & Consent Portal',
    subtitle: 'Scoped neighborhood feeder status, allocation rationale, and privacy controls',
  },
  admin: {
    title: 'System Administration & Live Simulator',
    subtitle: 'RBAC directory, ESP32 node key provisioning, and end-to-end fault/attack simulation',
  },
};

export default function App() {
  const { user, loading, logout } = useAuth();
  const isStaff = user && (user.role === 'admin' || user.role === 'operator');

  const [activeTab, setActiveTab] = useState('overview');
  const [overview, setOverview] = useState(null);
  const [anomalies, setAnomalies] = useState([]);
  const [safetyAlerts, setSafetyAlerts] = useState([]);
  const [plans, setPlans] = useState([]);
  const [securityEvents, setSecurityEvents] = useState([]);
  const [devices, setDevices] = useState([]);
  const [auditData, setAuditData] = useState(null);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState('');

  // Ensure consumer accounts land strictly on consumer portal
  useEffect(() => {
    if (!user) return;
    if (user.role === 'consumer') {
      setActiveTab('consumer');
    } else if (activeTab === 'admin' && user.role !== 'admin') {
      setActiveTab('overview');
    }
  }, [user, activeTab]);

  const loadStaffData = useCallback(async () => {
    if (!isStaff) return;
    setRefreshing(true);
    setLoadError('');
    try {
      const [ov, an, sa, pl, se, dv, au] = await Promise.all([
        apiRequest('/dashboard/overview'),
        apiRequest('/alerts/anomalies'),
        apiRequest('/alerts/safety'),
        apiRequest('/allocation/plans'),
        apiRequest('/security/events'),
        apiRequest('/security/devices'),
        apiRequest('/security/audit-logs'),
      ]);
      setOverview(ov);
      setAnomalies(an);
      setSafetyAlerts(sa);
      setPlans(pl);
      setSecurityEvents(se);
      setDevices(dv);
      setAuditData(au);
    } catch (err) {
      setLoadError(err.message || 'Failed to synchronize control-room telemetry.');
    } finally {
      setRefreshing(false);
    }
  }, [isStaff]);

  useEffect(() => {
    if (isStaff) {
      loadStaffData();
    }
  }, [isStaff, loadStaffData]);

  if (loading) {
    return (
      <div
        style={{
          minHeight: '100vh',
          display: 'grid',
          placeItems: 'center',
          color: 'var(--ink-secondary)',
        }}
      >
        Verifying VOLTNEXA AI session…
      </div>
    );
  }

  if (!user) {
    return <LoginView />;
  }

  const headerInfo = TAB_TITLES[activeTab] || TAB_TITLES.overview;

  return (
    <div className="app-shell">
      <Sidebar user={user} activeTab={activeTab} onSelectTab={setActiveTab} onLogout={logout} />

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title-group">
            <h1>{headerInfo.title}</h1>
            <p className="topbar-subtitle">{headerInfo.subtitle}</p>
          </div>

          <div className="topbar-actions">
            {isStaff && (
              <button
                id="btn-refresh-grid"
                type="button"
                className="btn btn-secondary"
                onClick={loadStaffData}
                disabled={refreshing}
              >
                <RefreshCw size={14} />
                <span>{refreshing ? 'Syncing…' : 'Sync Telemetry'}</span>
              </button>
            )}
          </div>
        </header>

        <main className="content-body">
          {loadError && (
            <div className="alert-banner error" role="alert">
              <span>{loadError}</span>
            </div>
          )}

          {activeTab === 'overview' && isStaff && <OverviewPanel data={overview} />}

          {activeTab === 'alerts' && isStaff && (
            <TheftSafetyPanel
              anomalies={anomalies}
              safetyAlerts={safetyAlerts}
              onRefresh={loadStaffData}
            />
          )}

          {activeTab === 'allocation' && isStaff && (
            <AllocationPanel
              initialTotalDemand={overview?.kpis?.total_demand_kw}
              plans={plans}
              onRefresh={loadStaffData}
            />
          )}

          {activeTab === 'cyber' && isStaff && (
            <CyberTrustPanel
              securityEvents={securityEvents}
              devices={devices}
              auditData={auditData}
            />
          )}

          {activeTab === 'consumer' && <ConsumerPortal />}

          {activeTab === 'admin' && user.role === 'admin' && (
            <AdminPanel
              feeders={overview?.feeders || []}
              devices={devices}
              onRefresh={loadStaffData}
            />
          )}
        </main>
      </div>
    </div>
  );
}
