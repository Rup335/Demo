import React from 'react';
import {
  Activity,
  AlertTriangle,
  Cpu,
  Home,
  LogOut,
  Scale,
  ShieldCheck,
  Zap,
} from 'lucide-react';

export default function Sidebar({ user, activeTab, onSelectTab, onLogout }) {
  const isStaff = user.role === 'admin' || user.role === 'operator';
  const isAdmin = user.role === 'admin';

  const navItems = [];
  if (isStaff) {
    navItems.push(
      { id: 'overview', label: 'Grid Overview', icon: Activity },
      { id: 'alerts', label: 'Theft & Safety', icon: AlertTriangle },
      { id: 'allocation', label: 'Fair Allocation', icon: Scale },
      { id: 'cyber', label: 'Cyber & Audit', icon: ShieldCheck },
    );
  }
  navItems.push({ id: 'consumer', label: 'Consumer Portal', icon: Home });
  if (isAdmin) {
    navItems.push({ id: 'admin', label: 'Admin & Simulator', icon: Cpu });
  }

  return (
    <aside className="sidebar" aria-label="Primary Navigation">
      <div className="brand-header">
        <div className="brand-mark">
          <Zap size={19} />
        </div>
        <div>
          <div className="brand-title">VOLTNEXA AI</div>
          <div className="brand-subtitle">LV Distribution Control</div>
        </div>
      </div>

      <div className="nav-section-label">Operations</div>
      <nav className="nav-list">
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              id={`nav-${item.id}`}
              type="button"
              className={`nav-item ${active ? 'active' : ''}`}
              onClick={() => onSelectTab(item.id)}
            >
              <Icon size={17} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="sidebar-footer">
        <div className="user-card">
          <div className="user-name" title={user.full_name}>
            {user.full_name}
          </div>
          <div className="user-meta">
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{user.email}</span>
            <span className="role-tag">{user.role}</span>
          </div>
        </div>
        <button id="btn-logout" type="button" className="btn btn-ghost-dark" onClick={onLogout}>
          <LogOut size={15} />
          <span>Sign Out</span>
        </button>
      </div>
    </aside>
  );
}
