import React from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  FiGrid,
  FiMessageSquare,
  FiSettings,
  FiChevronLeft,
  FiChevronRight,
  FiActivity,
  FiAlertTriangle,
  FiFileText,
  FiBriefcase,
  FiTarget,
  FiSliders,
} from 'react-icons/fi';

const navGroups = [
  {
    label: 'Overview',
    items: [
      { to: '/', label: 'Dashboard', icon: <FiGrid /> },
      { to: '/projects', label: 'Projects', icon: <FiBriefcase /> },
    ],
  },
  {
    label: 'Assets & Auditing',
    items: [
      { to: '/targets', label: 'Audit Targets', icon: <FiTarget /> },
      { to: '/scans', label: 'Scans & Red Team', icon: <FiActivity /> },
      { to: '/findings', label: 'Findings & Evidence', icon: <FiAlertTriangle /> },
      { to: '/reports', label: 'Audit Reports', icon: <FiFileText /> },
    ],
  },
  {
    label: 'Configuration',
    items: [
      { to: '/agents', label: 'Agents, Skills & Tools', icon: <FiSliders /> },
      { to: '/chat', label: 'Test Chat Console', icon: <FiMessageSquare /> },
      { to: '/settings', label: 'Settings', icon: <FiSettings /> },
    ],
  },
];

export default function Sidebar({ collapsed, pinned, hoverExpanded, onHoverChange, onToggle }) {
  const location = useLocation();

  const isActive = (path) => {
    if (path === '/') return location.pathname === '/';
    return location.pathname.startsWith(path);
  };

  return (
    <aside
      className={`sidebar${collapsed ? ' collapsed' : ''}${hoverExpanded ? ' hover-expanded' : ''}`}
      onMouseEnter={() => onHoverChange && onHoverChange(true)}
      onMouseLeave={() => onHoverChange && onHoverChange(false)}
    >
      {/* Pin / Unpin toggle */}
      <button
        className="sidebar-toggle"
        onClick={onToggle}
        title={pinned ? 'Collapse sidebar (hover mode)' : 'Pin sidebar open'}
      >
        {pinned ? <FiChevronLeft /> : <FiChevronRight />}
      </button>

      {/* Brand */}
      <div className="sidebar-brand">
        <span className="brand-icon">🛡️</span>
        {!collapsed && (
          <div className="brand-text">
            <h1>AI AUDIT</h1>
            <p>System Security &amp; GRC</p>
          </div>
        )}
      </div>

      {/* Categorized Navigation */}
      <nav className="sidebar-nav">
        {navGroups.map((grp, idx) => (
          <div key={grp.label}>
            {!collapsed ? (
              <div className="nav-section-label" style={{ marginTop: idx > 0 ? 10 : 0 }}>
                {grp.label}
              </div>
            ) : (
              idx > 0 && <div className="nav-cat-divider" />
            )}
            {grp.items.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                className={`nav-link${isActive(item.to) ? ' active' : ''}`}
                title={collapsed ? item.label : ''}
                end={item.to === '/'}
              >
                <span className="nav-icon">{item.icon}</span>
                {!collapsed && <span className="nav-label">{item.label}</span>}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>

      {/* Footer */}
      <div className="sidebar-footer">
        {!collapsed && (
          <div className="footer-version">
            v3.0.0 — AI Security Platform
          </div>
        )}
      </div>
    </aside>
  );
}
