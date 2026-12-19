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
  const publicUrl = process.env.PUBLIC_URL || '';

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
      {/* Brand header with CERT-In logo */}
      <div className="sidebar-brand">
        <NavLink to="/" className="brand-logo-link" title="CERT-In AI Audit">
          {collapsed ? (
            <img
              src={`${publicUrl}/certin-mark-white.png`}
              alt="CERT-In"
              className="brand-mark-img"
            />
          ) : (
            <img
              src={`${publicUrl}/certin-logo-white.png`}
              alt="CERT-In"
              className="brand-logo-img"
            />
          )}
        </NavLink>
        {!collapsed && (
          <button
            type="button"
            className={`sidebar-toggle${pinned ? ' pinned' : ''}`}
            onClick={onToggle}
            aria-label={pinned ? 'Collapse sidebar' : 'Pin sidebar open'}
            title={pinned ? 'Collapse sidebar (hover mode)' : 'Pin sidebar open'}
          >
            {pinned ? <FiChevronLeft /> : <FiChevronRight />}
          </button>
        )}
      </div>

      {/* Categorized Navigation */}
      <nav className="sidebar-nav" aria-label="Main navigation">
        {navGroups.map((grp, idx) => (
          <div key={grp.label} className="nav-group">
            {!collapsed ? (
              <div className="nav-section-label">
                {grp.label}
              </div>
            ) : (
              idx > 0 && <div className="nav-cat-divider" />
            )}
            <div className="nav-group-items">
              {grp.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={`nav-link${isActive(item.to) ? ' active' : ''}`}
                  title={collapsed ? item.label : undefined}
                  end={item.to === '/'}
                >
                  <span className="nav-icon">{item.icon}</span>
                  {!collapsed && <span className="nav-label">{item.label}</span>}
                </NavLink>
              ))}
            </div>
          </div>
        ))}
      </nav>

      {/* Footer */}
      <div className="sidebar-footer">
        {collapsed ? (
          <button
            type="button"
            className="sidebar-toggle"
            onClick={onToggle}
            aria-label="Pin sidebar open"
            title="Pin sidebar open"
          >
            <FiChevronRight />
          </button>
        ) : (
          <div className="footer-meta">
            <span className="footer-version">v3.0.0</span>
          </div>
        )}
      </div>
    </aside>
  );
}
