import React, { useState, useEffect } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { FiSearch, FiBell, FiPlus, FiLogOut } from 'react-icons/fi';
import toast from 'react-hot-toast';
import { setToken } from '../services/api';

const pageTitles = {
  '/': { title: 'Dashboard', accent: 'Overview' },
  '/projects': { title: 'Projects', accent: '& Scope' },
  '/targets': { title: 'Audit', accent: 'Targets' },
  '/targets/new': { title: 'Configure', accent: 'New Target' },
  '/scans': { title: 'Scanners', accent: '& Red Team' },
  '/scans/new': { title: 'Configure', accent: 'New Scan' },
  '/findings': { title: 'Vulnerability', accent: 'Findings' },
  '/reports': { title: 'Audit', accent: 'Reports' },
  '/providers/add': { title: 'Add', accent: 'Provider' },
  '/chat': { title: 'Test', accent: 'Chat' },
  '/agents': { title: 'Agents, Skills', accent: '& Tools' },
  '/settings': { title: 'Settings', accent: '& Providers' },
};

export default function Header() {
  const location = useLocation();
  const navigate = useNavigate();

  const [showLogoutConfirm, setShowLogoutConfirm] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');

  const getTitle = () => {
    if (/^\/targets\/[^/]+\/edit$/.test(location.pathname)) {
      return { title: 'Edit', accent: 'Target' };
    }
    if (/^\/scans\/[^/]+$/.test(location.pathname) && location.pathname !== '/scans/new') {
      return { title: 'Scan', accent: 'Details' };
    }
    if (/^\/providers\/[a-zA-Z0-9]+$/.test(location.pathname) && location.pathname !== '/providers/add') {
      return { title: 'Edit', accent: 'Provider' };
    }
    return pageTitles[location.pathname] || { title: 'AI', accent: 'Audit' };
  };

  const { title, accent } = getTitle();

  // Keyboard shortcut: Escape closes active modal
  useEffect(() => {
    const handleKey = (e) => {
      if (e.key === 'Escape') {
        setShowLogoutConfirm(false);
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, []);

  const confirmLogout = () => {
    setToken(null);
    setShowLogoutConfirm(false);
    toast.success('Signed out successfully');
    navigate('/login', { replace: true });
  };

  return (
    <>
      <header className="header">
        <div className="header-left">
          <h1 className="page-title">
            {title} <span>{accent}</span>
          </h1>
        </div>

        <div className="header-search">
          <FiSearch className="search-icon" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && searchQuery.trim()) {
                navigate(`/settings?q=${encodeURIComponent(searchQuery.trim())}`);
              }
            }}
            placeholder="Search providers, models..."
            aria-label="Search providers and models"
          />
        </div>

        <div className="header-right">
          <button
            className="header-action-btn"
            title="Add Provider"
            onClick={() => navigate('/providers/add')}
          >
            <FiPlus />
          </button>
          <button
            className="header-action-btn"
            title="View Scans"
            onClick={() => navigate('/scans')}
          >
            <FiBell />
          </button>
          <div className="header-avatar" title="Account">A</div>
          
          {/* Sign Out Button (Opens Confirmation Modal) */}
          <button
            className="header-action-btn"
            title="Sign Out"
            onClick={() => setShowLogoutConfirm(true)}
          >
            <FiLogOut />
          </button>
        </div>
      </header>

      {/* ── Confirm Logout Dialog Modal ───────────────────────────── */}
      {showLogoutConfirm && (
        <div
          className="modal-overlay"
          onClick={() => setShowLogoutConfirm(false)}
          style={{ zIndex: 1000 }}
        >
          <div
            className="modal-card"
            onClick={(e) => e.stopPropagation()}
            style={{ maxWidth: 430, overflow: 'hidden' }}
          >
            <div style={{ padding: '24px 24px 18px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 14 }}>
                <div
                  style={{
                    width: 44,
                    height: 44,
                    borderRadius: 14,
                    background: 'rgba(99, 102, 241, 0.16)',
                    border: '1px solid rgba(129, 140, 248, 0.35)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: '#818cf8',
                    fontSize: '1.3rem',
                    flexShrink: 0,
                  }}
                >
                  <FiLogOut />
                </div>
                <div>
                  <h3 style={{ fontSize: '1.06rem', fontWeight: 600, color: '#f4f7ff', margin: 0 }}>
                    Confirm Sign Out
                  </h3>
                  <p style={{ fontSize: '0.8rem', color: '#7d91b5', margin: '3px 0 0' }}>
                    End your current session
                  </p>
                </div>
              </div>
              <p style={{ fontSize: '0.85rem', color: '#c4d1ea', lineHeight: 1.5, margin: 0 }}>
                Are you sure you want to sign out of the AI System Audit console? You will need to enter credentials to sign back in.
              </p>
            </div>

            <div className="modal-actions">
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => setShowLogoutConfirm(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={confirmLogout}
              >
                Sign Out
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
