import React, { useEffect } from 'react';
import { FiTrash2 } from 'react-icons/fi';

export default function DeleteModal({ title, message, onCancel, onConfirm, loading }) {
  useEffect(() => {
    const h = (e) => e.key === 'Escape' && !loading && onCancel();
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [loading, onCancel]);

  return (
    <div className="modal-overlay" onMouseDown={(e) => e.target === e.currentTarget && !loading && onCancel()}>
      <div className="modal-card" style={{ maxWidth: 450 }} onClick={(e) => e.stopPropagation()}>
        <div className="modal-body" style={{ padding: '24px 24px 18px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 14 }}>
            <div
              style={{
                width: 44,
                height: 44,
                borderRadius: 10,
                background: 'rgba(239, 68, 68, 0.12)',
                border: '1px solid rgba(239, 68, 68, 0.35)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#ef4444',
                fontSize: '1.2rem',
                flexShrink: 0,
              }}
            >
              <FiTrash2 />
            </div>
            <div>
              <h3 style={{ fontSize: '1.06rem', fontWeight: 700, color: '#ffffff', margin: 0 }}>
                {title || 'Confirm Deletion'}
              </h3>
              <p style={{ fontSize: '0.78rem', color: '#8b8888', margin: '3px 0 0' }}>
                This action cannot be undone
              </p>
            </div>
          </div>
          <p style={{ fontSize: '0.86rem', color: '#e0dede', lineHeight: 1.55, margin: 0 }}>
            {message || 'Are you sure you want to delete this item? This action cannot be undone.'}
          </p>
        </div>
        <div className="modal-actions">
          <button type="button" className="btn btn-ghost" onClick={onCancel} disabled={loading}>
            Cancel
          </button>
          <button
            type="button"
            className="btn"
            style={{ background: '#ef4444', color: '#ffffff', border: 'none' }}
            onClick={onConfirm}
            disabled={loading}
          >
            {loading ? (
              <>
                <span className="spinner" /> Deleting…
              </>
            ) : (
              'Delete'
            )}
          </button>
        </div>
      </div>
    </div>
  );
}
