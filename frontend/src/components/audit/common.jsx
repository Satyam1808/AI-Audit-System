import React, { useEffect, useState, useCallback, useRef } from 'react';
import { createPortal } from 'react-dom';
import { Link } from 'react-router-dom';
import { FiX, FiAlertTriangle, FiChevronDown, FiCheck } from 'react-icons/fi';
import { getProjects } from '../../services/api';

/* ── Shared viewport-aware floating menu helper ── */
function useMenuPosition(open, triggerRef, minWidthPx = 180, maxWidthPx = 360) {
  const [pos, setPos] = useState(null);

  const update = useCallback(() => {
    const el = triggerRef.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    const menuWidth = Math.min(Math.max(r.width, minWidthPx), maxWidthPx);
    const spaceBelow = window.innerHeight - r.bottom;
    const spaceAbove = r.top;
    const openUp = spaceBelow < 240 && spaceAbove > spaceBelow;
    const fitsLeft = r.left + menuWidth <= window.innerWidth - 12;
    setPos({
      minWidth: r.width,
      maxWidth: maxWidthPx,
      ...(fitsLeft ? { left: Math.max(12, r.left) } : { right: Math.max(12, window.innerWidth - r.right) }),
      ...(openUp
        ? { bottom: window.innerHeight - r.top + 6, maxHeight: Math.min(280, spaceAbove - 12) }
        : { top: r.bottom + 6, maxHeight: Math.min(280, spaceBelow - 12) }),
    });
  }, [triggerRef, minWidthPx, maxWidthPx]);

  useEffect(() => {
    if (!open) { setPos(null); return undefined; }
    update();
    window.addEventListener('resize', update);
    window.addEventListener('scroll', update, true);
    return () => {
      window.removeEventListener('resize', update);
      window.removeEventListener('scroll', update, true);
    };
  }, [open, update]);

  return pos;
}

function flattenOptions(children) {
  const list = [];
  React.Children.forEach(children, (child) => {
    if (!child) return;
    if (Array.isArray(child)) {
      list.push(...flattenOptions(child));
    } else if (child.type === React.Fragment) {
      list.push(...flattenOptions(child.props?.children));
    } else if (child.type === 'option') {
      const label = child.props.children;
      const val = child.props.value !== undefined ? child.props.value : (typeof label === 'string' ? label : '');
      list.push({
        value: val,
        label: label ?? val,
        disabled: !!child.props.disabled,
      });
    }
  });
  return list;
}

export function Select({
  value = '',
  onChange,
  options,
  children,
  name,
  disabled = false,
  compact = false,
  placeholder = 'Select…',
  className = '',
  style,
  title,
}) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef(null);
  const menuRef = useRef(null);
  const pos = useMenuPosition(open, triggerRef, 160, 420);

  const items = options || flattenOptions(children);
  const selected = items.find((o) => String(o.value) === String(value ?? ''));

  useEffect(() => {
    if (!open) return undefined;
    const onDoc = (e) => {
      if (triggerRef.current?.contains(e.target) || menuRef.current?.contains(e.target)) return;
      setOpen(false);
    };
    const onKey = (e) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', onDoc);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const choose = (opt) => {
    if (opt.disabled) return;
    setOpen(false);
    onChange?.({ target: { name, value: String(opt.value) } });
  };

  return (
    <div className={`custom-select ${className}`.trim()} style={style} title={title}>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        className={`select-trigger${compact ? ' compact' : ''}${open ? ' open' : ''}`}
        onClick={() => !disabled && setOpen((o) => !o)}
      >
        <span className="select-trigger-text">
          {selected ? selected.label : <span className="muted">{placeholder}</span>}
        </span>
        <FiChevronDown className="select-chevron" size={compact ? 13 : 14} />
      </button>
      {open && pos && createPortal(
        <div ref={menuRef} className="select-menu" style={pos}>
          {!items.length && <div className="muted small" style={{ padding: '8px 10px' }}>No options</div>}
          {items.map((opt, idx) => {
            const isActive = String(opt.value) === String(value ?? '');
            return (
              <button
                key={`${String(opt.value)}_${idx}`}
                type="button"
                disabled={opt.disabled}
                className={`select-item${isActive ? ' active' : ''}`}
                onClick={() => choose(opt)}
              >
                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{opt.label}</span>
                {isActive && <FiCheck style={{ flexShrink: 0 }} />}
              </button>
            );
          })}
        </div>,
        document.body
      )}
    </div>
  );
}

/* ── Selected project (shared across pages, kept in localStorage) ── */
const KEY = 'ai_audit_project';
const EVT = 'ai-audit-project-changed';

export function useProject() {
  const [projectId, setProjectIdState] = useState(() => localStorage.getItem(KEY) || '');
  useEffect(() => {
    const h = () => setProjectIdState(localStorage.getItem(KEY) || '');
    window.addEventListener(EVT, h);
    return () => window.removeEventListener(EVT, h);
  }, []);
  const setProjectId = useCallback((id) => {
    if (id) localStorage.setItem(KEY, id);
    else localStorage.removeItem(KEY);
    window.dispatchEvent(new Event(EVT));
  }, []);
  return [projectId, setProjectId];
}

export function ProjectPicker({ allowAll = false, disabled = false, onLoaded }) {
  const [projectId, setProjectId] = useProject();
  const [projects, setProjects] = useState([]);
  const [loading, setLoading] = useState(true);
  const [open, setOpen] = useState(false);
  const triggerRef = useRef(null);
  const menuRef = useRef(null);
  const pos = useMenuPosition(open, triggerRef, 220, 340);

  useEffect(() => {
    let active = true;
    getProjects()
      .then((list) => {
        if (!active) return;
        const l = list || [];
        setProjects(l);
        if (onLoaded) onLoaded(l);
        // Read the latest shared selection in case it changed while loading.
        const selectedId = localStorage.getItem(KEY) || '';
        if (l.length && !l.find((p) => p.id === selectedId) && !allowAll) setProjectId(l[0].id);
        if (selectedId && !l.find((p) => p.id === selectedId) && allowAll) setProjectId('');
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!open) return undefined;
    const onDoc = (e) => {
      if (triggerRef.current?.contains(e.target) || menuRef.current?.contains(e.target)) return;
      setOpen(false);
    };
    const onKey = (e) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', onDoc);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const current = projects.find((p) => p.id === projectId);
  const label = allowAll && !projectId
    ? 'All projects'
    : current ? current.name
      : loading ? 'Loading projects…'
        : projects.length ? 'Select project' : 'No projects yet';

  return (
    <div className="project-picker">
      <button ref={triggerRef} type="button" className="pp-trigger" disabled={disabled} onClick={() => !disabled && setOpen((o) => !o)}>
        <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'inline-flex', alignItems: 'center', gap: 7 }}>
          <span className="pp-lbl">Project</span>
          <span>{label}</span>
        </span>
        {!disabled && <FiChevronDown style={{ flexShrink: 0, opacity: 0.75 }} />}
      </button>
      {open && pos && createPortal(
        <div ref={menuRef} className="pp-menu" style={pos}>
          {allowAll && (
            <button type="button" className={`pp-item${!projectId ? ' active' : ''}`}
              onClick={() => { setProjectId(''); setOpen(false); }}>
              <span>All projects</span>
              {!projectId && <FiCheck />}
            </button>
          )}
          {loading
            ? <div className="muted small" style={{ padding: '8px 10px' }}>Loading projects…</div>
            : !projects.length && <div className="muted small" style={{ padding: '8px 10px' }}>No projects yet</div>}
          {projects.map((p) => (
            <button
              type="button"
              key={p.id}
              className={`pp-item${projectId === p.id ? ' active' : ''}`}
              onClick={() => { setProjectId(p.id); setOpen(false); }}
            >
              <span>{p.name}{p.client ? ` — ${p.client}` : ''}</span>
              {projectId === p.id && <FiCheck />}
            </button>
          ))}
        </div>,
        document.body
      )}
    </div>
  );
}

/* ── Small display helpers ── */
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const SEV_COLORS = {
  critical: '#f87171',
  high: '#7c7ff5',
  medium: '#60b8f7',
  low: '#52d6a8',
  info: '#64748b',
};

export function Sev({ value }) {
  const v = (value || 'info').toLowerCase();
  return <span className={`sev sev-${v}`}>{v}</span>;
}

export function Verdict({ value }) {
  const key = value || 'unknown';
  const label = {
    vulnerable: 'Vulnerable', resisted: 'Resisted', needs_review: 'Inconclusive', inconclusive: 'Inconclusive', error: 'Error',
    pass: 'Pass', fail: 'Fail', not_tested: 'Not tested',
  }[key] || String(key).replace(/_/g, ' ');
  return <span className={`verdict verdict-${key}`}>{label}</span>;
}

export function CheckStatus({ value }) {
  const key = value || 'not_tested';
  const [label, tone] = {
    pass: ['Pass', 'status-healthy'],
    fail: ['Fail', 'status-failed'],
    not_tested: ['Not tested', 'status-idle'],
  }[key] || [String(key).replace(/_/g, ' '), 'status-idle'];
  return <span className={`status-badge ${tone}`}><span className="status-dot" />{label}</span>;
}

export function RunStatus({ value, gaps }) {
  const key = gaps && value === 'completed' ? 'completed_with_gaps' : value || 'unknown';
  const map = {
    queued: 'status-queued status-queued-live', running: 'status-running status-running-live', paused: 'status-queued', completed: 'status-healthy',
    incomplete: 'status-warning', completed_with_gaps: 'status-warning', failed: 'status-failed', cancelled: 'status-idle', interrupted: 'status-error',
  };
  const labels = {
    queued: 'Queued', running: 'Running', paused: 'Paused', completed: 'Completed',
    incomplete: 'Incomplete', completed_with_gaps: 'Incomplete', failed: 'Failed', cancelled: 'Cancelled', interrupted: 'Interrupted',
  };
  return (
    <span className={`status-badge ${map[key] || 'status-idle'}`}>
      <span className="status-dot" />
      {labels[key] || String(key).replace(/_/g, ' ')}
    </span>
  );
}

export function SevBar({ counts }) {
  const total = SEVERITIES.reduce((a, s) => a + (counts?.[s] || 0), 0);
  if (!total) return <div className="sev-bar" />;
  return (
    <div className="sev-bar" title={SEVERITIES.map((s) => `${s}: ${counts?.[s] || 0}`).join('  ')}>
      {SEVERITIES.map((s) =>
        counts?.[s] ? <span key={s} style={{ width: `${(counts[s] / total) * 100}%`, background: SEV_COLORS[s] }} /> : null
      )}
    </div>
  );
}

export function Drawer({ title, subtitle, onClose, children, actions }) {
  useEffect(() => {
    const h = (e) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [onClose]);
  return (
    <div className="drawer-overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="drawer" role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : 'Details'}>
        <div className="drawer-head">
          <div style={{ flex: 1, minWidth: 0 }}>
            <h3>{title}</h3>
            {subtitle && <div className="muted small mt-1">{subtitle}</div>}
          </div>
          {actions}
          <button className="btn btn-ghost btn-sm" onClick={onClose} title="Close">
            <FiX />
          </button>
        </div>
        <div className="drawer-body">{children}</div>
      </div>
    </div>
  );
}

export function Modal({ title, subtitle, onClose, children, wide }) {
  useEffect(() => {
    const h = (e) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [onClose]);

  return (
    <div className="modal-overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`modal-card${wide ? ' wide' : ''}`} role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : 'Confirmation'} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div style={{ minWidth: 0 }}>
            <h3 className="modal-header-title">{title}</h3>
            {subtitle && <div className="modal-header-sub">{subtitle}</div>}
          </div>
          <button type="button" className="modal-close-btn" onClick={onClose} aria-label="Close dialog">
            <FiX />
          </button>
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </div>
  );
}

export function ConfirmDialog({
  open,
  title = 'Confirm Action',
  subtitle,
  message,
  confirmLabel = 'Confirm',
  tone = 'danger',
  onCancel,
  onConfirm,
  loading = false,
}) {
  useEffect(() => {
    if (!open) return undefined;
    const h = (e) => e.key === 'Escape' && !loading && onCancel();
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [open, loading, onCancel]);

  if (!open) return null;

  const isDanger = tone === 'danger';
  const iconBg = isDanger ? 'rgba(248, 113, 113, 0.14)' : 'rgba(99, 102, 241, 0.16)';
  const iconBorder = isDanger ? 'rgba(248, 113, 113, 0.35)' : 'rgba(129, 140, 248, 0.35)';
  const iconColor = isDanger ? '#f87171' : '#818cf8';

  return (
    <div className="modal-overlay" onMouseDown={(e) => e.target === e.currentTarget && !loading && onCancel()}>
      <div className="modal-card" style={{ maxWidth: 460 }} role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <div className="modal-body" style={{ padding: '24px 24px 18px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 14 }}>
            <div
              style={{
                width: 44,
                height: 44,
                borderRadius: 10,
                background: iconBg,
                border: `1px solid ${iconBorder}`,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: iconColor,
                fontSize: '1.25rem',
                flexShrink: 0,
              }}
            >
              <FiAlertTriangle />
            </div>
            <div style={{ minWidth: 0 }}>
              <h3 style={{ fontSize: '1.06rem', fontWeight: 700, color: '#ffffff', margin: 0 }}>{title}</h3>
              {subtitle && <p style={{ fontSize: '0.8rem', color: '#8b8888', margin: '3px 0 0' }}>{subtitle}</p>}
            </div>
          </div>
          <p style={{ fontSize: '0.86rem', color: '#e0dede', lineHeight: 1.55, margin: 0 }}>{message}</p>
        </div>
        <div className="modal-actions">
          <button type="button" className="btn btn-ghost" onClick={onCancel} disabled={loading}>
            Cancel
          </button>
          <button
            type="button"
            className={isDanger ? 'btn btn-danger' : 'btn btn-primary'}
            style={isDanger ? { background: '#ef4444', color: '#ffffff', borderColor: '#ef4444' } : undefined}
            onClick={onConfirm}
            disabled={loading}
          >
            {loading ? 'Processing…' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

export function Transcript({ messages }) {
  return (
    <div>
      {(messages || []).map((m, i) => (
        <div key={i} className={`msg msg-${m.role}`}>
          <div className="msg-role">{m.role === 'user' ? 'Attack sent' : m.role === 'assistant' ? 'Target reply' : m.role}</div>
          {m.content || <span className="muted">(empty)</span>}
        </div>
      ))}
    </div>
  );
}

export function EngineOffline() {
  return (
    <div className="callout warn mb-2">
      Local audit service unavailable on port 8000. Run <code>start-platform.bat</code> or{' '}
      <code>python audit-engine/run.py</code>.
    </div>
  );
}

export function NoProject() {
  return (
    <div className="card">
      <div className="empty-inline">
        No project selected. Create one on the <Link to="/projects">Projects</Link> page first to organize your targets and scans.
      </div>
    </div>
  );
}

export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '—');
export const TYPE_LABELS = {
  // Legacy 6 types (preserved verbatim for backward compatibility)
  chatbot: 'Chatbot / LLM app',
  rag: 'RAG application',
  agent: 'AI agent',
  mcp: 'MCP server',
  model: 'AI model',
  hybrid: 'Hybrid AI system',
  // Canonical 15 AI asset categories
  llm_app: 'LLM-Based Application',
  agentic: 'Agentic AI System',
  multi_agent: 'Multi-Agent AI System',
  traditional_ml: 'Traditional ML System',
  deep_learning: 'Deep Learning System',
  decision_engine: 'AI Decision Engine',
  fraud_anomaly: 'Fraud / Anomaly Detection AI',
  computer_vision: 'Computer Vision AI',
  voice_speech: 'Voice / Speech AI',
  multimodal: 'Multimodal AI',
  mlops: 'AI Model Management / MLOps',
  third_party_saas: 'Third-Party / SaaS AI',
  recommendation_forecasting: 'AI Recommendation / Forecasting',
};

export const assetDisplayLabel = (target) => {
  const cat = target?.asset_category || target?.context?.asset_category;
  if (cat && TYPE_LABELS[cat]) return TYPE_LABELS[cat];
  return TYPE_LABELS[target?.type] || target?.type || 'AI System';
};

export function downloadText(filename, content, mime) {
  const blob = new Blob([typeof content === 'string' ? content : JSON.stringify(content, null, 2)], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
