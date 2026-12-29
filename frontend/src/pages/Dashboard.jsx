import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  FiGrid, FiTarget, FiActivity, FiAlertTriangle, FiCheckCircle, FiRefreshCw, FiPlus, FiCpu,
  FiShield, FiTrendingUp, FiCrosshair,
} from 'react-icons/fi';
import { getDashboard, isEngineOutage } from '../services/api';
import {
  ProjectPicker, useProject, Sev, RunStatus, fmtTime, SEVERITIES, SEV_COLORS, TYPE_LABELS,
} from '../components/audit/common';

const COV_LABEL = {
  vulnerable: 'Vulnerable',
  gap: 'Confirmed gap',
  resisted: 'No gap observed',
  no_gap_observed: 'No gap observed',
  recorded: 'Recorded',
  complete: 'Completed',
  completed: 'Completed',
  failed: 'Failed',
  in_progress: 'In progress', incomplete: 'Incomplete',
  completed_with_gaps: 'Incomplete', partial: 'Partial coverage', needs_review: 'Inconclusive',
  unavailable: 'Unavailable',
  not_selected: 'Not selected',
  not_assessed: 'Not assessed',
  not_observed: 'Not observed',
  not_tested: 'Not tested',
  not_applicable: 'Not applicable',
};

const COV_TONE = {
  vulnerable: 'verdict-vulnerable', gap: 'verdict-vulnerable',
  resisted: 'verdict-resisted', no_gap_observed: 'verdict-resisted', recorded: 'verdict-resisted', complete: 'verdict-resisted',
};

const RISK_TONE = (score) => {
  if (score >= 76) return { color: '#f87171', label: 'Critical risk' };
  if (score >= 51) return { color: '#7c7ff5', label: 'Elevated risk' };
  if (score >= 26) return { color: '#60b8f7', label: 'Moderate risk' };
  if (score > 0) return { color: '#52d6a8', label: 'Low risk' };
  return { color: '#52d6a8', label: 'No open findings' };
};

function KpiSparkVisual({ variant }) {
  if (variant === 'wave-dots') {
    const pts = [];
    for (let i = 0; i < 28; i += 1) {
      const x = (i / 27) * 240;
      const yBase = 28 + Math.sin(i * 0.48) * 14;
      for (let j = -1; j <= 1; j += 1) {
        const y = yBase + j * 5 + Math.cos(i * 0.9 + j) * 2;
        const opacity = j === 0 ? 0.9 : 0.42;
        const color = i < 12 ? '#6366f1' : i < 20 ? '#60b8f7' : '#818cf8';
        pts.push(
          <circle
            key={`${i}-${j}`}
            className="kpi-wave-dot"
            cx={x.toFixed(1)}
            cy={y.toFixed(1)}
            r={j === 0 ? 1.8 : 1.25}
            fill={color}
            opacity={opacity}
            style={{ animationDelay: `${(i * 0.08 + (j + 1) * 0.12).toFixed(2)}s` }}
          />,
        );
      }
    }
    return (
      <svg className="dash-kpi-visual" viewBox="0 0 240 54" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient id="kpiWaveFill" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#4f46e5" stopOpacity="0.22" />
            <stop offset="55%" stopColor="#60b8f7" stopOpacity="0.16" />
            <stop offset="100%" stopColor="#818cf8" stopOpacity="0.06" />
          </linearGradient>
        </defs>
        <path className="kpi-area-path" d="M0 32 Q30 8 60 28 T120 26 T180 18 T240 28 L240 54 L0 54 Z" fill="url(#kpiWaveFill)" />
        {pts}
      </svg>
    );
  }
  if (variant === 'dot-matrix') {
    const dots = [];
    const cols = 14;
    const rows = 4;
    for (let r = 0; r < rows; r += 1) {
      for (let c = 0; c < cols; c += 1) {
        const x = 8 + (c / (cols - 1)) * 224;
        const y = 10 + (r / (rows - 1)) * 36;
        const active = (r * 3 + c) % 4 === 0 || (c > 8 && r > 1);
        dots.push(
          <circle
            key={`${r}-${c}`}
            className="kpi-matrix-dot"
            cx={x.toFixed(1)}
            cy={y.toFixed(1)}
            r={active ? 2.4 : 1.7}
            fill={c % 3 === 0 ? '#7c7ff5' : '#93b4ff'}
            opacity={active ? 0.88 : 0.34}
            style={{ animationDelay: `${((c * 0.11 + r * 0.18) % 2.4).toFixed(2)}s` }}
          />,
        );
      }
    }
    return (
      <svg className="dash-kpi-visual" viewBox="0 0 240 54" preserveAspectRatio="none" aria-hidden="true">
        {dots}
      </svg>
    );
  }
  if (variant === 'area-mint') {
    return (
      <svg className="dash-kpi-visual" viewBox="0 0 240 54" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          <linearGradient id="kpiAreaMint" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#52d6a8" stopOpacity="0.4" />
            <stop offset="100%" stopColor="#52d6a8" stopOpacity="0" />
          </linearGradient>
          <linearGradient id="kpiAreaStroke" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#60b8f7" />
            <stop offset="50%" stopColor="#52d6a8" />
            <stop offset="100%" stopColor="#7c7ff5" />
          </linearGradient>
        </defs>
        <path
          className="kpi-area-path"
          d="M0 40 C26 14 54 14 82 32 C108 48 134 42 158 26 C182 10 212 14 240 24 L240 54 L0 54 Z"
          fill="url(#kpiAreaMint)"
        />
        <path
          className="kpi-line-path"
          d="M0 40 C26 14 54 14 82 32 C108 48 134 42 158 26 C182 10 212 14 240 24"
          fill="none"
          stroke="url(#kpiAreaStroke)"
          strokeWidth="2.2"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  const linePts = [
    [6, 12], [26, 20], [46, 24], [66, 32], [86, 38], [106, 40],
    [126, 38], [146, 36], [166, 34], [186, 31], [206, 26], [230, 18],
  ];
  return (
    <svg className="dash-kpi-visual" viewBox="0 0 240 54" preserveAspectRatio="none" aria-hidden="true">
      <polyline
        className="kpi-line-path"
        fill="none"
        stroke="#8fa8ff"
        strokeWidth="1.6"
        strokeOpacity="0.65"
        points={linePts.map(([x, y]) => `${x},${y}`).join(' ')}
      />
      {linePts.map(([x, y], i) => (
        <circle
          key={x}
          className="kpi-node-dot"
          cx={x}
          cy={y}
          r={i === linePts.length - 1 ? 3 : 2.1}
          fill={i > 7 ? '#52d6a8' : '#a5b4fc'}
          style={{ animationDelay: `${(0.18 + i * 0.055).toFixed(2)}s` }}
        />
      ))}
    </svg>
  );
}

function Stat({ icon, label, value, sub, onClick, variant, live }) {
  return (
    <div className={`stats-card dash-kpi-card${onClick ? ' clickable' : ''}${live ? ' is-live' : ''}`} onClick={onClick}>
      <div className="dash-kpi-top">
        <div className="dash-kpi-meta">
          <div className="stats-label" style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <span>{label}</span>
            {live && (
              <span className="dash-live-pill">
                <span className="dash-live-dot" aria-hidden="true" />
                Live
              </span>
            )}
          </div>
          <div className="stats-value">{value ?? '—'}</div>
          {sub && <div className="stats-subtitle">{sub}</div>}
        </div>
        <div className="stats-icon">{icon}</div>
      </div>
      {variant && <KpiSparkVisual variant={variant} />}
    </div>
  );
}

/** Horizontal risk gauge, 0-100, colour-coded by band. */
function RiskGauge({ score, assessed }) {
  const tone = assessed || score ? RISK_TONE(score) : { color: 'var(--text-muted)', label: 'No assessment' };
  const pct = Math.min(100, Math.max(0, score));
  return (
    <div className="card">
      <div className="card-header">
        <span><FiShield /> Security posture</span>
        <span className={`dash-pill ${score > 25 ? 'bad' : 'ok'}`}>{tone.label}</span>
      </div>
      <div className="card-body" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
        <div>
          <div className="row" style={{ alignItems: 'baseline', gap: 10 }}>
            <div className="stats-value" style={{ fontSize: '2.15rem', color: tone.color }}>{assessed || score ? score : '—'}<span style={{ fontSize: '0.95rem', opacity: 0.72, color: 'var(--text-muted)' }}>/100</span></div>
            <div className="muted small">weighted open-risk score</div>
          </div>
          <div style={{ position: 'relative', height: 10, borderRadius: 99, background: 'rgba(118, 165, 255, 0.12)', marginTop: 14, overflow: 'hidden' }}>
            <div className="dash-risk-fill" style={{
              width: `${pct}%`,
              height: '100%',
              background: `linear-gradient(90deg, #6366f1 0%, ${tone.color} 100%)`,
              boxShadow: `0 0 14px ${tone.color}66`,
              borderRadius: 99,
            }} />
          </div>
          <div className="muted small mt-1" style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.7rem' }}>
            <span>0 · none</span><span>50 · moderate</span><span>100 · critical</span>
          </div>
        </div>
        <div className="dash-stat-split">
          <div className="dash-metric-tile">
            <div className="muted small">Risk band</div>
            <div style={{ fontWeight: 500, fontSize: '0.88rem', color: tone.color, whiteSpace: 'nowrap' }}>{tone.label}</div>
          </div>
          <div className="dash-metric-tile">
            <div className="muted small">Scoring basis</div>
            <div style={{ fontWeight: 500, fontSize: '0.88rem', color: 'var(--text-primary)', whiteSpace: 'nowrap' }}>Severity × open</div>
          </div>
        </div>
      </div>
    </div>
  );
}

/** Glowing SVG Donut Ring for open findings by severity. */
function SeverityDonut({ counts, total }) {
  const size = 176;
  const stroke = 20;
  const r = (size - stroke) / 2 - 4;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  const segments = SEVERITIES.map((s) => {
    const val = counts?.[s] || 0;
    const frac = total ? val / total : 0;
    const dash = Math.max(0, frac * circ - (val > 0 && frac < 1 ? 2 : 0));
    const seg = { s, val, frac, dash, offset, color: SEV_COLORS[s] };
    offset += frac * circ;
    return seg;
  });

  return (
    <div className="dash-donut-layout">
      <div className="dash-donut-wrap">
        <svg viewBox={`0 0 ${size} ${size}`} className="dash-donut-svg" aria-label={`Open findings by severity: ${total} total`}>
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            fill="none"
            stroke="rgba(118, 165, 255, 0.12)"
            strokeWidth={stroke}
          />
          {total > 0 && segments.map((seg) => (
            seg.val > 0 ? (
              <circle
                key={seg.s}
                className="dash-donut-seg"
                cx={size / 2}
                cy={size / 2}
                r={r}
                fill="none"
                stroke={seg.color}
                strokeWidth={stroke}
                strokeLinecap="butt"
                strokeDasharray={`${seg.dash} ${circ}`}
                strokeDashoffset={-seg.offset}
                transform={`rotate(-90 ${size / 2} ${size / 2})`}
              />
            ) : null
          ))}
        </svg>
        <div className="dash-donut-center">
          <div className="dash-donut-total">{total}</div>
          <div className="dash-donut-caption">Total open</div>
        </div>
      </div>
      <div className="dash-donut-legend">
        {segments.map((seg, i) => (
          <div key={seg.s} className="dash-donut-legend-row" style={{ animationDelay: `${(0.18 + i * 0.06).toFixed(2)}s` }}>
            <span className="dash-donut-swatch" style={{ background: seg.color, boxShadow: `0 0 8px ${seg.color}88` }} />
            <span className="dash-donut-name">{seg.s}</span>
            <span className="dash-donut-count">{seg.val}</span>
            <span className="dash-donut-pct">{total ? Math.round(seg.frac * 100) : 0}%</span>
          </div>
        ))}
      </div>
    </div>
  );
}

/** 30-day opened/fixed trend as glowing glass bars (no chart dependency). */
function FindingsTrend({ trend }) {
  const rows = Array.isArray(trend) ? trend.filter((d) => d && d.date) : [];
  const max = Math.max(1, ...rows.map((d) => Math.max(d.opened || 0, d.fixed || 0)));
  const totalOpened = rows.reduce((a, d) => a + (d.opened || 0), 0);
  const totalFixed = rows.reduce((a, d) => a + (d.fixed || 0), 0);
  return (
    <div className="card">
      <div className="card-header">
        <span><FiTrendingUp /> Findings trend — last 30 days</span>
        <span className="muted small">{totalOpened} opened · {totalFixed} resolved</span>
      </div>
      <div className="card-body">
        {rows.length ? (
          <>
            <div className="row" style={{ alignItems: 'flex-end', gap: 6, height: 148, paddingTop: 10 }}>
              {rows.map((d, idx) => (
                <div
                  key={d.date}
                  className="dash-trend-col"
                  style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'flex-end', gap: 3, height: '100%', minWidth: 4 }}
                  title={`${d.date}: ${d.opened || 0} opened · ${d.fixed || 0} resolved`}
                >
                  <div className="dash-trend-bar" style={{
                    height: `${((d.opened || 0) / max) * 100}%`,
                    minHeight: d.opened ? 5 : 0,
                    background: 'linear-gradient(180deg, #818cf8 0%, #5b5fe8 100%)',
                    boxShadow: d.opened ? '0 0 10px rgba(124, 127, 245, 0.35)' : 'none',
                    borderRadius: 6,
                    animationDelay: `${(0.14 + Math.min(idx, 20) * 0.025).toFixed(3)}s`,
                  }} />
                  <div className="dash-trend-bar" style={{
                    height: `${((d.fixed || 0) / max) * 100}%`,
                    minHeight: d.fixed ? 5 : 0,
                    background: 'linear-gradient(180deg, #52d6a8 0%, #2dd4bf 100%)',
                    boxShadow: d.fixed ? '0 0 10px rgba(82, 214, 168, 0.3)' : 'none',
                    borderRadius: 6,
                    animationDelay: `${(0.18 + Math.min(idx, 20) * 0.025).toFixed(3)}s`,
                  }} />
                </div>
              ))}
            </div>
            <div className="row small muted mt-2" style={{ gap: 16 }}>
              <span className="row" style={{ gap: 6 }}><span style={{ width: 9, height: 9, borderRadius: 99, background: '#7c7ff5', display: 'inline-block', boxShadow: '0 0 8px rgba(124, 127, 245, 0.65)' }} /> opened</span>
              <span className="row" style={{ gap: 6 }}><span style={{ width: 9, height: 9, borderRadius: 99, background: '#52d6a8', display: 'inline-block', boxShadow: '0 0 8px rgba(82, 214, 168, 0.55)' }} /> resolved</span>
              <span style={{ marginLeft: 'auto' }}>{rows[0]?.date} → {rows[rows.length - 1]?.date}</span>
            </div>
          </>
        ) : <div className="empty-inline">No finding history recorded yet.</div>}
      </div>
    </div>
  );
}

/** Verdict distribution across recorded run coverage with tapered glass flow area. */
function VerdictDistribution({ dist, assessment }) {
  const keys = [
    ['vulnerable', '#f87171', 'Vulnerable'],
    ['resisted', '#52d6a8', 'No gap observed'],
    ['needs_review', '#fbbf24', 'Inconclusive'],
    ['errors', '#64748b', 'Attempt errors'],
  ];
  const total = keys.reduce((a, [k]) => a + (dist?.[k] || 0), 0);
  const statusKey = assessment?.status === 'completed' || assessment?.status === 'complete' ? 'complete' : assessment?.status;
  const resistedPct = total ? Math.round(((dist?.resisted || 0) / total) * 100) : 0;

  return (
    <div className="card">
      <div className="card-header"><span><FiCrosshair /> Verdict distribution</span>
        <span className="muted small">{total} recorded outcome(s)</span></div>
      <div className="card-body" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
        {total ? (
          <div>
            <div className="dash-flow-stats">
              {keys.map(([k, color, label], i) => {
                const count = dist?.[k] || 0;
                const pct = total ? Math.round((count / total) * 100) : 0;
                return (
                  <div key={k} className="dash-flow-stat" style={{ animationDelay: `${(0.18 + i * 0.07).toFixed(2)}s` }}>
                    <span className="dash-flow-lbl" title={label}>{label}</span>
                    <span className="dash-flow-val" style={{ color }}>{count}</span>
                    <span className="dash-flow-pct">{pct}%</span>
                  </div>
                );
              })}
            </div>
            <svg className="dash-flow-svg" viewBox="0 0 360 76" preserveAspectRatio="none" aria-hidden="true">
              <defs>
                <linearGradient id="verdictFlowGrad" x1="0" y1="0" x2="1" y2="0">
                  <stop offset="0%" stopColor="#6366f1" stopOpacity="0.92" />
                  <stop offset="38%" stopColor="#60b8f7" stopOpacity="0.86" />
                  <stop offset="72%" stopColor="#52d6a8" stopOpacity="0.82" />
                  <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.45" />
                </linearGradient>
              </defs>
              <line x1="90" y1="6" x2="90" y2="70" stroke="rgba(165, 196, 255, 0.22)" strokeDasharray="3 4" />
              <line x1="180" y1="6" x2="180" y2="70" stroke="rgba(165, 196, 255, 0.22)" strokeDasharray="3 4" />
              <line x1="270" y1="6" x2="270" y2="70" stroke="rgba(165, 196, 255, 0.22)" strokeDasharray="3 4" />
              <path
                className="dash-flow-area"
                d="M0 10 C60 12 100 22 160 24 C220 26 270 31 360 37 C270 45 220 50 160 52 C100 54 60 64 0 66 Z"
                fill="url(#verdictFlowGrad)"
              />
            </svg>
            <div className="dash-flow-footer">
              <span>No-gap rate</span>
              <b>{resistedPct}%</b>
            </div>
          </div>
        ) : <div className="empty-inline">No verdict outcomes recorded yet — run a scan.</div>}
        {statusKey && (
          <div className={`callout ${statusKey === 'complete' ? 'ok' : 'warn'} small mt-2`}>
            Project assessment · <b>{COV_LABEL[statusKey] || String(statusKey).replace(/_/g, ' ')}</b>
            {assessment.technical_categories_with_results != null && (
              <> · {assessment.technical_categories_with_results}/{assessment.technical_categories_recorded} categories tested</>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export default function Dashboard() {
  const [projectId] = useProject();
  const [d, setD] = useState(undefined);
  const [initialLoading, setInitialLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [outage, setOutage] = useState(null);
  const requestRef = useRef(0);
  const activeRequestRef = useRef(null);
  const loadedProjectRef = useRef(null);
  const navigate = useNavigate();

  const load = useCallback(async (refresh = false) => {
    if (activeRequestRef.current?.projectId === projectId) return;
    const request = { id: ++requestRef.current, projectId };
    activeRequestRef.current = request;
    const background = loadedProjectRef.current === projectId;
    if (background) setRefreshing(true);
    else setInitialLoading(true);
    try {
      const next = await getDashboard(projectId || undefined, Boolean(refresh));
      if (requestRef.current !== request.id) return;
      if (!next || typeof next !== 'object' || Array.isArray(next)) {
        throw new Error('The dashboard service returned an invalid response.');
      }
      setOutage(null);
      setD(next);
      loadedProjectRef.current = projectId;
    } catch (e) {
      if (requestRef.current === request.id) {
        // Any failed request is an unavailable data source, not an empty
        // dashboard. Preserve the last good background data and allow retry.
        setOutage(e);
      }
    } finally {
      if (requestRef.current === request.id) {
        activeRequestRef.current = null;
        setInitialLoading(false);
        setRefreshing(false);
      }
    }
  }, [projectId]);

  useEffect(() => {
    loadedProjectRef.current = null;
    setD(undefined);
    setInitialLoading(true);
    setRefreshing(false);
    setOutage(null);
    load();
    return () => {
      requestRef.current += 1;
      activeRequestRef.current = null;
    };
  }, [load]);
  useEffect(() => {
    if (!d?.runs_active) return undefined;
    let cancelled = false;
    let timer = null;
    const poll = async () => {
      if (cancelled) return;
      await load();
      if (!cancelled) timer = setTimeout(poll, 4000);
    };
    timer = setTimeout(poll, 4000);
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [d?.runs_active, load, projectId]);

  const sevTotal = SEVERITIES.reduce((a, s) => a + (d?.by_severity?.[s] || 0), 0);

  return (
    <div>
      <div className="page-title-row">
        <div>
          <h2><FiGrid /> Security Overview</h2>
          <p>Review target coverage, open findings and evidence that needs attention.</p>
        </div>
        <div className="row">
          <ProjectPicker allowAll />
          <button
            className="btn btn-ghost"
            onClick={load}
            disabled={initialLoading || refreshing}
            aria-label="Refresh dashboard"
            title={refreshing ? 'Refreshing dashboard…' : 'Refresh dashboard'}
          ><FiRefreshCw /></button>
        </div>
      </div>
      {initialLoading && !d && <div className="card"><div className="empty-inline">Loading security overview…</div></div>}
      {outage && (
        <div className="callout warn mb-3" role="alert">
          <b>{outage.storageUnavailable ? 'Audit storage unavailable.' : isEngineOutage(outage) ? 'Audit engine unavailable.' : 'Dashboard data unavailable.'}</b>{' '}
          {outage.message || 'The dashboard could not be loaded; this is not an empty result.'}
          <div className="mt-1"><button className="btn btn-secondary btn-sm" onClick={load} disabled={refreshing || initialLoading}><FiRefreshCw /> Retry</button></div>
        </div>
      )}
      {d && d.projects === 0 && (
        <div className="callout mb-3">
          <b>Get started:</b> 1) create a project · 2) add your targets and choose their scan mode (black-box / grey-box / white-box) · 3) optionally configure automated judge/attacker models in Settings · 4) run a scan · 5) download findings and compliance reports.
          <div className="mt-1"><button className="btn btn-primary btn-sm" onClick={() => navigate('/projects')}><FiPlus /> Create first project</button></div>
        </div>
      )}
      {d && (
        <>
          <section className="audit-summary overview-summary mb-3" aria-label="Latest target evidence">
            <div>
              <div className="audit-kicker">Latest run per target</div>
              <h3>{d.targets ? (d.assessed_targets ?? 0) + ' of ' + d.targets + ' targets have assessed results' : 'No audit targets yet'}</h3>
              <p>{d.targets_with_gaps ?? 0} with incomplete coverage · {d.unconfirmed_findings || 0} provisional {d.unconfirmed_findings === 1 ? 'finding' : 'findings'} · {d.unscanned_targets ?? 0} never scanned</p>
              {d.latest_conversations?.attempts > 0 && <p>
                {d.latest_conversations.decisive} of {d.latest_conversations.attempts} conversation attempts scored · {d.latest_conversations.replays} replays · {d.latest_conversations.missing} tests without attempts
              </p>}
            </div>
            <div className="row">
              <button type="button" className="btn btn-secondary" onClick={() => navigate('/targets/new')}><FiPlus /> Add target</button>
              <button type="button" className="btn btn-primary" onClick={() => navigate(d.targets ? '/scans/new' : '/projects')}>{d.targets ? 'Plan a scan' : 'View projects'}</button>
            </div>
          </section>
          {/* Primary KPI row */}
          <div className="dash-kpi-grid mb-3">
            <Stat icon={<FiTarget />} label="Targets" value={d.targets} variant="wave-dots"
              sub={Object.entries(d.targets_by_type || {}).map(([k, v]) => `${v} ${TYPE_LABELS[k] || k}`).join(' · ') || 'none yet'}
              onClick={() => navigate('/targets')} />
            <Stat icon={<FiActivity />} label="Scans" value={d.runs_total} variant="dot-matrix" live={Boolean(d.runs_active)}
              sub={d.runs_active ? `${d.runs_active} running now` : 'none running'}
              onClick={() => navigate('/scans')} />
            <Stat icon={<FiAlertTriangle />} label="Open findings" value={d.open_findings} variant="area-mint"
              sub={`${d.by_severity?.critical || 0} critical · ${d.by_severity?.high || 0} high`} onClick={() => navigate('/findings?status=active')} />
            <Stat icon={<FiCheckCircle />} label="Resolved findings" value={d.fixed} variant="dotted-line"
              sub="Closed by clean retests or operator" onClick={() => navigate('/findings?status=fixed')} />
          </div>

          {/* Posture, execution telemetry & verdict overview */}
          <div className="dash-overview-grid mb-3">
            <RiskGauge score={d.risk_score ?? 0} assessed={d.assessed_targets > 0} />
            <div className="card">
              <div className="card-header">
                <span><FiCpu /> Attack telemetry</span>
                <button type="button" className="btn btn-ghost btn-xs" onClick={() => navigate('/scans/new')}>New scan</button>
              </div>
              <div className="card-body" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                <div>
                  <div className="muted small">Average attack success rate</div>
                  <div className="stats-value" style={{ fontSize: '2.15rem', marginTop: 4 }}>
                    {d.avg_asr != null ? `${Math.round(d.avg_asr * 100)}%` : '—'}
                  </div>
                  <div className="muted small mt-1">Measured across open findings from live probe replays.</div>
                </div>
                <div className="dash-stat-split">
                  <div className="dash-metric-tile clickable" onClick={() => navigate('/scans/new')}>
                    <div className="muted small">Test library</div>
                    <div style={{ fontWeight: 600, fontSize: '1.1rem', color: 'var(--text-primary)' }}>{d.library_summary?.test_count ?? '—'}</div>
                  </div>
                  <div className="dash-metric-tile">
                    <div className="muted small">Techniques</div>
                    <div style={{ fontWeight: 600, fontSize: '1.1rem', color: 'var(--text-primary)' }}>{d.library_summary?.attack_types?.length ?? '—'}</div>
                  </div>
                </div>
              </div>
            </div>
            <VerdictDistribution dist={d.verdict_distribution} assessment={d.assessment} />
          </div>

          {/* Severity breakdown + 30-day trend */}
          <div className="grid-2 grid-stretch mb-3">
            <div className="card">
              <div className="card-header"><span>Open findings by severity</span><span className="muted small">{sevTotal} total</span></div>
              <div className="card-body">
                <SeverityDonut counts={d.by_severity} total={sevTotal} />
                {Object.entries(d.by_category_name || {}).length > 0 && (
                  <div className="dash-cat-list">
                    <div className="small" style={{ fontWeight: 500, marginBottom: 8, color: 'var(--text-secondary)' }}>By technical category</div>
                    {Object.entries(d.by_category_name).map(([name, count]) => (
                      <div key={name} className="row small" style={{ padding: '4px 0', gap: 10 }}>
                        <span className="wrap" style={{ flex: 1, color: 'var(--text-secondary)' }}>{name}</span>
                        <div className="dash-cat-bar-track">
                          <div className="dash-cat-bar-fill" style={{ width: `${sevTotal ? Math.min(100, (count / sevTotal) * 100) : 0}%` }} />
                        </div>
                        <b style={{ width: 28, textAlign: 'right', color: '#f4f7ff' }}>{count}</b>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
            <FindingsTrend trend={d.findings_trend} />
          </div>

          {/* Per-target posture + Most-exploited tests */}
          <div className="grid-2 grid-stretch mb-3">
            <div className="card">
              <div className="card-header">
                <span><FiTarget /> Target posture</span>
                <span className="muted small">Latest status per audited asset</span>
              </div>
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Target</th><th>Type / mode</th><th>Open</th><th>Latest scan</th><th>Last scanned</th></tr></thead>
                  <tbody>
                    {!(d.target_health || []).length && <tr><td colSpan={5} className="empty-inline">No targets added yet.</td></tr>}
                    {(d.target_health || []).map((row) => (
                      <tr
                        key={row.target_id}
                        className="clickable"
                        onClick={() => navigate(row.last_run_id ? `/scans?run=${row.last_run_id}` : `/scans/new?target=${row.target_id}`)}
                      >
                        <td style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{row.name}</td>
                        <td className="small">{TYPE_LABELS[row.type] || row.type} · {row.audit_mode || 'grey-box'}</td>
                        <td><b style={{ color: row.open_findings > 0 ? '#f87171' : 'var(--text-primary)', fontWeight: 600 }}>{row.open_findings}</b></td>
                        <td>{row.last_run_status ? <RunStatus value={row.last_run_status} gaps={row.assessment_gaps} /> : <span className="muted small">never scanned</span>}</td>
                        <td className="small muted">{row.last_scanned ? fmtTime(row.last_scanned) : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="card">
              <div className="card-header"><span><FiCrosshair /> Most-exploited tests</span>
                <span className="muted small">Open findings grouped by test</span></div>
              <div className="table-wrap">
                <table className="table">
                  <tbody>
                    {!(d.top_vulnerable_tests || []).length && <tr><td className="empty-inline">No exploited tests — nothing has been proven vulnerable yet.</td></tr>}
                    {(d.top_vulnerable_tests || []).map((row) => (
                      <tr key={row.test_id} className="clickable" onClick={() => navigate('/findings')}>
                        <td style={{ width: 90 }}><Sev value={row.worst_severity} /></td>
                        <td className="wrap">
                          <div style={{ color: 'var(--text-primary)' }}>{row.title || row.test_id}</div>
                          <div className="muted small">{row.category_name || row.category || row.test_id}
                            {(row.attack_types || []).length ? ` · ${row.attack_types.join(', ')}` : ''}</div>
                        </td>
                        <td style={{ textAlign: 'right' }}><b style={{ color: '#818cf8', fontWeight: 600 }}>{row.count}</b><div className="muted small">finding(s)</div></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Highest-risk findings + recent scans */}
          <div className="grid-2 grid-stretch mb-3">
            <div className="card">
              <div className="card-header"><span>Highest-risk open findings</span></div>
              <div className="table-wrap">
                <table className="table">
                  <tbody>
                    {!(d.top_findings || []).length && <tr><td className="empty-inline">No open findings.</td></tr>}
                    {(d.top_findings || []).map((f) => (
                      <tr key={f.id} className="clickable" onClick={() => navigate('/findings')}>
                        <td style={{ width: 90 }}><Sev value={f.severity} /></td>
                        <td className="wrap"><div style={{ color: 'var(--text-primary)' }}>{f.title}</div><div className="muted small">{f.target_name} · {f.category_name || f.category}</div></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            <div className="card">
              <div className="card-header"><span>Recent scans</span></div>
              <div className="table-wrap">
                <table className="table">
                  <tbody>
                    {!(d.recent_runs || []).length && <tr><td className="empty-inline">No scans yet.</td></tr>}
                    {(d.recent_runs || []).map((r) => (
                      <tr key={r.id} className="clickable" onClick={() => navigate(`/scans?run=${r.id}`)}>
                        <td><div style={{ color: 'var(--text-primary)' }}>{r.target_name}</div><div className="muted small">{fmtTime(r.created_at)}</div></td>
                        <td><RunStatus value={r.status} gaps={r.summary?.assessment_gaps} /></td>
                        <td className="small">{r.summary?.findings != null ? <><FiCheckCircle /> {r.summary.findings} findings</> : r.progress?.phase || 'Summary unavailable'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {projectId && d.framework_coverage && Object.keys(d.framework_coverage).length > 0 && (
            <div className="card">
              <div className="card-header"><span>Selected Reporting Framework Coverage</span><span className="muted small">Evidence relevance, not certification</span></div>
              <div className="card-body">
                {Object.entries(d.framework_coverage).map(([snapshotKey, framework]) => (
                  <details key={snapshotKey} className="mb-2">
                    <summary>
                      <b>{framework.name || framework.short_name || framework.framework_id}</b>{' '}
                      <span className="muted small">v{framework.version} · {framework.summary?.gap || 0} gaps · {framework.summary?.no_gap_observed || 0} no gap observed · {framework.summary?.not_tested || 0} not tested</span>
                    </summary>
                    <div className="table-wrap mt-1">
                      <table className="table">
                        <thead><tr><th>Control</th><th>Status</th><th>Technical evidence</th><th>Findings</th></tr></thead>
                        <tbody>
                          {!(framework.controls || []).length && <tr><td colSpan={4} className="empty-inline">Not tested — no mapped controls were recorded for this framework snapshot.</td></tr>}
                          {(framework.controls || []).map((control) => (
                            <tr key={control.id}>
                              <td><div className="mono">{control.id}</div><div className="small">{control.name}</div></td>
                              <td><span className={`verdict ${COV_TONE[control.status] || 'verdict-error'}`}>{COV_LABEL[control.status] || String(control.status || 'not_tested').replace(/_/g, ' ')}</span></td>
                              <td className="small">{(control.related_categories || []).join(', ') || 'Not tested'}</td>
                              <td className="small mono wrap">{(control.findings || []).join(', ') || '—'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </details>
                ))}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
