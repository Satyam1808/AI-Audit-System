import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  FiGrid, FiTarget, FiActivity, FiAlertTriangle, FiCheckCircle, FiRefreshCw, FiPlus, FiCpu,
  FiShield, FiTrendingUp, FiCrosshair, FiEye,
} from 'react-icons/fi';
import { getDashboard, isEngineOutage } from '../services/api';
import {
  ProjectPicker, useProject, Sev, SevBar, RunStatus, fmtTime, SEVERITIES, SEV_COLORS, TYPE_LABELS,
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
  incomplete: 'In progress',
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
  if (score >= 76) return { color: '#ff6b6b', label: 'Critical risk' };
  if (score >= 51) return { color: '#ff9f43', label: 'Elevated risk' };
  if (score >= 26) return { color: 'var(--color-warning)', label: 'Moderate risk' };
  if (score > 0) return { color: 'var(--color-success, #2ecc71)', label: 'Low risk' };
  return { color: 'var(--color-success, #2ecc71)', label: 'No open findings' };
};

function Stat({ icon, label, value, sub, onClick }) {
  return (
    <div className={`stats-card${onClick ? ' clickable' : ''}`} onClick={onClick}>
      <div className="stats-icon" style={{ background: 'rgba(var(--accent-cyan-rgb), 0.12)', color: 'var(--accent-cyan)' }}>{icon}</div>
      <div className="stats-info">
        <div className="stats-label">{label}</div>
        <div className="stats-value">{value ?? '—'}</div>
        {sub && <div className="stats-subtitle">{sub}</div>}
      </div>
    </div>
  );
}

/** Horizontal risk gauge, 0-100, colour-coded by band. */
function RiskGauge({ score }) {
  const tone = RISK_TONE(score);
  return (
    <div className="card">
      <div className="card-header">
        <span><FiShield /> Security posture</span>
        <span className={`dash-pill ${score > 25 ? 'bad' : 'ok'}`}>{tone.label}</span>
      </div>
      <div className="card-body" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
        <div>
          <div className="row" style={{ alignItems: 'baseline', gap: 10 }}>
            <div className="stats-value" style={{ fontSize: '2.15rem', color: tone.color }}>{score}<span style={{ fontSize: '0.95rem', opacity: 0.75 }}>/100</span></div>
            <div className="muted small">weighted open-risk score</div>
          </div>
          <div style={{ position: 'relative', height: 10, borderRadius: 6, background: 'var(--bg-tertiary, #1c1c1c)', marginTop: 14, overflow: 'hidden' }}>
            <div style={{ width: `${Math.min(100, Math.max(0, score))}%`, height: '100%', background: tone.color, transition: 'width .4s' }} />
          </div>
          <div className="muted small mt-1" style={{ display: 'flex', justifyContent: 'space-between' }}>
            <span>0 · clean</span><span>50 · moderate</span><span>100 · critical</span>
          </div>
        </div>
        <div className="dash-stat-split">
          <div className="dash-metric-tile">
            <div className="muted small">Risk band</div>
            <div style={{ fontWeight: 600, color: tone.color, marginTop: 2 }}>{tone.label}</div>
          </div>
          <div className="dash-metric-tile">
            <div className="muted small">Scoring basis</div>
            <div style={{ fontWeight: 600, color: 'var(--text-primary)', marginTop: 2 }}>Severity × open</div>
          </div>
        </div>
      </div>
    </div>
  );
}

/** 30-day opened/fixed trend as paired CSS bars (no chart dependency). */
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
            <div className="row" style={{ alignItems: 'flex-end', gap: 2, height: 120 }}>
              {rows.map((d) => (
                <div
                  key={d.date}
                  style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'flex-end', gap: 1, height: '100%' }}
                  title={`${d.date}: ${d.opened || 0} opened · ${d.fixed || 0} resolved`}
                >
                  <div style={{ height: `${((d.opened || 0) / max) * 100}%`, minHeight: d.opened ? 3 : 0, background: '#ff6b6b', borderRadius: 2 }} />
                  <div style={{ height: `${((d.fixed || 0) / max) * 100}%`, minHeight: d.fixed ? 3 : 0, background: 'var(--color-success, #2ecc71)', borderRadius: 2 }} />
                </div>
              ))}
            </div>
            <div className="row small muted mt-2" style={{ gap: 14 }}>
              <span className="row" style={{ gap: 5 }}><span style={{ width: 10, height: 10, borderRadius: 3, background: '#ff6b6b', display: 'inline-block' }} /> opened</span>
              <span className="row" style={{ gap: 5 }}><span style={{ width: 10, height: 10, borderRadius: 3, background: 'var(--color-success, #2ecc71)', display: 'inline-block' }} /> resolved</span>
              <span style={{ marginLeft: 'auto' }}>{rows[0]?.date} → {rows[rows.length - 1]?.date}</span>
            </div>
          </>
        ) : <div className="empty-inline">No finding history recorded yet.</div>}
      </div>
    </div>
  );
}

/** Verdict distribution across recorded run coverage. */
function VerdictDistribution({ dist, assessment }) {
  const keys = [
    ['vulnerable', '#ff6b6b', 'Vulnerable'],
    ['resisted', 'var(--color-success, #2ecc71)', 'No gap observed'],
    ['errors', '#9b59b6', 'Attempt errors'],
  ];
  const total = keys.reduce((a, [k]) => a + (dist?.[k] || 0), 0);
  const statusKey = assessment?.status === 'completed' || assessment?.status === 'complete' ? 'complete' : assessment?.status;
  return (
    <div className="card">
      <div className="card-header"><span><FiCrosshair /> Verdict distribution</span>
        <span className="muted small">{total} recorded outcome(s)</span></div>
      <div className="card-body" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
        {total ? (
          <div>
            <div className="row" style={{ height: 12, borderRadius: 6, overflow: 'hidden', gap: 2 }}>
              {keys.map(([k, color]) => (
                dist?.[k] ? <div key={k} style={{ width: `${((dist[k] || 0) / total) * 100}%`, background: color, minWidth: 4 }} title={`${k}: ${dist[k]}`} /> : null
              ))}
            </div>
            <div className="mt-2">
              {keys.map(([k, color, label]) => (
                <div key={k} className="row small" style={{ padding: '5px 0' }}>
                  <span style={{ width: 10, height: 10, borderRadius: 3, background: color, display: 'inline-block' }} />
                  <span style={{ flex: 1 }}>{label}</span>
                  <b style={{ color: 'var(--text-primary)' }}>{dist?.[k] || 0}</b>
                  <span className="muted" style={{ width: 52, textAlign: 'right' }}>{total ? Math.round(((dist?.[k] || 0) / total) * 100) : 0}%</span>
                </div>
              ))}
            </div>
          </div>
        ) : <div className="empty-inline">No verdict outcomes recorded yet — run a scan.</div>}
        {statusKey && (
          <div className={`callout ${statusKey === 'complete' ? 'ok' : ''} small mt-2`}>
            Latest scan: <b>{COV_LABEL[statusKey] || String(statusKey).replace(/_/g, ' ')}</b>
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

  const load = useCallback(async () => {
    if (activeRequestRef.current?.projectId === projectId) return;
    const request = { id: ++requestRef.current, projectId };
    activeRequestRef.current = request;
    const background = loadedProjectRef.current === projectId;
    if (background) setRefreshing(true);
    else setInitialLoading(true);
    try {
      const next = await getDashboard(projectId || undefined);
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
          <p>Posture across your audited chatbots, RAG applications, AI agents and AI models.</p>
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
          {/* Primary KPI row */}
          <div className="dash-kpi-grid mb-3">
            <Stat icon={<FiTarget />} label="Targets" value={d.targets}
              sub={Object.entries(d.targets_by_type || {}).map(([k, v]) => `${v} ${TYPE_LABELS[k] || k}`).join(' · ') || 'none yet'}
              onClick={() => navigate('/targets')} />
            <Stat icon={<FiActivity />} label="Scans" value={d.runs_total} sub={d.runs_active ? `${d.runs_active} running now` : 'none running'}
              onClick={() => navigate('/scans')} />
            <Stat icon={<FiAlertTriangle />} label="Open findings" value={d.open_findings}
              sub={`${d.by_severity?.critical || 0} critical · ${d.by_severity?.high || 0} high`} onClick={() => navigate('/findings?status=active')} />
            <Stat icon={<FiCheckCircle />} label="Resolved findings" value={d.fixed}
              sub="Closed by clean retests or operator" onClick={() => navigate('/findings?status=fixed')} />
          </div>

          {/* Posture, execution telemetry & verdict overview */}
          <div className="dash-overview-grid mb-3">
            <RiskGauge score={d.risk_score ?? 0} />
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
                    <div style={{ fontWeight: 700, fontSize: '1.1rem', color: 'var(--text-primary)', marginTop: 2 }}>{d.library_summary?.test_count ?? '—'}</div>
                  </div>
                  <div className="dash-metric-tile">
                    <div className="muted small">Technique families</div>
                    <div style={{ fontWeight: 700, fontSize: '1.1rem', color: 'var(--text-primary)', marginTop: 2 }}>{d.library_summary?.attack_types?.length ?? '—'}</div>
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
                <SevBar counts={d.by_severity} />
                <div className="mt-2">
                  {SEVERITIES.map((s) => (
                    <div key={s} className="row small" style={{ padding: '4px 0' }}>
                      <span style={{ width: 10, height: 10, borderRadius: 3, background: SEV_COLORS[s], display: 'inline-block' }} />
                      <span style={{ width: 80, textTransform: 'capitalize' }}>{s}</span>
                      <div className="progress" style={{ flex: 1, height: 6 }}>
                        <div style={{ width: `${sevTotal ? ((d.by_severity?.[s] || 0) / sevTotal) * 100 : 0}%`, background: SEV_COLORS[s] }} />
                      </div>
                      <b style={{ width: 30, textAlign: 'right', color: 'var(--text-primary)' }}>{d.by_severity?.[s] || 0}</b>
                    </div>
                  ))}
                </div>
                {Object.entries(d.by_category_name || {}).length > 0 && (
                  <div className="mt-2">
                    <div className="small" style={{ fontWeight: 600, marginBottom: 4 }}>By technical category</div>
                    {Object.entries(d.by_category_name).map(([name, count]) => (
                      <div key={name} className="row small" style={{ padding: '3px 0' }}>
                        <span style={{ width: 10, height: 10, borderRadius: 3, background: 'var(--accent-cyan)', display: 'inline-block' }} />
                        <span className="wrap" style={{ flex: 1 }}>{name}</span>
                        <b style={{ width: 30, textAlign: 'right', color: 'var(--text-primary)' }}>{count}</b>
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
                        <td><b style={{ color: row.open_findings > 0 ? '#ff6b6b' : 'var(--text-primary)' }}>{row.open_findings}</b></td>
                        <td>{row.last_run_status ? <RunStatus value={row.last_run_status} /> : <span className="muted small">never scanned</span>}</td>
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
                        <td style={{ textAlign: 'right' }}><b style={{ color: '#ff6b6b' }}>{row.count}</b><div className="muted small">finding(s)</div></td>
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
                        <td><RunStatus value={r.status} /></td>
                        <td className="small">{r.summary?.findings != null ? <><FiCheckCircle /> {r.summary.findings} findings</> : r.progress?.phase || 'Summary unavailable'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Attack technique registry (dynamic, from the live library) */}
          {d.library_summary?.attack_types?.length > 0 && (
            <div className="card mb-3">
              <div className="card-header">
                <span>Attack technique registry</span>
                <span className="muted small">
                  {d.library_summary.test_count ?? '—'} tests in the live library
                </span>
              </div>
              <div className="card-body">
                <div className="form-hint mb-1">
                  Technique families the current test library can execute. Counts show library tests per technique
                  {Object.keys(d.by_attack_type || {}).length > 0 ? '; highlighted tags show open findings in scope.' : '.'}
                </div>
                <div className="chips">
                  {d.library_summary.attack_types.map((type) => {
                    const openCount = (d.by_attack_type || {})[type.id] || 0;
                    return (
                      <span
                        key={type.id}
                        className={`chip${openCount > 0 ? ' active' : ''}`}
                        title={`${type.test_count} library test(s) tagged '${type.id}'${openCount ? ` · ${openCount} open finding(s)` : ''}`}
                      >
                        {type.label || type.id}
                        {' \u00b7 '}{type.test_count}
                        {openCount > 0 && <b>{` \u00b7 ${openCount} open`}</b>}
                      </span>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {projectId && d.framework_coverage && Object.keys(d.framework_coverage).length > 0 && (
            <div className="card mb-3">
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

          {/* Decision models */}
          <div className="card">
            <div className="card-header"><span><FiCpu /> Decision models</span>
              <button className="btn btn-ghost btn-xs" onClick={() => navigate('/settings')}>Configure</button></div>
            <div className="card-body">
              <div className="grid-4 grid-stretch">
                {Object.entries(d.decision_models || {}).map(([r, v]) => (
                  <div key={r} className="dash-metric-tile">
                    <div className="muted small" style={{ textTransform: 'capitalize', fontWeight: 600 }}>{r}</div>
                    <div className="small wrap mt-1" style={{ color: v === 'not configured' ? 'var(--color-warning)' : 'var(--text-primary)', fontWeight: 500 }}>{v}</div>
                  </div>
                ))}
              </div>
              <div className="muted small mt-2"><FiEye /> Configure Judge, Attacker, and Writer models in Settings to evaluate probes and generate executive summaries automatically.</div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
