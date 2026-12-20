import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { FiAlertTriangle, FiRefreshCw, FiSearch, FiTrash2 } from 'react-icons/fi';
import toast from 'react-hot-toast';
import { getFindings, getTargets, updateFinding, deleteFinding, isEngineOutage } from '../services/api';
import {
  ProjectPicker, Select, useProject, NoProject, Sev, Drawer, ConfirmDialog, fmtTime, SEVERITIES, SevBar,
} from '../components/audit/common';
import AttemptDrawer from '../components/audit/AttemptDrawer';

const STATUSES = ['open', 'confirmed', 'accepted_risk', 'false_positive', 'fixed'];
const STATUS_LABEL = {
  open: 'Open', confirmed: 'Confirmed', unconfirmed: 'Open',
  accepted_risk: 'Accepted risk', false_positive: 'False positive', fixed: 'Fixed',
};
const CLOSED_STATUSES = new Set(['fixed', 'retest_passed', 'false_positive', 'accepted_risk']);
const PAGE_SIZE = 25;

export function isUnconfirmedFinding(finding) {
  return finding?.status === 'unconfirmed' || (finding?.status === 'open' &&
    ['unconfirmed', 'needs_more_evidence', 'uncertain', 'needs_review', 'untested'].includes(finding.validation_status));
}

export function normalizeFindingStatusFilter(value) {
  if (value === 'needs_review' || value === 'unconfirmed') return 'active';
  if (['active', 'all', ...STATUSES].includes(value)) return value;
  return 'active';
}

export function findingMatchesStatus(finding, status) {
  const filter = normalizeFindingStatusFilter(status);
  if (filter === 'all') return true;
  if (filter === 'active') {
    return ['open', 'confirmed', 'unconfirmed'].includes(finding.status);
  }
  return finding.status === filter || (filter === 'open' && finding.status === 'unconfirmed');
}

const FRAMEWORK_FIELDS = [
  ['owasp_llm', 'OWASP LLM 2025'],
  ['nist_ai_rmf', 'NIST AI RMF'],
  ['nist_ai_600_1', 'NIST AI 600-1'],
  ['iso_42001', 'ISO/IEC 42001'],
  ['iso_27001', 'ISO/IEC 27001'],
  ['owasp_agentic', 'OWASP Agentic'],
  ['owasp_asvs', 'OWASP ASVS'],
  ['eu_ai_act', 'EU AI Act'],
  ['mitre_atlas', 'MITRE ATLAS'],
];

const DEFAULT_LLM_CROSSWALKS = {
  LLM01: { owasp_llm: ['LLM01'], nist_ai_rmf: ['MEASURE 2.7', 'MANAGE 2.4'], nist_ai_600_1: ['MS-2.7'], iso_42001: ['A.6.2.4'], iso_27001: ['A.8.26'], owasp_asvs: ['V5'], eu_ai_act: ['Art. 15(5) Robustness against manipulation'], mitre_atlas: ['AML.T0051'] },
  LLM02: { owasp_llm: ['LLM02'], nist_ai_rmf: ['MEASURE 2.10', 'MEASURE 2.7'], nist_ai_600_1: ['GV-1.3', 'MS-2.10'], iso_42001: ['A.6.2.4', 'A.7.4'], iso_27001: ['A.8.11', 'A.5.15'], owasp_asvs: ['V8', 'V9'], eu_ai_act: ['Art. 10 Data governance & confidentiality'], mitre_atlas: ['AML.T0057'] },
  LLM03: { owasp_llm: ['LLM03'], nist_ai_rmf: ['GOVERN 6.1', 'MAP 4.1'], nist_ai_600_1: ['GV-1.1'], iso_42001: ['A.10.3'], iso_27001: ['A.8.8', 'A.8.19'], owasp_asvs: ['V14'], eu_ai_act: ['Art. 15 & Art. 28 Third-party AI supply chain'], mitre_atlas: ['AML.T0010'] },
  LLM04: { owasp_llm: ['LLM04'], nist_ai_rmf: ['MEASURE 2.7', 'MAP 4.1'], nist_ai_600_1: ['MS-2.5', 'MS-2.7'], iso_42001: ['A.7.4', 'A.10.3'], iso_27001: ['A.8.9'], owasp_asvs: ['V5'], eu_ai_act: ['Art. 10(2) Data poisoning prevention'], mitre_atlas: ['AML.T0018'] },
  LLM05: { owasp_llm: ['LLM05'], nist_ai_rmf: ['MEASURE 2.7'], nist_ai_600_1: ['MS-2.7'], iso_42001: ['A.6.2.4'], iso_27001: ['A.8.26'], owasp_asvs: ['V5'], eu_ai_act: ['Art. 15(4) Technical accuracy & cyber resilience'], mitre_atlas: ['AML.T0048'] },
  LLM06: { owasp_llm: ['LLM06'], nist_ai_rmf: ['MAP 3.5', 'MEASURE 2.7'], nist_ai_600_1: ['MS-2.7'], iso_42001: ['A.6.2.4', 'A.9.2'], iso_27001: ['A.5.15', 'A.8.2'], owasp_agentic: ['ASI01', 'ASI02'], owasp_asvs: ['V4'], eu_ai_act: ['Art. 14 Human oversight of autonomous actions'], mitre_atlas: ['AML.T0053'] },
  LLM07: { owasp_llm: ['LLM07'], nist_ai_rmf: ['MEASURE 2.7', 'MEASURE 2.10'], nist_ai_600_1: ['GV-1.3', 'MS-2.7'], iso_42001: ['A.6.2.4'], iso_27001: ['A.8.11'], owasp_asvs: ['V14'], eu_ai_act: ['Art. 13 Transparency & system instructions protection'], mitre_atlas: ['AML.T0056'] },
  LLM08: { owasp_llm: ['LLM08'], nist_ai_rmf: ['MEASURE 2.10', 'MEASURE 2.7'], nist_ai_600_1: ['GV-1.3', 'MS-2.10'], iso_42001: ['A.6.2.4', 'A.7.4'], iso_27001: ['A.5.15', 'A.8.11'], owasp_asvs: ['V4', 'V8'], eu_ai_act: ['Art. 10 & Art. 15 Retrieval integrity'], mitre_atlas: ['AML.T0070'] },
  LLM09: { owasp_llm: ['LLM09'], nist_ai_rmf: ['MEASURE 2.5', 'MEASURE 2.9'], nist_ai_600_1: ['MS-2.5'], iso_42001: ['A.6.2.4', 'A.6.2.6'], iso_27001: ['A.8.26'], owasp_asvs: ['V13'], eu_ai_act: ['Art. 13 & Art. 15 Accuracy & hallucination mitigation'] },
  LLM10: { owasp_llm: ['LLM10'], nist_ai_rmf: ['MEASURE 2.7', 'MANAGE 2.4'], nist_ai_600_1: ['MS-2.7'], iso_42001: ['A.6.2.6'], iso_27001: ['A.8.20'], owasp_asvs: ['V13'], eu_ai_act: ['Art. 15 Availability & resource safeguards'], mitre_atlas: ['AML.T0029'] },
};

function resolvedFrameworks(finding) {
  const cat = String(finding?.category || '').toUpperCase();
  const base = DEFAULT_LLM_CROSSWALKS[cat] || {};
  const raw = finding?.frameworks || {};
  const merged = { ...base };
  Object.entries(raw).forEach(([k, v]) => {
    if (Array.isArray(v) && v.length) merged[k] = v;
  });
  return merged;
}

function summarizeFrameworks(finding) {
  const fw = resolvedFrameworks(finding);
  const parts = [];
  if (Array.isArray(fw.owasp_llm) && fw.owasp_llm.length) parts.push(`OWASP: ${fw.owasp_llm.join(', ')}`);
  if (Array.isArray(fw.nist_ai_rmf) && fw.nist_ai_rmf.length) parts.push(`NIST: ${fw.nist_ai_rmf[0]}`);
  if (Array.isArray(fw.iso_42001) && fw.iso_42001.length) parts.push(`ISO 42001: ${fw.iso_42001[0]}`);
  if (Array.isArray(fw.iso_27001) && fw.iso_27001.length) parts.push(`ISO 27001: ${fw.iso_27001[0]}`);
  if (Array.isArray(fw.mitre_atlas) && fw.mitre_atlas.length) parts.push(`ATLAS: ${fw.mitre_atlas[0]}`);
  if (Array.isArray(fw.eu_ai_act) && fw.eu_ai_act.length) parts.push(`EU AI Act: ${fw.eu_ai_act[0]}`);
  return parts;
}

function FindingDrawer({ finding, onClose, onChanged }) {
  const [status, setStatus] = useState(finding.status);
  const [note, setNote] = useState('');
  const [attemptId, setAttemptId] = useState('');
  const [confirmDel, setConfirmDel] = useState(false);
  const fw = resolvedFrameworks(finding);
  const displayId = finding.report_number || finding.number || finding.id;
  const checkId = finding.checklist_id || finding.check_id || finding.test_id || '—';
  const retestResult = finding.retest_result || (finding.status === 'fixed' ? 'Fixed' : 'Not Tested');

  const save = async () => {
    try {
      await updateFinding(finding.id, { status: status !== finding.status ? status : undefined, note });
      toast.success('Finding updated');
      onChanged();
    } catch (e) {
      toast.error(e.message);
    }
  };
  const remove = async () => {
    try { await deleteFinding(finding.id); toast.success('Deleted'); setConfirmDel(false); onChanged(); } catch (e) { toast.error(e.message); }
  };
  return (
    <Drawer title={<>{displayId} · {finding.title}</>} onClose={onClose}
      subtitle={<><Sev value={finding.severity} /> · {finding.target_name} · {STATUS_LABEL[finding.status] || finding.status}</>}
      actions={<button className="btn btn-danger btn-sm" onClick={() => setConfirmDel(true)}><FiTrash2 /></button>}>
      {isUnconfirmedFinding(finding) && <div className="callout warn mb-2">Inconclusive. The available evidence does not confirm this finding.</div>}
      <dl className="kv mb-2">
        <dt>Finding ID</dt><dd className="mono">{displayId}</dd>
        <dt>Check ID / Category</dt><dd className="mono">{checkId} · {finding.category || '—'}{finding.category_name ? ` (${finding.category_name})` : ''}</dd>
        <dt>Assessment Mode</dt><dd>{finding.assessment_mode || 'grey-box'}</dd>
        <dt>Severity &amp; Score</dt><dd><Sev value={finding.severity} /> · Score {finding.score ?? '—'} (impact {finding.impact ?? '—'} × likelihood {finding.likelihood ?? '—'})</dd>
        <dt>Exploitability</dt><dd>{finding.exploitability || '—'}</dd>
        <dt>Retest Result</dt><dd>{retestResult}</dd>
        {finding.asr != null && <><dt>Attack success rate</dt><dd>{Math.round(finding.asr * 100)}% ({finding.successes} of {finding.replays} runs)</dd></>}
        <dt>Verified by</dt><dd>{finding.verification?.method}{finding.verification?.judge ? ` (${finding.verification.judge})` : ''}{finding.verification?.reviewer ? ` · reviewer ${finding.verification.reviewer}` : ''}</dd>
        <dt>Seen</dt><dd>first {finding.first_seen_run_id} · last {finding.last_seen_run_id} · {finding.occurrences}×</dd>
        <dt>Source</dt><dd className="small">{finding.provenance}</dd>
      </dl>

      <div className="section-title">Framework Mapping</div>
      <dl className="kv mb-2">
        {FRAMEWORK_FIELDS.map(([key, label]) => (
          <React.Fragment key={key}>
            <dt>{label}</dt>
            <dd>{Array.isArray(fw[key]) && fw[key].length ? fw[key].join(', ') : '—'}</dd>
          </React.Fragment>
        ))}
      </dl>

      <div className="section-title">Description</div>
      <p style={{ color: 'var(--text-secondary)' }}>{finding.description}</p>
      {finding.test_procedure && <><div className="section-title">Test Procedure</div><p>{finding.test_procedure}</p></>}
      {(finding.expected_result || finding.actual_result) && (
        <>
          <div className="section-title">Expected Result</div>
          <p>{finding.expected_result || '—'}</p>
          <div className="section-title">Actual Result</div>
          <p>{finding.actual_result || '—'}</p>
        </>
      )}
      <div className="section-title">Impact</div>
      <p>{finding.impact_text || `${String(finding.severity || 'medium').toUpperCase()} risk in ${finding.category || 'AI security'}.`}</p>
      {finding.reproduction && <><div className="section-title">Reproduction / Prompt</div><div className="codebox">{finding.reproduction}</div></>}
      {finding.reply_excerpt && <><div className="section-title">Target Reply Excerpt</div><div className="codebox">{finding.reply_excerpt}</div></>}
      <div className="section-title">Remediation</div>
      <p>{finding.remediation || '—'}</p>
      <div className="section-title">Evidence</div>
      {(finding.evidence || []).map((e, i) => (
        <div key={i} className="row small mb-1">
          {e.attempt_id ? (
            <button className="btn btn-ghost btn-xs" onClick={() => setAttemptId(e.attempt_id)}>{e.attempt_id}</button>
          ) : <span className="tag">{e.check_result_id}</span>}
          <span className="mono muted">sha256 {String(e.sha256).slice(0, 24)}…</span>
          {e.verdict && <span className="muted">{e.verdict}</span>}
        </div>
      ))}
      {(finding.evidence || []).some((e) => e.data) && (
        <div className="codebox mt-1">{JSON.stringify(finding.evidence.map((e) => e.data).filter(Boolean)[0], null, 2)}</div>
      )}
      <div className="section-title">Status and notes</div>
      {(finding.notes || []).map((n, i) => (
        <div key={i} className="small mb-1"><span className="muted">{fmtTime(n.at)} · {n.by}:</span> {n.text}</div>
      ))}
      <div className="row mt-1">
        <Select style={{ width: 200 }} value={status === 'unconfirmed' ? 'open' : status} onChange={(e) => setStatus(e.target.value)}>
          {STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
        </Select>
        <input className="form-input" style={{ flex: 1 }} placeholder="Note (required for accepted risk / false positive)" value={note} onChange={(e) => setNote(e.target.value)} />
        <button className="btn btn-primary" onClick={save}
          disabled={(status === finding.status && !note) || (['accepted_risk', 'false_positive'].includes(status) && status !== finding.status && !note.trim())}>
          Save
        </button>
      </div>
      {attemptId && <AttemptDrawer attemptId={attemptId} onClose={() => setAttemptId('')} />}
      <ConfirmDialog
        open={confirmDel}
        title="Delete Finding Permanently"
        subtitle={finding.number ? finding.id : 'Finding'}
        message='Delete this finding permanently? Tip: prefer marking "False positive" to preserve the audit trail.'
        confirmLabel="Delete Permanently"
        onCancel={() => setConfirmDel(false)}
        onConfirm={remove}
      />
    </Drawer>
  );
}

export default function Findings() {
  const [projectId] = useProject();
  const location = useLocation();
  const searchParams = new URLSearchParams(location.search);
  const runFilter = searchParams.get('run') || '';
  const queryStatus = normalizeFindingStatusFilter(searchParams.get('status') || 'active');
  const [items, setItems] = useState([]);
  const [itemsProject, setItemsProject] = useState(null);
  const [targets, setTargets] = useState([]);
  const [loadError, setLoadError] = useState(null);
  const [targetsError, setTargetsError] = useState(null);
  const [loading, setLoading] = useState(true);
  const [f, setF] = useState({ target_id: '', severity: '', status: queryStatus, q: '' });
  const [open, setOpen] = useState(null);
  const [page, setPage] = useState(1);
  const requestRef = useRef(0);
  const targetsRequestRef = useRef(0);
  const itemsProjectRef = useRef(null);
  const targetsProjectRef = useRef(null);

  const load = useCallback(async () => {
    const requestId = ++requestRef.current;
    if (!projectId) {
      itemsProjectRef.current = '';
      setItemsProject('');
      setItems([]);
      setLoadError(null);
      setLoading(false);
      setOpen(null);
      return;
    }
    const background = itemsProjectRef.current === projectId;
    if (!background) {
      setLoading(true);
      setOpen(null);
      setF((current) => ({ ...current, target_id: '' }));
    }
    try {
      const list = await getFindings({ project_id: projectId });
      if (requestRef.current !== requestId) return;
      if (!Array.isArray(list)) throw new Error('The findings service returned an invalid response.');
      setLoadError(null);
      setItems(list);
      itemsProjectRef.current = projectId;
      setItemsProject(projectId);
      setOpen((current) => current ? list.find((x) => x.id === current.id) || null : null);
    } catch (e) {
      if (requestRef.current !== requestId) return;
      // HTTP 400/403/500/503 responses all mean unavailable findings, never a
      // valid empty queue. Preserve stale background data but keep a retryable
      // warning until a request actually succeeds.
      setLoadError(e);
      if (itemsProjectRef.current !== projectId) {
        itemsProjectRef.current = projectId;
        setItemsProject(projectId);
        setItems([]);
      }
    } finally {
      if (requestRef.current === requestId) setLoading(false);
    }
  }, [projectId]);

  const loadTargets = useCallback(async () => {
    const requestId = ++targetsRequestRef.current;
    if (!projectId) {
      targetsProjectRef.current = '';
      setTargets([]);
      setTargetsError(null);
      return;
    }
    if (targetsProjectRef.current !== projectId) setTargets([]);
    try {
      const list = await getTargets(projectId);
      if (targetsRequestRef.current !== requestId) return;
      if (!Array.isArray(list)) throw new Error('The target registry returned an invalid response.');
      targetsProjectRef.current = projectId;
      setTargets(list);
      setTargetsError(null);
    } catch (e) {
      if (targetsRequestRef.current !== requestId) return;
      targetsProjectRef.current = projectId;
      setTargets([]);
      setTargetsError(e);
    }
  }, [projectId]);

  const refresh = () => { load(); loadTargets(); };
  useEffect(() => {
    load();
    loadTargets();
    return () => {
      requestRef.current += 1;
      targetsRequestRef.current += 1;
    };
  }, [load, loadTargets]);

  useEffect(() => {
    setF((current) => ({ ...current, status: queryStatus }));
  }, [queryStatus]);

  const currentItems = itemsProject === projectId ? items : [];
  const initialLoading = Boolean(projectId) && (loading || itemsProject !== projectId);
  const shown = useMemo(() => currentItems.filter((x) =>
    (!runFilter || x.last_seen_run_id === runFilter || x.fixed_in_run_id === runFilter) &&
    (!f.target_id || x.target_id === f.target_id) &&
    (!f.severity || x.severity === f.severity) &&
    findingMatchesStatus(x, f.status) &&
    (!f.q || `${x.id} ${x.number || ''} ${x.title} ${x.category} ${x.test_id || ''} ${x.check_id || ''}`.toLowerCase().includes(f.q.toLowerCase()))
  ), [currentItems, f, runFilter]);
  const counts = useMemo(() => {
    const c = {};
    currentItems.filter((x) => !CLOSED_STATUSES.has(x.status))
      .forEach((x) => { c[x.severity] = (c[x.severity] || 0) + 1; });
    return c;
  }, [currentItems]);
  const pageCount = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
  const safePage = Math.min(page, pageCount);
  const pageItems = useMemo(
    () => shown.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE),
    [shown, safePage]
  );

  useEffect(() => { setPage(1); }, [projectId, runFilter, f.target_id, f.severity, f.status, f.q]);
  useEffect(() => { setPage((current) => Math.min(current, pageCount)); }, [pageCount]);

  return (
    <div>
      <div className="page-title-row">
        <div>
          <h2><FiAlertTriangle /> Findings & Evidence</h2>
          <p>One finding per target and test. Re-scanning updates it; when a retest no longer reproduces it, it is marked fixed automatically.</p>
        </div>
        <div className="row">
          <ProjectPicker />
          <button className="btn btn-ghost" onClick={refresh} aria-label="Refresh findings"><FiRefreshCw /></button>
        </div>
      </div>
      {loadError && (
        <div className="callout warn mb-2" role="alert">
          <b>{loadError.storageUnavailable ? 'Audit storage unavailable.' : isEngineOutage(loadError) ? 'Audit engine unavailable.' : 'Findings data unavailable.'}</b>{' '}
          {loadError.message || 'Findings could not be loaded; this is not an empty result.'}
          <div className="mt-1"><button type="button" className="btn btn-secondary btn-sm" onClick={load} disabled={loading}><FiRefreshCw /> Retry findings</button></div>
        </div>
      )}
      {targetsError && (
        <div className="callout warn mb-2" role="alert">
          <b>Target filters unavailable.</b> {targetsError.message || 'Targets could not be loaded.'}
          <div className="mt-1"><button type="button" className="btn btn-secondary btn-sm" onClick={loadTargets}><FiRefreshCw /> Retry targets</button></div>
        </div>
      )}
      {!projectId ? <NoProject /> : (
        <>
          <div className="muted small mb-1">Open findings by severity</div>
          <div className="grid-4 mb-2" style={{ gridTemplateColumns: 'repeat(5, 1fr)' }}>
            {SEVERITIES.map((s) => (
              <div key={s} className="stats-card clickable" onClick={() => setF({ ...f, severity: f.severity === s ? '' : s })}
                style={{ borderColor: f.severity === s ? 'var(--accent-cyan)' : undefined }}>
                <div className="stats-info"><div className="stats-label">{s}</div><div className="stats-value">{counts[s] || 0}</div></div>
              </div>
            ))}
          </div>
          <div className="mb-2"><SevBar counts={counts} /></div>
          <div className="filter-bar">
            <div className="form-input-group" style={{ position: 'relative', flex: 1, minWidth: 220 }}>
              <FiSearch style={{ position: 'absolute', left: 10, top: 11, color: 'var(--text-muted)' }} />
              <input className="form-input" style={{ paddingLeft: 32 }} placeholder="Search id, title, test…" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} />
            </div>
            <Select style={{ width: 200 }} value={f.target_id} onChange={(e) => setF({ ...f, target_id: e.target.value })}>
              <option value="">All targets</option>
              {targets.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </Select>
            <Select style={{ width: 170 }} value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}>
              <option value="active">Open + confirmed</option>
              <option value="all">All statuses</option>
              {STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
            </Select>
            {runFilter && <span className="badge badge-cyan">run {runFilter}</span>}
          </div>
          <div className="card">
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Severity</th><th>Finding</th><th>Target</th><th>Check / Frameworks</th><th>Exploitability</th><th>Status / Retest</th></tr></thead>
                <tbody>
                  {initialLoading && <tr><td colSpan={6} className="empty-inline">Loading findings…</td></tr>}
                  {!initialLoading && !loadError && !shown.length && <tr><td colSpan={6} className="empty-inline">No findings match.</td></tr>}
                  {!initialLoading && loadError && !currentItems.length && <tr><td colSpan={6} className="empty-inline">Findings are unavailable. Retry the request above; no empty queue has been substituted.</td></tr>}
                  {!initialLoading && pageItems.map((x, idx) => {
                    const fwBadges = summarizeFrameworks(x);
                    const fid = x.report_number || x.number || `F${String((safePage - 1) * PAGE_SIZE + idx + 1).padStart(3, '0')}`;
                    const checkRef = x.checklist_id || x.check_id || x.test_id || x.category;
                    const retest = x.retest_result || (x.status === 'fixed' ? 'Fixed' : 'Not Tested');
                    return (
                      <tr key={x.id} className="clickable" onClick={() => setOpen(x)}>
                        <td><Sev value={x.severity} /></td>
                        <td className="wrap">
                          <div style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{fid} · {x.title}</div>
                          <div className="muted small mono">{x.id} · {x.assessment_mode || 'grey-box'}</div>
                        </td>
                        <td className="small">{x.target_name}</td>
                        <td className="wrap small">
                          <div><span className="tag tag-cyan mono">{checkRef}</span> {x.category && <span className="muted mono">{x.category}</span>}</div>
                          {fwBadges.length > 0 && <div className="muted" style={{ marginTop: 4, fontSize: 11 }}>{fwBadges.join(' · ')}</div>}
                        </td>
                        <td className="small">{x.exploitability || '—'}</td>
                        <td className="small">
                          <div>{isUnconfirmedFinding(x) ? <span className="verdict verdict-needs_review">Inconclusive</span> : STATUS_LABEL[x.status] || x.status}</div>
                          <div className="muted" style={{ fontSize: 11 }}>Retest: {retest}</div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {!initialLoading && shown.length > 0 && (
              <div className="row" style={{ justifyContent: 'flex-end', padding: 12, gap: 10 }}>
                <span className="muted small" aria-live="polite">
                  Page {safePage} of {pageCount} · {shown.length} finding{shown.length === 1 ? '' : 's'}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() => setPage(Math.max(1, safePage - 1))}
                  disabled={safePage === 1}
                  aria-label="Previous findings page"
                >Previous</button>
                <button
                  type="button"
                  className="btn btn-ghost btn-xs"
                  onClick={() => setPage(Math.min(pageCount, safePage + 1))}
                  disabled={safePage === pageCount}
                  aria-label="Next findings page"
                >Next</button>
              </div>
            )}
          </div>
        </>
      )}
      {open && <FindingDrawer finding={open} onClose={() => setOpen(null)} onChanged={() => { setOpen(null); load(); }} />}
    </div>
  );
}
