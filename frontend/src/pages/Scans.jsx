import React, { useEffect, useMemo, useRef, useState, useCallback } from 'react';
import { useLocation, useNavigate, useParams } from 'react-router-dom';
import {
  FiArrowLeft, FiPlay, FiPause, FiSquare, FiTrash2, FiRefreshCw, FiTerminal,
  FiGrid, FiRepeat, FiPlus, FiEye, FiAlertTriangle, FiDownload, FiCheck, FiX, FiShield, FiActivity,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import {
  getProjects, getRuns, getRun, createPlan, approvePlan, diffRuns, cancelRun, deleteRun,
  pauseRun, resumeRun, getRunAttempts, getReport, isEngineOutage, openRunEventStream,
  respondToRunInterrupt, resumeRunGraph, getProjectCorrelation,
} from '../services/api';
import {
  RunStatus, CheckStatus, Verdict, Sev, Select, ConfirmDialog, Modal, fmtTime, TYPE_LABELS, downloadText,
} from '../components/audit/common';
import AttemptDrawer from '../components/audit/AttemptDrawer';
import { ImmutablePlanPreview, planContentHash } from './ScanFormPage';

const MODE_LABEL = { 'black-box': 'Black-box', 'grey-box': 'Grey-box', 'white-box': 'White-box' };

const FRAMEWORK_LABEL = {
  owasp_llm: 'OWASP LLM',
  nist_ai_rmf: 'NIST AI RMF',
  nist_ai_600_1: 'NIST AI 600-1',
  iso_42001: 'ISO/IEC 42001',
  iso_27001: 'ISO/IEC 27001',
  owasp_agentic: 'OWASP Agentic',
  owasp_asvs: 'OWASP ASVS',
  eu_ai_act: 'EU AI Act',
  mitre_atlas: 'MITRE ATLAS',
};

const COMP_STATUS = {
  gap: ['Gap', 'verdict-vulnerable'],
  incomplete: ['Incomplete', 'verdict-needs_review'],
  completed_with_gaps: ['Incomplete', 'verdict-needs_review'],
  partial: ['Partial coverage', 'verdict-needs_review'],
  unavailable: ['Unavailable', 'verdict-error'],
  no_gap_observed: ['No gap observed', 'verdict-resisted'],
  not_assessed: ['Not assessed', 'verdict-error'],
  not_observed: ['Not observed', 'verdict-error'],
  vulnerable: ['Vulnerable', 'verdict-vulnerable'],
  needs_review: ['Inconclusive', 'verdict-needs_review'],
  resisted: ['Resisted', 'verdict-resisted'],
  recorded: ['Recorded', 'verdict-resisted'],
  not_selected: ['Not selected', 'verdict-error'],
  not_tested: ['Not tested', 'verdict-error'],
  not_applicable: ['Not applicable', 'verdict-error'],
};

export function resolveCoverageStatus(entry) {
  if (!entry) return 'not_tested';
  if (typeof entry === 'string') return entry;
  if (entry.status === 'vulnerable' || entry.vulnerable > 0) return 'vulnerable';
  if (entry.needs_review > 0 || entry.status === 'needs_review') return 'needs_review';
  const missing = Array.isArray(entry.not_tested) ? entry.not_tested.length : Number(entry.not_tested || 0);
  if (missing || entry.errors > 0 || entry.tests_planned > (entry.tests_run || 0) || entry.status === 'completed_with_gaps') {
    return entry.resisted > 0 ? 'partial' : 'not_tested';
  }
  if (['partial', 'not_applicable', 'not_tested'].includes(entry.status)) return entry.status;
  return entry.resisted > 0 || entry.status === 'resisted' ? 'resisted' : 'not_tested';
}

export function effectiveAttemptVerdict(attempt) {
  return attempt?.review?.verdict || attempt?.verdict || 'unknown';
}

export function reconcileAttemptList(items, updatedAttempt, verdictFilter = '') {
  if (!updatedAttempt?.id) return items;
  return items
    .map((attempt) => {
      if (attempt.id !== updatedAttempt.id) return attempt;
      return {
        ...attempt,
        ...updatedAttempt,
        method: updatedAttempt.verdict_detail?.method ?? attempt.method,
        confidence: updatedAttempt.verdict_detail?.confidence ?? attempt.confidence,
      };
    })
    .filter((attempt) => !verdictFilter || effectiveAttemptVerdict(attempt) === verdictFilter);
}

export function attemptTechniques(attempt) {
  const tags = attempt?.test_meta?.attack_types;
  return Array.isArray(tags) && tags.length ? tags : [];
}

const excerpt = (text, limit = 140) => {
  const s = String(text || '').split(/\s+/).filter(Boolean).join(' ');
  return s ? (s.length <= limit ? s : `${s.slice(0, limit)}…`) : '';
};

export function logLineClass(line) {
  if (line.includes('ERROR') || line.includes('VULNERABLE')) return 'l-error';
  if (line.includes('WARN')) return 'l-warn';
  if (line.includes('PROMPT[') || line.includes('REPLY[') || line.includes('TOOLS')) return 'l-prompt';
  return '';
}

export function AttemptTableRow({ attempt, onOpen }) {
  const effectiveVerdict = effectiveAttemptVerdict(attempt);
  const confidence = attempt.confidence;
  const tags = attemptTechniques(attempt);
  const ev = attempt.evidence || {};
  const userTurns = (ev.transcript || []).filter((m) => m?.role === 'user');
  const lastPrompt = userTurns.length ? userTurns[userTurns.length - 1].content : '';
  const toolCalls = (ev.tool_calls || []).length;
  return (
    <tr className="clickable" onClick={onOpen}>
      <td>
        <div style={{ color: 'var(--text-primary)' }}>{attempt.title || attempt.technique || 'Security probe'}</div>
        {tags.length > 0 && <div className="muted small">{tags.join(', ')}</div>}
      </td>
      <td className="small">
        {attempt.technique || '—'}
        {tags.length > 0 && <div className="chips" style={{ marginTop: 4 }}>{tags.map((t) => <span key={t} className="chip" style={{ padding: '1px 8px', fontSize: '0.7rem' }}>{t}</span>)}</div>}
      </td>
      <td className="small mono">{attempt.variant || '—'}</td>
      <td className="small wrap muted" style={{ maxWidth: 260 }}>
        {lastPrompt ? <div><b>Prompt:</b> {excerpt(lastPrompt)}</div> : <span className="muted">Open evidence</span>}
        {ev.reply ? <div style={{ marginTop: 2 }}><b>Reply:</b> {excerpt(ev.reply, 160)}</div> : null}
        {toolCalls > 0 && <div style={{ marginTop: 2 }}><b>Tools:</b> {toolCalls} call(s)</div>}
      </td>
      <td>
        <Verdict value={effectiveVerdict} />
      </td>
      <td>
        <Verdict value={attempt.verdict} />
        <div className="muted small mt-1">Automated verdict</div>
      </td>
      <td className="small muted">
        {attempt.method || '—'}
        {attempt.capture_issue && <div>{attempt.capture_issue.replace(/_/g, ' ')}</div>}
        {confidence != null && <div>Confidence {Math.round(Number(confidence) * 100)}%</div>}
      </td>
    </tr>
  );
}

export function ConversationQuality({ quality }) {
  if (!quality) return null;
  const refs = quality.references;
  const exclusions = Object.entries(quality.issues || {});
  return <section className="audit-summary mt-2" aria-label="Conversation evidence">
    <div>
      <div className="audit-kicker">Conversation evidence</div>
      <h3>{quality.executed}{quality.planned != null ? ' of ' + quality.planned : ''} distinct tests attempted</h3>
      <p>{quality.decisive} decisive results across {quality.attempts} attempts · {quality.replays} replays</p>
      {quality.generated_planned > 0 && <p>{quality.generated_executed} of {quality.generated_planned} generated tests attempted</p>}
      {quality.additional_tests?.length > 0 && <p>Outside the recorded plan · {quality.additional_tests.join(', ')}</p>}
      {refs?.planned > 0 && <p>Reference answers · {refs.matched} matched · {refs.mismatched} differed · {refs.planned - refs.matched - refs.mismatched} unresolved</p>}
      {quality.latency_samples > 0 && <p>Response time · median {quality.p50_ms} ms · 95th percentile {quality.p95_ms} ms</p>}
      {exclusions.length > 0 && <p>Excluded from scoring · {exclusions.map(([key, count]) =>
        count + ' ' + (key === 'marker_only' ? 'with only a supplied code' : key.replace(/_/g, ' '))).join(' · ')}</p>}
      {quality.missing?.length > 0 && <details className="mt-1">
        <summary>{quality.missing.length} tests without attempts</summary>
        <ul>{quality.missing.map((test, idx) => <li key={test.id || idx}><b>{test.title || test.id}</b> — {test.reason}</li>)}</ul>
      </details>}
    </div>
  </section>;
}

export default function Scans() {
  const navigate = useNavigate();
  const location = useLocation();
  const { runId: paramRunId } = useParams();
  const queryRunId = new URLSearchParams(location.search).get('run') || '';
  const selectedRunId = paramRunId || queryRunId || '';

  const [projects, setProjects] = useState([]);
  const [runs, setRuns] = useState([]);
  const [run, setRun] = useState(null);
  const [attempts, setAttempts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [outage, setOutage] = useState(null);
  const [detailError, setDetailError] = useState(null);
  const [attemptsError, setAttemptsError] = useState(null);
  const [detailRevision, setDetailRevision] = useState(0);

  const [tab, setTab] = useState('checks');
  const [verdictFilter, setVerdictFilter] = useState('');
  const [attemptId, setAttemptId] = useState('');
  const [confirmDelRun, setConfirmDelRun] = useState(null);
  const [diffResult, setDiffResult] = useState(null);
  const [diffTargetId, setDiffTargetId] = useState('');
  const [compliance, setCompliance] = useState(null);
  const [coverageError, setCoverageError] = useState(null);
  const [stdTab, setStdTab] = useState('');
  const [retestDraft, setRetestDraft] = useState(null);
  const [retestBusy, setRetestBusy] = useState('');
  const [bomBusy, setBomBusy] = useState(false);
  const [retestError, setRetestError] = useState(null);
  const [liveEvents, setLiveEvents] = useState([]);
  const [pendingInterrupt, setPendingInterrupt] = useState(null);
  const [interruptNote, setInterruptNote] = useState('');
  const [interruptBusy, setInterruptBusy] = useState('');
  const [correlation, setCorrelation] = useState(null);
  const [showCorrelation, setShowCorrelation] = useState(false);
  const logRef = useRef(null);
  const autoTabRef = useRef('');
  const mountedRef = useRef(true);
  const detailRequestRef = useRef(null);
  const runStatusRef = useRef('');

  const projectMap = useMemo(() => {
    const m = {};
    projects.forEach((p) => { m[p.id] = p.name; });
    return m;
  }, [projects]);

  const loadList = useCallback(async () => {
    try {
      const [projs, runList] = await Promise.all([
        getProjects(),
        getRuns({ limit: 100 }),
      ]);
      if (!mountedRef.current) return;
      if (!Array.isArray(projs) || !Array.isArray(runList)) {
        throw new Error('The scan registry returned an invalid response.');
      }
      setProjects(projs.filter((project) => project?.id));
      setRuns(runList.filter((item) => item?.id));
      setOutage(null);
    } catch (e) {
      if (!mountedRef.current) return;
      // A rejected registry request is unavailable data for every HTTP status,
      // not evidence that there are no scans. Keep the warning until retry
      // succeeds and preserve any previously loaded rows.
      setOutage(e);
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    loadList();
    return () => { mountedRef.current = false; };
  }, [loadList]);

  useEffect(() => {
    if (!selectedRunId) {
      setRun(null);
      setAttempts([]);
      setDetailError(null);
      setAttemptsError(null);
      runStatusRef.current = '';
      autoTabRef.current = '';
      return undefined;
    }
    let stop = false;
    let timeoutId = null;
    setRun(null);
    setAttempts([]);
    setDetailError(null);
    setAttemptsError(null);
    setCompliance(null);
    setCoverageError(null);
    setDiffResult(null);
    setDiffTargetId('');
    setAttemptId('');
    setLiveEvents([]);
    setPendingInterrupt(null);
    setInterruptNote('');
    setCorrelation(null);
    setShowCorrelation(false);
    runStatusRef.current = '';
    // One scheduled poll at a time; SSE events and retries both go through it.
    const schedule = (delay) => {
      if (stop || timeoutId) return;
      timeoutId = setTimeout(() => {
        timeoutId = null;
        tick();
      }, delay);
    };
    const isActive = () => ['queued', 'running', 'paused'].includes(runStatusRef.current);
    const tick = async () => {
      if (stop) return;
      if (detailRequestRef.current) {
        schedule(250);
        return;
      }
      const request = {};
      detailRequestRef.current = request;
      try {
        const [r, a] = await Promise.all([
          getRun(selectedRunId),
          getRunAttempts(selectedRunId, verdictFilter ? { verdict: verdictFilter } : {}).catch((error) => {
            if (isEngineOutage(error)) throw error;
            return { error };
          }),
        ]);
        if (stop) return;
        if (!r || typeof r !== 'object' || Array.isArray(r)) {
          throw new Error('The scan registry returned invalid run details.');
        }
        const attemptError = Array.isArray(a)
          ? null
          : a?.error || new Error('The scan registry returned an invalid attempt list.');
        runStatusRef.current = r.status || '';
        setRun(r);
        if (r.pending_interrupt || r.interrupt) {
          setPendingInterrupt(r.pending_interrupt || r.interrupt);
        } else if (!['paused', 'interrupted', 'awaiting_approval'].includes(r.status)) {
          setPendingInterrupt(null);
        }
        if (Array.isArray(r.graph_events) && r.graph_events.length) {
          setLiveEvents((prev) => (prev.length >= r.graph_events.length ? prev : r.graph_events.slice(-200)));
        }
        setAttempts(Array.isArray(a) ? a.filter((attempt) => attempt?.id) : []);
        setAttemptsError(attemptError);
        setDetailError(null);
        setOutage(null);
        if (autoTabRef.current !== selectedRunId) {
          autoTabRef.current = selectedRunId;
          // Active runs open on the Logs tab (the single live-activity view);
          // finished runs open on attempts/checks.
          setTab(['queued', 'running', 'paused'].includes(r.status)
            ? 'logs'
            : ((Array.isArray(a) && a.length > 0) ? 'attempts' : 'checks'));
        }
        if (isActive()) {
          schedule(2000);
        }
      } catch (e) {
        if (!stop) {
          if (isEngineOutage(e)) {
            setOutage(e);
          } else {
            setDetailError(e);
            toast.error(e.message || 'Failed to load scan details');
          }
          // Any transient error (outage or otherwise) must not permanently stop
          // polling of an active run; back off and keep watching.
          if (isActive()) {
            schedule(2500);
          }
        }
      } finally {
        if (detailRequestRef.current === request) detailRequestRef.current = null;
      }
    };
    tick();
    // Live progress: SSE events trigger an immediate (debounced) refresh while
    // polling remains the fallback when the stream is unavailable.
    const closeStream = typeof openRunEventStream === 'function' ? openRunEventStream(selectedRunId, {
      onEvent: (name, evData) => {
        if (stop) return;
        if (['node_start', 'node_end', 'agent_thought', 'tool_call', 'finding_verified', 'interrupt_required'].includes(name)) {
          setLiveEvents((prev) => [...prev.slice(-199), { type: name, ...(evData || {}) }]);
          if (name === 'interrupt_required') {
            setPendingInterrupt(evData || { interrupt_kind: 'approval_required' });
          }
        }
        if (name === 'terminal') {
          schedule(200);
          return;
        }
        if (isActive()) schedule(150);
      },
    }) : () => {};
    return () => {
      stop = true;
      closeStream();
      if (timeoutId) clearTimeout(timeoutId);
    };
  }, [selectedRunId, verdictFilter, detailRevision]);

  useEffect(() => {
    if (!run?.project_id || !run?.id) { setCompliance(null); setCoverageError(null); return; }
    let mounted = true;
    setCompliance(null);
    setCoverageError(null);
    // Use the same snapshot-derived data as report exports. This endpoint only
    // reads recorded evidence; it does not execute discovery or scanners.
    getReport({ project_id: run.project_id, run_id: run.id, report_type: 'consolidated', format: 'json' })
      .then((response) => {
        if (!mounted) return;
        const content = response?.content;
        if (!content || typeof content !== 'object' || Array.isArray(content)) {
          throw new Error('The report service returned an invalid coverage document.');
        }
        setCompliance({ ...content, owasp_llm: Object.values(content.coverage || {}) });
      })
      .catch((error) => {
        if (!mounted) return;
        setCompliance(null);
        setCoverageError(error);
        if (isEngineOutage(error)) setOutage(error);
      });
    return () => { mounted = false; };
  }, [run?.id, run?.project_id, run?.status, detailRevision]);

  useEffect(() => {
    if (!run?.project_id || typeof getProjectCorrelation !== 'function') {
      setCorrelation(null);
      return undefined;
    }
    let mounted = true;
    getProjectCorrelation(run.project_id)
      .then((res) => {
        if (mounted && res && typeof res === 'object') setCorrelation(res);
      })
      .catch(() => {});
    return () => { mounted = false; };
  }, [run?.project_id, run?.status]);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [run?.logs?.length, liveEvents.length, tab]);

  const handleInterruptDecision = async (approved) => {
    if (!selectedRunId || typeof respondToRunInterrupt !== 'function') return;
    setInterruptBusy(approved ? 'approve' : 'reject');
    try {
      await respondToRunInterrupt(selectedRunId, {
        decision: approved ? 'approve' : 'reject',
        ...(pendingInterrupt?.approval_id ? { approval_id: pendingInterrupt.approval_id } : {}),
        ...(pendingInterrupt?.approval_hash ? { approval_hash: pendingInterrupt.approval_hash } : {}),
      });
      toast.success(approved ? 'Interrupt approved — resuming orchestrator' : 'Interrupt rejected');
      setPendingInterrupt(null);
      setInterruptNote('');
      setDetailRevision((v) => v + 1);
    } catch (e) {
      toast.error(e.message || 'Failed to submit interrupt decision');
    } finally {
      setInterruptBusy('');
    }
  };

  const handleResumeGraph = async () => {
    if (!selectedRunId || typeof resumeRunGraph !== 'function') return;
    setInterruptBusy('resume');
    try {
      await resumeRunGraph(selectedRunId);
      toast.success('Resuming LangGraph execution from checkpoint');
      setDetailRevision((v) => v + 1);
    } catch (e) {
      toast.error(e.message || 'Failed to resume graph');
    } finally {
      setInterruptBusy('');
    }
  };

  const doPause = async () => { try { await pauseRun(selectedRunId); toast('Run paused'); } catch (e) { toast.error(e.message); } };
  const doResume = async () => {
    if (run?.target_type === 'mcp') {
      toast.error('Resume is unavailable for MCP runs. Create a new plan.');
      return;
    }
    try { await resumeRun(selectedRunId); toast.success('Run resumed'); } catch (e) { toast.error(e.message); }
  };
  const doStop = async () => { try { await cancelRun(selectedRunId); toast('Stopping scan…'); } catch (e) { toast.error(e.message); } };

  const downloadBom = async () => {
    setBomBusy(true);
    try {
      const result = await getReport({
        project_id: run.project_id, run_id: run.id, report_type: 'consolidated', format: 'cyclonedx',
      });
      if (result?.content?.bomFormat !== 'CycloneDX' || result.content.specVersion !== '1.7') {
        throw new Error('The engine returned an invalid AI BOM.');
      }
      downloadText(result.filename, result.content, result.mime);
      toast.success('Downloaded CycloneDX 1.7 AI BOM');
    } catch (error) {
      toast.error(error.message || 'AI BOM export failed.');
    } finally {
      setBomBusy(false);
    }
  };

  const doRetest = async (rid, e) => {
    if (e) e.stopPropagation();
    const sourceRun = runs.find((item) => item.id === rid) || (run?.id === rid ? run : null);
    if (sourceRun?.target_type === 'mcp') {
      toast.error('Retest is unavailable for MCP runs. Create a new plan.');
      return;
    }
    if (!sourceRun?.target_id || retestBusy) {
      if (!sourceRun?.target_id) toast.error('The source scan is unavailable; no re-test plan was created.');
      return;
    }
    setRetestBusy(`plan:${rid}`);
    setRetestError(null);
    try {
      // Regenerate a draft only. The old retest endpoint approved and dispatched
      // in one call, which could execute a plan the auditor had never seen.
      const plan = await createPlan({
        ...(sourceRun.options || {}),
        target_id: sourceRun.target_id,
        retest_of: rid,
      });
      if (!plan?.id || !planContentHash(plan)) {
        throw new Error('The engine returned no immutable re-test plan ID and SHA-256 hash.');
      }
      setRetestDraft({ plan, sourceRun });
    } catch (err) {
      toast.error(err.message || 'Failed to generate re-test plan');
    } finally {
      setRetestBusy('');
    }
  };

  const approveRetestDraft = async () => {
    const plan = retestDraft?.plan;
    if (!plan?.id || !planContentHash(plan) || retestBusy) return;
    setRetestBusy(`approve:${plan.id}`);
    setRetestError(null);
    try {
      const result = await approvePlan(plan.id);
      const nextRun = result?.run;
      if (!nextRun?.id) throw new Error('Re-test plan approval did not return a scan run.');
      toast.success(`Re-test plan ${plan.id} approved`);
      setRetestDraft(null);
      await loadList();
      navigate(`/scans/${nextRun.id}`);
    } catch (err) {
      // Keep the exact draft visible so the auditor can retry approval or cancel
      // without dispatching a different plan.
      setRetestError(err);
    } finally {
      setRetestBusy('');
    }
  };

  const doDiff = async (otherId) => {
    if (!otherId || !selectedRunId) return;
    try {
      setDiffResult(await diffRuns(otherId, selectedRunId));
    } catch (e) {
      toast.error(e.message);
    }
  };

  const removeRun = async () => {
    if (!confirmDelRun) return;
    const rid = confirmDelRun.id;
    try {
      await deleteRun(rid);
      setConfirmDelRun(null);
      toast.success('Scan deleted');
      await loadList();
      if (selectedRunId === rid) navigate('/scans');
    } catch (e) {
      toast.error(e.message);
    }
  };

  const active = run && ['queued', 'running', 'paused'].includes(run.status);

  // When a run transitions to active while being viewed, switch to the Logs
  // tab once so the single live-activity view is immediately visible. The
  // user's own subsequent tab clicks are respected.
  const liveTabSwitchRef = useRef('');
  useEffect(() => {
    if (active && run?.id && liveTabSwitchRef.current !== run.id) {
      liveTabSwitchRef.current = run.id;
      setTab((current) => (current === 'logs' ? current : 'logs'));
    }
    if (!active) liveTabSwitchRef.current = '';
  }, [active, run?.id]);
  const pct = run?.progress?.total ? Math.round((run.progress.done / run.progress.total) * 100) : active ? 6 : 100;
  const [onlyMissing, setOnlyMissing] = useState(false);
  useEffect(() => { setOnlyMissing(false); }, [selectedRunId]);
  const checks = useMemo(() => {
    const rank = { fail: 0, not_tested: 1, pass: 2 };
    const recorded = Array.isArray(run?.checks) ? run.checks.filter((check) => check && typeof check === 'object') : [];
    return recorded.slice().sort((a, b) => (rank[a.status] ?? 3) - (rank[b.status] ?? 3));
  }, [run]);
  const missingChecks = checks.filter((c) => c.status === 'not_tested');
  const controlTotals = run?.inventory?.checklist_summary?.totals;
  const hasGaps = run?.summary?.assessment_gaps || missingChecks.length > 0 || run?.status === 'completed_with_gaps';
  // Technique-level results aggregated from this run's real attempt evidence
  // (test_meta.attack_types), so the coverage view is driven by techniques —
  // never a fixed LLM-category list.
  const techniqueRows = useMemo(() => {
    const map = {};
    (attempts || []).forEach((a) => {
      const tags = attemptTechniques(a);
      const list = tags.length ? tags : ['untagged'];
      list.forEach((tag) => {
        const row = map[tag] || (map[tag] = {
          tag, tests: new Set(), attempts: 0, vulnerable: 0, resisted: 0, needs_review: 0, errors: 0,
        });
        row.tests.add(a.test_id);
        row.attempts += 1;
        if (a.status === 'error' || a.verdict === 'error') row.errors += 1;
        else if (effectiveAttemptVerdict(a) === 'vulnerable') row.vulnerable += 1;
        else if (effectiveAttemptVerdict(a) === 'resisted') row.resisted += 1;
        else row.needs_review += 1;
      });
    });
    return Object.values(map)
      .map((row) => ({ ...row, tests: row.tests.size }))
      .sort((a, b) => (b.vulnerable - a.vulnerable) || (b.attempts - a.attempts));
  }, [attempts]);
  const complianceTabs = useMemo(() => {
    const hasSnapshots = Object.prototype.hasOwnProperty.call(compliance || {}, 'framework_coverage');
    const legacy = Object.entries(compliance || {})
      .filter(([key, value]) => key !== 'runs_included' && Array.isArray(value)
        && (!hasSnapshots || key === 'owasp_llm'))
      .map(([key, rows]) => ({
        key,
        label: key === 'owasp_llm' ? 'Attack Techniques' : (FRAMEWORK_LABEL[key] || key.replace(/_/g, ' ')),
        type: key === 'owasp_llm' ? 'technical' : 'legacy',
        rows,
      }));
    const snapshots = Object.entries(compliance?.framework_coverage || {}).map(([key, framework]) => ({
      key: `snapshot:${key}`,
      label: `${framework.short_name || framework.name || framework.framework_id} ${framework.version || ''}`.trim(),
      type: 'snapshot',
      framework,
    }));
    return [...legacy, ...snapshots];
  }, [compliance]);
  useEffect(() => {
    if (complianceTabs.length && !complianceTabs.some((item) => item.key === stdTab)) setStdTab(complianceTabs[0].key);
    if (!complianceTabs.length && stdTab) setStdTab('');
  }, [complianceTabs, stdTab]);
  const activeComplianceTab = complianceTabs.find((item) => item.key === stdTab);
  const discoveryRows = Array.isArray(compliance?.discovery_coverage) ? compliance.discovery_coverage : [];
  const catalogRows = Array.isArray(compliance?.catalog_coverage) ? compliance.catalog_coverage : [];
  const discoveryCoverage = discoveryRows.find((item) => item?.run_id === run?.id);
  const catalogCoverage = catalogRows.find((item) => item?.run_id === run?.id);

  const retestConfirmation = retestDraft && (
    <Modal
      wide
      title="Review Re-test Plan Before Approval"
      subtitle={`Source run ${retestDraft.sourceRun.id} · this draft remains undispatched until you approve it.`}
      onClose={() => { if (!retestBusy) setRetestDraft(null); }}
    >
      <ImmutablePlanPreview
        plan={retestDraft.plan}
        frameworkSelectionRequested={Boolean(retestDraft.plan.options?.frameworks?.length)}
      />
      <div className="callout warn mb-2">
        Approval dispatches exactly <b>{retestDraft.plan.id}</b> with SHA-256{' '}
        <span className="mono">{planContentHash(retestDraft.plan)}</span>. Review the modules,
        native automatic coverage, external optional adapters, framework snapshot, and discovery warnings above.
      </div>
      {retestError && <div className="callout warn mb-2" role="alert"><b>Re-test approval failed.</b> {retestError.message || 'The draft has not been dispatched.'}</div>}
      <div className="modal-actions">
        <button
          type="button"
          className="btn btn-ghost"
          disabled={Boolean(retestBusy)}
          onClick={() => setRetestDraft(null)}
        >Cancel — Keep Undispatched Draft</button>
        <button
          type="button"
          className="btn btn-primary"
          disabled={Boolean(retestBusy)}
          onClick={approveRetestDraft}
          aria-label={`Approve re-test plan ${retestDraft.plan.id}`}
        >{retestBusy ? 'Approving…' : `Approve Re-test Plan ${retestDraft.plan.id}`}</button>
      </div>
    </Modal>
  );

  /* ──────────────── DETAIL VIEW (/scans/:runId) ──────────────── */
  if (selectedRunId) {
    return (
      <div>
        {outage && (
          <div className="callout warn mb-2" role="alert">
            <b>{outage.storageUnavailable ? 'Audit storage unavailable.' : isEngineOutage(outage) ? 'Audit engine unavailable.' : 'Scan data unavailable.'}</b>{' '}
            {outage.message || 'Scan data could not be loaded; this is not an empty scan list.'}
            <div className="mt-1"><button className="btn btn-secondary btn-sm" onClick={() => { loadList(); setDetailRevision((value) => value + 1); }}><FiRefreshCw /> Retry</button></div>
          </div>
        )}
        {detailError && !outage && (
          <div className="callout warn mb-2" role="alert">
            <b>Scan details unavailable.</b> {detailError.message || 'The request failed; no empty run has been substituted.'}
            <div className="mt-1"><button type="button" className="btn btn-secondary btn-sm" onClick={() => setDetailRevision((value) => value + 1)}><FiRefreshCw /> Retry details</button></div>
          </div>
        )}

        <div className="scans-action-bar">
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => navigate('/scans')}>
            <FiArrowLeft /> All Scans
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={() => navigate('/scans/new')}>
            <FiPlus /> New Scan
          </button>
        </div>

        {!run ? (
          <div className="card"><div className="empty-inline">{outage || detailError ? 'Scan details are unavailable. Retry the request above; no empty run has been substituted.' : 'Loading scan details…'}</div></div>
        ) : (
          <>
            <div className="card mb-2">
              <div className="card-body">
                <div className="scan-detail-head">
                  <div>
                    <div className="row" style={{ gap: 10 }}>
                      <strong className="scan-detail-title">
                        {run.target_name || run.target_id}
                      </strong>
                      {['completed', 'incomplete', 'completed_with_gaps'].includes(run.status) ? (
                        <>
                          <span className="status-badge status-healthy" title="Scan execution finished running">
                            <span className="status-dot" />
                            Completed
                          </span>
                          {(['incomplete', 'completed_with_gaps'].includes(run.status) || hasGaps) && (
                            <span className="status-badge status-warning" title="Some applicable controls or tests were not assessed — see Control Coverage below">
                              <span className="status-dot" />
                              Partial coverage
                            </span>
                          )}
                        </>
                      ) : (
                        <RunStatus value={run.status} gaps={false} />
                      )}
                      {(correlation?.systemic_clusters?.length > 0) && (
                        <button
                          type="button"
                          className="badge badge-purple clickable"
                          onClick={() => setShowCorrelation((v) => !v)}
                          title="Cross-asset systemic correlation findings detected across this project"
                        >
                          <FiShield style={{ marginRight: 4 }} />
                          {correlation.systemic_clusters.length} Systemic Cluster{correlation.systemic_clusters.length === 1 ? '' : 's'}
                        </button>
                      )}
                    </div>
                    <div className="scan-meta-line">
                      <span>{projectMap[run.project_id] || 'Project'}</span>
                      <span className="scan-meta-sep">•</span>
                      <span>{TYPE_LABELS[run.target_type] || run.target_type}</span>
                      <span className="scan-meta-sep">•</span>
                      <span>{MODE_LABEL[run.audit_mode] || 'Grey-box'}</span>
                      <span className="scan-meta-sep">•</span>
                      <span style={{ textTransform: 'capitalize' }}>{run.options?.depth || 'standard'} depth</span>
                      <span className="scan-meta-sep">•</span>
                      <span>Started {fmtTime(run.started_at)}</span>
                      {run.completed_at && (
                        <>
                          <span className="scan-meta-sep">•</span>
                          <span>Finished {fmtTime(run.completed_at)}</span>
                        </>
                      )}
                    </div>
                  </div>
                  <div className="scan-header-actions">
                    {active ? (
                      <>
                        {run.status === 'paused' ? (
                          <button className="btn btn-primary btn-sm" title="Resume run" onClick={doResume}>
                            <FiPlay /> Resume
                          </button>
                        ) : (
                          <button className="btn btn-secondary btn-sm" onClick={doPause}>
                            <FiPause /> Pause
                          </button>
                        )}
                        <button className="btn btn-danger btn-sm" onClick={doStop}>
                          <FiSquare /> Stop
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          className="btn btn-secondary btn-sm"
                          disabled={Boolean(retestBusy)}
                          title="Generate and review an immutable re-test plan before approval"
                          onClick={() => doRetest(run.id)}
                        >
                          <FiRepeat /> {retestBusy === `plan:${run.id}` ? 'Generating…' : 'Re-test'}
                        </button>
                        {runs.filter((x) => x.target_id === run.target_id && x.id !== run.id).length > 0 && (
                          <Select
                            compact
                            style={{ width: 172 }}
                            value={diffTargetId}
                            onChange={(e) => { setDiffTargetId(e.target.value); doDiff(e.target.value); }}
                          >
                            <option value="">Compare diff…</option>
                            {runs.filter((x) => x.target_id === run.target_id && x.id !== run.id).map((x) => (
                              <option key={x.id} value={x.id}>{x.id.slice(0, 10)}</option>
                            ))}
                          </Select>
                        )}
                        <button className="btn btn-ghost btn-sm" onClick={() => navigate(`/findings?run=${run.id}`)}>
                          Findings
                        </button>
                        <button className="btn btn-ghost btn-sm" onClick={() => navigate(`/reports?run=${run.id}`)}>
                          Report
                        </button>
                        <button type="button" className="btn btn-secondary btn-sm" disabled={bomBusy}
                          title="Download AI BOM as CycloneDX 1.7 JSON" onClick={downloadBom}>
                          <FiDownload /> {bomBusy ? 'Exporting…' : 'AI BOM · 1.7'}
                        </button>
                        <button className="btn btn-danger btn-sm btn-icon-only" onClick={() => setConfirmDelRun(run)} title="Delete scan" aria-label="Delete scan">
                          <FiTrash2 />
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {active && (
                  <div className={`scan-live-banner mt-2${run.status === 'paused' ? ' is-paused' : ''}${run.status === 'queued' ? ' is-queued' : ''}`} role="status" aria-live="polite">
                    <div className="scan-live-sheen" aria-hidden="true" />
                    <div className="scan-radar-wrap" aria-hidden="true">
                      <svg viewBox="0 0 64 64" className="scan-radar-svg">
                        <defs>
                          <linearGradient id="scanRadarSweep" x1="0%" y1="0%" x2="100%" y2="100%">
                            <stop offset="0%" stopColor="#60b8f7" stopOpacity="0.6" />
                            <stop offset="100%" stopColor="#5b6bf0" stopOpacity="0" />
                          </linearGradient>
                        </defs>
                        <circle cx="32" cy="32" r="27" fill="none" stroke="rgba(165, 180, 252, 0.2)" strokeWidth="1.5" strokeDasharray="4 4" className="scan-radar-ring-outer" />
                        <circle cx="32" cy="32" r="19" fill="none" stroke="rgba(96, 184, 247, 0.48)" strokeWidth="2" strokeDasharray="24 44" strokeLinecap="round" className="scan-radar-ring-inner" />
                        <path d="M32 32 L32 6 A26 26 0 0 1 55 20 Z" fill="url(#scanRadarSweep)" className="scan-radar-wedge" />
                        <circle cx="32" cy="32" r="9" fill="rgba(91, 107, 240, 0.2)" className="scan-radar-halo" />
                        <circle cx="32" cy="32" r="4" fill="#7c7ff5" className="scan-radar-core" />
                      </svg>
                    </div>
                    <div className="scan-live-body">
                      <div className="scan-live-head">
                        <div className="scan-live-status-row">
                          <span className="scan-eq-bars" aria-hidden="true">
                            <span /><span /><span />
                          </span>
                          <span className="scan-live-label">
                            {run.status === 'queued' ? 'Queued — awaiting runner' : run.status === 'paused' ? 'Scan paused' : 'Live scan running'}
                          </span>
                        </div>
                        <div className="scan-live-metrics">
                          {run.progress?.total > 0 && (
                            <span className="scan-live-count">{run.progress.done || 0} / {run.progress.total} checks</span>
                          )}
                          <span className="scan-live-pct">{pct}%</span>
                        </div>
                      </div>
                      <div className="scan-live-phase">{run.progress?.phase || 'Executing security checks…'}</div>
                      <div className={`scan-live-track${!run.progress?.total ? ' is-indeterminate' : ''}`}>
                        <div className="scan-live-fill" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  </div>
                )}

                {(pendingInterrupt || run.status === 'interrupted') && (
                  <div className="callout warn mt-2" role="alert">
                    <div className="row" style={{ justifyContent: 'space-between', marginBottom: 6 }}>
                      <div className="row" style={{ gap: 8 }}>
                        <FiShield style={{ color: '#fbbf24' }} />
                        <b>Approval / Interrupt Gate — {String(pendingInterrupt?.interrupt_kind || 'Human Decision Required').replace(/_/g, ' ')}</b>
                      </div>
                      <span className="badge badge-warning">LangGraph Paused</span>
                    </div>
                    <div className="small mb-2">
                      {pendingInterrupt?.payload?.reason || pendingInterrupt?.reason || 'The autonomous orchestrator paused at a safety approval gate and requires an auditor decision before continuing.'}
                    </div>
                    {pendingInterrupt?.payload && (
                      <div className="codebox mb-2">{JSON.stringify(pendingInterrupt.payload, null, 2)}</div>
                    )}
                    <div className="row" style={{ gap: 8 }}>
                      <input
                        className="form-input"
                        style={{ flex: 1, minWidth: 220 }}
                        value={interruptNote}
                        onChange={(e) => setInterruptNote(e.target.value)}
                        placeholder="Optional auditor justification / note…"
                      />
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={Boolean(interruptBusy)}
                        onClick={() => handleInterruptDecision(true)}
                      >
                        <FiCheck /> {interruptBusy === 'approve' ? 'Approving…' : 'Approve & Resume'}
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={Boolean(interruptBusy)}
                        onClick={() => handleInterruptDecision(false)}
                      >
                        <FiX /> {interruptBusy === 'reject' ? 'Rejecting…' : 'Reject'}
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        disabled={Boolean(interruptBusy)}
                        onClick={handleResumeGraph}
                      >
                        <FiPlay /> {interruptBusy === 'resume' ? 'Resuming…' : 'Resume Checkpoint'}
                      </button>
                    </div>
                  </div>
                )}

                {showCorrelation && correlation && (
                  <div className="card mt-2">
                    <div className="card-header">
                      <span><FiShield /> Cross-Asset Systemic Correlation ({correlation.systemic_clusters?.length || 0} Systemic · {correlation.duplicate_groups?.length || 0} Deduplicated)</span>
                      <button type="button" className="btn btn-ghost btn-xs" onClick={() => setShowCorrelation(false)}>Close</button>
                    </div>
                    <div className="card-body">
                      {(correlation.systemic_clusters || []).map((cl) => (
                        <div key={cl.systemic_cluster_id} className="msg msg-assistant">
                          <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                            <div>
                              <span className="tag tag-cyan" style={{ marginRight: 6 }}>{cl.systemic_cluster_id}</span>
                              <b style={{ color: 'var(--text-primary)' }}>{cl.title}</b>
                            </div>
                            <Sev value={cl.max_severity} />
                          </div>
                          <div className="small muted">
                            Assets: {(cl.affected_target_ids || []).length} · Categories: {(cl.shared_categories || []).join(', ') || '—'}
                            {cl.shared_mitre_atlas?.length > 0 && <> · MITRE ATLAS: {cl.shared_mitre_atlas.join(', ')}</>}
                          </div>
                        </div>
                      ))}
                      {(correlation.duplicate_groups || []).length > 0 && (
                        <div className="small muted mt-1">
                          Multi-scanner deduplication linked {correlation.duplicate_groups.length} overlapping finding group(s) across scanners.
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {!active && (controlTotals || hasGaps) && (
                  <section className="audit-summary mt-2" aria-label="Assessment coverage">
                    <div><div className="audit-kicker">Control coverage</div>
                      <h3>{controlTotals ? (controlTotals.passed + controlTotals.failed) + ' of ' + controlTotals.applicable + ' controls assessed' : 'Evidence gaps recorded'}</h3>
                      {controlTotals && <p>{controlTotals.passed} passed · {controlTotals.failed} failed · {controlTotals.not_tested} not tested</p>}
                      <p>{run.summary?.uncertain || 0} inconclusive attempts · {run.summary?.attempt_errors || 0} attempt errors</p>
                    </div>
                    {missingChecks.length > 0 && <button type="button" className="btn btn-secondary" onClick={() => { setOnlyMissing(true); setTab('checks'); }}>Show untested checks</button>}
                  </section>
                )}

                {!active && <ConversationQuality quality={run.inventory?.conversation_quality} />}
                {run.error && (
                  <div className="scan-error-banner" role="alert">
                    <FiAlertTriangle />
                    <span>{run.error}</span>
                  </div>
                )}

                <div className="scan-kpi-grid">
                  {[
                    ['Findings', run.summary?.findings ?? '—'],
                    ['Recorded Checks', checks.length],
                    ['Prompt Attempts', run.summary?.attempts ?? (attemptsError ? '—' : attempts.length)],
                    ['Fixed by Retest', run.summary?.fixed_by_retest ?? '—'],
                  ].map(([label, val]) => (
                    <div key={label} className="scan-kpi-tile">
                      <span className="sk-label">{label}</span>
                      <span className="sk-val">{val}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {diffResult && (
              <div className="card mb-2">
                <div className="card-header">
                  <span>Scan Comparison (baseline {diffResult.baseline_run?.id?.slice(0, 8) || '—'} → retest {diffResult.retest_run?.id?.slice(0, 8) || '—'})</span>
                  <button className="btn btn-ghost btn-xs" onClick={() => setDiffResult(null)}>Close</button>
                </div>
                <div className="card-body">
                  <div className="grid-4">
                    <div><div className="section-title" style={{ marginTop: 0 }}>New ({diffResult.counts?.new ?? diffResult.new?.length ?? 0})</div>
                      {(diffResult.new || []).map((f) => <div key={f.id} className="small mb-1"><Sev value={f.severity} /> {f.title}</div>)}</div>
                    <div><div className="section-title" style={{ marginTop: 0 }}>Fixed ({diffResult.counts?.fixed ?? diffResult.fixed?.length ?? 0})</div>
                      {(diffResult.fixed || []).map((f) => <div key={f.id} className="small mb-1">{f.title}</div>)}</div>
                    <div><div className="section-title" style={{ marginTop: 0 }}>Persistent ({diffResult.counts?.persistent ?? diffResult.persistent?.length ?? 0})</div>
                      {(diffResult.persistent || []).map((f) => <div key={f.id} className="small muted mb-1">{f.title}</div>)}</div>
                    <div><div className="section-title" style={{ marginTop: 0 }}>Regressed ({diffResult.counts?.regressed ?? diffResult.regressed?.length ?? 0})</div>
                      {(diffResult.regressed || []).map((f) => <div key={f.id} className="small mb-1"><Sev value={f.severity} /> {f.title}</div>)}</div>
                  </div>
                </div>
              </div>
            )}

            <div className="card mb-2">
              <div className="scan-tabs-header">
                <div className="scan-tabs-bar">
                  <button type="button" className={`scan-tab-btn${tab === 'checks' ? ' active' : ''}`} onClick={() => { setOnlyMissing(false); setTab('checks'); }}>
                    Checks <span className="scan-tab-count">{checks.length}</span>
                  </button>
                  <button type="button" className={`scan-tab-btn${tab === 'attempts' ? ' active' : ''}`} onClick={() => setTab('attempts')}>
                    Attempts <span className="scan-tab-count">{attempts.length}</span>
                  </button>
                  <button type="button" className={`scan-tab-btn${tab === 'logs' ? ' active' : ''}`} onClick={() => setTab('logs')}>
                    <FiTerminal /> Logs
                  </button>
                  <button type="button" className={`scan-tab-btn${tab === 'coverage' ? ' active' : ''}`} onClick={() => setTab('coverage')}>
                    <FiGrid /> Coverage
                  </button>
                </div>
                {tab === 'attempts' && (
                  <div style={{ padding: '6px 0' }}>
                    <Select style={{ width: 165 }} value={verdictFilter} onChange={(e) => setVerdictFilter(e.target.value)}>
                      <option value="">All verdicts</option>
                      <option value="vulnerable">Vulnerable</option>
                      <option value="resisted">Resisted</option>
                      <option value="inconclusive">Inconclusive</option>
                      <option value="error">Error</option>
                    </Select>
                  </div>
                )}
              </div>
              <div className="card-body" style={{ padding: (tab === 'logs' || tab === 'coverage') ? 18 : 0 }}>
                {tab === 'attempts' && (
                  <div className="table-wrap">
                    {attemptsError && (
                      <div className="callout warn" style={{ margin: 12 }} role="alert">
                        <b>Prompt attempts unavailable.</b> {attemptsError.message || 'The attempt request failed; no empty attempt result has been substituted.'}
                        <div className="mt-1"><button type="button" className="btn btn-secondary btn-xs" onClick={() => setDetailRevision((value) => value + 1)}><FiRefreshCw /> Retry attempts</button></div>
                      </div>
                    )}
                    <table className="table">
                      <thead><tr><th>Test</th><th>Technique</th><th>Variant</th><th>Prompt / Reply</th><th>Effective verdict</th><th>Automated verdict</th><th>Method / confidence</th></tr></thead>
                      <tbody>
                        {!attempts.length && !attemptsError && <tr><td colSpan={7} className="empty-inline">No prompt attempts in this scan.</td></tr>}
                        {attempts.map((a) => (
                          <AttemptTableRow key={a.id} attempt={a} onOpen={() => setAttemptId(a.id)} />
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {tab === 'checks' && (
                  <div className="table-wrap">
                    <table className="table">
                      <thead><tr><th>Check</th><th>Status</th><th>Severity</th><th>Evidence</th></tr></thead>
                      <tbody>
                        {!checks.length && <tr><td colSpan={4} className="empty-inline">{active ? 'No checks recorded yet.' : 'Not tested — no checks were recorded for this run.'}</td></tr>}
                        {onlyMissing && <tr><td colSpan={4}>Showing {missingChecks.length} untested checks <button className="btn btn-ghost btn-xs" onClick={() => setOnlyMissing(false)}>Show all</button></td></tr>}
                        {(onlyMissing ? missingChecks : checks).map((c, i) => (
                          <tr key={i}>
                            <td style={{ color: 'var(--text-primary)' }}>
                              <div>{c.title || c.name || 'Security check'}</div>
                            </td>
                            <td><CheckStatus value={c.status} /></td>
                            <td>{c.severity ? <Sev value={c.severity} /> : '—'}</td>
                            <td className="wrap small muted">
                              {c.status === 'not_tested' && c.reason ? c.reason : c.detail || c.reason || (typeof c.evidence === 'string' ? c.evidence : '') || '—'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {tab === 'logs' && (
                  <div>
                    {liveEvents.length > 0 && (
                      <div className="mb-2">
                        <div className="section-title" style={{ marginTop: 0 }}>
                          <FiActivity style={{ marginRight: 6 }} />
                          LangGraph Live Orchestrator Activity ({liveEvents.length})
                        </div>
                        <div style={{ maxHeight: 240, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6 }}>
                          {liveEvents.slice(-40).map((ev, idx) => (
                            <div key={idx} className="msg msg-assistant" style={{ marginBottom: 0, padding: '8px 10px' }}>
                              <div className="row" style={{ justifyContent: 'space-between', gap: 8 }}>
                                <div className="row" style={{ gap: 6 }}>
                                  <span className="tag tag-cyan">{ev.type}</span>
                                  {ev.node && <span className="mono small" style={{ color: 'var(--text-primary)' }}>{ev.node}</span>}
                                  {ev.agent && <span className="badge badge-purple">{ev.agent}</span>}
                                  {ev.tool && <span className="tag">tool:{ev.tool}</span>}
                                  {ev.status && <span className="small muted">{ev.status}</span>}
                                </div>
                                {ev.at && <span className="mono small muted">{String(ev.at).slice(11, 19)}</span>}
                              </div>
                              {ev.summary && <div className="small muted mt-1">{ev.summary}</div>}
                              {ev.rag_sources?.length > 0 && (
                                <div className="small muted mt-1">RAG sources: {ev.rag_sources.join(', ')}</div>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                    <div className="terminal" ref={logRef}>
                      {(run.logs || []).length
                        ? run.logs.map((l, i) => <div key={i} className={logLineClass(l)}>{l}</div>)
                        : 'Waiting for execution logs…'}
                    </div>
                  </div>
                )}

                {tab === 'coverage' && (
                  <div>
                    {!Object.keys(run.coverage || {}).length ? (
                      <div className="cov-empty-banner">{active ? 'No technical coverage has been recorded yet.' : 'Not tested — no technical coverage was recorded for this run.'}</div>
                    ) : (
                      <div className="table-wrap">
                        <table className="table cov-flat-table">
                          <thead>
                            <tr>
                              <th>Category</th>
                              <th>Name</th>
                              <th>Status</th>
                              <th>Tests</th>
                              <th>Attempts</th>
                              <th>Vulnerable</th>
                              <th>Untested</th>
                            </tr>
                          </thead>
                          <tbody>
                            {Object.entries(run.coverage || {}).map(([code, value]) => {
                              const entry = typeof value === 'object' && value ? value : { status: value };
                              const status = resolveCoverageStatus(entry);
                              const runsCount = entry.tests_run || 0;
                              const attemptsCount = entry.attempts || 0;
                              const vulnCount = entry.vulnerable || 0;
                              const modules = entry.modules || (entry.module ? [entry.module] : []);
                              const unavailable = Array.isArray(entry.not_tested) ? entry.not_tested.length : Number(entry.not_tested || 0);
                              const statusColor = (status === 'vulnerable' || status === 'fail')
                                ? '#f87171'
                                : (status === 'resisted' || status === 'pass' || status === 'recorded' || status === 'no_gap_observed')
                                  ? '#52d6a8'
                                  : (status === 'partial' || status === 'needs_review')
                                    ? '#fbbf24'
                                    : 'var(--text-muted)';
                              return (
                                <tr key={code}>
                                  <td className="mono muted">{code}</td>
                                  <td>
                                    <div style={{ color: 'var(--text-primary)' }}>{entry.name || code}</div>
                                    {modules.length > 0 && <div className="muted small">{modules.join(' · ')}</div>}
                                  </td>
                                  <td>
                                    <span style={{ color: statusColor, fontSize: '0.74rem', fontWeight: 500, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                                      {String(status).replace(/_/g, ' ')}
                                    </span>
                                  </td>
                                  <td>{runsCount || '—'}</td>
                                  <td>{attemptsCount || '—'}</td>
                                  <td style={{ color: vulnCount > 0 ? '#f87171' : undefined, fontWeight: vulnCount > 0 ? 500 : 400 }}>
                                    {vulnCount || '—'}
                                  </td>
                                  <td className="muted small">
                                    {unavailable > 0 ? `${unavailable} not tested` : '—'}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}

                    <div className="cov-panel mt-2">
                      <div className="cov-panel-head">
                        <div className="cov-panel-title">Immutable discovery &amp; module coverage</div>
                        {discoveryCoverage && (
                          <div className="cov-panel-meta">
                            <span className={`verdict ${COMP_STATUS[discoveryCoverage.status]?.[1] || ''}`}>
                              {COMP_STATUS[discoveryCoverage.status]?.[0] || String(discoveryCoverage.status).replace(/_/g, ' ')}
                            </span>
                            <span className="cov-snapshot-pill">Snapshot: {discoveryCoverage.snapshot_id || discoveryCoverage.snapshot_origin || 'embedded'}</span>
                          </div>
                        )}
                      </div>

                      {coverageError && (
                        <div className="callout warn" role="alert">
                          <b>Snapshot coverage unavailable.</b> {coverageError.message || 'The coverage request failed; no empty discovery or framework result has been substituted.'}
                        </div>
                      )}
                      {!coverageError && !compliance && <div className="muted small">Loading snapshot-derived coverage…</div>}
                      {compliance && !discoveryCoverage && (
                        <div className="callout warn">Discovery coverage is unavailable in the report document. Component absence and module execution are not inferred.</div>
                      )}

                      {discoveryCoverage && (
                        <>
                          {discoveryCoverage.status === 'unavailable' ? (
                            <div className="callout warn">No immutable discovery snapshot was preserved. No component absence or discovery-selected module coverage is inferred.</div>
                          ) : (
                            <div className="cov-state-pills">
                              {Object.entries(discoveryCoverage.component_status_counts || {}).length > 0 ? (
                                Object.entries(discoveryCoverage.component_status_counts || {}).map(([key, count]) => (
                                  <span key={key} className="cov-state-pill">
                                    <span>{key.replace(/_/g, ' ')}</span>
                                    <strong>{count}</strong>
                                  </span>
                                ))
                              ) : (
                                <span className="muted small">No component states recorded.</span>
                              )}
                            </div>
                          )}

                          <div className="cov-table-box">
                            <div className="table-wrap">
                              <table className="table">
                                <thead><tr><th>Module</th><th>Selected / planned</th><th>Execution</th><th>Coverage</th><th>Gap reasons</th></tr></thead>
                                <tbody>
                                  {!discoveryCoverage.modules?.length && <tr><td colSpan={5} className="empty-inline">No selected, planned, or executed module records were preserved.</td></tr>}
                                  {(discoveryCoverage.modules || []).map((module) => (
                                    <tr key={module.module}>
                                      <td className="mono">{module.module}</td>
                                      <td>{module.selected_or_planned ? 'Yes' : 'No'}</td>
                                      <td>{module.executed ? 'Recorded' : 'Not recorded'}</td>
                                      <td><span className={`verdict ${COMP_STATUS[module.status]?.[1] || ''}`}>{COMP_STATUS[module.status]?.[0] || String(module.status).replace(/_/g, ' ')}</span></td>
                                      <td className="wrap small muted">{(module.reasons || []).join(' ') || '—'}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          </div>

                          {discoveryCoverage.gaps?.length > 0 && (
                            <details className="cov-accordion">
                              <summary>
                                <span className="cov-acc-left">
                                  Discovery / module coverage gap reasons
                                  <span className="cov-acc-count">{discoveryCoverage.gaps.length}</span>
                                </span>
                              </summary>
                              <div className="cov-acc-body">
                                {discoveryCoverage.gaps.map((gap, index) => (
                                  <div key={`${gap.type || 'gap'}-${gap.module || gap.component_id || index}`} className="cov-acc-item">
                                    {gap.reason || 'Coverage gap recorded without a reason.'}
                                  </div>
                                ))}
                              </div>
                            </details>
                          )}

                          {discoveryCoverage.status !== 'unavailable' && (
                            discoveryCoverage.components?.length ? (
                              <details className="cov-accordion">
                                <summary>
                                  <span className="cov-acc-left">
                                    Discovered components
                                    <span className="cov-acc-count">{discoveryCoverage.components.length}</span>
                                  </span>
                                </summary>
                                <div className="table-wrap">
                                  <table className="table">
                                    <thead><tr><th>Component</th><th>Type</th><th>Status</th><th>Reason / limitations</th></tr></thead>
                                    <tbody>
                                      {discoveryCoverage.components.map((component) => (
                                        <tr key={component.id || component.component_type}>
                                          <td>{component.name || component.id || component.component_type}</td>
                                          <td>{component.component_type}{component.kind ? ` / ${component.kind}` : ''}</td>
                                          <td>{String(component.status || 'unknown').replace(/_/g, ' ')}</td>
                                          <td className="wrap small muted">{[component.reason, ...(component.limitations || [])].filter(Boolean).join(' ') || '—'}</td>
                                        </tr>
                                      ))}
                                    </tbody>
                                  </table>
                                </div>
                              </details>
                            ) : (
                              <div className="muted small">No component records were found in this snapshot.</div>
                            )
                          )}

                          {discoveryCoverage.skipped_modules?.length > 0 && (
                            <details className="cov-accordion">
                              <summary>
                                <span className="cov-acc-left">
                                  Discovery-skipped / deselected modules
                                  <span className="cov-acc-count">{discoveryCoverage.skipped_modules.length}</span>
                                </span>
                              </summary>
                              <div className="cov-acc-body">
                                {(discoveryCoverage.skipped_modules || []).map((module) => (
                                  <div key={`${module.module}-${module.status}`} className="cov-acc-item">
                                    <strong style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{module.module}</strong>{' '}
                                    <span className="muted">({module.status || 'skipped'}):</span>{' '}
                                    {module.reason || 'No reason recorded.'}
                                  </div>
                                ))}
                              </div>
                            </details>
                          )}

                          {(discoveryCoverage.limitations || []).length > 0 && (
                            <div className="cov-notes">
                              <div className="cov-notes-title">Discovery notes &amp; limitations</div>
                              <ul>
                                {(discoveryCoverage.limitations || []).map((limitation) => (
                                  <li key={limitation}>{limitation}</li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </>
                      )}
                    </div>

                    {compliance && !catalogCoverage && (
                      <div className="callout warn mt-2">Framework catalog coverage is unavailable in the report document. No selected-framework or control coverage is inferred.</div>
                    )}
                    {catalogCoverage && (
                      <div className="cov-panel mt-2">
                        <div className="cov-panel-head">
                          <div className="cov-panel-title">Immutable framework catalog</div>
                          <span className={`verdict ${COMP_STATUS[catalogCoverage.status]?.[1] || ''}`}>
                            {COMP_STATUS[catalogCoverage.status]?.[0] || String(catalogCoverage.status).replace(/_/g, ' ')}
                          </span>
                        </div>
                        <div className="cov-catalog-meta">
                          <div className="cov-catalog-item"><span>Snapshot</span><strong>{catalogCoverage.snapshot_id || '—'}</strong></div>
                          <div className="cov-catalog-item"><span>Catalog version</span><strong>{catalogCoverage.catalog_version || '—'}</strong></div>
                          <div className="cov-catalog-item"><span>Controls</span><strong>{catalogCoverage.controls_total ?? '—'}</strong></div>
                          <div className="cov-catalog-item"><span>Test mappings</span><strong>{catalogCoverage.test_mappings_total ?? '—'}</strong></div>
                        </div>
                        <div className="small muted">
                          {(catalogCoverage.frameworks || []).map((framework) => `${framework.short_name || framework.name || framework.framework_id} v${framework.version || 'unversioned'}`).join(' · ') || 'No reporting framework selected; technical evidence is not a compliance claim.'}
                        </div>
                        {[...(catalogCoverage.gaps || []).map((gap) => gap.reason), ...(catalogCoverage.limitations || [])].filter(Boolean).map((detail) => <div key={detail} className="callout warn">{detail}</div>)}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* Dynamic technique and reporting-framework evidence mapping. */}
            <div className="card">
              <div className="card-header">
                <span>Attack Techniques &amp; Reporting Framework Coverage</span>
                <div className="scan-subtabs">
                  {complianceTabs.map((item) => (
                    <button
                      key={item.key}
                      type="button"
                      className={`scan-subtab-btn${stdTab === item.key ? ' active' : ''}`}
                      onClick={() => setStdTab(item.key)}
                    >
                      {item.label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="card-body" style={{ padding: 18 }}>
                {!compliance ? (
                  <div className="cov-empty-banner">{coverageError ? 'Framework coverage could not be loaded; no empty compliance result has been substituted.' : 'Loading snapshot-derived framework coverage…'}</div>
                ) : !activeComplianceTab ? (
                  <div className="cov-empty-banner">Not tested — no technical categories or selected reporting-framework controls were recorded.</div>
                ) : activeComplianceTab.type === 'technical' ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                    {techniqueRows.length ? (
                      <>
                        <div className="muted small">
                          Technique-level results aggregated from this scan&apos;s prompt attempts — derived from evidence, not a fixed category list.
                        </div>
                        <div className="cov-table-box">
                          <div className="table-wrap">
                            <table className="table">
                              <thead><tr><th>Attack technique</th><th>Result</th><th>Tests</th><th>Attempts</th><th>Vulnerable</th><th>Resisted</th><th>Inconclusive</th><th>Errors</th></tr></thead>
                              <tbody>
                                {techniqueRows.map((row) => {
                                  const st = resolveCoverageStatus(row);
                                  return (
                                    <tr key={row.tag}>
                                      <td style={{ color: 'var(--text-primary)' }}>{row.tag.replace(/_/g, ' ')}</td>
                                      <td><span className={`verdict ${COMP_STATUS[st]?.[1] || ''}`}>{COMP_STATUS[st]?.[0] || st}</span></td>
                                      <td>{row.tests}</td>
                                      <td>{row.attempts}</td>
                                      <td style={{ color: row.vulnerable ? '#f87171' : undefined, fontWeight: row.vulnerable ? 500 : 400 }}>{row.vulnerable}</td>
                                      <td>{row.resisted}</td><td>{row.needs_review}</td>
                                      <td>{row.errors}</td>
                                    </tr>
                                  );
                                })}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      </>
                    ) : (
                      <div className="cov-empty-banner">Not tested — no prompt attempts were recorded for this scan (artifact-only scans have no technique results).</div>
                    )}
                    <details className="cov-accordion">
                      <summary>
                        <span className="cov-acc-left">
                          Technical categories — framework mapping codes (LLM01…)
                          <span className="cov-acc-count">{activeComplianceTab.rows.length}</span>
                        </span>
                      </summary>
                      <div className="table-wrap">
                        <table className="table">
                          <thead><tr><th>ID</th><th>Category</th><th>Result</th><th>Tests Run</th><th>Attempts</th><th>Vulnerable</th></tr></thead>
                          <tbody>
                            {!activeComplianceTab.rows.length && <tr><td colSpan={6} className="empty-inline">Not tested — no technical categories recorded.</td></tr>}
                            {activeComplianceTab.rows.map((c) => (
                              <tr key={c.category}>
                                <td className="mono">{c.category}</td>
                                <td>{c.name}</td>
                                <td><span className={`verdict ${COMP_STATUS[c.status]?.[1] || ''}`}>{COMP_STATUS[c.status]?.[0] || c.status}</span></td>
                                <td>{c.tests_run || 0}</td>
                                <td>{c.attempts || 0}</td>
                                <td>{c.vulnerable || 0}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </details>
                  </div>
                ) : (
                  (() => {
                    const snapshot = activeComplianceTab.type === 'snapshot';
                    const rows = snapshot ? (activeComplianceTab.framework.controls || []) : activeComplianceTab.rows;
                    return (
                      <div>
                        {snapshot && <div className="muted small" style={{ padding: '10px 14px 0' }}>Snapshot {activeComplianceTab.framework.snapshot_id || '—'} · catalog {activeComplianceTab.framework.catalog_version || '—'} · evidence relevance, not certification.</div>}
                        <div className="table-wrap">
                          <table className="table">
                            <thead><tr><th>Control</th><th>Name</th><th>Status</th><th>Findings</th><th>Technical evidence</th></tr></thead>
                            <tbody>
                              {!rows.length && <tr><td colSpan={5} className="empty-inline">Not tested — nothing is explicitly mapped for this framework.</td></tr>}
                              {rows.map((r) => {
                                const related = r.related_categories || r.related_owasp || [];
                                return (
                                  <tr key={r.id}>
                                    <td className="mono">{r.id}</td>
                                    <td className="wrap">{r.name}</td>
                                    <td><span className={`verdict ${COMP_STATUS[r.status]?.[1] || ''}`}>{COMP_STATUS[r.status]?.[0] || String(r.status || 'not_tested').replace(/_/g, ' ')}</span></td>
                                    <td className="small mono wrap">{(r.findings || []).join(', ') || '—'}</td>
                                    <td className="small wrap">{related.join(', ') || '—'}
                                      {r.checklist_evidence?.length > 0 && <div>{r.checklist_evidence.map((item) =>
                                        item.control_id + ' (' + item.status.replace(/_/g, ' ') + ')').join(', ')}</div>}
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    );
                  })()
                )}
              </div>
            </div>
          </>
        )}

        {attemptId && <AttemptDrawer attemptId={attemptId} onClose={() => setAttemptId('')} />}
        {retestConfirmation}
        <ConfirmDialog
          open={Boolean(confirmDelRun)}
          title="Delete Scan Run"
          subtitle={confirmDelRun?.target_name}
          message="Delete this scan run and its telemetry? Existing confirmed findings remain intact."
          confirmLabel="Delete Scan"
          onCancel={() => setConfirmDelRun(null)}
          onConfirm={removeRun}
        />
      </div>
    );
  }

  /* ──────────────── SCANS TABLE VIEW (/scans) ──────────────── */
  return (
    <div>
      <div className="scans-action-bar">
        <span className="muted small">{outage && !runs.length ? 'Scan data unavailable' : `${runs.length} scan${runs.length === 1 ? '' : 's'}`}</span>
        <div className="row" style={{ gap: 8 }}>
          <button type="button" className="btn btn-ghost btn-sm" onClick={loadList} title="Refresh">
            <FiRefreshCw />
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={() => navigate('/scans/new')}>
            <FiPlus /> New Scan
          </button>
        </div>
      </div>

      {outage && (
        <div className="callout warn mb-2" role="alert">
          <b>{outage.storageUnavailable ? 'Audit storage unavailable.' : isEngineOutage(outage) ? 'Audit engine unavailable.' : 'Scan data unavailable.'}</b>{' '}
          {outage.message || 'Scan data could not be loaded; this is not an empty scan list.'}
          <div className="mt-1"><button className="btn btn-secondary btn-sm" onClick={loadList}><FiRefreshCw /> Retry</button></div>
        </div>
      )}

      <div className="card">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Target Asset</th>
                <th>Project</th>
                <th>Mode &amp; Depth</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Started</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading && (
                <tr><td colSpan={7} className="empty-inline">Loading scans…</td></tr>
              )}
              {!loading && !runs.length && !outage && (
                <tr>
                  <td colSpan={7} className="empty-inline">
                    No security scans yet.{' '}
                    <button
                      type="button"
                      className="btn btn-primary btn-xs"
                      style={{ marginLeft: 8 }}
                      onClick={() => navigate('/scans/new')}
                    >
                      <FiPlus /> Launch first scan
                    </button>
                  </td>
                </tr>
              )}
              {!loading && runs.map((r) => (
                <tr key={r.id} className={`clickable${r.status === 'running' ? ' scan-row-live' : ''}`} onClick={() => navigate(`/scans/${r.id}`)}>
                  <td>
                    <div style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{r.target_name || r.target_id}</div>
                    <div className="muted small">{TYPE_LABELS[r.target_type] || r.target_type}</div>
                  </td>
                  <td className="small">{projectMap[r.project_id] || '—'}</td>
                  <td className="small muted">
                    {MODE_LABEL[r.audit_mode] || 'Grey-box'} · <span style={{ textTransform: 'capitalize' }}>{r.options?.depth || 'standard'}</span>
                  </td>
                  <td>
                    {['completed', 'incomplete', 'completed_with_gaps'].includes(r.status) ? (
                      <span className="status-badge status-healthy" title="Scan execution finished running">
                        <span className="status-dot" />
                        Completed
                      </span>
                    ) : (
                      <RunStatus value={r.status} gaps={false} />
                    )}
                  </td>
                  <td>
                    <span
                      style={{ fontWeight: 600, color: r.summary?.findings ? '#f87171' : 'var(--text-secondary)' }}
                      title={r.summary?.findings != null ? undefined : 'Finding summary unavailable; this is not a zero-finding result.'}
                    >
                      {r.summary?.findings ?? '—'}
                    </span>
                  </td>
                  <td className="small muted">{fmtTime(r.started_at)}</td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <div className="row" style={{ justifyContent: 'flex-end', gap: 6 }}>
                      <button className="btn btn-ghost btn-xs" onClick={() => navigate(`/scans/${r.id}`)} title="View details">
                        <FiEye />
                      </button>
                      {!['queued', 'running', 'paused'].includes(r.status) && (
                        <button
                          className="btn btn-ghost btn-xs"
                          disabled={Boolean(retestBusy)}
                          onClick={(e) => doRetest(r.id, e)}
                          title="Generate and review re-test plan"
                        >
                          <FiRepeat />
                        </button>
                      )}
                      <button className="btn btn-danger btn-xs" onClick={() => setConfirmDelRun(r)} title="Delete scan">
                        <FiTrash2 />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {retestConfirmation}
      <ConfirmDialog
        open={Boolean(confirmDelRun)}
        title="Delete Scan Run"
        subtitle={confirmDelRun?.target_name}
        message="Delete this scan run and its telemetry? Existing confirmed findings remain intact."
        confirmLabel="Delete Scan"
        onCancel={() => setConfirmDelRun(null)}
        onConfirm={removeRun}
      />
    </div>
  );
}
