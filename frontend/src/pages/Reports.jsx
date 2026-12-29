import React, { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  FiFileText, FiDownload, FiPrinter, FiEye, FiPlus, FiX, FiChevronDown, FiCpu, FiRefreshCw,
  FiArrowLeft, FiLoader,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import { getReport, getRun, getRuns, getRoles, getTargets, downloadReportFile, isEngineOutage } from '../services/api';
import {
  ProjectPicker, RunStatus, useProject, NoProject, downloadText, fmtTime, TYPE_LABELS, Select,
} from '../components/audit/common';

const MODE_LABEL = { 'black-box': 'Black-box', 'grey-box': 'Grey-box', 'white-box': 'White-box' };

const EXPORT_FORMATS = [
  { id: 'pdf', label: 'PDF Document', ext: '.pdf' },
  { id: 'html', label: 'HTML Document', ext: '.html' },
  { id: 'md', label: 'Markdown', ext: '.md' },
  { id: 'json', label: 'Structured JSON', ext: '.json' },
  { id: 'cyclonedx', label: 'AI BOM · CycloneDX 1.7', ext: '.cdx.json' },
  { id: 'sarif', label: 'SARIF 2.1.0 (CI)', ext: '.sarif.json' },
];

// Kept in sync with engine.report.REPORT_TEMPLATES. Generation remains deferred
// until Preview/Export; there is deliberately no MCP report type.
const REPORT_TEMPLATES = [
  { id: 'consolidated', label: 'Consolidated AI System Audit' },
  { id: 'executive', label: 'Executive Assurance Summary' },
  { id: 'llm_chatbot', label: 'LLM Chatbot Security' },
  { id: 'rag', label: 'RAG Application Security' },
  { id: 'agent', label: 'AI Agent Security' },
  { id: 'vector_db', label: 'Vector Database & Retrieval' },
  { id: 'model_infrastructure', label: 'Model & Infrastructure Security' },
  { id: 'ai_api', label: 'AI API Security' },
  { id: 'remediation_retest', label: 'Remediation & Re-test' },
];

function OutageNotice({ error, onRetry, busy }) {
  if (!error) return null;
  const title = error.status === 404
    ? 'Requested report run was not found.'
    : [401, 403].includes(error.status)
      ? 'Report access denied.'
      : error.storageUnavailable
        ? 'Audit storage unavailable.'
        : isEngineOutage(error)
          ? 'Audit engine unavailable.'
          : 'Report data unavailable.';
  return (
    <div className="callout warn mb-2" role="alert">
      <b>{title}</b>{' '}
      {error.message || 'Report data could not be loaded; this is not an empty result.'}
      <div className="mt-1"><button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={onRetry}><FiRefreshCw /> Retry</button></div>
    </div>
  );
}

export default function Reports() {
  const navigate = useNavigate();
  const [projectId, setProjectId] = useProject();
  const location = useLocation();
  const queryRunId = new URLSearchParams(location.search).get('run') || '';

  const [runs, setRuns] = useState([]);
  const [targets, setTargets] = useState([]);
  const [targetScope, setTargetScope] = useState('');
  const [ai, setAi] = useState(false);
  const [writer, setWriter] = useState(false);
  const [reportType, setReportType] = useState('consolidated');
  const [html, setHtml] = useState('');
  const [previewRunId, setPreviewRunId] = useState(''); // '' = whole project when previewing
  const [previewLabel, setPreviewLabel] = useState('');
  const [queryResolution, setQueryResolution] = useState({ id: '', status: 'idle', run: null, error: null });
  const [queryRevision, setQueryRevision] = useState(0);
  const [loadingRuns, setLoadingRuns] = useState(false);
  const [runsLoadedKey, setRunsLoadedKey] = useState('');
  const [busy, setBusy] = useState('');
  const [runsOutage, setRunsOutage] = useState(null);
  const [rolesOutage, setRolesOutage] = useState(null);
  const [actionOutage, setActionOutage] = useState(null);
  const [runsRevision, setRunsRevision] = useState(0);
  const [rolesRevision, setRolesRevision] = useState(0);

  // Floating export dropdown state ({ key: 'project' | run.id, top, right })
  const [exportMenu, setExportMenu] = useState(null);
  const menuRef = useRef(null);
  const frameRef = useRef(null);
  const lastActionRef = useRef(null);
  const previewRequestRef = useRef(0);
  const autoPreviewKeyRef = useRef('');

  const queryPending = Boolean(queryRunId) && (
    queryResolution.id !== queryRunId || queryResolution.status === 'loading'
  );
  const queryReady = Boolean(queryRunId)
    && queryResolution.id === queryRunId && queryResolution.status === 'ready';
  const queryError = queryResolution.id === queryRunId && queryResolution.status === 'error'
    ? queryResolution.error : null;
  const resolvedQueryRun = queryReady ? queryResolution.run : null;
  const queryWaiting = Boolean(queryRunId) && !queryReady && !queryError;

  // A deep link is resolved before any project run list or report request. This
  // prevents a stored project selection from previewing a same-named/wrong run.
  useEffect(() => {
    let mounted = true;
    previewRequestRef.current += 1;
    autoPreviewKeyRef.current = '';
    setBusy('');
    setHtml('');
    setPreviewLabel('');
    setPreviewRunId('');
    setActionOutage(null);
    if (!queryRunId) {
      setQueryResolution({ id: '', status: 'idle', run: null, error: null });
      return () => { mounted = false; };
    }
    setQueryResolution({ id: queryRunId, status: 'loading', run: null, error: null });
    getRun(queryRunId)
      .then((resolvedRun) => {
        if (!mounted) return;
        if (!resolvedRun?.id || resolvedRun.id !== queryRunId || !resolvedRun.project_id) {
          throw new Error('The scan registry returned an invalid requested run.');
        }
        setQueryResolution({ id: queryRunId, status: 'ready', run: resolvedRun, error: null });
        if (resolvedRun.project_id !== projectId) setProjectId(resolvedRun.project_id);
      })
      .catch((error) => {
        if (!mounted) return;
        setQueryResolution({ id: queryRunId, status: 'error', run: null, error });
      });
    return () => { mounted = false; };
    // projectId is intentionally read only at resolution time; the resolved run
    // is authoritative and updates the shared project selection itself.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queryRunId, queryRevision, setProjectId]);

  useEffect(() => {
    if (queryReady && resolvedQueryRun.project_id !== projectId) {
      setProjectId(resolvedQueryRun.project_id);
    }
  }, [projectId, queryReady, resolvedQueryRun, setProjectId]);

  useEffect(() => {
    if (!projectId) { setRuns([]); setHtml(''); setRunsOutage(null); setRunsLoadedKey(''); setLoadingRuns(false); return undefined; }
    if (queryRunId && (!queryReady || resolvedQueryRun.project_id !== projectId)) {
      setRuns([]);
      setRunsOutage(null);
      setRunsLoadedKey('');
      setLoadingRuns(Boolean(queryPending));
      return undefined;
    }
    let mounted = true;
    setLoadingRuns(true);
    setRuns([]);
    setRunsLoadedKey('');
    setRunsOutage(null);
    setHtml('');
    setPreviewLabel('');
    setPreviewRunId('');
    getRuns({ project_id: projectId }, runsRevision ? 0 : 5000)
      .then((runList) => {
        if (!mounted) return;
        if (!Array.isArray(runList)) throw new Error('The report run registry returned an invalid response.');
        const doneRuns = runList.filter((x) => x?.id && !['queued', 'running', 'paused'].includes(x.status));
        if (queryReady && resolvedQueryRun.project_id === projectId
          && !doneRuns.some((item) => item.id === queryRunId)) {
          doneRuns.unshift(resolvedQueryRun);
        }
        setRuns(doneRuns);
        setRunsLoadedKey(`${projectId}|${queryRunId}`);
      })
      .catch((error) => {
        if (!mounted) return;
        // Any failed registry request is unavailable data, not proof that the
        // project has no completed scans.
        setRunsOutage(error);
      })
      .finally(() => {
        if (mounted) setLoadingRuns(false);
      });
    return () => { mounted = false; };
  }, [projectId, queryPending, queryReady, queryRunId, resolvedQueryRun, runsRevision]);

  // Role discovery is intentionally independent from run loading: a roles
  // outage must not clear scans, and a runs outage must not fabricate settings.
  useEffect(() => {
    if (!projectId) { setWriter(false); setRolesOutage(null); return undefined; }
    let mounted = true;
    setRolesOutage(null);
    getRoles()
      .then((roleData) => {
        if (!mounted) return;
        const configured = Boolean(roleData?.roles?.writer || roleData?.roles?.auditor || roleData?.roles?.judge);
        setWriter(configured);
        setAi(configured);
      })
      .catch((error) => {
        if (!mounted) return;
        setWriter(false);
        setRolesOutage(error);
      });
    return () => { mounted = false; };
  }, [projectId, rolesRevision]);

  useEffect(() => {
    if (!exportMenu) return undefined;
    const onDoc = (e) => {
      if (menuRef.current?.contains(e.target)) return;
      if (e.target.closest?.('[data-export-trigger]')) return;
      setExportMenu(null);
    };
    const onKey = (e) => { if (e.key === 'Escape') setExportMenu(null); };
    const onScroll = () => setExportMenu(null);
    document.addEventListener('mousedown', onDoc);
    window.addEventListener('keydown', onKey);
    window.addEventListener('scroll', onScroll, true);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('scroll', onScroll, true);
    };
  }, [exportMenu]);

  // Per-target report scope: loads the project's targets once and lets the
  // preview/export actions cover a single target's latest run.
  useEffect(() => {
    let mounted = true;
    if (!projectId) {
      setTargets([]);
      setTargetScope('');
      return undefined;
    }
    getTargets(projectId)
      .then((list) => {
        if (!mounted) return;
        setTargets(Array.isArray(list) ? list.filter((t) => t?.id) : []);
      })
      .catch(() => {
        if (mounted) setTargets([]);
      });
    return () => { mounted = false; };
  }, [projectId]);

  const openPreview = useCallback(async (targetRunId, label) => {
    if (!projectId) return;
    const requestId = ++previewRequestRef.current;
    // Never leave a prior run's document visible while a different preview is
    // loading or has failed; the preview must correspond to the returned report.
    setHtml('');
    setPreviewLabel('');
    setBusy(`preview:${targetRunId || (targetScope ? 'target' : 'project')}`);
    setActionOutage(null);
    lastActionRef.current = () => openPreview(targetRunId, label);
    try {
      const r = await getReport({
        project_id: projectId,
        run_id: targetRunId || undefined,
        target_id: !targetRunId && targetScope ? targetScope : undefined,
        report_type: reportType,
        format: 'html',
        ai: ai || undefined,
      });
      if (previewRequestRef.current !== requestId) return;
      if (typeof r?.content !== 'string' || !r.content.trim()) {
        throw new Error('The report service returned no preview content.');
      }
      setPreviewRunId(targetRunId || '');
      setPreviewLabel(label);
      setHtml(r.content);
      if (ai && !r.ai_summary_used) {
        toast('Writer model returned no summary; standard summary used.');
      }
    } catch (e) {
      // Show the failure only when this request is still the current preview;
      // a superseded request must not clobber a newer preview's state.
      if (previewRequestRef.current === requestId) setActionOutage(e);
    } finally {
      if (previewRequestRef.current === requestId) setBusy('');
    }
  }, [ai, projectId, reportType, targetScope]);

  useEffect(() => {
    if (!queryRunId || !queryReady || resolvedQueryRun.project_id !== projectId
      || loadingRuns || runsLoadedKey !== `${projectId}|${queryRunId}` || runsOutage || queryError) return;
    const key = `${queryRunId}|${projectId}|${reportType}|${ai ? 'ai' : 'standard'}`;
    if (autoPreviewKeyRef.current === key) return;
    autoPreviewKeyRef.current = key;
    openPreview(queryRunId, resolvedQueryRun.target_name || `Scan Report ${queryRunId}`);
  }, [ai, loadingRuns, openPreview, projectId, queryError, queryReady, queryRunId, reportType, resolvedQueryRun, runsLoadedKey, runsOutage]);

  const handleDownload = async (targetRunId, format) => {
    setExportMenu(null);
    if (!projectId) return;
    const fmtLabel = EXPORT_FORMATS.find((item) => item.id === format)?.label || format.toUpperCase();
    const toastId = toast.loading(`Downloading ${fmtLabel}…`);
    setBusy(`dl:${targetRunId || (targetScope ? 'target' : 'project')}:${format}`);
    setActionOutage(null);
    lastActionRef.current = () => handleDownload(targetRunId, format);
    try {
      if (format === 'pdf') {
        // PDF is rendered engine-side and returned base64-encoded.
        const filename = await downloadReportFile({
          project_id: projectId,
          run_id: targetRunId || undefined,
          target_id: !targetRunId && targetScope ? targetScope : undefined,
          report_type: reportType,
          format: 'pdf',
          ai: ai || undefined,
        });
        toast.success(`Downloaded ${filename}`, { id: toastId });
      } else {
        const r = await getReport({
          project_id: projectId,
          run_id: targetRunId || undefined,
          target_id: !targetRunId && targetScope ? targetScope : undefined,
          report_type: reportType,
          format,
          ai: format === 'cyclonedx' ? undefined : ai || undefined,
        });
        if (!r || r.content === undefined || r.content === null
          || (typeof r.content === 'string' && !r.content.trim())) {
          throw new Error('The report service returned no export content.');
        }
        if (format === 'cyclonedx' && (r.content.bomFormat !== 'CycloneDX' || r.content.specVersion !== '1.7')) {
          throw new Error('The engine returned an invalid AI BOM.');
        }
        const extension = EXPORT_FORMATS.find((item) => item.id === format)?.ext || '.txt';
        const filename = r.filename || `ai-audit-report${extension}`;
        const mime = r.mime || {
          html: 'text/html', md: 'text/markdown', json: 'application/json', sarif: 'application/sarif+json',
          cyclonedx: 'application/vnd.cyclonedx+json',
        }[format] || 'text/plain';
        downloadText(filename, r.content, mime);
        toast.success(`Downloaded ${filename}`, { id: toastId });
      }
    } catch (e) {
      toast.error(e.message || `Failed to export ${fmtLabel}`, { id: toastId });
      setActionOutage(e);
    } finally {
      setBusy('');
    }
  };

  const toggleExportMenu = (key, e) => {
    e.stopPropagation();
    if (exportMenu?.key === key) { setExportMenu(null); return; }
    const rect = e.currentTarget.getBoundingClientRect();
    setExportMenu({
      key,
      runId: key === 'project' ? '' : key,
      top: Math.max(8, Math.min(rect.bottom + 6, window.innerHeight - 282)),
      right: Math.max(12, window.innerWidth - rect.right),
    });
  };

  const handlePrint = () => {
    const w = frameRef.current?.contentWindow;
    if (w) { w.focus(); w.print(); }
  };

  const previewOpen = Boolean(html);
  const isBusyPreview = busy.startsWith('preview:');
  const isBusyDownload = busy.startsWith('dl:');
  const busyFormatId = isBusyDownload ? busy.split(':')[2] : '';
  const busyFormatLabel = EXPORT_FORMATS.find((item) => item.id === busyFormatId)?.label || busyFormatId.toUpperCase();
  const busyStatusText = isBusyPreview
    ? 'Generating report preview…'
    : isBusyDownload
      ? `Downloading ${busyFormatLabel} in progress…`
      : '';

  return (
    <div>
      {/* Compact Header Action Bar */}
      <div className="reports-toolbar">
        <div className="reports-toolbar-controls">
          <ProjectPicker disabled={Boolean(queryRunId)} />
          {projectId && (
            <Select
              compact
              style={{ width: 255 }}
              value={reportType}
              aria-label="Report template"
              onChange={(event) => {
                setReportType(event.target.value);
                setHtml('');
                setPreviewLabel('');
                setActionOutage(null);
              }}
            >
              {REPORT_TEMPLATES.map((template) => <option key={template.id} value={template.id}>{template.label}</option>)}
            </Select>
          )}
          {projectId && targets.length > 0 && (
            <Select
              compact
              style={{ width: 215 }}
              value={targetScope}
              aria-label="Report target scope"
              title="Scope the preview and export to one target's latest scan"
              onChange={(event) => {
                setTargetScope(event.target.value);
                setHtml('');
                setPreviewLabel('');
                setActionOutage(null);
              }}
            >
              <option value="">All targets (whole project)</option>
              {targets.map((t) => <option key={t.id} value={t.id}>{t.name || t.id}</option>)}
            </Select>
          )}
          {projectId && (
            <button
              type="button"
              className={`chip${ai ? ' active' : ''}`}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                padding: '6px 12px',
                borderRadius: 8,
                opacity: writer ? 1 : 0.45,
                cursor: writer ? 'pointer' : 'not-allowed',
              }}
              title={writer ? 'Include AI-drafted Executive Summary & Report Analysis from Report Writer Agent' : 'Configure a Writer / Decision model under Settings → Decision Models'}
              onClick={() => writer && setAi((v) => !v)}
            >
              <FiCpu size={13} /> Report Agent {ai ? 'On' : 'Off'}
            </button>
          )}
        </div>

        {projectId && runs.length > 0 && !previewOpen && (
          <div className="reports-toolbar-actions">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={!!busy}
              onClick={() => openPreview('', targetScope
                ? `Target Report — ${targets.find((t) => t.id === targetScope)?.name || targetScope}`
                : 'Full Project Report')}
            >
              {(busy === 'preview:target' || busy === 'preview:project') ? <FiLoader className="spin" /> : <FiEye />}
              {(busy === 'preview:target' || busy === 'preview:project') ? 'Generating preview…'
                : targetScope ? 'Preview Target Report' : 'Preview Project Report'}
            </button>
            <button
              type="button"
              data-export-trigger="project"
              className="btn btn-primary btn-sm"
              disabled={!!busy}
              onClick={(e) => toggleExportMenu('project', e)}
            >
              {busy.startsWith('dl:project:') || busy.startsWith('dl:target:') ? <FiLoader className="spin" /> : <FiDownload />}
              {busy.startsWith('dl:project:') || busy.startsWith('dl:target:')
                ? `Downloading ${busyFormatLabel}…`
                : targetScope ? 'Export Target' : 'Export Project'} <FiChevronDown size={13} />
            </button>
          </div>
        )}
      </div>

      {busyStatusText && (
        <div className="reports-busy-bar" role="status" aria-live="polite">
          <FiLoader className="spin" />
          <span>{busyStatusText}</span>
        </div>
      )}

      <OutageNotice error={queryError} busy={queryPending} onRetry={() => setQueryRevision((value) => value + 1)} />
      <OutageNotice error={runsOutage} busy={loadingRuns} onRetry={() => setRunsRevision((value) => value + 1)} />
      <OutageNotice error={rolesOutage} busy={false} onRetry={() => setRolesRevision((value) => value + 1)} />
      <OutageNotice error={actionOutage} busy={!!busy} onRetry={() => lastActionRef.current?.()} />

      {!projectId && !queryRunId ? (
        <NoProject />
      ) : previewOpen ? (
        <div className="reports-preview-full">
          <div className="reports-preview-head">
            <div className="row" style={{ gap: 10, minWidth: 0 }}>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => { setHtml(''); setPreviewLabel(''); }}
              >
                <FiArrowLeft /> Back
              </button>
              <span style={{ fontWeight: 500, color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {previewLabel || 'Report Preview'}
              </span>
            </div>
            <div className="row" style={{ gap: 8, flexShrink: 0 }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={!!busy}
                onClick={() => handleDownload(previewRunId, 'pdf')}
              >
                {busy === `dl:${previewRunId || (targetScope ? 'target' : 'project')}:pdf` ? <FiLoader className="spin" /> : <FiDownload />}
                {busy === `dl:${previewRunId || (targetScope ? 'target' : 'project')}:pdf` ? 'Downloading PDF…' : 'Download PDF'}
              </button>
              <button
                type="button"
                data-export-trigger="preview-export"
                className="btn btn-secondary btn-sm"
                disabled={!!busy}
                onClick={(e) => toggleExportMenu(previewRunId || 'project', e)}
              >
                Export <FiChevronDown size={12} />
              </button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={handlePrint}>
                <FiPrinter /> Print
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => { setHtml(''); setPreviewLabel(''); }}
                title="Close preview"
              >
                <FiX /> Close
              </button>
            </div>
          </div>
          <div className="reports-preview-canvas">
            {isBusyPreview && (
              <div className="reports-preview-overlay" role="status">
                <FiLoader className="spin" />
                <span>Generating report preview…</span>
              </div>
            )}
            {/* sandbox without allow-scripts: target output in the report can never execute */}
            <iframe
              ref={frameRef}
              title="Audit Report Preview"
              className="report-frame"
              sandbox="allow-same-origin allow-modals"
              srcDoc={html}
            />
          </div>
        </div>
      ) : (
        <div className="card">
          <div className="card-header">
            <span><FiFileText /> Scanned Targets</span>
            <span className="muted small">{queryError ? 'Requested run unavailable' : queryWaiting ? 'Resolving requested run…' : `${runs.length} scan${runs.length === 1 ? '' : 's'}`}</span>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Type</th>
                  <th>Mode &amp; Depth</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Completed</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {(loadingRuns || queryWaiting) && !queryError && (
                  <tr><td colSpan={7} className="empty-inline">{queryRunId ? `Resolving requested run ${queryRunId}…` : 'Loading scanned targets…'}</td></tr>
                )}
                {queryError && (
                  <tr><td colSpan={7} className="empty-inline">Requested run {queryRunId} is unavailable. Retry above; no other run has been substituted.</td></tr>
                )}
                {!loadingRuns && !queryWaiting && !queryError && !runs.length && !runsOutage && (
                  <tr>
                    <td colSpan={7} className="empty-inline">
                      No completed scans in this project yet.{' '}
                      <button
                        type="button"
                        className="btn btn-primary btn-xs"
                        style={{ marginLeft: 8 }}
                        onClick={() => navigate('/scans/new')}
                      >
                        <FiPlus /> New Scan
                      </button>
                    </td>
                  </tr>
                )}
                {!loadingRuns && runs.map((r) => {
                  const rowPreviewBusy = busy === `preview:${r.id}`;
                  const rowDownloadBusy = busy.startsWith(`dl:${r.id}:`);
                  return (
                    <tr key={r.id}>
                      <td style={{ color: 'var(--text-primary)', fontWeight: 500, whiteSpace: 'nowrap' }}>
                        {r.target_name || r.target_id || 'Unnamed target'}
                      </td>
                      <td className="small muted" style={{ whiteSpace: 'nowrap' }}>
                        {TYPE_LABELS[r.target_type] || r.target_type || 'Unknown target type'}
                      </td>
                      <td className="small muted" style={{ whiteSpace: 'nowrap' }}>
                        {MODE_LABEL[r.audit_mode] || 'Grey-box'} ·{' '}
                        <span style={{ textTransform: 'capitalize' }}>{r.options?.depth || 'standard'}</span>
                      </td>
                      <td><RunStatus value={r.status} gaps={r.summary?.assessment_gaps} /></td>
                      <td>
                        <span
                          style={{ fontWeight: 500, color: r.summary?.findings ? '#f87171' : 'var(--text-secondary)' }}
                          title={r.summary?.findings != null ? undefined : 'Finding summary unavailable; this is not a zero-finding result.'}
                        >
                          {r.summary?.findings ?? '—'}
                        </span>
                      </td>
                      <td className="small muted" style={{ whiteSpace: 'nowrap' }}>{fmtTime(r.completed_at || r.started_at)}</td>
                      <td>
                        <div className="row" style={{ justifyContent: 'flex-end', gap: 8, flexWrap: 'nowrap' }}>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            disabled={!!busy}
                            onClick={() => openPreview(r.id, r.target_name || 'Scan Report')}
                          >
                            {rowPreviewBusy ? <FiLoader className="spin" /> : <FiEye />}
                            {rowPreviewBusy ? 'Loading…' : 'Preview'}
                          </button>
                          <button
                            type="button"
                            data-export-trigger={r.id}
                            className="btn btn-secondary btn-sm"
                            disabled={!!busy}
                            onClick={(e) => toggleExportMenu(r.id, e)}
                          >
                            {rowDownloadBusy ? <FiLoader className="spin" /> : <FiDownload />}
                            {rowDownloadBusy ? 'Downloading…' : 'Export'} <FiChevronDown size={11} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {exportMenu && createPortal(
        <div
          ref={menuRef}
          className="select-menu"
          style={{ top: exportMenu.top, right: exportMenu.right, minWidth: 260, maxHeight: 'calc(100vh - 16px)', overflowY: 'auto' }}
        >
          {EXPORT_FORMATS.map((fmt) => (
            <button
              key={fmt.id}
              type="button"
              className="select-item"
              onClick={() => handleDownload(exportMenu.runId, fmt.id)}
            >
              <span>{fmt.label}</span>
              <span className="muted small mono">{fmt.ext}</span>
            </button>
          ))}
        </div>,
        document.body
      )}
    </div>
  );
}
