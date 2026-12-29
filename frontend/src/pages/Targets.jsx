import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { FiTarget, FiPlus, FiEdit2, FiTrash2, FiZap, FiPlay, FiRefreshCw, FiFileText, FiUploadCloud } from 'react-icons/fi';
import toast from 'react-hot-toast';
import { getTargets, deleteTarget, testTarget, downloadReportFile } from '../services/api';
import { ConfirmDialog, ProjectPicker, useProject, NoProject, EngineOffline, fmtTime, assetDisplayLabel } from '../components/audit/common';
import BulkIntakeModal from './BulkIntakeModal';

const MODE_LABELS = { 'black-box': 'Black-box', 'grey-box': 'Grey-box', 'white-box': 'White-box' };

function connSummary(t) {
  const c = t.connection || {};
  if (t.type === 'model' && t.audit_mode === 'black-box' && t.inference?.kind) {
    return connSummary({ ...t, type: 'chatbot', connection: t.inference });
  }
  if (c.kind === 'provider') return `Registered model: ${c.provider_name || c.provider_id}`;
  if (c.kind === 'openai') return `${c.model} @ ${c.base_url}`;
  if (c.kind === 'anthropic') return `Anthropic ${c.model}`;
  if (c.kind === 'http') return `HTTP ${c.http?.url}`;
  if (c.kind === 'browser') return `Browser: ${c.browser?.url}`;
  if (t.type === 'mcp') {
    const mcp = c.mcp || c;
    return `MCP (${mcp.transport || 'sse'}): ${mcp.url || mcp.command || 'configured'}`;
  }
  if (c.kind === 'model_path') return `${c.model_path}${t.inference?.kind ? ' + endpoint' : ''}`;
  if (c.kind === 'model_zip') return `ZIP: ${c.filename || c.upload_id || c.model_path}${t.inference?.kind ? ' + endpoint' : ''}`;
  if (c.kind === 'github') return `GitHub: ${c.github_url}${c.branch ? `@${c.branch}` : ''}${t.inference?.kind ? ' + endpoint' : ''}`;
  if (c.kind === 'huggingface') return `HF: ${c.hf_repo_id}${c.hf_revision && c.hf_revision !== 'main' ? `@${c.hf_revision}` : ''}${t.inference?.kind ? ' + endpoint' : ''}`;
  if (c.kind && c[c.kind]?.url) return `${c.kind}: ${c[c.kind].url}`;
  if (c.kind) return `${c.kind}`;
  return '—';
}

export default function Targets() {
  const [projectId] = useProject();
  const [targets, setTargets] = useState([]);
  const [targetsProject, setTargetsProject] = useState(null);
  const [confirmDel, setConfirmDel] = useState(null);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [offline, setOffline] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState('');
  const requestRef = useRef(0);
  const targetsProjectRef = useRef(null);
  const navigate = useNavigate();

  const load = useCallback(async () => {
    const requestId = ++requestRef.current;
    if (!projectId) {
      targetsProjectRef.current = '';
      setTargetsProject('');
      setTargets([]);
      setOffline(false);
      setLoading(false);
      return;
    }
    const background = targetsProjectRef.current === projectId;
    if (!background) {
      setLoading(true);
      setOffline(false);
    }
    try {
      const list = await getTargets(projectId);
      if (requestRef.current !== requestId) return;
      setOffline(list === null);
      if (list !== null || !background) setTargets(list || []);
      targetsProjectRef.current = projectId;
      setTargetsProject(projectId);
    } catch (e) {
      if (requestRef.current !== requestId) return;
      if (targetsProjectRef.current !== projectId) {
        targetsProjectRef.current = projectId;
        setTargetsProject(projectId);
        setTargets([]);
      }
      toast.error(e.message);
    } finally {
      if (requestRef.current === requestId) setLoading(false);
    }
  }, [projectId]);
  useEffect(() => {
    load();
    return () => { requestRef.current += 1; };
  }, [load]);

  const currentTargets = targetsProject === projectId ? targets : [];
  const initialLoading = Boolean(projectId) && (loading || targetsProject !== projectId);

  const test = async (t) => {
    setBusy(t.id);
    try {
      const r = await testTarget(t.id);
      const first = (r.results || []).find((x) => !x.ok);
      r.ok ? toast.success(`${t.name}: connection OK`) : toast.error(`${t.name}: ${first?.error || 'failed'}`);
    } catch (e) {
      toast.error(e.message);
    } finally {
      setBusy('');
    }
  };

  const remove = async (t) => {
    try {
      await deleteTarget(t.id);
      toast.success('Target deleted');
      setConfirmDel(null);
      load();
    } catch (e) {
      toast.error(e.message);
    }
  };

  const downloadPdf = async (t) => {
    setBusy(`pdf:${t.id}`);
    try {
      const filename = await downloadReportFile({
        project_id: t.project_id,
        target_id: t.id,
        format: 'pdf',
      });
      toast.success(`Downloaded ${filename}`);
    } catch (e) {
      toast.error(e.message || 'PDF report could not be generated.');
    } finally {
      setBusy('');
    }
  };

  return (
    <div>
      <div className="page-title-row">
        <div>
          <h2><FiTarget /> Audit Targets</h2>
          <p>Systems configured for auditing across chatbots, RAG pipelines, AI agents, and models. Click Add target to launch the guided setup wizard.</p>
        </div>
        <div className="row">
          <ProjectPicker />
          <button className="btn btn-ghost" onClick={load}><FiRefreshCw /></button>
          <button className="btn btn-secondary" disabled={!projectId} onClick={() => setBulkOpen(true)}>
            <FiUploadCloud /> Bulk Intake
          </button>
          <button className="btn btn-primary" disabled={!projectId} onClick={() => navigate('/targets/new')}>
            <FiPlus /> Add target
          </button>
        </div>
      </div>

      {offline && <EngineOffline />}
      {!projectId ? <NoProject /> : (
        <div className="card">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Target</th><th>Asset Type</th><th>Scan Mode</th><th>Industry / Scope</th><th>Connection</th><th>Last scan</th><th /></tr>
              </thead>
              <tbody>
                {initialLoading && (
                  <tr><td colSpan={7} className="empty-inline">Loading targets…</td></tr>
                )}
                {!initialLoading && !offline && !currentTargets.length && (
                  <tr>
                    <td colSpan={7} className="empty-inline">
                      No targets in this project yet.{' '}
                      <button className="btn btn-primary btn-xs" style={{ marginLeft: 8 }} onClick={() => navigate('/targets/new')}>
                        <FiPlus /> Add first target
                      </button>
                    </td>
                  </tr>
                )}
                {!initialLoading && currentTargets.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <div style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{t.name}</div>
                      <div className="muted small">{t.description || t.context?.purpose || '—'}</div>
                      {t.intake_status === 'credentials_pending' && (
                        <span className="badge badge-warning" style={{ marginTop: 4 }}>Credentials Pending</span>
                      )}
                    </td>
                    <td><span className="badge badge-purple">{assetDisplayLabel(t)}</span></td>
                    <td><span className="tag tag-cyan">{MODE_LABELS[t.audit_mode] || 'Grey-box'}</span></td>
                    <td className="small muted">{t.context?.industry || 'General'}</td>
                    <td className="mono small wrap" style={{ maxWidth: 340 }}>{connSummary(t)}</td>
                    <td className="small">{fmtTime(t.last_scanned)}</td>
                    <td>
                      <div className="row" style={{ justifyContent: 'flex-end' }}>
                        <button className="btn btn-ghost btn-xs" disabled={busy === t.id} onClick={() => test(t)}>
                          <FiZap /> {busy === t.id ? 'Testing…' : 'Test'}
                        </button>
                        <button className="btn btn-primary btn-xs" onClick={() => navigate(`/scans/new?target=${t.id}`)}>
                          <FiPlay /> Scan
                        </button>
                        <button
                          className="btn btn-ghost btn-xs"
                          disabled={!t.last_scanned || busy === `pdf:${t.id}`}
                          title={t.last_scanned
                            ? 'Download the PDF audit report for this target (latest scan)'
                            : 'No scan yet — run a scan first'}
                          onClick={() => downloadPdf(t)}
                        >
                          <FiFileText /> {busy === `pdf:${t.id}` ? 'PDF…' : 'PDF'}
                        </button>
                        <button className="btn btn-ghost btn-xs" onClick={() => navigate(`/targets/${t.id}/edit`)} title="Edit target">
                          <FiEdit2 />
                        </button>
                        <button className="btn btn-danger btn-xs" onClick={() => setConfirmDel(t)} title="Delete target">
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
      )}

      {bulkOpen && projectId && (
        <BulkIntakeModal
          projectId={projectId}
          onClose={() => setBulkOpen(false)}
          onImported={() => load()}
        />
      )}
      <ConfirmDialog
        open={Boolean(confirmDel)}
        title="Delete Audit Target"
        subtitle={confirmDel?.name}
        message={`Delete target "${confirmDel?.name}" with all its scans and findings? This cannot be undone.`}
        confirmLabel="Delete Target"
        onCancel={() => setConfirmDel(null)}
        onConfirm={() => remove(confirmDel)}
      />
    </div>
  );
}
