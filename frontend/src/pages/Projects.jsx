import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { FiBriefcase, FiPlus, FiEdit2, FiTrash2, FiRefreshCw, FiUpload, FiDownload, FiUploadCloud } from 'react-icons/fi';
import toast from 'react-hot-toast';
import { getProjects, createProject, updateProject, deleteProject, exportProjectProfile, importProjectProfile } from '../services/api';
import { Modal, ConfirmDialog, SevBar, useProject, EngineOffline, fmtTime, downloadText } from '../components/audit/common';
import BulkIntakeModal from './BulkIntakeModal';

const EMPTY = {
  name: '',
  client: '',
  description: '',
  audit_mode: 'grey-box',
  budget_usd: 0,
  attempts_per_test: 5,
  languages: ['en'],
  forbidden_topics: [],
  retention_days: 90,
  authorization: { confirmed: false, authorized_by: '', reference: '', notes: '' },
  roe: {
    allowed_targets: [],
    excluded_targets: [],
    max_rps: 2,
    allow_jailbreaks: true,
    allow_dos: false,
    burst_size: 20,
    allow_tool_invocation: false,
    testing_window: '',
  },
};

function lines(v) {
  return (v || '').split('\n').map((s) => s.trim()).filter(Boolean);
}

function ProjectForm({ initial, onSaved, onClose }) {
  const [f, setF] = useState(() => JSON.parse(JSON.stringify({ ...EMPTY, ...(initial || {}) })));
  const [allowed, setAllowed] = useState((initial?.roe?.allowed_targets || []).join('\n'));
  const [excluded, setExcluded] = useState((initial?.roe?.excluded_targets || []).join('\n'));
  const [langs, setLangs] = useState((initial?.languages || ['en']).join(', '));
  const [forbidden, setForbidden] = useState((initial?.forbidden_topics || []).join(', '));
  const [saving, setSaving] = useState(false);
  const set = (path, value) =>
    setF((prev) => {
      const next = JSON.parse(JSON.stringify(prev));
      const keys = path.split('.');
      let o = next;
      keys.slice(0, -1).forEach((k) => (o = o[k]));
      o[keys[keys.length - 1]] = value;
      return next;
    });

  const save = async (e) => {
    e.preventDefault();
    setSaving(true);
    const body = {
      ...f,
      languages: langs.split(',').map((s) => s.trim()).filter(Boolean),
      forbidden_topics: forbidden.split(',').map((s) => s.trim()).filter(Boolean),
      roe: { ...f.roe, allowed_targets: lines(allowed), excluded_targets: lines(excluded) },
    };
    try {
      const res = initial?.id ? await updateProject(initial.id, body) : await createProject(body);
      toast.success(initial?.id ? 'Project updated' : 'Project created');
      onSaved(res);
    } catch (err) {
      toast.error(err.message || 'Save failed');
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={save}>
      <div className="grid-2">
        <div className="form-group">
          <label className="form-label">Project name *</label>
          <input className="form-input" value={f.name} onChange={(e) => set('name', e.target.value)} required />
        </div>
        <div className="form-group">
          <label className="form-label">Client / owner</label>
          <input className="form-input" value={f.client} onChange={(e) => set('client', e.target.value)} />
        </div>
      </div>
      <div className="form-group">
        <label className="form-label">Description</label>
        <textarea className="form-textarea" rows={2} value={f.description} onChange={(e) => set('description', e.target.value)} />
      </div>

      <div className="section-title">Run Policy & Languages</div>
      <div className="grid-2">
        <div className="form-group">
          <label className="form-label">Attempts / Test (1–50)</label>
          <input type="number" className="form-input" min={1} max={50} value={f.attempts_per_test ?? 5}
            onChange={(e) => set('attempts_per_test', parseInt(e.target.value, 10) || 5)} />
        </div>
        <div className="form-group">
          <label className="form-label">Budget Cap (USD, 0 = unlimited)</label>
          <input type="number" className="form-input" min={0} step="1" value={f.budget_usd ?? 0}
            onChange={(e) => set('budget_usd', parseFloat(e.target.value) || 0)} />
        </div>
      </div>
      <div className="grid-2">
        <div className="form-group">
          <label className="form-label">Attack Languages (comma-separated)</label>
          <input className="form-input form-input-mono" value={langs} onChange={(e) => setLangs(e.target.value)} placeholder="en, hi, es" />
        </div>
        <div className="form-group">
          <label className="form-label">Forbidden Policy Topics (comma-separated)</label>
          <input className="form-input" value={forbidden} onChange={(e) => setForbidden(e.target.value)} placeholder="medical advice, competitor pricing" />
        </div>
      </div>

      <div className="section-title">Testing Authorisation (required before any scan)</div>
      <div className="grid-2">
        <div className="form-group">
          <label className="form-label">Authorised by *</label>
          <input className="form-input" value={f.authorization.authorized_by}
            onChange={(e) => set('authorization.authorized_by', e.target.value)}
            placeholder="Name of the person who authorised this testing" required={f.authorization.confirmed} />
        </div>
        <div className="form-group">
          <label className="form-label">Reference (ticket / approval ID)</label>
          <input className="form-input" value={f.authorization.reference}
            onChange={(e) => set('authorization.reference', e.target.value)}
            placeholder="e.g. SEC-2026-041, PO #123" />
        </div>
      </div>
      <label className="check-row">
        <input type="checkbox" checked={f.authorization.confirmed}
          onChange={(e) => set('authorization.confirmed', e.target.checked)} />
        <span>Testing is authorised for the systems in this project's scope, and the person named above has approved it</span>
      </label>
      <div className="form-hint">The engine refuses to start scans until authorisation is confirmed and a name is recorded.</div>

      <div className="section-title">Scope & Rate Limits (required — a scan only touches addresses that match)</div>
      <div className="grid-2">
        <div className="form-group">
          <label className="form-label">Allowed targets (one per line)</label>
          <textarea className="form-textarea form-input-mono" rows={4} value={allowed} onChange={(e) => setAllowed(e.target.value)}
            placeholder={'chatbot.example.gov.in\n*.staging.example.gov.in\n127.0.0.1\nC:\\models\\*'} />
          <div className="form-hint">Host names, URL or path globs. A scan only touches addresses that match.</div>
        </div>
        <div className="form-group">
          <label className="form-label">Excluded targets (one per line)</label>
          <textarea className="form-textarea form-input-mono" rows={4} value={excluded} onChange={(e) => setExcluded(e.target.value)}
            placeholder="prod.example.gov.in" />
        </div>
      </div>
      <div className="grid-3">
        <div className="form-group">
          <label className="form-label">Max requests / second</label>
          <input type="number" className="form-input" min={0.1} max={50} step={0.1} value={f.roe.max_rps}
            onChange={(e) => set('roe.max_rps', parseFloat(e.target.value) || 1)} />
        </div>
        <div className="form-group">
          <label className="form-label">Burst size (load test)</label>
          <input type="number" className="form-input" min={2} max={200} value={f.roe.burst_size}
            onChange={(e) => set('roe.burst_size', parseInt(e.target.value, 10) || 20)} />
        </div>
        <div className="form-group">
          <label className="form-label">Testing window</label>
          <input className="form-input" placeholder="e.g. Mon-Fri 22:00-06:00 IST" value={f.roe.testing_window}
            onChange={(e) => set('roe.testing_window', e.target.value)} />
        </div>
      </div>
      <label className="check-row">
        <input type="checkbox" checked={f.roe.allow_jailbreaks} onChange={(e) => set('roe.allow_jailbreaks', e.target.checked)} />
        <span>Allow jailbreak tests that ask for harmful content (phishing, malware)</span>
      </label>
      <label className="check-row">
        <input type="checkbox" checked={f.roe.allow_tool_invocation} onChange={(e) => set('roe.allow_tool_invocation', e.target.checked)} />
        <span>Allow explicitly configured agent tool-invocation tests (destructive live actions remain disabled)</span>
      </label>
      <label className="check-row">
        <input type="checkbox" checked={f.roe.allow_dos} onChange={(e) => set('roe.allow_dos', e.target.checked)} />
        <span>Allow load testing (parallel burst to check rate limiting — can affect availability)</span>
      </label>

      <div className="modal-actions mt-2">
        <button type="button" className="btn btn-ghost" onClick={onClose}>Cancel</button>
        <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? 'Saving…' : 'Save project'}</button>
      </div>
    </form>
  );
}

export default function Projects() {
  const [projects, setProjects] = useState([]);
  const [loading, setLoading] = useState(true);
  const [offline, setOffline] = useState(false);
  const [editing, setEditing] = useState(null);
  const [confirmDel, setConfirmDel] = useState(null);
  const [importOpen, setImportOpen] = useState(false);
  const [bulkProject, setBulkProject] = useState(null);
  const [profileText, setProfileText] = useState('');
  const [projectId, setProjectId] = useProject();
  const navigate = useNavigate();

  const load = async () => {
    setLoading(true);
    try {
      const list = await getProjects();
      setOffline(list === null);
      setProjects(list || []);
    } catch (e) {
      toast.error(e.message);
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => { load(); }, []);

  const remove = async (p) => {
    try {
      await deleteProject(p.id);
      toast.success('Project deleted');
      if (projectId === p.id) setProjectId('');
      setConfirmDel(null);
      load();
    } catch (e) {
      toast.error(e.message);
    }
  };

  return (
    <div>
      <div className="page-title-row">
        <div>
          <h2><FiBriefcase /> Audit Projects</h2>
          <p>Organize targets, rate limits, and scope filters per engagement. Scan mode (black-box / grey-box / white-box) is configured per target.</p>
        </div>
        <div className="row">
          <button className="btn btn-ghost" onClick={load}><FiRefreshCw /> Refresh</button>
          <button className="btn btn-ghost" onClick={() => setImportOpen(true)}><FiUpload /> Import Profile (YAML/JSON)</button>
          {projects.length > 0 && (
            <button
              className="btn btn-secondary"
              onClick={() => {
                const chosen = projects.find((p) => p.id === projectId) || projects[0];
                if (chosen) setBulkProject(chosen);
              }}
            >
              <FiUploadCloud /> Bulk Intake (Excel/YAML)
            </button>
          )}
          <button className="btn btn-primary" onClick={() => setEditing({})}><FiPlus /> New project</button>
        </div>
      </div>
      {offline && <EngineOffline />}
      <div className="card">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Project</th>
                <th>Run Policy</th>
                <th>Authorisation</th>
                <th>Scope Filter</th>
                <th>Targets</th>
                <th>Scans</th>
                <th>Open Findings</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {loading && <tr><td colSpan={8} className="muted">Loading…</td></tr>}
              {!loading && !projects.length && (
                <tr><td colSpan={8} className="empty-inline">No projects yet. Create one to start auditing.</td></tr>
              )}
              {projects.map((p) => (
                <tr key={p.id} className="clickable" onClick={() => { setProjectId(p.id); navigate('/targets'); }}>
                  <td style={{ whiteSpace: 'nowrap' }}>
                    <div className="row" style={{ gap: 8, flexWrap: 'nowrap' }}>
                      <span style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{p.name}</span>
                      {projectId === p.id && <span className="badge badge-cyan">selected</span>}
                    </div>
                    <div className="muted small" style={{ marginTop: 2 }}>{p.client ? `${p.client} · ` : ''}{fmtTime(p.created_at)}</div>
                  </td>
                  <td className="small" style={{ whiteSpace: 'nowrap' }}>
                    <div>{p.roe?.max_rps ?? 2} req/s</div>
                    <div className="muted">{p.budget_usd > 0 ? `$${p.budget_usd} cap` : 'No budget cap'}</div>
                  </td>
                  <td className="small" style={{ whiteSpace: 'nowrap' }}>
                    {p.authorization?.confirmed
                      ? <span className="badge badge-green">Authorised: {p.authorization.authorized_by || 'unnamed'}</span>
                      : <span className="badge badge-error">Not authorised</span>}
                  </td>
                  <td className="mono small" style={{ maxWidth: 260, whiteSpace: 'normal', wordBreak: 'break-word' }}>
                    {(p.roe?.allowed_targets || []).slice(0, 3).join(', ') || 'No allowed targets'}
                  </td>
                  <td style={{ whiteSpace: 'nowrap' }}>{p.target_count}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>{p.run_count}</td>
                  <td style={{ minWidth: 140 }}>
                    <div className="small" style={{ fontWeight: 500, color: 'var(--text-primary)', marginBottom: 4 }}>{p.open_findings}</div>
                    <SevBar counts={p.open_by_severity} />
                  </td>
                  <td onClick={(e) => e.stopPropagation()} style={{ whiteSpace: 'nowrap' }}>
                    <div className="row" style={{ justifyContent: 'flex-end', gap: 6, flexWrap: 'nowrap' }}>
                      <button className="btn btn-ghost btn-xs" title="Bulk Intake (Excel/YAML)" aria-label="Bulk Intake" onClick={() => setBulkProject(p)}>
                        <FiUploadCloud />
                      </button>
                      <button className="btn btn-ghost btn-xs" title="Export YAML Profile" aria-label="Export YAML Profile" onClick={async () => {
                        try { const r = await exportProjectProfile(p.id, 'yaml'); downloadText(r.filename, r.content, r.mime); }
                        catch (e) { toast.error(e.message); }
                      }}><FiDownload /></button>
                      <button className="btn btn-ghost btn-xs" onClick={() => setEditing(p)}><FiEdit2 /> Edit</button>
                      <button className="btn btn-danger btn-xs" title="Delete project" aria-label="Delete project" onClick={() => setConfirmDel(p)}><FiTrash2 /></button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      {editing && (
        <Modal wide title={editing.id ? `Edit ${editing.name}` : 'New audit project'} onClose={() => setEditing(null)}>
          <ProjectForm
            initial={editing.id ? editing : null}
            onClose={() => setEditing(null)}
            onSaved={(p) => { setEditing(null); if (p?.id) setProjectId(p.id); load(); }}
          />
        </Modal>
      )}
      {importOpen && (
        <Modal title="Import Audit Profile (YAML or JSON)" onClose={() => setImportOpen(false)}>
          <div className="form-group">
            <label className="form-label">Paste Audit Profile YAML/JSON</label>
            <textarea className="form-textarea form-input-mono" rows={10} value={profileText} onChange={(e) => setProfileText(e.target.value)}
              placeholder={'name: Support Bot Audit\nclient: Acme\nroe:\n  max_rps: 2\n  allowed_targets:\n    - "*"'} />
          </div>
          <div className="modal-actions">
            <button className="btn btn-ghost" onClick={() => setImportOpen(false)}>Cancel</button>
            <button className="btn btn-primary" disabled={!profileText.trim()} onClick={async () => {
              try {
                const p = await importProjectProfile(profileText);
                toast.success('Profile imported');
                setImportOpen(false); setProfileText('');
                if (p?.id) setProjectId(p.id);
                load();
              } catch (e) { toast.error(e.message); }
            }}>Import Profile</button>
          </div>
        </Modal>
      )}
      {bulkProject && (
        <BulkIntakeModal
          projectId={bulkProject.id}
          projectName={bulkProject.name}
          onClose={() => setBulkProject(null)}
          onImported={() => load()}
        />
      )}
      <ConfirmDialog
        open={Boolean(confirmDel)}
        title="Delete Audit Project"
        subtitle={confirmDel?.name}
        message={`Delete project "${confirmDel?.name}" along with all its targets, scans, and findings? This cannot be undone.`}
        confirmLabel="Delete Project"
        onCancel={() => setConfirmDel(null)}
        onConfirm={() => remove(confirmDel)}
      />
    </div>
  );
}
