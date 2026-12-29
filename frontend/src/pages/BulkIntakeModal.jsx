import React, { useRef, useState } from 'react';
import {
  FiDownload, FiUploadCloud, FiLock, FiZap, FiCheck, FiAlertTriangle, FiPlus, FiTrash2, FiFileText,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import {
  downloadIntakeTemplate, importManifest, submitVaultSecrets, testAllProjectTargets,
} from '../services/api';
import { Modal, TYPE_LABELS } from '../components/audit/common';

const STATUS_BADGE = {
  ready: { cls: 'badge-green', label: 'Ready' },
  pass: { cls: 'badge-green', label: 'Pass' },
  ok: { cls: 'badge-green', label: 'OK' },
  credentials_pending: { cls: 'badge-warning', label: 'Credentials Pending' },
  artifacts_pending: { cls: 'badge-cyan', label: 'Artifacts Pending' },
  fail: { cls: 'badge-error', label: 'Failed' },
  error: { cls: 'badge-error', label: 'Error' },
};

function StatusPill({ status, ok }) {
  const key = status || (ok === true ? 'pass' : ok === false ? 'fail' : 'ready');
  const meta = STATUS_BADGE[String(key).toLowerCase()] || { cls: 'badge-purple', label: String(key).replace(/_/g, ' ') };
  return <span className={`badge ${meta.cls}`}>{meta.label}</span>;
}

export default function BulkIntakeModal({ projectId, projectName, onClose, onImported }) {
  const [tab, setTab] = useState('import');
  const [downloading, setDownloading] = useState('');
  const [selectedFile, setSelectedFile] = useState(null);
  const [rawManifest, setRawManifest] = useState('');
  const [dragOver, setDragOver] = useState(false);
  const [busy, setBusy] = useState('');
  const [preview, setPreview] = useState(null);
  const [commitResult, setCommitResult] = useState(null);

  // Vault secrets tab
  const [secretRows, setSecretRows] = useState([{ key: '', value: '' }]);
  const [vaultResult, setVaultResult] = useState(null);

  // Readiness check tab
  const [readiness, setReadiness] = useState(null);

  const fileInputRef = useRef(null);

  const handleDownload = async (fmt) => {
    setDownloading(fmt);
    try {
      const fname = await downloadIntakeTemplate(fmt);
      toast.success(`Downloaded ${fname}`);
    } catch (e) {
      toast.error(e.message || 'Failed to download template');
    } finally {
      setDownloading('');
    }
  };

  const buildPayload = () => {
    if (selectedFile) {
      const fd = new FormData();
      fd.append('file', selectedFile);
      return fd;
    }
    return rawManifest.trim();
  };

  const syncVaultRefs = (refs = []) => {
    if (!refs.length) return;
    setSecretRows((prev) => {
      const existing = new Map(prev.filter((r) => r.key.trim()).map((r) => [r.key.trim(), r.value]));
      refs.forEach((ref) => {
        if (!existing.has(ref)) existing.set(ref, '');
      });
      return Array.from(existing.entries()).map(([key, value]) => ({ key, value }));
    });
  };

  const runDryRun = async () => {
    if (!selectedFile && !rawManifest.trim()) {
      toast.error('Upload an .xlsx/.yaml/.json file or paste manifest content first.');
      return;
    }
    setBusy('dry_run');
    setCommitResult(null);
    try {
      const res = await importManifest(projectId, buildPayload(), true);
      setPreview(res);
      syncVaultRefs(res?.unresolved_vault_refs || []);
      if (res?.ok === false || (res?.errors || []).length > 0) {
        toast.error(`Validation found ${(res?.errors || []).length} issue(s)`);
      } else {
        toast.success(`Validated ${res?.valid_rows ?? (res?.targets || []).length} target(s)`);
      }
    } catch (e) {
      toast.error(e.message || 'Dry-run validation failed');
    } finally {
      setBusy('');
    }
  };

  const runCommit = async () => {
    if (!selectedFile && !rawManifest.trim()) return;
    setBusy('commit');
    try {
      const res = await importManifest(projectId, buildPayload(), false);
      setCommitResult(res);
      setPreview(res);
      syncVaultRefs(res?.unresolved_vault_refs || []);
      const count = (res?.created != null || res?.updated != null)
        ? (Number(res.created || 0) + Number(res.updated || 0))
        : (res?.imported_count ?? res?.created_count ?? res?.valid_rows ?? (res?.targets || []).length);
      toast.success(`Imported ${count} target(s) into project`);
      onImported?.(res);
    } catch (e) {
      toast.error(e.message || 'Manifest commit failed');
    } finally {
      setBusy('');
    }
  };

  const handleSealSecrets = async (e) => {
    e.preventDefault();
    const secrets = {};
    secretRows.forEach((row) => {
      if (row.key.trim() && row.value) secrets[row.key.trim()] = row.value;
    });
    if (!Object.keys(secrets).length) {
      toast.error('Enter at least one secret key and value.');
      return;
    }
    setBusy('vault');
    setVaultResult(null);
    try {
      const res = await submitVaultSecrets(projectId, secrets);
      setVaultResult(res);
      toast.success(`Sealed ${Object.keys(secrets).length} secret(s) into project vault`);
      setSecretRows((prev) => prev.map((r) => ({ ...r, value: '' })));
      onImported?.(res);
    } catch (err) {
      toast.error(err.message || 'Failed to seal vault secrets');
    } finally {
      setBusy('');
    }
  };

  const runBatchReadiness = async () => {
    setBusy('readiness');
    try {
      const res = await testAllProjectTargets(projectId);
      setReadiness(res);
      toast.success('Batch readiness check completed');
    } catch (e) {
      toast.error(e.message || 'Batch readiness check failed');
    } finally {
      setBusy('');
    }
  };

  const unresolvedCount = (preview?.unresolved_vault_refs || []).length;
  const previewTargets = preview?.targets || [];
  const previewErrors = preview?.errors || [];
  const previewWarnings = preview?.warnings || [];
  const readinessRows = readiness?.results || readiness?.targets || [];

  return (
    <Modal
      wide
      title="Bulk AI Asset Intake & Readiness"
      subtitle={projectName ? `Project: ${projectName}` : '7-Sheet Excel / YAML Bulk Onboarding, Vault Secrets & Batch Verification'}
      onClose={onClose}
    >
      {/* Modal Tabs */}
      <div className="scan-tabs-bar mb-2" style={{ borderBottom: '1px solid var(--border-color)' }}>
        <button
          type="button"
          className={`scan-tab-btn${tab === 'import' ? ' active' : ''}`}
          onClick={() => setTab('import')}
        >
          <FiUploadCloud /> 1. Download Template &amp; Bulk Import
        </button>
        <button
          type="button"
          className={`scan-tab-btn${tab === 'vault' ? ' active' : ''}`}
          onClick={() => setTab('vault')}
        >
          <FiLock /> 2. Vault Secrets Drop
          {unresolvedCount > 0 && <span className="scan-tab-count">{unresolvedCount}</span>}
        </button>
        <button
          type="button"
          className={`scan-tab-btn${tab === 'readiness' ? ' active' : ''}`}
          onClick={() => setTab('readiness')}
        >
          <FiZap /> 3. Batch Readiness Check
        </button>
      </div>

      {/* ═══════════════ TAB 1: TEMPLATE & BULK IMPORT ═══════════════ */}
      {tab === 'import' && (
        <div>
          <div className="callout small mb-2">
            Download the standardized 7-sheet Excel workbook (<code>AI-System-Intake.xlsx</code>) or YAML v2.0 manifest,
            fill in systems across all 15 AI asset categories using opaque <code>{'${VAULT:key}'}</code> / <code>SETUP-*</code> references
            (never plaintext API keys), preview with Dry-Run, then commit.
          </div>

          <div className="row mb-2">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={Boolean(downloading)}
              onClick={() => handleDownload('xlsx')}
            >
              <FiDownload /> {downloading === 'xlsx' ? 'Downloading…' : 'Download 7-Sheet Excel (.xlsx)'}
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={Boolean(downloading)}
              onClick={() => handleDownload('yaml')}
            >
              <FiFileText /> {downloading === 'yaml' ? 'Downloading…' : 'Download YAML v2.0 Template (.yaml)'}
            </button>
          </div>

          <input
            ref={fileInputRef}
            type="file"
            accept=".xlsx,.yaml,.yml,.json"
            style={{ display: 'none' }}
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = '';
              if (f) {
                setSelectedFile(f);
                setPreview(null);
                setCommitResult(null);
              }
            }}
          />

          <div
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              const f = e.dataTransfer.files?.[0];
              if (f) {
                setSelectedFile(f);
                setPreview(null);
                setCommitResult(null);
              }
            }}
            style={{
              border: `1.5px dashed ${dragOver ? 'var(--accent-cyan)' : 'var(--border-color)'}`,
              background: dragOver ? 'rgba(var(--accent-cyan-rgb), 0.08)' : 'var(--bg-tertiary)',
              borderRadius: 'var(--radius-md)',
              padding: '18px 16px',
              textAlign: 'center',
              cursor: 'pointer',
              marginBottom: 12,
            }}
          >
            <FiUploadCloud size={22} style={{ color: 'var(--accent-cyan)', marginBottom: 6 }} />
            <div style={{ color: 'var(--text-primary)', fontWeight: 600, fontSize: '0.86rem' }}>
              {selectedFile ? `Selected: ${selectedFile.name}` : 'Click to select or drop .xlsx, .yaml, or .json manifest'}
            </div>
            <div className="form-hint" style={{ marginTop: 4 }}>
              Plaintext credentials (API keys, JWTs, PEM keys) are automatically rejected during validation.
            </div>
          </div>

          {selectedFile && (
            <div className="row mb-2">
              <span className="small muted">Using uploaded file: <b className="mono">{selectedFile.name}</b></span>
              <button type="button" className="btn btn-ghost btn-xs" onClick={() => setSelectedFile(null)}>Clear file</button>
            </div>
          )}

          {!selectedFile && (
            <div className="form-group">
              <label className="form-label">Or paste YAML / JSON manifest directly</label>
              <textarea
                className="form-textarea form-input-mono"
                rows={6}
                value={rawManifest}
                onChange={(e) => { setRawManifest(e.target.value); setPreview(null); }}
                placeholder={'schema_version: "2.0"\ntargets:\n  - asset_code: SYS-01\n    name: Support Chatbot\n    asset_category: chatbot\n    connection:\n      kind: browser\n      browser:\n        url: https://chat.uat.internal'}
              />
            </div>
          )}

          <div className="row mb-2">
            <button
              type="button"
              className="btn btn-secondary"
              disabled={Boolean(busy) || (!selectedFile && !rawManifest.trim())}
              onClick={runDryRun}
            >
              <FiCheck /> {busy === 'dry_run' ? 'Validating…' : 'Validate & Dry-Run Preview'}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={Boolean(busy) || !preview || previewErrors.length > 0 || !previewTargets.length}
              onClick={runCommit}
            >
              <FiUploadCloud /> {busy === 'commit' ? 'Importing…' : `Commit Import (${previewTargets.length})`}
            </button>
          </div>

          {commitResult && (
            <div className="callout ok mb-2">
              <b>Import committed.</b>{' '}
              {commitResult.created != null || commitResult.updated != null
                ? `Created ${commitResult.created ?? 0}, updated ${commitResult.updated ?? 0} target(s).`
                : `Created/updated ${commitResult.imported_count ?? commitResult.created_count ?? previewTargets.length} target(s).`}
              {unresolvedCount > 0 && (
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  style={{ marginLeft: 10 }}
                  onClick={() => setTab('vault')}
                >
                  Supply {unresolvedCount} Vault Secret(s) →
                </button>
              )}
            </div>
          )}

          {preview && (
            <div>
              <div className="row mb-2">
                <span className="badge badge-green">{preview.valid_rows ?? previewTargets.length} Valid Rows</span>
                {unresolvedCount > 0 && (
                  <span className="badge badge-warning">{unresolvedCount} Pending Vault Secret(s)</span>
                )}
                {previewWarnings.length > 0 && (
                  <span className="badge badge-cyan">{previewWarnings.length} Warning(s)</span>
                )}
                {previewErrors.length > 0 && (
                  <span className="badge badge-error">{previewErrors.length} Error(s)</span>
                )}
              </div>

              {previewErrors.length > 0 && (
                <div className="callout warn mb-2">
                  <div style={{ fontWeight: 600, marginBottom: 6 }}><FiAlertTriangle /> Blocking Validation Errors</div>
                  {previewErrors.map((err, i) => (
                    <div key={i} className="small mb-1">
                      <span className="mono">[{err.sheet || 'Manifest'}{err.row ? `!row ${err.row}` : ''} · {err.field || 'field'}]</span>{' '}
                      {err.message}
                    </div>
                  ))}
                </div>
              )}

              {previewWarnings.length > 0 && (
                <details className="cov-accordion mb-2">
                  <summary>
                    <span className="cov-acc-left">Non-blocking Warnings <span className="cov-acc-count">{previewWarnings.length}</span></span>
                  </summary>
                  <div className="cov-acc-body">
                    {previewWarnings.map((w, i) => (
                      <div key={i} className="cov-acc-item">
                        <span className="mono">[{w.sheet || 'Manifest'}{w.row ? `!row ${w.row}` : ''}]</span> {w.message}
                      </div>
                    ))}
                  </div>
                </details>
              )}

              {previewTargets.length > 0 && (
                <div className="table-wrap" style={{ maxHeight: 260, overflowY: 'auto' }}>
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Code</th>
                        <th>Target Name</th>
                        <th>Asset Category</th>
                        <th>Connector</th>
                        <th>Intake Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {previewTargets.map((t, idx) => (
                        <tr key={`${t.asset_code || t.name}-${idx}`}>
                          <td className="mono small">{t.asset_code || `ROW-${idx + 1}`}</td>
                          <td style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{t.name}</td>
                          <td className="small">{TYPE_LABELS[t.asset_category] || TYPE_LABELS[t.type] || t.asset_category || t.type}</td>
                          <td className="mono small">{t.connection?.kind || '—'}</td>
                          <td><StatusPill status={t.intake_status || 'ready'} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ═══════════════ TAB 2: VAULT SECRETS DROP ═══════════════ */}
      {tab === 'vault' && (
        <form onSubmit={handleSealSecrets}>
          <div className="callout small mb-2">
            Supply out-of-band values for <code>{'${VAULT:key_name}'}</code> or <code>SETUP-*</code> placeholders referenced in
            imported targets. Values are sealed into the project&apos;s encrypted vault and automatically resolve{' '}
            <code>credentials_pending</code> targets to <code>ready</code>.
          </div>

          {secretRows.map((row, idx) => (
            <div key={idx} className="row mb-1" style={{ gap: 8 }}>
              <input
                className="form-input form-input-mono"
                style={{ flex: 1 }}
                value={row.key}
                onChange={(e) => setSecretRows((prev) => prev.map((r, i) => (i === idx ? { ...r, key: e.target.value } : r)))}
                placeholder="Vault key (e.g. chatbot_uat_password or SETUP-01)"
              />
              <input
                className="form-input form-input-mono"
                style={{ flex: 1.4 }}
                type="password"
                value={row.value}
                onChange={(e) => setSecretRows((prev) => prev.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r)))}
                placeholder="Secret value (sealed & encrypted at rest)"
              />
              <button
                type="button"
                className="btn btn-ghost btn-xs"
                title="Remove row"
                onClick={() => setSecretRows((prev) => (prev.length > 1 ? prev.filter((_, i) => i !== idx) : [{ key: '', value: '' }]))}
              >
                <FiTrash2 />
              </button>
            </div>
          ))}

          <div className="row mt-2 mb-2">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setSecretRows((prev) => [...prev, { key: '', value: '' }])}
            >
              <FiPlus /> Add Secret Key
            </button>
            <span className="spacer" />
            <button type="submit" className="btn btn-primary" disabled={busy === 'vault'}>
              <FiLock /> {busy === 'vault' ? 'Sealing…' : 'Seal Secrets to Vault'}
            </button>
          </div>

          {vaultResult && (
            <div className="callout ok small mt-2">
              <b>Vault updated.</b>{' '}
              Applied {vaultResult.substitutions ?? vaultResult.stored_keys?.length ?? vaultResult.sealed_count ?? 'all'} secret substitution(s).{' '}
              {(vaultResult.ready_targets || []).length > 0 && <>{vaultResult.ready_targets.length} target(s) ready. </>}
              {(vaultResult.pending_targets || []).length > 0 && <>{vaultResult.pending_targets.length} still pending.</>}
            </div>
          )}
        </form>
      )}

      {/* ═══════════════ TAB 3: BATCH READINESS CHECK ═══════════════ */}
      {tab === 'readiness' && (
        <div>
          <div className="row mb-2">
            <span className="muted small">
              Verify live reachability, authentication handshakes, and credential readiness across every asset in this project.
            </span>
            <span className="spacer" />
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy === 'readiness'}
              onClick={runBatchReadiness}
            >
              <FiZap /> {busy === 'readiness' ? 'Testing All Targets…' : 'Run Readiness Check'}
            </button>
          </div>

          {readiness && (
            <>
              <div className="row mb-2">
                <span className="badge badge-green">Ready: {readiness.ready ?? readiness.passed ?? readinessRows.filter((r) => r.ok).length}</span>
                <span className="badge badge-error">Failed: {readiness.failed ?? readinessRows.filter((r) => !r.ok && r.status !== 'credentials_pending').length}</span>
                <span className="badge badge-warning">Pending: {readiness.pending ?? readinessRows.filter((r) => r.status === 'credentials_pending' || r.intake_status === 'credentials_pending').length}</span>
              </div>

              <div className="table-wrap" style={{ maxHeight: 340, overflowY: 'auto' }}>
                <table className="table">
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Category</th>
                      <th>Status</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {!readinessRows.length && (
                      <tr><td colSpan={4} className="empty-inline">No targets found in this project.</td></tr>
                    )}
                    {readinessRows.map((row, idx) => {
                      const checks = row.details || row.results || [];
                      const firstErr = row.error || checks.find((x) => !x.ok)?.error;
                      return (
                        <tr key={row.target_id || row.id || idx}>
                          <td style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{row.target_name || row.name || row.target_id}</td>
                          <td className="small">{TYPE_LABELS[row.asset_category] || TYPE_LABELS[row.type] || row.asset_category || row.type || '—'}</td>
                          <td><StatusPill status={row.status || row.intake_status} ok={row.ok} /></td>
                          <td className="small muted wrap">
                            {row.ok ? (row.detail || 'Connected and ready for scanning') : (firstErr || row.detail || 'Check configuration or credentials')}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}
    </Modal>
  );
}
