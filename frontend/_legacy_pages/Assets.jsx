import React, { useState, useEffect } from 'react';
import {
  FiDatabase,
  FiPlus,
  FiDownload,
  FiTrash2,
  FiShield,
  FiCpu,
  FiLayers,
  FiSearch,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import { getAssets, createAsset, deleteAsset, exportAIBOM, notifyError } from '../services/api';

export default function Assets() {
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [showAddModal, setShowAddModal] = useState(false);
  const [newAsset, setNewAsset] = useState({
    name: '',
    asset_type: 'llm_app',
    location_or_url: '',
    version_or_tag: 'v1.0',
    framework_or_base: 'PyTorch / Transformers',
    risk_tier: 'High',
    data_classification: 'Confidential',
    owner: 'MLOps Team',
    tags: ['production'],
  });

  const loadAssets = async () => {
    setLoading(true);
    try {
      const res = await getAssets();
      const list = Array.isArray(res.data?.data)
        ? res.data.data
        : Array.isArray(res.data)
        ? res.data
        : Array.isArray(res)
        ? res
        : [];
      setAssets(list);
    } catch (err) {
      notifyError(err.message || 'Failed to load assets');
      setAssets([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAssets();
  }, []);

  const handleCreate = async (e) => {
    e.preventDefault();
    if (!newAsset.name.trim() || !newAsset.location_or_url.trim()) {
      toast.error('Asset name and location/URL are required');
      return;
    }
    try {
      await createAsset(newAsset);
      toast.success('AI Asset registered in inventory');
      setShowAddModal(false);
      setNewAsset({
        name: '',
        asset_type: 'llm_app',
        location_or_url: '',
        version_or_tag: 'v1.0',
        framework_or_base: 'PyTorch / Transformers',
        risk_tier: 'High',
        data_classification: 'Confidential',
        owner: 'MLOps Team',
        tags: ['production'],
      });
      loadAssets();
    } catch (err) {
      toast.error(err.message || 'Failed to create asset');
    }
  };

  const handleDelete = async (id) => {
    if (!window.confirm('Remove this asset from AI-BOM inventory?')) return;
    try {
      await deleteAsset(id);
      toast.success('Asset removed');
      loadAssets();
    } catch (err) {
      toast.error(err.message || 'Failed to delete asset');
    }
  };

  const handleExportAIBOM = async () => {
    const tid = toast.loading('Generating CycloneDX AI-BOM...');
    try {
      const res = await exportAIBOM();
      const bomData = res.data;
      const blob = new Blob([JSON.stringify(bomData, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `ai-bom-cyclonedx-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success('CycloneDX AI-BOM downloaded!', { id: tid });
    } catch (err) {
      toast.error(err.message || 'Failed to export AI-BOM', { id: tid });
    }
  };

  const assetList = Array.isArray(assets) ? assets : [];
  const filteredAssets = assetList.filter(
    (a) =>
      (a?.name || '').toLowerCase().includes(search.toLowerCase()) ||
      (a?.asset_type || '').toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div>
      {/* Page Header */}
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h2>AI Asset Discovery & AI-BOM</h2>
          <p>Inventory of models, inference endpoints, RAG vector stores, datasets, and pipelines.</p>
        </div>
        <div style={{ display: 'flex', gap: 12 }}>
          <button className="btn btn-secondary" onClick={handleExportAIBOM}>
            <FiDownload /> Export CycloneDX AI-BOM
          </button>
          <button className="btn btn-primary" onClick={() => setShowAddModal(true)}>
            <FiPlus /> Register AI Asset
          </button>
        </div>
      </div>

      {/* Filter / Search Bar */}
      <div className="card" style={{ marginBottom: 24, padding: '16px 20px', background: 'var(--bg-secondary)', border: '1px solid var(--border-color)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <FiSearch style={{ color: 'var(--text-muted)' }} />
          <input
            type="text"
            className="form-input"
            placeholder="Search assets by name or type..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ maxWidth: 400 }}
          />
          <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginLeft: 'auto', fontFamily: 'var(--font-mono)' }}>
            TOTAL INVENTORY: {assetList.length} ASSETS
          </span>
        </div>
      </div>

      {/* Assets Table / Cards */}
      <div className="card" style={{ background: 'var(--bg-secondary)', border: '1px solid var(--border-color)', borderRadius: 'var(--radius-lg)' }}>
        <table className="table" style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr style={{ borderBottom: '1px solid var(--border-color)', textAlign: 'left', fontSize: '0.75rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
              <th style={{ padding: '14px 20px' }}>Asset Name</th>
              <th>Type</th>
              <th>Endpoint / Path</th>
              <th>Risk Tier</th>
              <th>Data Class</th>
              <th>Findings</th>
              <th style={{ textAlign: 'right', paddingRight: 20 }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan="7" style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>
                  Loading AI assets...
                </td>
              </tr>
            ) : filteredAssets.length === 0 ? (
              <tr>
                <td colSpan="7" style={{ textAlign: 'center', padding: 40, color: 'var(--text-muted)' }}>
                  No AI assets found. Register one to add to AI-BOM.
                </td>
              </tr>
            ) : (
              filteredAssets.map((asset) => (
                <tr key={asset.id} style={{ borderBottom: '1px solid rgba(255,255,255,0.04)', fontSize: '0.85rem' }}>
                  <td style={{ padding: '14px 20px' }}>
                    <div style={{ fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
                      <FiCpu style={{ color: 'var(--accent-cyan)' }} />
                      {asset.name}
                    </div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                      {asset.framework_or_base} &middot; {asset.version_or_tag}
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-purple" style={{ textTransform: 'uppercase', fontSize: '0.7rem' }}>
                      {asset.asset_type.replace('_', ' ')}
                    </span>
                  </td>
                  <td>
                    <code style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                      {asset.location_or_url}
                    </code>
                  </td>
                  <td>
                    <span
                      style={{
                        padding: '2px 8px',
                        borderRadius: 4,
                        fontSize: '0.7rem',
                        fontWeight: 600,
                        background:
                          asset.risk_tier === 'Critical'
                            ? 'rgba(239, 68, 68, 0.15)'
                            : 'rgba(245, 158, 11, 0.15)',
                        color:
                          asset.risk_tier === 'Critical' ? 'var(--color-error)' : 'var(--color-warning)',
                      }}
                    >
                      {asset.risk_tier}
                    </span>
                  </td>
                  <td style={{ color: 'var(--text-secondary)', fontSize: '0.8rem' }}>
                    {asset.data_classification}
                  </td>
                  <td>
                    <span
                      style={{
                        fontWeight: 700,
                        fontFamily: 'var(--font-mono)',
                        color: asset.vulnerabilities_count > 0 ? 'var(--color-error)' : 'var(--color-success)',
                      }}
                    >
                      {asset.vulnerabilities_count || 0}
                    </span>
                  </td>
                  <td style={{ textAlign: 'right', paddingRight: 20 }}>
                    <button
                      className="btn btn-ghost btn-sm"
                      onClick={() => handleDelete(asset.id)}
                      title="Remove asset"
                      style={{ color: 'var(--color-error)' }}
                    >
                      <FiTrash2 />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Modal to Register Asset */}
      {showAddModal && (
        <div className="modal-overlay">
          <div className="modal-card" style={{ maxWidth: 600 }}>
            <h3 style={{ marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
              <FiLayers style={{ color: 'var(--accent-cyan)' }} /> Register New AI Asset
            </h3>
            <form onSubmit={handleCreate}>
              <div className="form-group" style={{ marginBottom: 16 }}>
                <label className="form-label">Asset Name *</label>
                <input
                  type="text"
                  className="form-input"
                  placeholder="e.g., Customer Support Copilot"
                  value={newAsset.name}
                  onChange={(e) => setNewAsset({ ...newAsset, name: e.target.value })}
                  required
                />
              </div>

              <div className="grid-2" style={{ gap: 16, marginBottom: 16 }}>
                <div className="form-group">
                  <label className="form-label">Asset Type</label>
                  <select
                    className="form-select"
                    value={newAsset.asset_type}
                    onChange={(e) => setNewAsset({ ...newAsset, asset_type: e.target.value })}
                  >
                    <option value="llm_app">LLM Application / Chatbot</option>
                    <option value="model_file">Model Weights / Checkpoint</option>
                    <option value="vector_db">Vector Database (RAG)</option>
                    <option value="inference_api">Inference Endpoint (vLLM/Triton)</option>
                    <option value="agent">Autonomous Agent / Tool Execution</option>
                    <option value="data_pipeline">Training / Fine-Tuning Pipeline</option>
                  </select>
                </div>

                <div className="form-group">
                  <label className="form-label">Risk Tier</label>
                  <select
                    className="form-select"
                    value={newAsset.risk_tier}
                    onChange={(e) => setNewAsset({ ...newAsset, risk_tier: e.target.value })}
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
              </div>

              <div className="form-group" style={{ marginBottom: 16 }}>
                <label className="form-label">Location / Endpoint URL *</label>
                <input
                  type="text"
                  className="form-input form-input-mono"
                  placeholder="e.g., http://localhost:8000/v1 or s3://models/llama3.safetensors"
                  value={newAsset.location_or_url}
                  onChange={(e) => setNewAsset({ ...newAsset, location_or_url: e.target.value })}
                  required
                />
              </div>

              <div className="grid-2" style={{ gap: 16, marginBottom: 20 }}>
                <div className="form-group">
                  <label className="form-label">Data Classification</label>
                  <select
                    className="form-select"
                    value={newAsset.data_classification}
                    onChange={(e) => setNewAsset({ ...newAsset, data_classification: e.target.value })}
                  >
                    <option value="Public">Public</option>
                    <option value="Internal">Internal</option>
                    <option value="Confidential">Confidential</option>
                    <option value="Restricted PII">Restricted PII</option>
                  </select>
                </div>

                <div className="form-group">
                  <label className="form-label">Owner</label>
                  <input
                    type="text"
                    className="form-input"
                    value={newAsset.owner}
                    onChange={(e) => setNewAsset({ ...newAsset, owner: e.target.value })}
                  />
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 12 }}>
                <button type="button" className="btn btn-ghost" onClick={() => setShowAddModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary">
                  Save to Inventory
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

