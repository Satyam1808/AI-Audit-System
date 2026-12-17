import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  FiCpu, FiZap, FiSave, FiInfo, FiPlus, FiSearch, FiServer, FiSliders,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import {
  getRoles, setRole, testRole, getRegisteredModels, getEngineStatus,
  getProviders, testProvider, deleteProvider, toggleProvider,
} from '../services/api';
import { EngineOffline, Select } from '../components/audit/common';
import ProviderCard from '../components/ProviderCard';
import DeleteModal from '../components/DeleteModal';

const ROLE_ORDER = ['judge', 'guard', 'attacker', 'writer'];
const ROLE_TITLE = {
  judge: 'Judge',
  guard: 'Guard (safety classifier)',
  attacker: 'Attacker',
  writer: 'Report writer',
};

function RoleCard({ role, help, current, models, onSaved }) {
  const [cfg, setCfg] = useState(current || {});
  const [busy, setBusy] = useState('');
  const [result, setResult] = useState(null);
  useEffect(() => setCfg(current || {}), [current]);
  const set = (k, v) => setCfg((c) => ({ ...c, [k]: v }));

  const save = async () => {
    setBusy('save');
    try {
      await setRole(role, cfg.source ? cfg : {});
      toast.success(`${ROLE_TITLE[role]} saved`);
      onSaved();
    } catch (e) {
      toast.error(e.message);
    } finally {
      setBusy('');
    }
  };

  const test = async () => {
    setBusy('test');
    setResult(null);
    try {
      setResult(await testRole(role));
    } catch (e) {
      setResult({ ok: false, error: e.message });
    } finally {
      setBusy('');
    }
  };

  return (
    <div className="card">
      <div className="card-header">
        <span><FiCpu /> {ROLE_TITLE[role]}</span>
        <span className={`badge ${current ? 'badge-cyan' : 'badge-warning'}`}>
          {current ? 'configured' : 'not configured'}
        </span>
      </div>
      <div className="card-body">
        <p className="muted small mb-2">{help}</p>
        <div className="seg mb-2">
          <button type="button" className={!cfg.source ? 'active' : ''} onClick={() => setCfg({})}>Off</button>
          <button type="button" className={cfg.source === 'provider' ? 'active' : ''} onClick={() => set('source', 'provider')}>Registered model</button>
          <button type="button" className={cfg.source === 'openai' ? 'active' : ''} onClick={() => set('source', 'openai')}>OpenAI-compatible URL</button>
        </div>
        {cfg.source === 'provider' && (
          <Select
            value={cfg.provider_id || ''}
            onChange={(e) => {
              const m = models.find((x) => x.id === e.target.value);
              setCfg({ source: 'provider', provider_id: e.target.value, provider_name: m?.name, provider_type: m?.provider });
            }}
          >
            <option value="">Select a registered LLM provider…</option>
            {models.map((m) => <option key={m.id} value={m.id}>{m.name} ({m.provider} · {m.modelId})</option>)}
          </Select>
        )}
        {cfg.source === 'openai' && (
          <div className="grid-3">
            <input className="form-input form-input-mono" placeholder="http://gpu-server:8000/v1" value={cfg.base_url || ''} onChange={(e) => set('base_url', e.target.value)} />
            <input className="form-input form-input-mono" placeholder="model name" value={cfg.model || ''} onChange={(e) => set('model', e.target.value)} />
            <input className="form-input form-input-mono" type="password" placeholder="API key (optional)" value={cfg.api_key || ''} onChange={(e) => set('api_key', e.target.value)} />
          </div>
        )}
        <div className="row mt-2">
          <button type="button" className="btn btn-primary btn-sm" onClick={save} disabled={!!busy}><FiSave /> Save</button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={test} disabled={!!busy || !current}><FiZap /> {busy === 'test' ? 'Testing…' : 'Test'}</button>
        </div>
        {result && (
          <div className={`callout ${result.ok ? 'ok' : 'warn'} small mt-2`}>
            {result.ok ? 'Works. ' : 'Not usable. '}{result.note} {result.error}
            {result.reply && <div className="codebox mt-1">{result.reply}</div>}
          </div>
        )}
      </div>
    </div>
  );
}

export default function Settings() {
  const navigate = useNavigate();
  const location = useLocation();
  const initialTab = new URLSearchParams(location.search).get('tab');

  const [tab, setTab] = useState(
    ['providers', 'models', 'system'].includes(initialTab) ? initialTab : 'providers'
  );

  // LLM Providers state
  const [providers, setProviders] = useState([]);
  const [provLoading, setProvLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [filterType, setFilterType] = useState('');
  const [filterStatus, setFilterStatus] = useState('');
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [deleting, setDeleting] = useState(false);

  // Decision Models & Engine state
  const [roles, setRoles] = useState(null);
  const [help, setHelp] = useState({});
  const [models, setModels] = useState([]);
  const [modelsLoading, setModelsLoading] = useState(true);
  const [modelsLoaded, setModelsLoaded] = useState(false);
  const [status, setStatus] = useState(null);
  const [engineLoading, setEngineLoading] = useState(true);
  const [engineLoaded, setEngineLoaded] = useState(false);

  const loadProviders = useCallback(async () => {
    setProvLoading(true);
    try {
      const res = await getProviders();
      setProviders(res.data?.data || res.data || []);
    } catch (err) {
      toast.error(err.message || 'Failed to load providers');
    } finally {
      setProvLoading(false);
    }
  }, []);

  const loadDecisionModels = useCallback(async () => {
    setModelsLoading(true);
    try {
      const [roleData, registeredModels] = await Promise.all([
        getRoles().catch(() => null),
        getRegisteredModels().catch(() => []),
      ]);
      setRoles(roleData?.roles || null);
      setHelp(roleData?.help || {});
      setModels(registeredModels || []);
    } finally {
      setModelsLoaded(true);
      setModelsLoading(false);
    }
  }, []);

  const loadEngineStatus = useCallback(async () => {
    setEngineLoading(true);
    try {
      setStatus(await getEngineStatus());
    } catch {
      setStatus(null);
    } finally {
      setEngineLoaded(true);
      setEngineLoading(false);
    }
  }, []);

  useEffect(() => {
    if (tab === 'providers') loadProviders();
    else if (tab === 'models') loadDecisionModels();
    else loadEngineStatus();
  }, [tab, loadProviders, loadDecisionModels, loadEngineStatus]);

  useEffect(() => {
    const q = new URLSearchParams(location.search).get('tab');
    if (['providers', 'models', 'system'].includes(q)) setTab(q);
  }, [location.search]);

  const switchTab = (next) => {
    setTab(next);
    navigate(`/settings?tab=${next}`, { replace: true });
  };

  const handleTestProvider = async (id) => {
    try {
      const res = await testProvider(id);
      const data = res.data?.data || res.data || {};
      if (data.status === 'connected') toast.success(`Connected (${data.latencyMs || 0}ms)`);
      else toast.error(data.errorMessage || 'Connection failed');
      loadProviders();
    } catch (err) {
      toast.error(err.message || 'Test failed');
    }
  };

  const handleToggleProvider = async (id) => {
    try {
      await toggleProvider(id);
      toast.success('Provider status updated');
      loadProviders();
    } catch (err) {
      toast.error(err.message || 'Toggle failed');
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await deleteProvider(deleteTarget._id || deleteTarget.id);
      toast.success(`"${deleteTarget.name}" removed`);
      setDeleteTarget(null);
      loadProviders();
    } catch (err) {
      toast.error(err.message || 'Delete failed');
    } finally {
      setDeleting(false);
    }
  };

  const filteredProviders = useMemo(() => providers.filter((p) => {
    if (filterType && p.provider !== filterType) return false;
    if (filterStatus && p.status !== filterStatus) return false;
    if (search) {
      const q = search.toLowerCase();
      return (
        p.name?.toLowerCase().includes(q) ||
        p.modelId?.toLowerCase().includes(q) ||
        p.provider?.toLowerCase().includes(q)
      );
    }
    return true;
  }), [providers, filterType, filterStatus, search]);

  return (
    <div>
      {/* Settings Navigation Bar */}
      <div className="card mb-2">
        <div className="card-header">
          <div className="row" style={{ gap: 6 }}>
            <button
              type="button"
              className={`scan-tab-btn${tab === 'providers' ? ' active' : ''}`}
              onClick={() => switchTab('providers')}
            >
              <FiCpu /> LLM Providers ({providers.length})
            </button>
            <button
              type="button"
              className={`scan-tab-btn${tab === 'models' ? ' active' : ''}`}
              onClick={() => switchTab('models')}
            >
              <FiSliders /> Decision Models
            </button>
            <button
              type="button"
              className={`scan-tab-btn${tab === 'system' ? ' active' : ''}`}
              onClick={() => switchTab('system')}
            >
              <FiServer /> System &amp; Engine
            </button>
          </div>
          {tab === 'providers' && (
            <button type="button" className="btn btn-primary btn-sm" onClick={() => navigate('/providers/add')}>
              <FiPlus /> Add Provider
            </button>
          )}
        </div>
      </div>

      {/* ──────────────── TAB 1: LLM PROVIDERS ──────────────── */}
      {tab === 'providers' && (
        <>
          <div className="filter-bar">
            <div style={{ position: 'relative', flex: 1, maxWidth: 340 }}>
              <FiSearch
                style={{
                  position: 'absolute',
                  left: 12,
                  top: '50%',
                  transform: 'translateY(-50%)',
                  color: 'var(--text-muted)',
                  fontSize: '0.9rem',
                }}
              />
              <input
                className="form-input"
                style={{ paddingLeft: 36 }}
                placeholder="Search providers, models…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>

            <Select value={filterType} onChange={(e) => setFilterType(e.target.value)}>
              <option value="">All Types</option>
              <option value="openai">OpenAI</option>
              <option value="anthropic">Anthropic</option>
              <option value="google">Google</option>
              <option value="ollama">Ollama</option>
              <option value="vllm">vLLM</option>
              <option value="azure">Azure</option>
              <option value="custom">Custom</option>
            </Select>

            <Select value={filterStatus} onChange={(e) => setFilterStatus(e.target.value)}>
              <option value="">All Statuses</option>
              <option value="connected">Connected</option>
              <option value="disconnected">Disconnected</option>
              <option value="error">Error</option>
              <option value="unknown">Unknown</option>
            </Select>
          </div>

          {provLoading ? (
            <div className="grid-3">
              {[1, 2, 3].map((i) => <div key={i} className="skeleton skeleton-card" />)}
            </div>
          ) : !filteredProviders.length ? (
            <div className="card">
              <div className="empty-state">
                <div className="empty-icon"><FiCpu /></div>
                <h3>No LLM Providers Found</h3>
                <p>
                  {search || filterType || filterStatus
                    ? 'Try clearing your search or filters.'
                    : 'Register an OpenAI, Anthropic, Ollama, vLLM, Azure, or custom LLM endpoint to test targets and power decision agents.'}
                </p>
                <button type="button" className="btn btn-primary" onClick={() => navigate('/providers/add')}>
                  <FiPlus /> Add Provider
                </button>
              </div>
            </div>
          ) : (
            <div className="grid-3">
              {filteredProviders.map((provider) => (
                <ProviderCard
                  key={provider._id || provider.id}
                  provider={provider}
                  onTest={handleTestProvider}
                  onToggle={handleToggleProvider}
                  onDelete={(p) => setDeleteTarget(p)}
                />
              ))}
            </div>
          )}

          {deleteTarget && (
            <DeleteModal
              provider={deleteTarget}
              loading={deleting}
              onConfirm={handleDeleteConfirm}
              onCancel={() => setDeleteTarget(null)}
            />
          )}
        </>
      )}

      {/* ──────────────── TAB 2: DECISION MODELS ──────────────── */}
      {tab === 'models' && (
        modelsLoading && !modelsLoaded ? (
          <div className="card"><div className="empty-inline">Loading decision models…</div></div>
        ) : (
          <>
            {!modelsLoading && modelsLoaded && roles === null && <EngineOffline />}
            <div className="callout mb-2 small">
              <FiInfo /> Good practice: use a <b>different model family</b> for the judge than for the attacker and the system under test.
              Register endpoints under <b>LLM Providers</b>, or customize individual agent prompts and skills in{' '}
              <Link to="/agents">Agents, Skills &amp; Tools</Link>.
            </div>
            <div className="grid-2">
              {ROLE_ORDER.map((r) => (
                <RoleCard
                  key={r}
                  role={r}
                  help={help[r]}
                  current={roles?.[r]}
                  models={models}
                  onSaved={loadDecisionModels}
                />
              ))}
            </div>
          </>
        )
      )}

      {/* ──────────────── TAB 3: SYSTEM & ENGINE ──────────────── */}
      {tab === 'system' && (
        <>
          {engineLoading && !status ? (
            <div className="card"><div className="empty-inline">Loading engine status…</div></div>
          ) : !engineLoading && engineLoaded && !status ? (
            <EngineOffline />
          ) : status ? (
            <div className="card">
              <div className="card-header"><span>Audit Engine Runtime</span></div>
              <div className="card-body">
                <dl className="kv">
                  <dt>Version</dt><dd>{status.version}</dd>
                  <dt>Orchestrator Registry</dt>
                  <dd>{status.agents_count ?? 7} agents · {status.skills_count ?? 7} active skills · {status.tools_count ?? 14} active tools/plugins</dd>
                  <dt>Active Scans</dt><dd>{status.active_runs}</dd>
                  <dt>Model Gateway Link</dt>
                  <dd>{status.gateway_link ? 'Connected (registered providers available to engine)' : 'Pending initialization'}</dd>
                  <dt>Data Directory</dt><dd className="mono small">{status.data_dir}</dd>
                </dl>
              </div>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
