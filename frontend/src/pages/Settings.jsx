import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  FiCpu, FiZap, FiSave, FiInfo, FiPlus, FiSearch, FiServer, FiSliders,
  FiDatabase, FiUploadCloud, FiTrash2, FiShield, FiActivity, FiDownload, FiRefreshCw,
  FiLock, FiEye, FiEyeOff, FiKey, FiCopy, FiUsers, FiCheckCircle,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import {
  getRoles, setRole, testRole, getRegisteredModels, getEngineStatus,
  getProviders, testProvider, deleteProvider, toggleProvider, getProjects,
  getVectorDbSettings, updateVectorDbSettings, listKbDocuments, uploadKbDocument,
  seedKbStandards, deleteKbDocument, searchVectorDb, purgeProjectVectors,
  getOrchestratorSettings, updateOrchestratorSettings,
  getSession, changePassword, getAuthUsers, adminResetUserPassword, setToken,
} from '../services/api';
import { ConfirmDialog, EngineOffline, Select, downloadText, fmtTime } from '../components/audit/common';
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
        <div className="card-actions">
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

const KB_COLLECTIONS = [
  { id: 'certin_regulatory_kb', label: 'Regulatory / Standards KB' },
  { id: 'certin_attack_patterns', label: 'Attack Pattern Memory' },
  { id: 'tenant_audit_artifacts', label: 'Project Artifacts' },
];

const DEFAULT_VDB_SETTINGS = {
  enabled: true,
  embedder_backend: 'fastembed',
  embedder_model: 'BAAI/bge-m3',
  embedder_url: 'http://127.0.0.1:8081',
  embedding_provider_id: '',
  gateway_provider_id: '',
  gateway_model: '',
  isolation_mode: 'shared_tenant_partition',
  chunk_size: 1000,
  chunk_overlap: 150,
  default_top_k: 8,
  default_retention_days: 90,
  reranker_enabled: true,
  reranker_model: 'BAAI/bge-reranker-v2-m3',
  encrypt_payloads: true,
};

const DEFAULT_ORCH_SETTINGS = {
  orchestrator_mode: 'hybrid',
  recursion_limit: 60,
  max_recon_steps: 8,
  max_redteam_turns: 6,
  max_ml_iterations: 4,
  max_parallel_targets: 4,
  checkpoint_ttl_days: 90,
  enable_auto_recon: true,
  enable_rag_planning: true,
  enable_cross_asset_correlation: true,
  langfuse_enabled: false,
  langfuse_host: '',
  langfuse_public_key: '',
  langfuse_secret_key: '',
};

const SETTINGS_TABS = ['providers', 'models', 'vectordb', 'orchestrator', 'system', 'security'];

function generateStrongPassword(length = 20) {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%^&*-_+=';
  const all = upper + lower + digits + symbols;
  const randIndex = (max) => {
    if (typeof window !== 'undefined' && window.crypto?.getRandomValues) {
      const arr = new Uint32Array(1);
      window.crypto.getRandomValues(arr);
      return arr[0] % max;
    }
    return Math.floor(Math.random() * max);
  };
  const chars = [
    upper[randIndex(upper.length)],
    lower[randIndex(lower.length)],
    digits[randIndex(digits.length)],
    symbols[randIndex(symbols.length)],
  ];
  while (chars.length < length) chars.push(all[randIndex(all.length)]);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function passwordStrength(pw) {
  const s = String(pw || '');
  const checks = {
    length: s.length >= 8,
    long: s.length >= 14,
    upper: /[A-Z]/.test(s),
    lower: /[a-z]/.test(s),
    digit: /[0-9]/.test(s),
    symbol: /[^A-Za-z0-9]/.test(s),
  };
  const score = [checks.length, checks.long, checks.upper, checks.lower, checks.digit, checks.symbol].filter(Boolean).length;
  if (!s) return { label: '', badge: '', checks };
  if (!checks.length) return { label: 'Too short (min 8 chars)', badge: 'badge-danger', checks };
  if (score <= 3) return { label: 'Fair', badge: 'badge-warning', checks };
  if (score <= 4) return { label: 'Good', badge: 'badge-cyan', checks };
  return { label: 'Strong', badge: 'badge-success', checks };
}

export default function Settings() {
  const navigate = useNavigate();
  const location = useLocation();
  const initialTab = new URLSearchParams(location.search).get('tab');

  const [tab, setTab] = useState(
    SETTINGS_TABS.includes(initialTab) ? initialTab : 'providers'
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

  // Vector DB & Knowledge Base (RAG) state
  const [vdbCfg, setVdbCfg] = useState(DEFAULT_VDB_SETTINGS);
  const [vdbLoading, setVdbLoading] = useState(false);
  const [vdbSaving, setVdbSaving] = useState(false);
  const [kbDocs, setKbDocs] = useState([]);
  const [kbFilterColl, setKbFilterColl] = useState('');
  const [kbUploadColl, setKbUploadColl] = useState('certin_regulatory_kb');
  const [kbUploadProjectId, setKbUploadProjectId] = useState('');
  const [kbTitle, setKbTitle] = useState('');
  const [kbTags, setKbTags] = useState('');
  const [kbFile, setKbFile] = useState(null);
  const [kbBusy, setKbBusy] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [searchColl, setSearchColl] = useState('certin_regulatory_kb');
  const [searchProjectId, setSearchProjectId] = useState('');
  const [searchTopK, setSearchTopK] = useState(5);
  const [searchResults, setSearchResults] = useState(null);
  const [projects, setProjects] = useState([]);
  const [purgeProjectId, setPurgeProjectId] = useState('');
  const [confirmPurge, setConfirmPurge] = useState(false);
  const [purgeCert, setPurgeCert] = useState(null);

  // Autonomous Orchestrator & Tracing state
  const [orchCfg, setOrchCfg] = useState(DEFAULT_ORCH_SETTINGS);
  const [orchLoading, setOrchLoading] = useState(false);
  const [orchSaving, setOrchSaving] = useState(false);

  // Account & Security (Password Reset) state
  const [accountUser, setAccountUser] = useState(null);
  const [orgUsers, setOrgUsers] = useState([]);
  const [securityLoading, setSecurityLoading] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showCurrentPw, setShowCurrentPw] = useState(false);
  const [showNewPw, setShowNewPw] = useState(false);
  const [pwSaving, setPwSaving] = useState(false);
  const [pwError, setPwError] = useState('');
  const [pwSuccess, setPwSuccess] = useState('');
  const [adminTargetUser, setAdminTargetUser] = useState('');
  const [adminNewPw, setAdminNewPw] = useState('');
  const [adminConfirmPw, setAdminConfirmPw] = useState('');
  const [showAdminPw, setShowAdminPw] = useState(false);
  const [adminPwSaving, setAdminPwSaving] = useState(false);
  const [adminPwError, setAdminPwError] = useState('');
  const [adminPwSuccess, setAdminPwSuccess] = useState('');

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

  const loadVectorDb = useCallback(async () => {
    setVdbLoading(true);
    try {
      const [cfg, docs, regModels, projList] = await Promise.all([
        getVectorDbSettings().catch(() => null),
        listKbDocuments().catch(() => []),
        getRegisteredModels().catch(() => []),
        getProjects().catch(() => []),
      ]);
      if (cfg && typeof cfg === 'object') setVdbCfg((prev) => ({ ...prev, ...cfg }));
      setKbDocs(Array.isArray(docs) ? docs : (docs?.documents || []));
      setModels(regModels || []);
      const pList = Array.isArray(projList) ? projList : [];
      setProjects(pList);
      if (pList.length) {
        setPurgeProjectId((cur) => cur || pList[0].id);
        setKbUploadProjectId((cur) => cur || pList[0].id);
        setSearchProjectId((cur) => cur || pList[0].id);
      }
    } finally {
      setVdbLoading(false);
    }
  }, []);

  const loadOrchestrator = useCallback(async () => {
    setOrchLoading(true);
    try {
      const cfg = await getOrchestratorSettings().catch(() => null);
      if (cfg && typeof cfg === 'object') setOrchCfg((prev) => ({ ...prev, ...cfg }));
    } finally {
      setOrchLoading(false);
    }
  }, []);

  const loadAccountSecurity = useCallback(async () => {
    setSecurityLoading(true);
    try {
      const res = await getSession();
      const user = res.data?.data?.user || null;
      setAccountUser(user);
      if (user?.role === 'admin') {
        const usersRes = await getAuthUsers().catch(() => null);
        const list = usersRes?.data?.data?.users || [];
        setOrgUsers(list);
        if (list.length) {
          setAdminTargetUser((cur) => cur || list.find((u) => u.username !== user.username)?.username || list[0].username);
        }
      } else {
        setOrgUsers([]);
      }
    } catch (err) {
      toast.error(err.message || 'Failed to load account profile');
    } finally {
      setSecurityLoading(false);
    }
  }, []);

  useEffect(() => {
    if (tab === 'providers') loadProviders();
    else if (tab === 'models') loadDecisionModels();
    else if (tab === 'vectordb') loadVectorDb();
    else if (tab === 'orchestrator') loadOrchestrator();
    else if (tab === 'security') loadAccountSecurity();
    else loadEngineStatus();
  }, [tab, loadProviders, loadDecisionModels, loadVectorDb, loadOrchestrator, loadAccountSecurity, loadEngineStatus]);

  useEffect(() => {
    const q = new URLSearchParams(location.search).get('tab');
    if (SETTINGS_TABS.includes(q)) setTab(q);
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

  const saveVdbSettings = async () => {
    setVdbSaving(true);
    try {
      const payload = {
        ...vdbCfg,
        embedding_provider_id: vdbCfg.gateway_provider_id || vdbCfg.embedding_provider_id || '',
        gateway_provider_id: vdbCfg.gateway_provider_id || vdbCfg.embedding_provider_id || '',
        gateway_model: vdbCfg.gateway_model || vdbCfg.embedder_model || '',
      };
      const updated = await updateVectorDbSettings(payload);
      if (updated && typeof updated === 'object') setVdbCfg((prev) => ({ ...prev, ...updated }));
      toast.success('Vector DB & RAG settings saved');
    } catch (err) {
      toast.error(err.message || 'Failed to save Vector DB settings');
    } finally {
      setVdbSaving(false);
    }
  };

  const handleUploadKb = async (e) => {
    e.preventDefault();
    if (!kbFile) {
      toast.error('Select a .md, .txt, .pdf, .json, or .yaml file to upload.');
      return;
    }
    setKbBusy('upload');
    try {
      const fd = new FormData();
      fd.append('file', kbFile);
      fd.append('collection', kbUploadColl);
      if (kbUploadColl === 'tenant_audit_artifacts') {
        if (!kbUploadProjectId) {
          toast.error('Select a project when uploading to Project Artifacts.');
          setKbBusy('');
          return;
        }
        fd.append('project_id', kbUploadProjectId);
      }
      if (kbTitle.trim()) fd.append('title', kbTitle.trim());
      if (kbTags.trim()) fd.append('tags', kbTags.trim());
      await uploadKbDocument(fd);
      toast.success(`Indexed "${kbTitle.trim() || kbFile.name}"`);
      setKbFile(null);
      setKbTitle('');
      setKbTags('');
      const docs = await listKbDocuments().catch(() => []);
      setKbDocs(Array.isArray(docs) ? docs : (docs?.documents || []));
    } catch (err) {
      toast.error(err.message || 'KB document upload failed');
    } finally {
      setKbBusy('');
    }
  };

  const handleSeedKb = async () => {
    setKbBusy('seed');
    try {
      const res = await seedKbStandards();
      const regChunks = res?.regulatory?.chunks_ingested ?? res?.seeded_chunks;
      const attCount = res?.attack_patterns?.patterns_ingested;
      const detail = regChunks != null || attCount != null
        ? `${regChunks ?? 0} regulatory chunks, ${attCount ?? 0} attack patterns`
        : 'ready';
      toast.success(`Seeded universal standards KB (${detail})`);
      const docs = await listKbDocuments().catch(() => []);
      setKbDocs(Array.isArray(docs) ? docs : (docs?.documents || []));
    } catch (err) {
      toast.error(err.message || 'Failed to seed standards KB');
    } finally {
      setKbBusy('');
    }
  };

  const handleDeleteKb = async (docId) => {
    try {
      await deleteKbDocument(docId);
      toast.success('Document removed from Knowledge Base');
      setKbDocs((prev) => prev.filter((d) => (d.id || d.doc_id) !== docId));
    } catch (err) {
      toast.error(err.message || 'Failed to delete document');
    }
  };

  const handleSearchKb = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    if (searchColl === 'tenant_audit_artifacts' && !searchProjectId) {
      toast.error('Select a project to search Project Artifacts.');
      return;
    }
    setKbBusy('search');
    try {
      const res = await searchVectorDb({
        query: searchQuery.trim(),
        collection: searchColl,
        ...(searchColl === 'tenant_audit_artifacts' ? { project_id: searchProjectId } : {}),
        top_k: Number(searchTopK) || 5,
      });
      setSearchResults(Array.isArray(res) ? res : (res?.hits || res?.results || []));
    } catch (err) {
      toast.error(err.message || 'Semantic search failed');
    } finally {
      setKbBusy('');
    }
  };

  const handlePurgeVectors = async () => {
    if (!purgeProjectId) return;
    setKbBusy('purge');
    setConfirmPurge(false);
    try {
      const cert = await purgeProjectVectors(purgeProjectId);
      setPurgeCert(cert);
      toast.success('Cryptographic vector purge completed');
    } catch (err) {
      toast.error(err.message || 'Vector purge failed');
    } finally {
      setKbBusy('');
    }
  };

  const saveOrchSettings = async () => {
    setOrchSaving(true);
    try {
      const updated = await updateOrchestratorSettings(orchCfg);
      if (updated && typeof updated === 'object') setOrchCfg((prev) => ({ ...prev, ...updated }));
      toast.success('Orchestrator & tracing settings saved');
    } catch (err) {
      toast.error(err.message || 'Failed to save orchestrator settings');
    } finally {
      setOrchSaving(false);
    }
  };

  const handleChangeOwnPassword = async (e) => {
    e.preventDefault();
    setPwError('');
    setPwSuccess('');
    if (!currentPassword) {
      setPwError('Enter your current password.');
      return;
    }
    if (newPassword.length < 8) {
      setPwError('New password must be at least 8 characters long.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwError('New password and confirmation do not match.');
      return;
    }
    if (newPassword === currentPassword) {
      setPwError('New password must be different from your current password.');
      return;
    }
    setPwSaving(true);
    try {
      const res = await changePassword({ currentPassword, newPassword });
      const freshToken = res.data?.data?.token;
      if (freshToken) setToken(freshToken);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPwSuccess('Your password has been updated. Your active session remains signed in.');
      toast.success('Password updated successfully');
    } catch (err) {
      const msg = err.message || 'Failed to update password';
      setPwError(msg);
      toast.error(msg);
    } finally {
      setPwSaving(false);
    }
  };

  const handleAdminResetPassword = async (e) => {
    e.preventDefault();
    setAdminPwError('');
    setAdminPwSuccess('');
    if (!adminTargetUser) {
      setAdminPwError('Select a user account to reset.');
      return;
    }
    if (adminNewPw.length < 8) {
      setAdminPwError('New password must be at least 8 characters long.');
      return;
    }
    if (adminNewPw !== adminConfirmPw) {
      setAdminPwError('New password and confirmation do not match.');
      return;
    }
    setAdminPwSaving(true);
    try {
      const res = await adminResetUserPassword({ username: adminTargetUser, newPassword: adminNewPw });
      const msg = res.data?.data?.message || `Password reset for '${adminTargetUser}'.`;
      setAdminNewPw('');
      setAdminConfirmPw('');
      setAdminPwSuccess(msg);
      toast.success(msg);
      loadAccountSecurity();
    } catch (err) {
      const msg = err.message || 'Failed to reset user password';
      setAdminPwError(msg);
      toast.error(msg);
    } finally {
      setAdminPwSaving(false);
    }
  };

  const copyPasswordText = async (value) => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      toast.success('Password copied to clipboard');
    } catch {
      toast.error('Clipboard copy unavailable in this browser context');
    }
  };

  const ownStrength = useMemo(() => passwordStrength(newPassword), [newPassword]);
  const adminStrength = useMemo(() => passwordStrength(adminNewPw), [adminNewPw]);

  const filteredKbDocs = useMemo(() => (
    kbDocs.filter((d) => !kbFilterColl || d.collection === kbFilterColl)
  ), [kbDocs, kbFilterColl]);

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
              className={`scan-tab-btn${tab === 'vectordb' ? ' active' : ''}`}
              onClick={() => switchTab('vectordb')}
            >
              <FiDatabase /> Knowledge Base &amp; Vector DB
            </button>
            <button
              type="button"
              className={`scan-tab-btn${tab === 'orchestrator' ? ' active' : ''}`}
              onClick={() => switchTab('orchestrator')}
            >
              <FiActivity /> Orchestrator &amp; Tracing
            </button>
            <button
              type="button"
              className={`scan-tab-btn${tab === 'system' ? ' active' : ''}`}
              onClick={() => switchTab('system')}
            >
              <FiServer /> System &amp; Engine
            </button>
            <button
              type="button"
              className={`scan-tab-btn${tab === 'security' ? ' active' : ''}`}
              onClick={() => switchTab('security')}
            >
              <FiLock /> Account &amp; Security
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
            <div className="grid-3 card-grid">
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
            <div className="grid-2 card-grid">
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

      {/* ──────────────── TAB 3: KNOWLEDGE BASE & VECTOR DB (RAG) ──────────────── */}
      {tab === 'vectordb' && (
        vdbLoading ? (
          <div className="card"><div className="empty-inline">Loading Vector DB &amp; Knowledge Base configuration…</div></div>
        ) : (
          <>
            <div className="card mb-2">
              <div className="card-header">
                <span><FiDatabase /> Vector DB &amp; Embedding Backend Configuration</span>
                <button type="button" className="btn btn-primary btn-sm" disabled={vdbSaving} onClick={saveVdbSettings}>
                  <FiSave /> {vdbSaving ? 'Saving…' : 'Save Vector DB Settings'}
                </button>
              </div>
              <div className="card-body">
                <div className="grid-2">
                  <div className="form-group">
                    <label className="form-label">Embedding Backend</label>
                    <Select
                      value={vdbCfg.embedder_backend || 'fastembed'}
                      onChange={(e) => setVdbCfg((c) => ({ ...c, embedder_backend: e.target.value }))}
                    >
                      <option value="fastembed">FastEmbed Local ONNX (CPU Default — Air-Gap Ready)</option>
                      <option value="gateway">Deployed LLM Gateway Provider (Frontend Model)</option>
                      <option value="tei">Text Embeddings Inference Server (TEI)</option>
                      <option value="local_fallback">Lightweight Local Hash Fallback</option>
                    </Select>
                  </div>

                  <div className="form-group">
                    <label className="form-label">Multi-Tenant Isolation Mode</label>
                    <Select
                      value={vdbCfg.isolation_mode || 'shared_tenant_partition'}
                      onChange={(e) => setVdbCfg((c) => ({ ...c, isolation_mode: e.target.value }))}
                    >
                      <option value="shared_tenant_partition">Shared Collection + Tenant HNSW Partition (Default)</option>
                      <option value="collection_per_org">Dedicated Qdrant Collection per Organization</option>
                    </Select>
                  </div>
                </div>

                {vdbCfg.embedder_backend === 'gateway' ? (
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Deployed Embedding Provider</label>
                      <Select
                        value={vdbCfg.gateway_provider_id || vdbCfg.embedding_provider_id || ''}
                        onChange={(e) => {
                          const m = models.find((x) => x.id === e.target.value);
                          setVdbCfg((c) => ({
                            ...c,
                            gateway_provider_id: e.target.value,
                            embedding_provider_id: e.target.value,
                            gateway_model: m?.modelId || c.gateway_model || c.embedder_model,
                          }));
                        }}
                      >
                        <option value="">Select a registered provider…</option>
                        {models.map((m) => (
                          <option key={m.id} value={m.id}>{m.name} ({m.provider} · {m.modelId})</option>
                        ))}
                      </Select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Embedding Model Name</label>
                      <input
                        className="form-input form-input-mono"
                        value={vdbCfg.gateway_model || vdbCfg.embedder_model || ''}
                        onChange={(e) => setVdbCfg((c) => ({ ...c, gateway_model: e.target.value, embedder_model: e.target.value }))}
                        placeholder="e.g. text-embedding-3-large or nomic-embed-text"
                      />
                    </div>
                  </div>
                ) : (
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Embedding Model ID</label>
                      <input
                        className="form-input form-input-mono"
                        value={vdbCfg.embedder_model || ''}
                        onChange={(e) => setVdbCfg((c) => ({ ...c, embedder_model: e.target.value }))}
                        placeholder="BAAI/bge-m3"
                      />
                    </div>
                    {vdbCfg.embedder_backend === 'tei' && (
                      <div className="form-group">
                        <label className="form-label">TEI Endpoint URL</label>
                        <input
                          className="form-input form-input-mono"
                          value={vdbCfg.embedder_url || ''}
                          onChange={(e) => setVdbCfg((c) => ({ ...c, embedder_url: e.target.value }))}
                          placeholder="http://127.0.0.1:8081"
                        />
                      </div>
                    )}
                  </div>
                )}

                <div className="grid-4">
                  <div className="form-group">
                    <label className="form-label">Chunk Size (tokens)</label>
                    <input
                      type="number"
                      min={128}
                      max={8192}
                      className="form-input"
                      value={vdbCfg.chunk_size ?? 1000}
                      onChange={(e) => setVdbCfg((c) => ({ ...c, chunk_size: parseInt(e.target.value, 10) || 1000 }))}
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Chunk Overlap</label>
                    <input
                      type="number"
                      min={0}
                      max={1024}
                      className="form-input"
                      value={vdbCfg.chunk_overlap ?? 150}
                      onChange={(e) => setVdbCfg((c) => ({ ...c, chunk_overlap: parseInt(e.target.value, 10) || 0 }))}
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Default Top-K</label>
                    <input
                      type="number"
                      min={1}
                      max={50}
                      className="form-input"
                      value={vdbCfg.default_top_k ?? 8}
                      onChange={(e) => setVdbCfg((c) => ({ ...c, default_top_k: parseInt(e.target.value, 10) || 8 }))}
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Retention (Days)</label>
                    <input
                      type="number"
                      min={1}
                      max={3650}
                      className="form-input"
                      value={vdbCfg.default_retention_days ?? 90}
                      onChange={(e) => setVdbCfg((c) => ({ ...c, default_retention_days: parseInt(e.target.value, 10) || 90 }))}
                    />
                  </div>
                </div>

                <div className="grid-3">
                  <label className="check-row">
                    <input
                      type="checkbox"
                      checked={vdbCfg.enabled !== false}
                      onChange={(e) => setVdbCfg((c) => ({ ...c, enabled: e.target.checked }))}
                    />
                    <span>Enable Vector DB &amp; Hybrid RAG</span>
                  </label>
                  <label className="check-row">
                    <input
                      type="checkbox"
                      checked={Boolean(vdbCfg.reranker_enabled)}
                      onChange={(e) => setVdbCfg((c) => ({ ...c, reranker_enabled: e.target.checked }))}
                    />
                    <span>Enable Cross-Encoder Reranker</span>
                  </label>
                  <label className="check-row">
                    <input
                      type="checkbox"
                      checked={vdbCfg.encrypt_payloads !== false}
                      onChange={(e) => setVdbCfg((c) => ({ ...c, encrypt_payloads: e.target.checked }))}
                    />
                    <span>AES-256-GCM Encrypt Tenant Payloads</span>
                  </label>
                </div>
              </div>
            </div>

            {/* Knowledge Base Documents Manager */}
            <div className="card mb-2">
              <div className="card-header">
                <span><FiUploadCloud /> Knowledge Base Documents ({kbDocs.length})</span>
                <div className="row" style={{ gap: 8 }}>
                  <button type="button" className="btn btn-secondary btn-sm" disabled={kbBusy === 'seed'} onClick={handleSeedKb}>
                    <FiRefreshCw /> {kbBusy === 'seed' ? 'Seeding…' : 'Seed Universal Standards KB'}
                  </button>
                </div>
              </div>
              <div className="card-body">
                <form onSubmit={handleUploadKb} className="mb-2">
                  <div className="grid-4">
                    <div className="form-group">
                      <label className="form-label">Target Collection</label>
                      <Select value={kbUploadColl} onChange={(e) => setKbUploadColl(e.target.value)}>
                        {KB_COLLECTIONS.map((col) => <option key={col.id} value={col.id}>{col.label}</option>)}
                      </Select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Document Title</label>
                      <input
                        className="form-input"
                        value={kbTitle}
                        onChange={(e) => setKbTitle(e.target.value)}
                        placeholder="e.g. OWASP LLM Top 10 v2025"
                      />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Tags / Framework IDs</label>
                      <input
                        className="form-input form-input-mono"
                        value={kbTags}
                        onChange={(e) => setKbTags(e.target.value)}
                        placeholder="owasp_llm, iso_42001"
                      />
                    </div>
                    <div className="form-group">
                      <label className="form-label">File (.md, .txt, .pdf, .json, .yaml)</label>
                      <input
                        type="file"
                        className="form-input"
                        accept=".md,.txt,.pdf,.json,.yaml,.yml"
                        onChange={(e) => setKbFile(e.target.files?.[0] || null)}
                      />
                    </div>
                  </div>
                  {kbUploadColl === 'tenant_audit_artifacts' && (
                    <div className="form-group">
                      <label className="form-label">Project (required for Tenant Artifacts)</label>
                      <Select value={kbUploadProjectId} onChange={(e) => setKbUploadProjectId(e.target.value)}>
                        <option value="">Select project…</option>
                        {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                      </Select>
                    </div>
                  )}
                  <button type="submit" className="btn btn-primary btn-sm" disabled={kbBusy === 'upload' || !kbFile}>
                    <FiUploadCloud /> {kbBusy === 'upload' ? 'Indexing…' : 'Upload & Index Document'}
                  </button>
                </form>

                <div className="row mb-2">
                  <div className="chips">
                    <span className={`chip${!kbFilterColl ? ' active' : ''}`} onClick={() => setKbFilterColl('')}>All ({kbDocs.length})</span>
                    {KB_COLLECTIONS.map((col) => (
                      <span key={col.id} className={`chip${kbFilterColl === col.id ? ' active' : ''}`} onClick={() => setKbFilterColl(col.id)}>
                        {col.label}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="table-wrap">
                  <table className="table">
                    <thead>
                      <tr><th>Title / Filename</th><th>Collection</th><th>Chunks</th><th>SHA-256</th><th>Indexed</th><th /></tr>
                    </thead>
                    <tbody>
                      {!filteredKbDocs.length && (
                        <tr><td colSpan={6} className="empty-inline">No documents indexed yet. Upload a document or click Seed Universal Standards KB.</td></tr>
                      )}
                      {filteredKbDocs.map((doc) => {
                        const docId = doc.id || doc.doc_id;
                        return (
                          <tr key={docId}>
                            <td style={{ color: 'var(--text-primary)', fontWeight: 500 }}>
                              {doc.title || doc.filename || docId}
                              {doc.tags?.length > 0 && <div className="muted small">{doc.tags.join(', ')}</div>}
                            </td>
                            <td><span className="tag tag-cyan">{doc.collection || 'certin_regulatory_kb'}</span></td>
                            <td>{doc.chunks_ingested ?? doc.chunk_count ?? doc.chunks ?? '—'}</td>
                            <td className="mono small muted">{String(doc.sha256 || doc.doc_sha256 || '').slice(0, 12) || '—'}</td>
                            <td className="small muted">{fmtTime(doc.created_at || doc.indexed_at)}</td>
                            <td style={{ textAlign: 'right' }}>
                              <button type="button" className="btn btn-danger btn-xs" onClick={() => handleDeleteKb(docId)} title="Delete KB document">
                                <FiTrash2 />
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            {/* Live Hybrid Semantic Search Tester + Cryptographic Purge */}
            <div className="grid-2 card-grid">
              <div className="card">
                <div className="card-header"><span><FiSearch /> Live Hybrid Semantic Search Tester</span></div>
                <div className="card-body">
                  <form onSubmit={handleSearchKb}>
                    <div className="form-group">
                      <label className="form-label">Search Query</label>
                      <input
                        className="form-input"
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        placeholder="e.g. indirect prompt injection mitigation for RAG"
                      />
                    </div>
                    <div className="grid-2">
                      <div className="form-group">
                        <label className="form-label">Collection</label>
                        <Select value={searchColl} onChange={(e) => setSearchColl(e.target.value)}>
                          {KB_COLLECTIONS.map((col) => <option key={col.id} value={col.id}>{col.label}</option>)}
                        </Select>
                      </div>
                      <div className="form-group">
                        <label className="form-label">Top-K Results</label>
                        <input type="number" min={1} max={25} className="form-input" value={searchTopK} onChange={(e) => setSearchTopK(e.target.value)} />
                      </div>
                    </div>
                    {searchColl === 'tenant_audit_artifacts' && (
                      <div className="form-group">
                        <label className="form-label">Project (required for Tenant Artifacts)</label>
                        <Select value={searchProjectId} onChange={(e) => setSearchProjectId(e.target.value)}>
                          <option value="">Select project…</option>
                          {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                        </Select>
                      </div>
                    )}
                    <button type="submit" className="btn btn-primary btn-sm" disabled={kbBusy === 'search' || !searchQuery.trim()}>
                      <FiSearch /> {kbBusy === 'search' ? 'Searching…' : 'Run Hybrid Search'}
                    </button>
                  </form>

                  {searchResults && (
                    <div className="mt-2">
                      <div className="small muted mb-1">{searchResults.length} hit(s) returned</div>
                      {searchResults.map((hit, i) => (
                        <div key={hit.id || i} className="msg msg-assistant">
                          <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                            <span className="small" style={{ color: 'var(--text-primary)', fontWeight: 600 }}>
                              {hit.payload?.title || hit.title || hit.payload?.control_id || `Hit #${i + 1}`}
                            </span>
                            <span className="badge badge-cyan">score {Number(hit.score ?? 0).toFixed(3)}</span>
                          </div>
                          <div className="small muted">{String(hit.text || hit.payload?.text || hit.content || '').slice(0, 320)}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              <div className="card">
                <div className="card-header"><span><FiShield /> Cryptographic Vector Purge (Right to Erasure)</span></div>
                <div className="card-body">
                  <div className="callout warn small mb-2">
                    Executes the 5-step cryptographic erasure protocol: deletes all Qdrant vectors for the selected project,
                    destroys the project&apos;s AES-256 DEK key material, and emits a SHA-256 deletion certificate.
                  </div>
                  <div className="form-group">
                    <label className="form-label">Select Project to Purge</label>
                    <Select value={purgeProjectId} onChange={(e) => setPurgeProjectId(e.target.value)}>
                      <option value="">Choose a project…</option>
                      {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                    </Select>
                  </div>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    disabled={!purgeProjectId || kbBusy === 'purge'}
                    onClick={() => setConfirmPurge(true)}
                  >
                    <FiTrash2 /> {kbBusy === 'purge' ? 'Purging Vectors…' : 'Purge Project Vectors'}
                  </button>

                  {purgeCert && (
                    <div className="callout ok small mt-2">
                      <div><b>Deletion Certificate Issued</b></div>
                      <div className="mono mt-1" style={{ wordBreak: 'break-all' }}>
                        certificate_sha256: {purgeCert.certificate_sha256 || purgeCert.sha256 || 'recorded'}
                      </div>
                      <div className="mt-1">
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => downloadText(`vector-purge-cert-${purgeProjectId}.json`, purgeCert, 'application/json')}
                        >
                          <FiDownload /> Download Certificate JSON
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>

            <ConfirmDialog
              open={confirmPurge}
              title="Cryptographic Vector Purge"
              message="Permanently delete all indexed embeddings, findings memory, and destroy encryption keys for this project? This cannot be undone."
              confirmLabel="Purge & Shred Keys"
              onCancel={() => setConfirmPurge(false)}
              onConfirm={handlePurgeVectors}
            />
          </>
        )
      )}

      {/* ──────────────── TAB 4: AUTONOMOUS ORCHESTRATOR & TRACING ──────────────── */}
      {tab === 'orchestrator' && (
        orchLoading ? (
          <div className="card"><div className="empty-inline">Loading orchestrator settings…</div></div>
        ) : (
          <>
            <div className="card mb-2">
              <div className="card-header">
                <span><FiActivity /> Autonomous Multi-Agent Orchestrator Mode</span>
                <button type="button" className="btn btn-primary btn-sm" disabled={orchSaving} onClick={saveOrchSettings}>
                  <FiSave /> {orchSaving ? 'Saving…' : 'Save Orchestrator Settings'}
                </button>
              </div>
              <div className="card-body">
                <div className="form-group">
                  <label className="form-label">Orchestrator Execution Mode</label>
                  <div className="seg">
                    {[
                      ['langgraph', 'LangGraph (Autonomous Multi-Agent)'],
                      ['hybrid', 'Hybrid (Legacy + LangGraph Subgraphs)'],
                      ['legacy', 'Legacy (Deterministic Pipeline Only)'],
                    ].map(([modeId, label]) => (
                      <button
                        type="button"
                        key={modeId}
                        className={orchCfg.orchestrator_mode === modeId ? 'active' : ''}
                        onClick={() => setOrchCfg((c) => ({ ...c, orchestrator_mode: modeId }))}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <div className="form-hint">Changes take effect immediately for new audit runs without restarting the engine.</div>
                </div>

                <div className="grid-3">
                  <label className="check-row">
                    <input
                      type="checkbox"
                      checked={Boolean(orchCfg.enable_auto_recon)}
                      onChange={(e) => setOrchCfg((c) => ({ ...c, enable_auto_recon: e.target.checked }))}
                    />
                    <span>Enable Autonomous Read-Only Recon</span>
                  </label>
                  <label className="check-row">
                    <input
                      type="checkbox"
                      checked={Boolean(orchCfg.enable_rag_planning)}
                      onChange={(e) => setOrchCfg((c) => ({ ...c, enable_rag_planning: e.target.checked }))}
                    />
                    <span>Enable RAG-Grounded Attack Planning</span>
                  </label>
                  <label className="check-row">
                    <input
                      type="checkbox"
                      checked={Boolean(orchCfg.enable_cross_asset_correlation)}
                      onChange={(e) => setOrchCfg((c) => ({ ...c, enable_cross_asset_correlation: e.target.checked }))}
                    />
                    <span>Enable Cross-Asset Systemic Correlation</span>
                  </label>
                </div>
              </div>
            </div>

            <div className="grid-2 card-grid">
              <div className="card">
                <div className="card-header"><span>Step, Concurrency &amp; Checkpoint Guardrails</span></div>
                <div className="card-body">
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Graph Recursion Limit</label>
                      <input type="number" min={10} max={250} className="form-input" value={orchCfg.recursion_limit ?? 60}
                        onChange={(e) => setOrchCfg((c) => ({ ...c, recursion_limit: parseInt(e.target.value, 10) || 60 }))} />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Max Recon Steps</label>
                      <input type="number" min={2} max={20} className="form-input" value={orchCfg.max_recon_steps ?? 8}
                        onChange={(e) => setOrchCfg((c) => ({ ...c, max_recon_steps: parseInt(e.target.value, 10) || 8 }))} />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Max Adaptive Red-Team Turns</label>
                      <input type="number" min={1} max={20} className="form-input" value={orchCfg.max_redteam_turns ?? 6}
                        onChange={(e) => setOrchCfg((c) => ({ ...c, max_redteam_turns: parseInt(e.target.value, 10) || 6 }))} />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Max Adversarial ML Iterations</label>
                      <input type="number" min={1} max={12} className="form-input" value={orchCfg.max_ml_iterations ?? 4}
                        onChange={(e) => setOrchCfg((c) => ({ ...c, max_ml_iterations: parseInt(e.target.value, 10) || 4 }))} />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Max Parallel Targets</label>
                      <input type="number" min={1} max={16} className="form-input" value={orchCfg.max_parallel_targets ?? 4}
                        onChange={(e) => setOrchCfg((c) => ({ ...c, max_parallel_targets: parseInt(e.target.value, 10) || 4 }))} />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Checkpoint TTL (Days)</label>
                      <input type="number" min={1} max={3650} className="form-input" value={orchCfg.checkpoint_ttl_days ?? 90}
                        onChange={(e) => setOrchCfg((c) => ({ ...c, checkpoint_ttl_days: parseInt(e.target.value, 10) || 90 }))} />
                    </div>
                  </div>
                </div>
              </div>

              <div className="card">
                <div className="card-header"><span>Optional Langfuse Tracing &amp; Telemetry</span></div>
                <div className="card-body">
                  <label className="check-row mb-2">
                    <input
                      type="checkbox"
                      checked={Boolean(orchCfg.langfuse_enabled)}
                      onChange={(e) => setOrchCfg((c) => ({ ...c, langfuse_enabled: e.target.checked }))}
                    />
                    <span>Enable self-hosted Langfuse tracing for LangGraph nodes</span>
                  </label>
                  <div className="form-group">
                    <label className="form-label">Langfuse Host URL</label>
                    <input
                      className="form-input form-input-mono"
                      disabled={!orchCfg.langfuse_enabled}
                      value={orchCfg.langfuse_host || ''}
                      onChange={(e) => setOrchCfg((c) => ({ ...c, langfuse_host: e.target.value }))}
                      placeholder="http://localhost:3001"
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Langfuse Public Key</label>
                    <input
                      className="form-input form-input-mono"
                      disabled={!orchCfg.langfuse_enabled}
                      value={orchCfg.langfuse_public_key || ''}
                      onChange={(e) => setOrchCfg((c) => ({ ...c, langfuse_public_key: e.target.value }))}
                      placeholder="pk-lf-..."
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Langfuse Secret Key (optional update)</label>
                    <input
                      className="form-input form-input-mono"
                      type="password"
                      disabled={!orchCfg.langfuse_enabled}
                      value={orchCfg.langfuse_secret_key || ''}
                      onChange={(e) => setOrchCfg((c) => ({ ...c, langfuse_secret_key: e.target.value }))}
                      placeholder="sk-lf-... (encrypted at rest)"
                    />
                  </div>
                </div>
              </div>
            </div>
          </>
        )
      )}

      {/* ──────────────── TAB 5: SYSTEM & ENGINE ──────────────── */}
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

      {/* ──────────────── TAB 6: ACCOUNT & SECURITY ──────────────── */}
      {tab === 'security' && (
        securityLoading && !accountUser ? (
          <div className="card"><div className="empty-inline">Loading account security settings…</div></div>
        ) : (
          <>
            {accountUser && (
              <div className="card mb-2">
                <div className="card-header">
                  <span><FiShield /> Signed-In Account</span>
                  <span className={`badge ${accountUser.role === 'admin' ? 'badge-cyan' : 'badge-info'}`}>
                    {accountUser.role}
                  </span>
                </div>
                <div className="card-body">
                  <dl className="kv">
                    <dt>Username</dt><dd className="mono">{accountUser.username}</dd>
                    <dt>Email</dt><dd>{accountUser.email || '—'}</dd>
                    <dt>Role</dt><dd>{accountUser.role}</dd>
                    <dt>Organization</dt><dd className="mono small">{accountUser.organizationId}</dd>
                  </dl>
                </div>
              </div>
            )}

            <div className="grid-2 card-grid">
              {/* Self-Service Password Reset */}
              <div className="card">
                <div className="card-header">
                  <span><FiLock /> Reset / Change Your Password</span>
                  {ownStrength.label && <span className={`badge ${ownStrength.badge}`}>{ownStrength.label}</span>}
                </div>
                <div className="card-body">
                  <p className="muted small mb-2">
                    Update the password for your signed-in account. Minimum 8 characters; avoid default or placeholder words.
                  </p>
                  <form onSubmit={handleChangeOwnPassword}>
                    <div className="form-group">
                      <label className="form-label" htmlFor="settings-current-password">Current Password *</label>
                      <div className="row" style={{ gap: 6 }}>
                        <input
                          id="settings-current-password"
                          type={showCurrentPw ? 'text' : 'password'}
                          className="form-input"
                          style={{ flex: 1 }}
                          autoComplete="current-password"
                          value={currentPassword}
                          onChange={(e) => { setCurrentPassword(e.target.value); setPwError(''); setPwSuccess(''); }}
                          placeholder="Enter current password"
                          required
                        />
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          title={showCurrentPw ? 'Hide password' : 'Show password'}
                          onClick={() => setShowCurrentPw((v) => !v)}
                        >
                          {showCurrentPw ? <FiEyeOff /> : <FiEye />}
                        </button>
                      </div>
                    </div>

                    <div className="form-group">
                      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                        <label className="form-label" htmlFor="settings-new-password" style={{ marginBottom: 0 }}>
                          New Password *
                        </label>
                        <div className="row" style={{ gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-ghost btn-xs"
                            onClick={() => {
                              const gen = generateStrongPassword(20);
                              setNewPassword(gen);
                              setConfirmPassword(gen);
                              setShowNewPw(true);
                              setPwError('');
                              setPwSuccess('');
                            }}
                          >
                            <FiKey /> Generate Strong
                          </button>
                          {newPassword && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() => copyPasswordText(newPassword)}
                            >
                              <FiCopy /> Copy
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="row" style={{ gap: 6 }}>
                        <input
                          id="settings-new-password"
                          type={showNewPw ? 'text' : 'password'}
                          className="form-input form-input-mono"
                          style={{ flex: 1 }}
                          autoComplete="new-password"
                          value={newPassword}
                          onChange={(e) => { setNewPassword(e.target.value); setPwError(''); setPwSuccess(''); }}
                          placeholder="Minimum 8 characters"
                          minLength={8}
                          required
                        />
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          title={showNewPw ? 'Hide password' : 'Show password'}
                          onClick={() => setShowNewPw((v) => !v)}
                        >
                          {showNewPw ? <FiEyeOff /> : <FiEye />}
                        </button>
                      </div>
                      {newPassword && (
                        <div className="small muted mt-1">
                          {ownStrength.checks.length ? '✓' : '○'} 8+ chars ·{' '}
                          {ownStrength.checks.upper && ownStrength.checks.lower ? '✓' : '○'} upper &amp; lower ·{' '}
                          {ownStrength.checks.digit ? '✓' : '○'} number ·{' '}
                          {ownStrength.checks.symbol ? '✓' : '○'} symbol
                        </div>
                      )}
                    </div>

                    <div className="form-group">
                      <label className="form-label" htmlFor="settings-confirm-password">Confirm New Password *</label>
                      <input
                        id="settings-confirm-password"
                        type={showNewPw ? 'text' : 'password'}
                        className="form-input form-input-mono"
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => { setConfirmPassword(e.target.value); setPwError(''); setPwSuccess(''); }}
                        placeholder="Re-enter new password"
                        minLength={8}
                        required
                      />
                      {confirmPassword && newPassword !== confirmPassword && (
                        <div className="small" style={{ color: 'var(--accent-danger, #ef4444)', marginTop: 4 }}>
                          Passwords do not match.
                        </div>
                      )}
                    </div>

                    {pwError && <div className="callout warn small mb-2">{pwError}</div>}
                    {pwSuccess && (
                      <div className="callout ok small mb-2">
                        <FiCheckCircle style={{ marginRight: 6 }} />{pwSuccess}
                      </div>
                    )}

                    <button
                      type="submit"
                      className="btn btn-primary btn-sm"
                      disabled={pwSaving || !currentPassword || !newPassword || !confirmPassword}
                    >
                      <FiSave /> {pwSaving ? 'Updating…' : 'Update Password'}
                    </button>
                  </form>
                </div>
              </div>

              {/* Admin: Reset Organization User Password */}
              {accountUser?.role === 'admin' && (
                <div className="card">
                  <div className="card-header">
                    <span><FiUsers /> Admin: Reset User Password</span>
                    {adminStrength.label && <span className={`badge ${adminStrength.badge}`}>{adminStrength.label}</span>}
                  </div>
                  <div className="card-body">
                    <p className="muted small mb-2">
                      Administrators can reset the password of any user account in organization{' '}
                      <span className="mono">{accountUser.organizationId}</span>.
                    </p>
                    <form onSubmit={handleAdminResetPassword}>
                      <div className="form-group">
                        <label className="form-label" htmlFor="settings-admin-user">User Account *</label>
                        <Select
                          id="settings-admin-user"
                          value={adminTargetUser}
                          onChange={(e) => { setAdminTargetUser(e.target.value); setAdminPwError(''); setAdminPwSuccess(''); }}
                        >
                          <option value="">Select user…</option>
                          {orgUsers.map((u) => (
                            <option key={u.username} value={u.username}>
                              {u.username} ({u.role}{u.email ? ` · ${u.email}` : ''}{u.isActive === false ? ' · inactive' : ''})
                            </option>
                          ))}
                        </Select>
                      </div>

                      <div className="form-group">
                        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                          <label className="form-label" htmlFor="settings-admin-new-pw" style={{ marginBottom: 0 }}>
                            New Password *
                          </label>
                          <div className="row" style={{ gap: 6 }}>
                            <button
                              type="button"
                              className="btn btn-ghost btn-xs"
                              onClick={() => {
                                const gen = generateStrongPassword(20);
                                setAdminNewPw(gen);
                                setAdminConfirmPw(gen);
                                setShowAdminPw(true);
                                setAdminPwError('');
                                setAdminPwSuccess('');
                              }}
                            >
                              <FiKey /> Generate Strong
                            </button>
                            {adminNewPw && (
                              <button
                                type="button"
                                className="btn btn-ghost btn-xs"
                                onClick={() => copyPasswordText(adminNewPw)}
                              >
                                <FiCopy /> Copy
                              </button>
                            )}
                          </div>
                        </div>
                        <div className="row" style={{ gap: 6 }}>
                          <input
                            id="settings-admin-new-pw"
                            type={showAdminPw ? 'text' : 'password'}
                            className="form-input form-input-mono"
                            style={{ flex: 1 }}
                            autoComplete="new-password"
                            value={adminNewPw}
                            onChange={(e) => { setAdminNewPw(e.target.value); setAdminPwError(''); setAdminPwSuccess(''); }}
                            placeholder="Minimum 8 characters"
                            minLength={8}
                            required
                          />
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            title={showAdminPw ? 'Hide password' : 'Show password'}
                            onClick={() => setShowAdminPw((v) => !v)}
                          >
                            {showAdminPw ? <FiEyeOff /> : <FiEye />}
                          </button>
                        </div>
                      </div>

                      <div className="form-group">
                        <label className="form-label" htmlFor="settings-admin-confirm-pw">Confirm New Password *</label>
                        <input
                          id="settings-admin-confirm-pw"
                          type={showAdminPw ? 'text' : 'password'}
                          className="form-input form-input-mono"
                          autoComplete="new-password"
                          value={adminConfirmPw}
                          onChange={(e) => { setAdminConfirmPw(e.target.value); setAdminPwError(''); setAdminPwSuccess(''); }}
                          placeholder="Re-enter new password"
                          minLength={8}
                          required
                        />
                        {adminConfirmPw && adminNewPw !== adminConfirmPw && (
                          <div className="small" style={{ color: 'var(--accent-danger, #ef4444)', marginTop: 4 }}>
                            Passwords do not match.
                          </div>
                        )}
                      </div>

                      {adminPwError && <div className="callout warn small mb-2">{adminPwError}</div>}
                      {adminPwSuccess && (
                        <div className="callout ok small mb-2">
                          <FiCheckCircle style={{ marginRight: 6 }} />{adminPwSuccess}
                        </div>
                      )}

                      <button
                        type="submit"
                        className="btn btn-primary btn-sm"
                        disabled={adminPwSaving || !adminTargetUser || !adminNewPw || !adminConfirmPw}
                      >
                        <FiKey /> {adminPwSaving ? 'Resetting…' : 'Reset User Password'}
                      </button>
                    </form>
                  </div>
                </div>
              )}
            </div>
          </>
        )
      )}
    </div>
  );
}
