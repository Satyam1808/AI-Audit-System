import axios from 'axios';
import toast from 'react-hot-toast';
import { cachedGet, clearGetCache } from './requestCache';

const LIST_CACHE_TTL = 10000;
const STATIC_CACHE_TTL = 60000;
const PROVIDER_CACHE_TTL = 30000;

const TOKEN_KEY = 'ai_audit_token';
export const getToken = () => localStorage.getItem(TOKEN_KEY);
export const setToken = (token) => {
  clearGetCache();
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
};

// Drop cached data when a different browser tab changes the session.
if (typeof window !== 'undefined') {
  window.addEventListener('storage', (event) => {
    if (event.key === TOKEN_KEY || event.key === null) clearGetCache();
  });
}

// Smart toast deduplication to prevent double/triple stacked error alerts
const toastThrottleMap = new Map();
export const notifyError = (msg) => {
  if (!msg) return;
  const now = Date.now();
  const lastTime = toastThrottleMap.get(msg);
  if (lastTime && now - lastTime < 4500) {
    return; // Suppress duplicate toast within 4.5 seconds
  }
  toastThrottleMap.set(msg, now);
  toast.error(msg);
};

const api = axios.create({
  baseURL: '/api/llm',
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 30000,
});

const auditApi = axios.create({
  baseURL: '/api/audit',
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 60000,
});

const authApi = axios.create({
  baseURL: '/api/auth',
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 30000,
});

// Attach the session token to every request when present.
api.interceptors.request.use((config) => {
  const token = getToken();
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});
auditApi.interceptors.request.use((config) => {
  const token = getToken();
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});
authApi.interceptors.request.use((config) => {
  const token = getToken();
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

const responseHandler = (response) => {
  const method = response.config?.method || 'get';
  if (method.toLowerCase() !== 'get') clearGetCache();
  return response;
};

/* ── response interceptor ── */
const errorHandler = (error) => {
  const status = error.response?.status;
  const payload = error.response?.data || {};
  const errorBody = typeof payload.error === 'object' && payload.error ? payload.error : {};
  const detailBody = typeof payload.detail === 'object' && payload.detail ? payload.detail : {};
  const message =
    errorBody.message ||
    (typeof payload.error === 'string' ? payload.error : '') ||
    detailBody.message ||
    (typeof payload.detail === 'string' ? payload.detail : '') ||
    payload.message ||
    error.message ||
    'An unexpected error occurred';
  const code = errorBody.code || payload.code || detailBody.code || error.code;
  const engineOffline = Boolean(errorBody.engineOffline ?? payload.engineOffline ?? detailBody.engineOffline);
  const storageUnavailable = Boolean(
    errorBody.storageUnavailable ?? payload.storageUnavailable ?? detailBody.storageUnavailable
  );
  const outage = status === 503 || engineOffline || storageUnavailable;
  // Outages must reject and must never leave a stale successful/offline value
  // in the GET cache. Other HTTP errors retain their normal rejection contract.
  if (outage) clearGetCache();
  console.error('[API Error]', message);
  // Session expired or invalid — clear the stale token and force re-login.
  if (status === 401 && getToken()) {
    setToken(null);
    if (!window.location.pathname.startsWith('/login')) {
      window.location.assign('/login');
    }
  }
  return Promise.reject({
    message,
    status: errorBody.status || payload.status || status,
    code,
    engineOffline,
    storageUnavailable,
    retryable: outage || Boolean(errorBody.retryable ?? payload.retryable),
  });
};

api.interceptors.response.use(responseHandler, errorHandler);
auditApi.interceptors.response.use(responseHandler, errorHandler);
authApi.interceptors.response.use(responseHandler, errorHandler);

/* ── Auth ── */
export const login = (credentials) =>
  axios.post('/api/auth/login', credentials);
export const register = (userData) =>
  axios.post('/api/auth/register', userData);
export const logout = () => axios.post('/api/auth/logout').then((response) => {
  clearGetCache();
  return response;
});
export const getSession = () => authApi.get('/me');
export const changePassword = (payload) => authApi.post('/change-password', payload);
export const getAuthUsers = () => authApi.get('/users');
export const adminResetUserPassword = (payload) => authApi.post('/admin/reset-password', payload);
export const getHealthStatus = () => axios.get('/api/health');

/* ── LLM Providers ── */
export const getProviders = () => cachedGet(api, '/providers', {}, PROVIDER_CACHE_TTL);
export const getProvider = (id) => cachedGet(api, `/providers/${id}`, {}, PROVIDER_CACHE_TTL);
export const createProvider = (data) => api.post('/providers', data);
export const updateProvider = (id, data) => api.put(`/providers/${id}`, data);
export const deleteProvider = (id) => api.delete(`/providers/${id}`);
export const testProvider = (id) => api.post(`/providers/${id}/test`);
export const discoverProviderModels = (payload) => api.post('/providers/discover-models', payload);
export const chatWithProvider = (id, messages) =>
  api.post(`/providers/${id}/chat`, { messages });
export const getStats = () => cachedGet(api, '/providers/stats/overview', {}, 0);
export const toggleProvider = (id) => api.patch(`/providers/${id}/toggle`);

/* ── Audit engine (proxied by the backend at /api/audit) ── */
export const isOffline = (res) => Boolean(res?.data?.engineOffline);
export const isEngineOutage = (error) => Boolean(
  error?.status === 503 || error?.engineOffline || error?.storageUnavailable
);
const data = (p) => p.then((r) => r.data);
// cachedGet rejects failures and only caches successful, non-offline responses.
// In particular, HTTP 503 engine/storage outages are never converted to null.
const engineGet = (url, config = {}, ttl = 0) =>
  data(cachedGet(auditApi, url, config, ttl, (response) => !isOffline(response)));

export const getEngineStatus = () => engineGet('/status');
export const getMeta = () => engineGet('/meta', {}, STATIC_CACHE_TTL);
export const getRegisteredModels = () => engineGet('/registered-models', {}, STATIC_CACHE_TTL);
export const getFrameworkCatalog = () => engineGet('/framework-catalog', {}, STATIC_CACHE_TTL);
export const getFrameworks = (allVersions = false) => engineGet('/framework-catalog/frameworks', {
  params: allVersions ? { all_versions: true } : {},
}, STATIC_CACHE_TTL);

export const getProjects = () => engineGet('/projects', {}, LIST_CACHE_TTL);
export const getProjectById = (id) => engineGet(`/projects/${id}`, {}, LIST_CACHE_TTL);
export const createProject = (body) => data(auditApi.post('/projects', body));
export const updateProject = (id, body) => data(auditApi.put(`/projects/${id}`, body));
export const deleteProject = (id) => data(auditApi.delete(`/projects/${id}`));
export const exportProjectProfile = (id, format = 'yaml') =>
  engineGet(`/projects/${id}/profile`, { params: { format } });
export const importProjectProfile = (content) =>
  data(auditApi.post('/projects/import-profile', { content }));

export const getTargets = (projectId) => engineGet('/targets', { params: { project_id: projectId } }, LIST_CACHE_TTL);
export const getTarget = (id) => engineGet(`/targets/${id}`, {}, LIST_CACHE_TTL);
export const createTarget = (body) => data(auditApi.post('/targets', body));
export const updateTarget = (id, body) => data(auditApi.put(`/targets/${id}`, body));
export const deleteTarget = (id) => data(auditApi.delete(`/targets/${id}`));
export const uploadModelFile = (file, projectId, onProgress) =>
  data(auditApi.post('/targets/upload-model', file, {
    params: {
      filename: file.name,
      ...(projectId ? { project_id: projectId } : {}),
    },
    headers: {
      'Content-Type': 'application/octet-stream',
      'x-filename': encodeURIComponent(file.name),
      ...(projectId ? { 'x-project-id': projectId } : {}),
    },
    timeout: 300000,
    maxBodyLength: Infinity,
    maxContentLength: Infinity,
    onUploadProgress: onProgress
      ? (evt) => {
          const pct = evt.total ? Math.min(100, Math.round((evt.loaded * 100) / evt.total)) : null;
          onProgress(pct, evt.loaded, evt.total);
        }
      : undefined,
  }));
export const testTarget = (id) => data(auditApi.post(`/targets/${id}/test`, {}, { timeout: 90000 }));
export const testTargetConfig = (body, targetId) =>
  data(auditApi.post('/targets/test', body, { params: { target_id: targetId }, timeout: 90000 }));

export const getPlans = (projectId) => engineGet('/plans', { params: { project_id: projectId } });
export const createPlan = (body) => data(auditApi.post('/plans', body, { timeout: 120000 }));
// Approval matches the backend proxy's 300s POST timeout so a slow approve is
// not reported as failed client-side while the engine is still working.
export const approvePlan = (id) => data(auditApi.post(`/plans/${id}/approve`, {}, { timeout: 300000 }));
export const rejectPlan = (id) => data(auditApi.post(`/plans/${id}/reject`));

/* ── Test library (dynamic attack types & categories) ── */
export const getLibrary = () => engineGet('/library', {}, STATIC_CACHE_TTL);

export const getRuns = (params, ttl = 0) => engineGet('/runs', { params }, ttl);
export const getRun = (id) => engineGet(`/runs/${id}`);

/**
 * Live run progress over server-sent events; falls back gracefully.
 * Returns a disposer. Handlers receive parsed event data; onEvent gets the
 * SSE event name. If EventSource errors (engine without SSE, proxy buffering),
 * onFallback is called once so the caller can keep polling.
 */
export const openRunEventStream = (id, { onEvent, onFallback } = {}) => {
  if (typeof window === 'undefined' || typeof window.EventSource !== 'function') {
    if (onFallback) onFallback();
    return () => {};
  }
  let fellBack = false;
  const source = new window.EventSource(`/api/audit/runs/${id}/events`, { withCredentials: true });
  const names = [
    'snapshot', 'progress', 'log', 'terminal',
    'node_start', 'node_end', 'agent_thought', 'tool_call', 'interrupt_required', 'finding_verified',
  ];
  const listeners = names.map((name) => {
    const handler = (ev) => {
      try {
        if (name === 'terminal') clearGetCache();
        onEvent?.(name, ev.data ? JSON.parse(ev.data) : null);
      } catch {
        /* ignore malformed frames; polling remains the source of truth */
      }
    };
    source.addEventListener(name, handler);
    return [name, handler];
  });
  source.onerror = () => {
    if (!fellBack) {
      fellBack = true;
      if (onFallback) onFallback();
    }
  };
  return () => {
    listeners.forEach(([name, handler]) => source.removeEventListener(name, handler));
    source.close();
  };
};

export const pauseRun = (id) => data(auditApi.post(`/runs/${id}/pause`));
export const resumeRun = (id) => data(auditApi.post(`/runs/${id}/resume`));
export const retestRun = (id) => data(auditApi.post(`/runs/${id}/retest`));
export const diffRuns = (id, otherId) => engineGet(`/runs/${id}/diff/${otherId}`);
export const cancelRun = (id) => data(auditApi.post(`/runs/${id}/cancel`));
export const deleteRun = (id) => data(auditApi.delete(`/runs/${id}`));
export const getRunAttempts = (id, params) => engineGet(`/runs/${id}/attempts`, { params });
export const getAttempt = (id) => engineGet(`/attempts/${id}`);
export const reviewAttempt = (id, body) => data(auditApi.patch(`/attempts/${id}`, body));

export const getFindings = (params) => engineGet('/findings', { params }, LIST_CACHE_TTL);
export const getFinding = (id) => engineGet(`/findings/${id}`, {}, LIST_CACHE_TTL);
export const updateFinding = (id, body) => data(auditApi.patch(`/findings/${id}`, body));
export const deleteFinding = (id) => data(auditApi.delete(`/findings/${id}`));

export const getCompliance = (projectId, runId) => engineGet('/compliance', { params: { project_id: projectId, ...(runId ? { run_id: runId } : {}) } });
export const getChecklist = (targetType, auditMode) => engineGet('/checklist', { params: { ...(targetType ? { target_type: targetType } : {}), ...(auditMode ? { audit_mode: auditMode } : {}) } }, STATIC_CACHE_TTL);
export const previewTargetChecklist = (body) => data(auditApi.post('/targets/checklist-preview', body));
export const getTargetChecklistPreview = (id) => engineGet(`/targets/${id}/checklist-preview`);
export const updateRunSignoff = (runId, body) => data(auditApi.put(`/runs/${runId}/signoff`, body));
export const getDashboard = (projectId, refresh = false) =>
  engineGet('/dashboard', { params: { project_id: projectId } }, refresh ? 0 : 5000);
export const getReport = (params) => engineGet('/reports', { params, timeout: 180000 });

/**
 * Download a report file (PDF is returned base64-encoded by the engine).
 * Triggers a browser download; rejects on missing/invalid content.
 */
export const downloadReportFile = async (params) => {
  const r = await getReport(params);
  if (!r || r.content === undefined || r.content === null || r.content === '') {
    throw new Error('The report service returned no export content.');
  }
  const filename = r.filename || `ai-audit-report.${(params.format || 'html')}`;
  let blob;
  if (r.encoding === 'base64') {
    const byteString = atob(r.content);
    const bytes = new Uint8Array(byteString.length);
    for (let i = 0; i < byteString.length; i += 1) bytes[i] = byteString.charCodeAt(i);
    blob = new Blob([bytes], { type: r.mime || 'application/pdf' });
  } else {
    blob = new Blob([r.content], { type: r.mime || 'text/plain' });
  }
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
  return filename;
};

export const getRoles = () => engineGet('/settings/roles', {}, STATIC_CACHE_TTL);
export const setRole = (role, body) => data(auditApi.put(`/settings/roles/${role}`, body));
export const testRole = (role) => data(auditApi.post(`/settings/roles/${role}/test`, {}, { timeout: 150000 }));

/* ── Dynamic Skills, Tools, Agents & Audit Log ── */
export const getSkills = (stage) => engineGet('/skills', { params: stage ? { stage } : {} }, STATIC_CACHE_TTL);
export const createSkill = (body) => data(auditApi.post('/skills', body));
export const updateSkill = (id, body) => data(auditApi.put(`/skills/${id}`, body));
export const deleteSkill = (id) => data(auditApi.delete(`/skills/${id}`));
export const exportSkillMd = (id) => engineGet(`/skills/${id}/export`);
export const importSkillMd = (content) => data(auditApi.post('/skills/import', { content }));
export const resetSkills = () => data(auditApi.post('/skills/reset'));

export const getTools = (category) => engineGet('/tools', { params: category ? { category } : {} }, STATIC_CACHE_TTL);
export const createTool = (body) => data(auditApi.post('/tools', body));
export const updateTool = (id, body) => data(auditApi.put(`/tools/${id}`, body));
export const deleteTool = (id) => data(auditApi.delete(`/tools/${id}`));
export const probeTool = (id) => data(auditApi.post(`/tools/${id}/probe`, {}, { timeout: 30000 }));
export const prepareToolImage = (id) => data(auditApi.post(`/tools/${id}/prepare`, {}, { timeout: 600000 }));
export const resetTools = () => data(auditApi.post('/tools/reset'));

export const getAgents = () => engineGet('/agents', {}, STATIC_CACHE_TTL);
export const createAgent = (body) => data(auditApi.post('/agents', body));
export const updateAgent = (id, body) => data(auditApi.put(`/agents/${id}`, body));
export const deleteAgent = (id) => data(auditApi.delete(`/agents/${id}`));
export const testAgent = (id) => data(auditApi.post(`/agents/${id}/test`, {}, { timeout: 150000 }));
export const runAgentTask = (id, body) => data(auditApi.post(`/agents/${id}/run`, body, { timeout: 180000 }));
export const resetAgents = () => data(auditApi.post('/agents/reset'));

export const getAuditLog = (projectId, limit = 120) =>
  engineGet('/audit-log', { params: { project_id: projectId, limit } });

/* ── Wave 2: 15-Asset Taxonomy, Bulk Intake, Auto-Recon & Target Artifacts ── */
export const getTaxonomy = () => engineGet('/taxonomy', {}, STATIC_CACHE_TTL);

export const downloadIntakeTemplate = async (format = 'xlsx') => {
  const fmt = format === 'yaml' ? 'yaml' : 'xlsx';
  const res = await auditApi.get('/intake/template', {
    params: { format: fmt },
    responseType: 'blob',
    timeout: 60000,
  });
  const contentType = String(res.headers?.['content-type'] || '');
  const disposition = String(res.headers?.['content-disposition'] || '');
  const fallbackName = fmt === 'yaml' ? 'ai-system-intake-template.yaml' : 'AI-System-Intake.xlsx';
  const match = disposition.match(/filename="?([^";]+)"?/i);
  let filename = match ? match[1] : fallbackName;
  let blob = res.data;

  if (contentType.includes('application/json') && blob instanceof Blob) {
    const text = await blob.text();
    const parsed = JSON.parse(text);
    filename = parsed.filename || filename;
    if (parsed.encoding === 'base64' && parsed.content) {
      const byteString = atob(parsed.content);
      const bytes = new Uint8Array(byteString.length);
      for (let i = 0; i < byteString.length; i += 1) bytes[i] = byteString.charCodeAt(i);
      blob = new Blob([bytes], { type: parsed.mime || 'application/octet-stream' });
    } else {
      blob = new Blob([parsed.content || ''], { type: parsed.mime || 'text/yaml' });
    }
  }

  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  return filename;
};

export const importManifest = (projectId, payloadOrFormData, dryRun = true) => {
  const isForm = typeof FormData !== 'undefined' && payloadOrFormData instanceof FormData;
  const body = isForm
    ? payloadOrFormData
    : (typeof payloadOrFormData === 'string' ? { content: payloadOrFormData } : (payloadOrFormData || {}));
  return data(auditApi.post(`/projects/${projectId}/import-manifest`, body, {
    params: { dry_run: Boolean(dryRun) },
    ...(isForm ? { headers: { 'Content-Type': undefined } } : {}),
    timeout: 120000,
  }));
};

export const submitVaultSecrets = (projectId, secrets) =>
  data(auditApi.post(`/projects/${projectId}/vault-secrets`, { secrets }));

export const testAllProjectTargets = (projectId) =>
  data(auditApi.post(`/projects/${projectId}/test-all-targets`, {}, { timeout: 180000 }));

export const autoReconTarget = (targetId) =>
  data(auditApi.post(`/targets/${targetId}/auto-recon`, {}, { timeout: 120000 }));

export const listTargetArtifacts = (targetId) =>
  engineGet(`/targets/${targetId}/artifacts`);

export const uploadTargetArtifact = (targetId, formData) =>
  data(auditApi.post(`/targets/${targetId}/artifacts`, formData, {
    headers: { 'Content-Type': undefined },
    timeout: 300000,
    maxBodyLength: Infinity,
    maxContentLength: Infinity,
  }));

/* ── Wave 2: Vector DB & Knowledge Base (RAG) Management ── */
export const getVectorDbSettings = () => engineGet('/vectordb/settings');
export const updateVectorDbSettings = (cfg) => data(auditApi.put('/vectordb/settings', cfg));

export const listKbDocuments = (params = {}) => engineGet('/vectordb/kb', { params });
export const uploadKbDocument = (formDataOrJson) => {
  const isForm = typeof FormData !== 'undefined' && formDataOrJson instanceof FormData;
  return data(auditApi.post('/vectordb/kb/upload', formDataOrJson, {
    ...(isForm ? { headers: { 'Content-Type': undefined } } : {}),
    timeout: 120000,
  }));
};
export const seedKbStandards = () => data(auditApi.post('/vectordb/kb/seed', {}, { timeout: 120000 }));
export const deleteKbDocument = (docId) => data(auditApi.delete(`/vectordb/kb/${docId}`));
export const searchVectorDb = (payload) => data(auditApi.post('/vectordb/search', payload, { timeout: 60000 }));
export const purgeProjectVectors = (projectId) =>
  data(auditApi.post(`/projects/${projectId}/purge-vectors`, {}, { timeout: 120000 }));

/* ── Wave 2: Autonomous LangGraph Orchestrator, Interrupts & Correlation ── */
export const getOrchestratorSettings = () => engineGet('/orchestrator/settings');
export const updateOrchestratorSettings = (cfg) => data(auditApi.put('/orchestrator/settings', cfg));
export const respondToRunInterrupt = (runId, payload) =>
  data(auditApi.post(`/runs/${runId}/interrupt-response`, payload));
export const resumeRunGraph = (runId) =>
  data(auditApi.post(`/runs/${runId}/resume-graph`, {}, { timeout: 120000 }));
export const getProjectCorrelation = (projectId) =>
  engineGet(`/projects/${projectId}/correlation`);

export default api;
