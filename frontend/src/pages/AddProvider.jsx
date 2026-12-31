import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  FiArrowLeft,
  FiSave,
  FiPlay,
  FiEye,
  FiEyeOff,
  FiHelpCircle,
  FiCheckCircle,
  FiAlertCircle,
  FiCpu,
  FiLink,
  FiLayers,
  FiSliders,
  FiRefreshCw,
  FiEdit3,
  FiList,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import {
  createProvider,
  getProvider,
  updateProvider,
  testProvider,
  discoverProviderModels,
} from '../services/api';
import TagInput from '../components/TagInput';
import { Select } from '../components/audit/common';

// Presets for common base URLs and default models
const PROVIDER_PRESETS = {
  openai: {
    baseUrl: 'https://api.openai.com/v1',
    modelId: 'gpt-4o',
    placeholderKey: 'sk-proj-...',
    hint: 'Official OpenAI API endpoint or compatible proxy',
  },
  ollama: {
    baseUrl: 'http://localhost:11434',
    modelId: 'llama3:latest',
    placeholderKey: 'Optional for local Ollama',
    hint: 'Default local Ollama server address (no API key required)',
  },
  vllm: {
    baseUrl: 'http://localhost:8000/v1',
    modelId: 'meta-llama/Meta-Llama-3-8B-Instruct',
    placeholderKey: 'token-... or dummy key',
    hint: 'vLLM OpenAI-compatible server endpoint',
  },
  anthropic: {
    baseUrl: 'https://api.anthropic.com/v1',
    modelId: 'claude-3-5-sonnet-20241022',
    placeholderKey: 'sk-ant-...',
    hint: 'Anthropic Messages API',
  },
  google: {
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    modelId: 'gemini-1.5-pro',
    placeholderKey: 'AIzaSy...',
    hint: 'Google Gemini API endpoint',
  },
  azure: {
    baseUrl: 'https://{your-resource}.openai.azure.com/openai/deployments/{deployment}',
    modelId: 'gpt-4',
    placeholderKey: 'Azure API Key',
    hint: 'Azure OpenAI deployment endpoint',
  },
  custom: {
    baseUrl: 'http://localhost:8080/v1',
    modelId: 'custom-model',
    placeholderKey: 'Bearer token or API Key',
    hint: 'Any OpenAI-compatible server or inference gateway',
  },
};

export default function AddProvider() {
  const { id } = useParams();
  const navigate = useNavigate();
  const isEdit = Boolean(id && id !== 'add');

  const [formData, setFormData] = useState({
    name: '',
    provider: 'openai',
    baseUrl: 'https://api.openai.com/v1',
    apiKey: '',
    modelId: 'gpt-4o',
    description: '',
    maxTokens: 4096,
    temperature: 0.7,
    tags: ['audit', 'general'],
    isActive: true,
    verifyTls: true,
  });

  const [showKey, setShowKey] = useState(false);
  const [loading, setLoading] = useState(false);
  const [fetching, setFetching] = useState(isEdit);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState(null);

  // Live model discovery state
  const [discoveredModels, setDiscoveredModels] = useState([]);
  const [discovering, setDiscovering] = useState(false);
  const [discoverError, setDiscoverError] = useState('');
  const [discoverEndpoint, setDiscoverEndpoint] = useState('');
  const [manualModelEntry, setManualModelEntry] = useState(false);
  const [modelFilter, setModelFilter] = useState('');
  const discoverSeqRef = useRef(0);
  const lastAutoKeyRef = useRef('');

  // Load existing provider if editing
  useEffect(() => {
    if (!isEdit) return;

    let mounted = true;
    setFetching(true);

    getProvider(id)
      .then((res) => {
        if (!mounted) return;
        const data = res.data?.data || res.data;
        if (data) {
          setFormData({
            name: data.name || '',
            provider: data.provider || 'openai',
            baseUrl: data.baseUrl || '',
            apiKey: '', // API key is masked/encrypted on backend
            modelId: data.modelId || '',
            description: data.description || '',
            maxTokens: data.maxTokens || 4096,
            temperature: data.temperature ?? 0.7,
            tags: data.tags || [],
            isActive: data.isActive ?? true,
            verifyTls: data.verifyTls !== false,
          });
        }
      })
      .catch((err) => {
        toast.error(err.message || 'Failed to load provider');
        navigate('/settings?tab=providers');
      })
      .finally(() => {
        if (mounted) setFetching(false);
      });

    return () => {
      mounted = false;
    };
  }, [id, isEdit, navigate]);

  // Handle provider type change: autofill sensible defaults
  const handleProviderChange = (e) => {
    const p = e.target.value;
    const preset = PROVIDER_PRESETS[p] || PROVIDER_PRESETS.custom;

    setDiscoveredModels([]);
    setDiscoverError('');
    setDiscoverEndpoint('');
    setManualModelEntry(false);
    setModelFilter('');
    lastAutoKeyRef.current = '';

    setFormData((prev) => ({
      ...prev,
      provider: p,
      baseUrl: preset.baseUrl,
      modelId: preset.modelId,
    }));
  };

  const handleChange = (e) => {
    const { name, value, type, checked } = e.target;
    setFormData((prev) => ({
      ...prev,
      [name]: type === 'checkbox' ? checked : value,
    }));
  };

  const fetchAvailableModels = useCallback(
    async ({ silent = false } = {}) => {
      const base = (formData.baseUrl || '').trim();
      if (!base) {
        if (!silent) toast.error('Enter a Base URL first to fetch models');
        return;
      }
      try {
        const parsed = new URL(base);
        if (!['http:', 'https:'].includes(parsed.protocol) || base.includes('{')) {
          if (!silent) toast.error('Enter a valid HTTP/HTTPS Base URL first');
          return;
        }
      } catch {
        if (!silent) toast.error('Enter a valid Base URL first');
        return;
      }

      const seq = discoverSeqRef.current + 1;
      discoverSeqRef.current = seq;
      setDiscovering(true);
      setDiscoverError('');

      try {
        const res = await discoverProviderModels({
          provider: formData.provider,
          baseUrl: base,
          apiKey: (formData.apiKey || '').trim(),
          verifyTls: formData.verifyTls !== false,
          ...(isEdit ? { providerId: id } : {}),
        });
        if (discoverSeqRef.current !== seq) return;
        const payload = res.data?.data || res.data || {};
        const list = Array.isArray(payload.models) ? payload.models : [];
        setDiscoveredModels(list);
        setDiscoverEndpoint(payload.endpoint || '');
        setManualModelEntry(false);
        setModelFilter('');

        if (list.length > 0) {
          setFormData((prev) => {
            const currentId = (prev.modelId || '').trim();
            const existsInList = list.some((m) => m.id === currentId);
            const isPresetDefault = Object.values(PROVIDER_PRESETS).some((p) => p.modelId === currentId);
            if (!currentId || (!existsInList && (!isEdit || isPresetDefault))) {
              return { ...prev, modelId: list[0].id };
            }
            return prev;
          });
          if (!silent) toast.success(`Fetched ${list.length} model${list.length === 1 ? '' : 's'}`);
        } else if (!silent) {
          toast.error('Endpoint responded, but no models were returned');
        }
      } catch (err) {
        if (discoverSeqRef.current !== seq) return;
        const msg = err.message || 'Could not fetch models from endpoint';
        setDiscoverError(msg);
        if (!silent) toast.error(msg);
      } finally {
        if (discoverSeqRef.current === seq) setDiscovering(false);
      }
    },
    [formData.provider, formData.baseUrl, formData.apiKey, formData.verifyTls, isEdit, id]
  );

  // Auto-fetch models smoothly when a valid Base URL (+ API key when needed) is entered
  useEffect(() => {
    if (fetching) return undefined;
    const base = (formData.baseUrl || '').trim();
    const key = (formData.apiKey || '').trim();
    if (!base || base.includes('{')) return undefined;
    try {
      const parsed = new URL(base);
      if (!['http:', 'https:'].includes(parsed.protocol)) return undefined;
    } catch {
      return undefined;
    }

    const requiresKey = ['openai', 'anthropic', 'google', 'azure'].includes(formData.provider);
    const hasKeyOrSaved = key.length >= 6 || isEdit;
    if (requiresKey && !hasKeyOrSaved) return undefined;

    const autoSignature = `${formData.provider}|${base}|tls:${formData.verifyTls !== false}|${key ? `len:${key.length}:${key.slice(-4)}` : (isEdit ? `saved:${id}` : 'nokey')}`;
    if (lastAutoKeyRef.current === autoSignature) return undefined;

    const timer = setTimeout(() => {
      lastAutoKeyRef.current = autoSignature;
      fetchAvailableModels({ silent: true });
    }, 750);
    return () => clearTimeout(timer);
  }, [fetching, formData.provider, formData.baseUrl, formData.apiKey, formData.verifyTls, isEdit, id, fetchAvailableModels]);

  // Test connection directly from the form
  const handleTestConnection = async () => {
    if (!formData.baseUrl.trim() || !formData.modelId.trim()) {
      toast.error('Base URL and Model ID are required to test');
      return;
    }

    setTesting(true);
    setTestResult(null);
    const toastId = toast.loading('Pinging LLM endpoint...');

    try {
      if (isEdit) {
        // If editing and no new apiKey was typed, test the saved provider
        if (!formData.apiKey) {
          const res = await testProvider(id);
          const data = res.data?.data || res.data;
          setTestResult({
            success: data.status === 'connected',
            message: data.status === 'connected' ? 'Connection verified!' : (data.lastError || 'Test returned: ' + data.status),
            latency: data.latencyMs,
          });
          if (data.status === 'connected') {
            toast.success('Connection verified successfully!', { id: toastId });
          } else {
            toast.error(data.lastError || 'Connection test failed', { id: toastId });
          }
          return;
        }
      }

      // If adding new or providing a new key, save or simulate test
      // First validate basic URL
      try {
        new URL(formData.baseUrl);
      } catch {
        toast.error('Invalid Base URL format', { id: toastId });
        setTestResult({ success: false, message: 'Invalid URL format' });
        return;
      }

      // If user is adding, save it first or prompt to save
      toast.success('Settings format looks good. Save provider to run live verification.', { id: toastId });
      setTestResult({
        success: true,
        message: 'Endpoint format verified. Hit "Save Provider" to register and test with live requests.',
      });
    } catch (err) {
      setTestResult({ success: false, message: err.message || 'Test failed' });
      toast.error(err.message || 'Connection test failed', { id: toastId });
    } finally {
      setTesting(false);
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();

    if (!formData.name.trim()) {
      toast.error('Please enter a provider name');
      return;
    }
    if (!formData.baseUrl.trim()) {
      toast.error('Base URL is required');
      return;
    }
    if (!formData.modelId.trim()) {
      toast.error('Model ID is required');
      return;
    }

    // URL validation
    try {
      new URL(formData.baseUrl);
    } catch {
      toast.error('Base URL must be a valid URL (e.g. http://localhost:11434 or https://api.openai.com/v1)');
      return;
    }

    setLoading(true);
    const saveToast = toast.loading(isEdit ? 'Updating LLM provider...' : 'Registering LLM provider...');

    try {
      const payload = {
        name: formData.name.trim(),
        provider: formData.provider,
        baseUrl: formData.baseUrl.trim(),
        modelId: formData.modelId.trim(),
        description: formData.description.trim(),
        maxTokens: parseInt(formData.maxTokens, 10) || 4096,
        temperature: parseFloat(formData.temperature) || 0.7,
        tags: formData.tags,
        isActive: formData.isActive,
        verifyTls: formData.verifyTls !== false,
      };

      // Only send apiKey if non-empty
      if (formData.apiKey.trim()) {
        payload.apiKey = formData.apiKey.trim();
      }

      let res;
      if (isEdit) {
        res = await updateProvider(id, payload);
      } else {
        res = await createProvider(payload);
      }

      const createdId = res.data?.data?._id || res.data?._id || id;

      toast.success(isEdit ? 'Provider updated!' : 'LLM Provider added successfully!', { id: saveToast });

      // Automatically run connection test in background
      if (createdId) {
        testProvider(createdId).catch(() => {});
      }

      navigate('/settings?tab=providers');
    } catch (err) {
      toast.error(err.message || 'Failed to save provider', { id: saveToast });
    } finally {
      setLoading(false);
    }
  };

  if (fetching) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', minHeight: '60vh', gap: 16 }}>
        <div className="status-dot dot-cyan pulse" style={{ width: 18, height: 18 }} />
        <p style={{ color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>Loading provider configuration...</p>
      </div>
    );
  }

  const currentPreset = PROVIDER_PRESETS[formData.provider] || PROVIDER_PRESETS.custom;

  return (
    <div style={{ maxWidth: 960, margin: '0 auto', paddingBottom: 60 }}>
      {/* Top Breadcrumb & Actions */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 28 }}>
        <button
          type="button"
          className="btn btn-ghost"
          onClick={() => navigate('/settings?tab=providers')}
          style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}
        >
          <FiArrowLeft /> Back to Providers
        </button>

        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            STATUS: {formData.isActive ? (
              <span style={{ color: 'var(--color-success)' }}>ACTIVE</span>
            ) : (
              <span style={{ color: 'var(--text-muted)' }}>DISABLED</span>
            )}
          </span>
        </div>
      </div>

      {/* Main Card */}
      <div className="card" style={{ border: '1px solid var(--border-color)', background: 'var(--bg-secondary)', borderRadius: 'var(--radius-lg)' }}>
        <div className="card-header" style={{ padding: '24px 28px', borderBottom: '1px solid var(--border-color)', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div>
            <h2 style={{ fontSize: '1.25rem', fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 10 }}>
              <FiCpu style={{ color: 'var(--accent-cyan)' }} />
              {isEdit ? 'Edit LLM Provider' : 'Add New LLM Provider'}
            </h2>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginTop: 4 }}>
              Register your deployed model endpoint, API credentials, and inference parameters.
            </p>
          </div>
          <span className="badge badge-cyan" style={{ fontFamily: 'var(--font-mono)', textTransform: 'uppercase' }}>
            {formData.provider}
          </span>
        </div>

        <form onSubmit={handleSubmit} style={{ padding: '28px' }}>
          {/* Section 1: Basic Identifiers */}
          <div style={{ marginBottom: 32 }}>
            <h3 style={{ fontSize: '0.9rem', color: 'var(--accent-cyan)', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
              <FiLayers /> 1. Provider & Identity
            </h3>

            <div className="grid-2" style={{ gap: 20 }}>
              {/* Provider Type */}
              <div className="form-group">
                <label className="form-label">
                  Provider Type <span style={{ color: 'var(--accent-cyan)' }}>*</span>
                </label>
                <Select
                  name="provider"
                  value={formData.provider}
                  onChange={handleProviderChange}
                >
                  <option value="openai">OpenAI (Official / Proxy)</option>
                  <option value="ollama">Ollama (Local / Self-hosted)</option>
                  <option value="vllm">vLLM (OpenAI-Compatible Engine)</option>
                  <option value="anthropic">Anthropic (Claude)</option>
                  <option value="google">Google Gemini</option>
                  <option value="azure">Azure OpenAI Service</option>
                  <option value="custom">Custom OpenAI-Compatible API</option>
                </Select>
                <span className="form-hint">{currentPreset.hint}</span>
              </div>

              {/* Display Name */}
              <div className="form-group">
                <label className="form-label">
                  Display Name <span style={{ color: 'var(--accent-cyan)' }}>*</span>
                </label>
                <input
                  type="text"
                  name="name"
                  value={formData.name}
                  onChange={handleChange}
                  placeholder="e.g., Primary Audit LLM, Local Llama-3"
                  className="form-input"
                  required
                />
                <span className="form-hint">A human-readable label for this model instance</span>
              </div>
            </div>
          </div>

          {/* Section 2: Connection Details (Base URL & API Key) */}
          <div style={{ marginBottom: 32, padding: '20px', background: 'var(--bg-tertiary)', borderRadius: 'var(--radius-md)', border: '1px solid var(--border-color)' }}>
            <h3 style={{ fontSize: '0.9rem', color: 'var(--accent-cyan)', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
              <FiLink /> 2. Connection & Credentials
            </h3>

            {/* Base URL */}
            <div className="form-group" style={{ marginBottom: 20 }}>
              <label className="form-label">
                Base URL <span style={{ color: 'var(--accent-cyan)' }}>*</span>
              </label>
              <div className="form-input-group">
                <input
                  type="text"
                  name="baseUrl"
                  value={formData.baseUrl}
                  onChange={handleChange}
                  placeholder="e.g., https://api.openai.com/v1 or http://localhost:11434"
                  className="form-input form-input-mono"
                  required
                />
              </div>
              <span className="form-hint">
                The root API endpoint. For local models, use e.g. <code>http://localhost:11434</code> (Ollama) or <code>http://localhost:8000/v1</code> (vLLM).
              </span>
            </div>

            {/* API Key */}
            <div className="form-group" style={{ marginBottom: 20 }}>
              <label className="form-label" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span>
                  API Key {formData.provider !== 'ollama' && <span style={{ color: 'var(--accent-cyan)' }}>*</span>}
                </span>
                {isEdit && (
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                    (Encrypted on server. Leave blank to keep existing key)
                  </span>
                )}
              </label>
              <div className="form-input-group">
                <input
                  type={showKey ? 'text' : 'password'}
                  name="apiKey"
                  value={formData.apiKey}
                  onChange={handleChange}
                  placeholder={isEdit ? '••••••••••••••••••••••••' : currentPreset.placeholderKey}
                  className="form-input form-input-mono"
                />
                <button
                  type="button"
                  className="input-icon"
                  onClick={() => setShowKey(!showKey)}
                  title={showKey ? 'Hide key' : 'Show key'}
                  style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--text-muted)' }}
                >
                  {showKey ? <FiEyeOff /> : <FiEye />}
                </button>
              </div>
              <span className="form-hint">
                {formData.provider === 'ollama'
                  ? 'Ollama does not require an API key by default. You can leave this blank.'
                  : 'Keys are encrypted at rest with AES-256 before storing in MongoDB.'}
              </span>
            </div>

            {/* Self-signed / internal HTTPS TLS option */}
            <div className="form-group" style={{ marginBottom: 20 }}>
              <label className="check-row" style={{ display: 'flex', alignItems: 'center', gap: 10, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={formData.verifyTls === false}
                  onChange={(e) => {
                    const skipTls = e.target.checked;
                    setFormData((prev) => ({ ...prev, verifyTls: !skipTls }));
                    setDiscoverError('');
                  }}
                  style={{ width: 16, height: 16, accentColor: 'var(--accent-cyan)', cursor: 'pointer' }}
                />
                <span style={{ fontSize: '0.86rem', color: 'var(--text-primary)' }}>
                  Allow self-signed / internal HTTPS certificates (skip TLS verification for this endpoint)
                </span>
              </label>
            </div>

            {/* Model Identifier */}
            <div className="form-group">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 6, flexWrap: 'wrap' }}>
                <label className="form-label" style={{ marginBottom: 0 }}>
                  Model Identifier (ID) <span style={{ color: 'var(--accent-cyan)' }}>*</span>
                </label>
                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                  {discoveredModels.length > 0 && (
                    <span className="badge badge-cyan" style={{ fontSize: '0.72rem' }}>
                      {discoveredModels.length} model{discoveredModels.length === 1 ? '' : 's'} fetched
                    </span>
                  )}
                  {discoveredModels.length > 0 && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-xs"
                      onClick={() => setManualModelEntry((v) => !v)}
                      title={manualModelEntry ? 'Pick from fetched dropdown' : 'Type a custom model ID manually'}
                    >
                      {manualModelEntry ? <><FiList /> Choose from List</> : <><FiEdit3 /> Enter Manually</>}
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-secondary btn-xs"
                    disabled={discovering || !formData.baseUrl.trim()}
                    onClick={() => fetchAvailableModels({ silent: false })}
                  >
                    <FiRefreshCw className={discovering ? 'spin' : ''} />
                    {discovering ? 'Fetching…' : 'Fetch Models'}
                  </button>
                </div>
              </div>

              {discoveredModels.length > 0 && !manualModelEntry ? (
                <>
                  {discoveredModels.length > 12 && (
                    <input
                      type="text"
                      className="form-input form-input-mono"
                      style={{ marginBottom: 8 }}
                      value={modelFilter}
                      onChange={(e) => setModelFilter(e.target.value)}
                      placeholder={`Filter ${discoveredModels.length} fetched models…`}
                    />
                  )}
                  {(() => {
                    const q = modelFilter.trim().toLowerCase();
                    const filtered = q
                      ? discoveredModels.filter((m) => m.id.toLowerCase().includes(q) || m.label.toLowerCase().includes(q))
                      : discoveredModels;
                    const currentMissing = formData.modelId && !filtered.some((m) => m.id === formData.modelId);
                    return (
                      <Select
                        name="modelId"
                        value={formData.modelId}
                        onChange={handleChange}
                        required
                      >
                        <option value="">Select a model…</option>
                        {currentMissing && (
                          <option value={formData.modelId}>{formData.modelId} (current)</option>
                        )}
                        {filtered.map((m) => (
                          <option key={m.id} value={m.id}>{m.label}</option>
                        ))}
                      </Select>
                    );
                  })()}
                  <span className="form-hint">
                    Models discovered automatically{discoverEndpoint ? ` from ${discoverEndpoint}` : ''}. Select a model or click &ldquo;Enter Manually&rdquo;.
                  </span>
                </>
              ) : (
                <>
                  <input
                    type="text"
                    name="modelId"
                    value={formData.modelId}
                    onChange={handleChange}
                    placeholder="e.g., gpt-4o, llama3:latest, mistral:7b, claude-3-5-sonnet-20241022"
                    className="form-input form-input-mono"
                    required
                  />
                  <span className="form-hint">
                    {discovering
                      ? 'Fetching available models from your Base URL…'
                      : discoverError
                        ? `Auto-fetch note: ${discoverError} — you can still enter the exact Model ID manually.`
                        : 'Enter Base URL & API key to auto-fetch models, click "Fetch Models", or type the exact model ID.'}
                  </span>
                </>
              )}
            </div>
          </div>

          {/* Section 3: Model Parameters & Tuning */}
          <div style={{ marginBottom: 32 }}>
            <h3 style={{ fontSize: '0.9rem', color: 'var(--accent-cyan)', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
              <FiSliders /> 3. Inference Parameters
            </h3>

            <div className="grid-2" style={{ gap: 20 }}>
              {/* Max Tokens */}
              <div className="form-group">
                <label className="form-label">Max Output Tokens</label>
                <input
                  type="number"
                  name="maxTokens"
                  value={formData.maxTokens}
                  onChange={handleChange}
                  min={64}
                  max={128000}
                  step={128}
                  className="form-input form-input-mono"
                />
                <span className="form-hint">Upper limit of response tokens (default: 4096)</span>
              </div>

              {/* Temperature */}
              <div className="form-group">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                  <label className="form-label" style={{ margin: 0 }}>Temperature</label>
                  <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent-cyan)', fontSize: '0.9rem', fontWeight: 600 }}>
                    {formData.temperature}
                  </span>
                </div>
                <input
                  type="range"
                  name="temperature"
                  min="0.0"
                  max="2.0"
                  step="0.05"
                  value={formData.temperature}
                  onChange={handleChange}
                  className="form-range"
                />
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: 4 }}>
                  <span>0.0 (Precise / Audit)</span>
                  <span>1.0 (Balanced)</span>
                  <span>2.0 (Creative)</span>
                </div>
              </div>
            </div>
          </div>

          {/* Section 4: Metadata & Tags */}
          <div style={{ marginBottom: 32 }}>
            <h3 style={{ fontSize: '0.9rem', color: 'var(--accent-cyan)', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8 }}>
              <FiHelpCircle /> 4. Metadata & Tags
            </h3>

            <div className="form-group" style={{ marginBottom: 20 }}>
              <label className="form-label">Description</label>
              <textarea
                name="description"
                value={formData.description}
                onChange={handleChange}
                placeholder="Audit purpose, hosting environment, GPU spec, or restrictions..."
                rows={3}
                className="form-textarea"
              />
            </div>

            <div className="form-group" style={{ marginBottom: 20 }}>
              <label className="form-label">Tags</label>
              <TagInput
                tags={formData.tags}
                onChange={(newTags) => setFormData((prev) => ({ ...prev, tags: newTags }))}
                placeholder="Add tag (e.g., 'red-team', 'on-prem', 'fast'). Press Enter"
              />
              <span className="form-hint">Used for routing tasks in the audit orchestrator</span>
            </div>

            <div className="form-group" style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <input
                type="checkbox"
                id="isActive"
                name="isActive"
                checked={formData.isActive}
                onChange={handleChange}
                style={{ width: 18, height: 18, accentColor: 'var(--accent-cyan)', cursor: 'pointer' }}
              />
              <label htmlFor="isActive" style={{ cursor: 'pointer', fontSize: '0.9rem', color: 'var(--text-primary)' }}>
                Enable provider for immediate use in scans and chat tests
              </label>
            </div>
          </div>

          {/* Test Result Callout if available */}
          {testResult && (
            <div
              style={{
                marginBottom: 28,
                padding: '16px 20px',
                borderRadius: 'var(--radius-md)',
                background: testResult.success ? 'rgba(16, 185, 129, 0.1)' : 'rgba(239, 68, 68, 0.1)',
                border: `1px solid ${testResult.success ? 'var(--color-success)' : 'var(--color-error)'}`,
                display: 'flex',
                alignItems: 'center',
                gap: 12,
              }}
            >
              {testResult.success ? (
                <FiCheckCircle style={{ color: 'var(--color-success)', fontSize: '1.25rem', flexShrink: 0 }} />
              ) : (
                <FiAlertCircle style={{ color: 'var(--color-error)', fontSize: '1.25rem', flexShrink: 0 }} />
              )}
              <div style={{ flex: 1 }}>
                <div style={{ fontWeight: 600, fontSize: '0.9rem', color: testResult.success ? 'var(--color-success)' : 'var(--color-error)' }}>
                  {testResult.success ? 'Endpoint Reachable' : 'Verification Issue'}
                </div>
                <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: 2 }}>
                  {testResult.message}
                  {testResult.latency && ` (${testResult.latency}ms)`}
                </div>
              </div>
            </div>
          )}

          {/* Actions Bar */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderTop: '1px solid var(--border-color)', paddingTop: 24 }}>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleTestConnection}
              disabled={testing || loading}
              style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}
            >
              <FiPlay style={{ color: 'var(--accent-cyan)' }} />
              {testing ? 'Testing...' : isEdit ? 'Test Saved Provider' : 'Validate Endpoint'}
            </button>

            <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => navigate('/settings?tab=providers')}
                disabled={loading}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={loading}
                style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}
              >
                <FiSave />
                {loading ? 'Saving...' : isEdit ? 'Update Provider' : 'Save & Register LLM'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}

