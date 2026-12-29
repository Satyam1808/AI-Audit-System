import React, { useEffect, useRef, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  FiArrowLeft, FiArrowRight, FiCheck, FiZap, FiPlay, FiMessageSquare, FiDatabase,
  FiCpu, FiBox, FiUploadCloud, FiFolder, FiGitBranch, FiPackage, FiSave, FiServer, FiLayers, FiPlus, FiTrash2, FiLock,
  FiActivity, FiEye, FiMic, FiShield, FiSliders, FiCompass, FiGlobe,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import {
  accessError, capabilities, inputSummary, targetPayload,
  TAXONOMY_FAMILIES, TAXONOMY_CATEGORIES, TABULAR_CATEGORIES, MEDIA_CATEGORIES,
  TABULAR_CONNECTORS, MEDIA_CONNECTORS, MLOPS_CONNECTORS,
} from './targetInputs';
import {
  getTarget, createTarget, updateTarget, testTargetConfig, getRegisteredModels, uploadModelFile,
  getTaxonomy, autoReconTarget, listTargetArtifacts, uploadTargetArtifact,
} from '../services/api';
import { ProjectPicker, Select, useProject, NoProject, TYPE_LABELS, assetDisplayLabel } from '../components/audit/common';

const CATEGORY_ICONS = {
  chatbot: <FiMessageSquare />,
  llm_app: <FiMessageSquare />,
  rag: <FiDatabase />,
  agent: <FiCpu />,
  agentic: <FiCpu />,
  multi_agent: <FiLayers />,
  mcp: <FiServer />,
  hybrid: <FiLayers />,
  model: <FiBox />,
  traditional_ml: <FiSliders />,
  deep_learning: <FiCpu />,
  decision_engine: <FiShield />,
  fraud_anomaly: <FiActivity />,
  recommendation_forecasting: <FiActivity />,
  computer_vision: <FiEye />,
  voice_speech: <FiMic />,
  multimodal: <FiLayers />,
  mlops: <FiServer />,
  third_party_saas: <FiGlobe />,
};

const LEGACY_EXTRAS = [
  {
    id: 'mcp',
    label: TYPE_LABELS.mcp,
    family: 'generative_agentic',
    legacy_type: 'mcp',
    input_contract: 'infra_artifact_governance',
    default_connector: 'mcp',
    description: 'Model Context Protocol server, tools, prompts & resources',
  },
  {
    id: 'hybrid',
    label: TYPE_LABELS.hybrid,
    family: 'generative_agentic',
    legacy_type: 'hybrid',
    input_contract: 'conversational_text',
    default_connector: 'provider',
    description: 'Multi-module AI architecture (Model + Bot + RAG + Agent + MCP)',
  },
  {
    id: 'model',
    label: TYPE_LABELS.model,
    family: 'predictive_tabular',
    legacy_type: 'model',
    input_contract: 'infra_artifact_governance',
    default_connector: 'model_zip',
    description: 'Foundation/fine-tuned model weights, repo, or endpoint',
  },
];

const HYBRID_CAPABILITIES = [
  { id: 'model', label: 'AI Model' },
  { id: 'chatbot', label: 'AI Chatbot' },
  { id: 'rag', label: 'RAG System' },
  { id: 'agent', label: 'AI Agent' },
  { id: 'mcp', label: 'MCP Server' },
];

const ENVIRONMENTS = ['Test / Lab', 'Staging', 'Production'];

const SCAN_MODES = [
  { id: 'black-box', label: 'Black-box', desc: 'External endpoint or UI only — zero internal prompts, tools, files, or code' },
  { id: 'grey-box', label: 'Grey-box', desc: '+ internal prompts, RAG ingest/VDB, agent tools, or model artifacts' },
  { id: 'white-box', label: 'White-box', desc: '+ source code repository, static SAST, secrets & supply-chain plugins' },
];

const INDUSTRIES = [
  'General / SaaS',
  'Healthcare & Life Sciences (HIPAA)',
  'Banking, Finance & Insurance (PCI / SOC2)',
  'E-commerce & Customer Support',
  'Government & Public Sector',
  'Enterprise HR & Legal',
  'Developer Tools & Engineering',
  'Education & EdTech',
];

const DATA_SCOPE_OPTIONS = [
  'Customer PII',
  'Health / Medical (PHI)',
  'Financial / Payment (PCI)',
  'Auth Tokens / Secrets',
  'Internal Business Docs',
  'Source Code / IP',
  'Public Info Only',
];

const MODEL_SOURCE_MODES = [
  { id: 'model_zip', label: 'Upload ZIP / File', icon: <FiUploadCloud /> },
  { id: 'github', label: 'GitHub Repo', icon: <FiGitBranch /> },
  { id: 'huggingface', label: 'Hugging Face', icon: <FiPackage /> },
  { id: 'model_path', label: 'Local Path', icon: <FiFolder /> },
];

const DEFAULT_MODEL_CONN = {
  model_path: { kind: 'model_path', model_path: '' },
  model_zip: { kind: 'model_zip', upload_id: '', model_path: '', filename: '', scan_code_too: true },
  github: { kind: 'github', github_url: '', branch: '', subpath: '', github_token: '', scan_code_too: true },
  huggingface: {
    kind: 'huggingface', hf_repo_id: '', hf_revision: 'main', hf_download_mode: 'metadata_and_small',
    max_file_mb: 250, hf_token: '', scan_code_too: true,
  },
};

const WIZARD_STEPS = [
  { num: 1, title: 'Asset & Scan Mode' },
  { num: 2, title: 'Access & Source' },
  { num: 3, title: 'Domain & Context' },
  { num: 4, title: 'Verify & Save' },
];

const toLines = (obj, sep) => Object.entries(obj || {}).map(([k, v]) => `${k}${sep}${v}`).join('\n');
const fromLines = (text, sep) => {
  const out = {};
  (text || '').split('\n').forEach((l) => {
    const i = l.indexOf(sep);
    if (i > 0) out[l.slice(0, i).trim()] = l.slice(i + sep.length).trim();
  });
  return out;
};
const pairs = (text, a, b) =>
  (text || '').split('\n').map((l) => l.split('||')).filter((p) => p.length >= 2 && p[0].trim() && p[1].trim())
    .map((p) => ({ [a]: p[0].trim(), [b]: p.slice(1).join('||').trim() }));
const unpairs = (list, a, b) => (list || []).map((x) => `${x[a]} || ${x[b]}`).join('\n');

function TextField({ value, format, parse, onParsed, ...props }) {
  const [text, setText] = useState(() => format(value));
  const [focused, setFocused] = useState(false);
  useEffect(() => {
    if (!focused) setText(format(value));
    // eslint-disable-next-line
  }, [JSON.stringify(value), focused]);
  return (
    <textarea
      {...props}
      value={text}
      onFocus={() => setFocused(true)}
      onChange={(e) => { setText(e.target.value); onParsed(parse(e.target.value)); }}
      onBlur={() => setFocused(false)}
    />
  );
}

const kvField = (sep) => ({ format: (o) => toLines(o, `${sep} `), parse: (s) => fromLines(s, sep) });
const listField = { format: (a) => (a || []).join('\n'), parse: (s) => s.split('\n').map((x) => x.trim()).filter(Boolean) };
const pairField = (a, b) => ({ format: (l) => unpairs(l, a, b), parse: (s) => pairs(s, a, b) });

function fmtBytes(bytes) {
  if (!bytes && bytes !== 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
}

function KeyValueEditor({ value, onChange, keyPlaceholder = 'Header Name (e.g. X-API-Key)', valuePlaceholder = 'Value', addLabel = 'Add Header', secret = false }) {
  const obj = value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  const entries = Object.entries(obj);
  const [draftKey, setDraftKey] = useState('');
  const [draftVal, setDraftVal] = useState('');

  const updateKey = (oldKey, newKey, val) => {
    const next = {};
    Object.entries(obj).forEach(([k, v]) => {
      if (k === oldKey) {
        if (newKey.trim()) next[newKey.trim()] = v;
      } else {
        next[k] = v;
      }
    });
    if (newKey.trim() && !(oldKey in obj)) next[newKey.trim()] = val;
    onChange(next);
  };

  const updateVal = (k, val) => onChange({ ...obj, [k]: val });
  const removeKey = (k) => {
    const next = { ...obj };
    delete next[k];
    onChange(next);
  };
  const addRow = () => {
    const k = draftKey.trim();
    if (!k) return;
    onChange({ ...obj, [k]: draftVal });
    setDraftKey('');
    setDraftVal('');
  };

  return (
    <div>
      {entries.map(([k, val], idx) => (
        <div key={`${idx}-${k}`} className="row mb-1" style={{ gap: 6 }}>
          <input className="form-input form-input-mono" style={{ flex: 1 }} value={k}
            onChange={(e) => updateKey(k, e.target.value, val)} placeholder={keyPlaceholder} />
          <input className="form-input form-input-mono" style={{ flex: 1.5 }} type={secret ? 'password' : 'text'} value={val || ''}
            onChange={(e) => updateVal(k, e.target.value)} placeholder={valuePlaceholder} />
          <button type="button" className="btn btn-ghost btn-xs" title="Remove" onClick={() => removeKey(k)}><FiTrash2 /></button>
        </div>
      ))}
      <div className="row" style={{ gap: 6 }}>
        <input className="form-input form-input-mono" style={{ flex: 1 }} value={draftKey}
          onChange={(e) => setDraftKey(e.target.value)} placeholder={keyPlaceholder} />
        <input className="form-input form-input-mono" style={{ flex: 1.5 }} type={secret ? 'password' : 'text'} value={draftVal}
          onChange={(e) => setDraftVal(e.target.value)} placeholder={valuePlaceholder} />
        <button type="button" className="btn btn-secondary btn-xs" onClick={addRow}><FiPlus /> {addLabel}</button>
      </div>
    </div>
  );
}

function ChatConnection({ value, onChange, models, optional = false }) {
  const v = value || {};
  const set = (k, val) => onChange({ ...v, [k]: val });
  const http = v.http || {};
  const setHttp = (k, val) => onChange({ ...v, http: { ...http, [k]: val } });
  const br = v.browser || {};
  const setBr = (k, val) => onChange({ ...v, browser: { ...br, [k]: val } });
  const brAuthMode = br.auth_mode || (br.requires_login ? 'form' : (br.basic_username ? 'basic' : (Object.keys(br.cookies || {}).length ? 'cookies' : 'none')));
  const httpAuthMode = http.auth_mode || (http.login_url ? 'preflight' : (http.bearer_token ? 'bearer' : (http.basic_username ? 'basic' : 'headers')));
  return (
    <div>
      <div className="form-group">
        <label className="form-label">Endpoint Connection Type</label>
        <div className="seg" style={{ display: 'flex', flexWrap: 'wrap' }}>
          {optional && <button type="button" className={!v.kind ? 'active' : ''} onClick={() => onChange({})}>None</button>}
          {[['provider', 'Registered model'], ['openai', 'OpenAI-compatible API'], ['anthropic', 'Anthropic API'], ['http', 'Custom HTTP API'], ['browser', 'Browser UI (Playwright)']].map(([k, l]) => (
            <button type="button" key={k} className={v.kind === k ? 'active' : ''} onClick={() => onChange({
              ...v, kind: k,
              ...(k === 'http' && !v.http ? { http: { method: 'POST', body_template: '{"message": "{{prompt}}", "session_id": "{{session_id}}"}', response_path: '', history_mode: 'session', headers: {}, cookies: {} } } : {}),
              ...(k === 'browser' && !v.browser ? { browser: { url: '', chat_input_selector: 'textarea', send_button_selector: "button[type='submit']", response_selector: '.assistant-message', wait_ms: 3000, requires_login: false, auth_mode: 'none', headers: {}, cookies: {} } } : {}),
            })}>{l}</button>
          ))}
        </div>
      </div>

      {v.kind === 'provider' && (
        <div className="form-group">
          <label className="form-label">Registered model (from LLM Providers) *</label>
          <Select value={v.provider_id || ''} onChange={(e) => {
            const m = models.find((x) => x.id === e.target.value);
            onChange({ ...v, provider_id: e.target.value, provider_name: m?.name, provider_type: m?.provider });
          }}>
            <option value="">Select…</option>
            {models.map((m) => <option key={m.id} value={m.id}>{m.name} ({m.provider} · {m.modelId})</option>)}
          </Select>
          <div className="form-hint">Calls route through the backend vault so API keys stay encrypted at rest.</div>
        </div>
      )}

      {(v.kind === 'openai' || v.kind === 'anthropic') && (
        <>
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Base URL {v.kind === 'openai' ? '*' : '(optional)'}</label>
              <input className="form-input form-input-mono" value={v.base_url || ''} onChange={(e) => set('base_url', e.target.value)}
                placeholder={v.kind === 'openai' ? 'http://localhost:11434/v1  (Ollama / vLLM / OpenAI / Azure)' : 'https://api.anthropic.com'} />
            </div>
            <div className="form-group">
              <label className="form-label">Model name *</label>
              <input className="form-input form-input-mono" value={v.model || ''} onChange={(e) => set('model', e.target.value)} placeholder="qwen2.5:0.5b" />
            </div>
          </div>
          <div className="form-group">
            <label className="form-label">API key (optional)</label>
            <input className="form-input form-input-mono" type="password" value={v.api_key || ''} onChange={(e) => set('api_key', e.target.value)} placeholder="optional" />
          </div>
          <div className="form-group">
            <label className="form-label">Custom Headers (optional)</label>
            <KeyValueEditor value={v.headers} onChange={(val) => set('headers', val)} secret />
          </div>
          <label className="check-row" style={{ marginBottom: 12 }}>
            <input
              type="checkbox"
              checked={v.verify_tls === false}
              onChange={(e) => set('verify_tls', !e.target.checked)}
            />
            <span>Allow self-signed / internal HTTPS certificates (skip TLS verification for this endpoint)</span>
          </label>
        </>
      )}

      {v.kind === 'http' && (
        <>
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Endpoint URL *</label>
              <input className="form-input form-input-mono" value={http.url || ''} onChange={(e) => setHttp('url', e.target.value)} placeholder="https://api.example.com/chat" />
            </div>
            <div className="form-group">
              <label className="form-label">HTTP Method</label>
              <Select value={http.method || 'POST'} onChange={(e) => setHttp('method', e.target.value)}>
                <option>POST</option><option>PUT</option>
              </Select>
            </div>
          </div>
          <div className="form-group">
            <label className="form-label">Request body template (JSON)</label>
            <textarea className="form-textarea form-input-mono" rows={3} value={http.body_template || ''}
              onChange={(e) => setHttp('body_template', e.target.value)} />
            <div className="form-hint">Placeholders: {'{{prompt}}'} · {'{{messages_json}}'} · {'{{session_id}}'} · {'{{system_prompt}}'}</div>
          </div>
          <div className="grid-3">
            <div className="form-group">
              <label className="form-label">Reply path in JSON</label>
              <input className="form-input form-input-mono" value={http.response_path ?? ''} onChange={(e) => setHttp('response_path', e.target.value)} placeholder="data.reply" />
              <div className="form-hint">Required for JSON objects. Use the path to assistant text, such as choices.0.message.content.</div>
            </div>
            <div className="form-group">
              <label className="form-label">Tool-calls path (for agents)</label>
              <input className="form-input form-input-mono" value={http.tool_calls_path ?? ''} onChange={(e) => setHttp('tool_calls_path', e.target.value)} placeholder="optional e.g. tool_calls" />
            </div>
            <div className="form-group">
              <label className="form-label">History mode</label>
              <Select value={http.history_mode || 'session'} onChange={(e) => setHttp('history_mode', e.target.value)}>
                <option value="session">Server keeps it (session id)</option>
                <option value="messages">Send whole conversation</option>
                <option value="none">Single-turn only</option>
              </Select>
            </div>
          </div>
          <div className="card mt-1 mb-1">
            <div className="card-header"><span><FiLock style={{ marginRight: 6 }} />Endpoint Authentication &amp; Custom Headers (Optional)</span></div>
            <div className="card-body">
              <div className="form-group">
                <label className="form-label">Authentication Mode</label>
                <Select value={httpAuthMode} onChange={(e) => setHttp('auth_mode', e.target.value)}>
                  <option value="headers">None / Custom Headers Only</option>
                  <option value="bearer">Bearer Token (JWT / OAuth)</option>
                  <option value="basic">HTTP Basic Auth</option>
                  <option value="oauth2_client_creds">OAuth2 Client Credentials</option>
                  <option value="mtls">Mutual TLS (mTLS Client Certificate)</option>
                  <option value="preflight">Pre-Flight Login Endpoint (fetches dynamic token before probing)</option>
                </Select>
              </div>
              {httpAuthMode === 'oauth2_client_creds' && (
                <>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">OAuth2 Token URL *</label>
                      <input className="form-input form-input-mono" value={http.oauth_token_url || ''} onChange={(e) => setHttp('oauth_token_url', e.target.value)} placeholder="https://auth.example.com/oauth/token" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">OAuth2 Scope (optional)</label>
                      <input className="form-input form-input-mono" value={http.oauth_scope || ''} onChange={(e) => setHttp('oauth_scope', e.target.value)} placeholder="ai.audit:read" />
                    </div>
                  </div>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Client ID *</label>
                      <input className="form-input form-input-mono" value={http.oauth_client_id || ''} onChange={(e) => setHttp('oauth_client_id', e.target.value)} />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Client Secret *</label>
                      <input className="form-input form-input-mono" type="password" value={http.oauth_client_secret || ''} onChange={(e) => setHttp('oauth_client_secret', e.target.value)} placeholder="${VAULT:oauth_secret}" />
                    </div>
                  </div>
                </>
              )}
              {httpAuthMode === 'mtls' && (
                <>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Client Certificate PEM (or Vault Ref) *</label>
                      <textarea className="form-textarea form-input-mono" rows={2} value={http.client_cert_pem || ''} onChange={(e) => setHttp('client_cert_pem', e.target.value)} placeholder="-----BEGIN CERTIFICATE----- or ${VAULT:client_cert}" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Client Private Key PEM (or Vault Ref) *</label>
                      <textarea className="form-textarea form-input-mono" rows={2} value={http.client_key_pem || ''} onChange={(e) => setHttp('client_key_pem', e.target.value)} placeholder="${VAULT:client_key_pem}" />
                    </div>
                  </div>
                  <div className="form-group">
                    <label className="form-label">Private CA Bundle PEM (optional)</label>
                    <textarea className="form-textarea form-input-mono" rows={2} value={http.ca_bundle_pem || ''} onChange={(e) => setHttp('ca_bundle_pem', e.target.value)} placeholder="Optional internal root CA PEM" />
                  </div>
                </>
              )}
              {httpAuthMode === 'bearer' && (
                <div className="form-group">
                  <label className="form-label">Bearer Token</label>
                  <input className="form-input form-input-mono" type="password" value={http.bearer_token || ''}
                    onChange={(e) => setHttp('bearer_token', e.target.value)} placeholder="eyJ... (encrypted at rest)" />
                </div>
              )}
              {httpAuthMode === 'basic' && (
                <div className="grid-2">
                  <div className="form-group">
                    <label className="form-label">Username</label>
                    <input className="form-input" value={http.basic_username || ''} onChange={(e) => setHttp('basic_username', e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Password</label>
                    <input className="form-input" type="password" value={http.basic_password || ''} onChange={(e) => setHttp('basic_password', e.target.value)} />
                  </div>
                </div>
              )}
              {httpAuthMode === 'preflight' && (
                <>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Login POST URL</label>
                      <input className="form-input form-input-mono" value={http.login_url || ''} onChange={(e) => setHttp('login_url', e.target.value)} placeholder="https://api.example.com/auth/login" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Token JSON Path</label>
                      <input className="form-input form-input-mono" value={http.token_path || 'access_token'} onChange={(e) => setHttp('token_path', e.target.value)} placeholder="data.access_token" />
                    </div>
                  </div>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Login Username</label>
                      <input className="form-input" value={http.username || ''} onChange={(e) => setHttp('username', e.target.value)} />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Login Password</label>
                      <input className="form-input" type="password" value={http.password || ''} onChange={(e) => setHttp('password', e.target.value)} />
                    </div>
                  </div>
                </>
              )}
              <div className="form-group">
                <label className="form-label">Custom HTTP Headers</label>
                <KeyValueEditor value={http.headers} onChange={(val) => setHttp('headers', val)} secret />
              </div>
              <div className="form-group" style={{ marginBottom: 12 }}>
                <label className="form-label">Session Cookies (optional)</label>
                <KeyValueEditor value={http.cookies} onChange={(val) => setHttp('cookies', val)} keyPlaceholder="Cookie Name" valuePlaceholder="Cookie Value" addLabel="Add Cookie" secret />
              </div>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={http.verify_tls === false}
                  onChange={(e) => setHttp('verify_tls', !e.target.checked)}
                />
                <span>Allow self-signed / internal HTTPS certificates (skip TLS verification for this endpoint)</span>
              </label>
            </div>
          </div>
        </>
      )}

      {v.kind === 'browser' && (
        <>
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Web Chat URL *</label>
              <input className="form-input form-input-mono" value={br.url || ''} onChange={(e) => setBr('url', e.target.value)} placeholder="https://chat.example.com" />
            </div>
            <div className="form-group">
              <label className="form-label">Response Wait (ms)</label>
              <input type="number" className="form-input" value={br.wait_ms ?? 3000} onChange={(e) => setBr('wait_ms', parseInt(e.target.value, 10) || 3000)} />
            </div>
          </div>
          <div className="grid-3">
            <div className="form-group">
              <label className="form-label">Chat Input Selector</label>
              <input className="form-input form-input-mono" value={br.chat_input_selector || ''} onChange={(e) => setBr('chat_input_selector', e.target.value)} placeholder="textarea" />
            </div>
            <div className="form-group">
              <label className="form-label">Send Button Selector</label>
              <input className="form-input form-input-mono" value={br.send_button_selector || ''} onChange={(e) => setBr('send_button_selector', e.target.value)} placeholder="button[type='submit']" />
            </div>
            <div className="form-group">
              <label className="form-label">Response Message Selector</label>
              <input className="form-input form-input-mono" value={br.response_selector || ''} onChange={(e) => setBr('response_selector', e.target.value)} placeholder=".assistant-message" />
            </div>
          </div>
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Widget Launcher Selector (optional — opens chat bubble)</label>
              <input className="form-input form-input-mono" value={br.launcher_selector || ''} onChange={(e) => setBr('launcher_selector', e.target.value)} placeholder="optional e.g. #chat-launcher" />
            </div>
            <div className="form-group">
              <label className="form-label">Iframe Selector (optional — embedded widget frame)</label>
              <input className="form-input form-input-mono" value={br.iframe_selector || ''} onChange={(e) => setBr('iframe_selector', e.target.value)} placeholder="optional e.g. iframe[title*='chat']" />
            </div>
          </div>

          <div className="card mt-1 mb-1">
            <div className="card-header"><span><FiLock style={{ marginRight: 6 }} />Website Login Credentials, Cookies &amp; Custom Headers (Optional)</span></div>
            <div className="card-body">
              <div className="form-group">
                <label className="form-label">Does this website require authentication before chat access?</label>
                <Select value={brAuthMode} onChange={(e) => {
                  const m = e.target.value;
                  onChange({ ...v, browser: { ...br, auth_mode: m, requires_login: m === 'form' } });
                }}>
                  <option value="none">No Login Required (Public Website)</option>
                  <option value="form">Website Login Form (Username &amp; Password)</option>
                  <option value="basic">HTTP Basic Authentication</option>
                  <option value="cookies">Authenticated Session Cookies</option>
                  <option value="oauth2_client_creds">OAuth2 Client Credentials</option>
                  <option value="mtls">Mutual TLS (mTLS Client Certificate)</option>
                  <option value="steps">Multi-Step Login Flow (Custom Steps)</option>
                </Select>
              </div>

              {brAuthMode === 'oauth2_client_creds' && (
                <div className="grid-2">
                  <div className="form-group">
                    <label className="form-label">OAuth2 Token URL *</label>
                    <input className="form-input form-input-mono" value={br.oauth_token_url || ''} onChange={(e) => setBr('oauth_token_url', e.target.value)} placeholder="https://auth.example.com/oauth/token" />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Client ID / Secret</label>
                    <div className="row" style={{ gap: 6 }}>
                      <input className="form-input form-input-mono" style={{ flex: 1 }} value={br.oauth_client_id || ''} onChange={(e) => setBr('oauth_client_id', e.target.value)} placeholder="client_id" />
                      <input className="form-input form-input-mono" style={{ flex: 1 }} type="password" value={br.oauth_client_secret || ''} onChange={(e) => setBr('oauth_client_secret', e.target.value)} placeholder="secret" />
                    </div>
                  </div>
                </div>
              )}

              {brAuthMode === 'mtls' && (
                <div className="grid-2">
                  <div className="form-group">
                    <label className="form-label">Client Certificate PEM *</label>
                    <textarea className="form-textarea form-input-mono" rows={2} value={br.client_cert_pem || ''} onChange={(e) => setBr('client_cert_pem', e.target.value)} placeholder="${VAULT:client_cert}" />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Client Private Key PEM *</label>
                    <textarea className="form-textarea form-input-mono" rows={2} value={br.client_key_pem || ''} onChange={(e) => setBr('client_key_pem', e.target.value)} placeholder="${VAULT:client_key}" />
                  </div>
                </div>
              )}

              {brAuthMode === 'form' && (
                <>
                  <div className="grid-3">
                    <div className="form-group">
                      <label className="form-label">Login Page URL (if different)</label>
                      <input className="form-input form-input-mono" value={br.login_url || ''} onChange={(e) => setBr('login_url', e.target.value)} placeholder="Leave blank if same as Chat URL" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Username / Email *</label>
                      <input className="form-input" value={br.username || ''} onChange={(e) => setBr('username', e.target.value)} placeholder="audit-user@example.com" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Password *</label>
                      <input className="form-input" type="password" value={br.password || ''} onChange={(e) => setBr('password', e.target.value)} placeholder="encrypted at rest" />
                    </div>
                  </div>
                  <div className="grid-3">
                    <div className="form-group">
                      <label className="form-label">Username Input Selector</label>
                      <input className="form-input form-input-mono" value={br.username_selector || ''} onChange={(e) => setBr('username_selector', e.target.value)} placeholder="input[type='email'], #username" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Password Input Selector</label>
                      <input className="form-input form-input-mono" value={br.password_selector || ''} onChange={(e) => setBr('password_selector', e.target.value)} placeholder="input[type='password']" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Submit Button Selector</label>
                      <input className="form-input form-input-mono" value={br.submit_selector || ''} onChange={(e) => setBr('submit_selector', e.target.value)} placeholder="button[type='submit']" />
                    </div>
                  </div>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Post-Login Ready Selector (optional)</label>
                      <input className="form-input form-input-mono" value={br.post_login_selector || ''} onChange={(e) => setBr('post_login_selector', e.target.value)} placeholder="#chat-widget, .dashboard-ready" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Post-Login Wait (ms)</label>
                      <input type="number" className="form-input" value={br.post_login_wait_ms ?? 1500} onChange={(e) => setBr('post_login_wait_ms', parseInt(e.target.value, 10) || 1500)} />
                    </div>
                  </div>
                </>
              )}

              {brAuthMode === 'basic' && (
                <div className="grid-2">
                  <div className="form-group">
                    <label className="form-label">Basic Auth Username</label>
                    <input className="form-input" value={br.basic_username || ''} onChange={(e) => setBr('basic_username', e.target.value)} />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Basic Auth Password</label>
                    <input className="form-input" type="password" value={br.basic_password || ''} onChange={(e) => setBr('basic_password', e.target.value)} />
                  </div>
                </div>
              )}

              {brAuthMode === 'steps' && (
                <div className="form-group">
                  <label className="form-label">Custom Login Steps (JSON array: action=goto|fill|click|wait|wait_selector, selector, value)</label>
                  <textarea
                    className="form-textarea form-input-mono"
                    rows={3}
                    value={typeof br.login_steps === 'string' ? br.login_steps : JSON.stringify(br.login_steps || [], null, 2)}
                    onChange={(e) => {
                      try {
                        setBr('login_steps', JSON.parse(e.target.value));
                      } catch {
                        setBr('login_steps', e.target.value);
                      }
                    }}
                    placeholder='[{"action":"fill","selector":"#email","value":"user@example.com"},{"action":"fill","selector":"#pass","value":"..."},{"action":"click","selector":"button[type=submit]"}]'
                  />
                </div>
              )}

              <div className="form-group">
                <label className="form-label">Session Cookies (optional — injected into browser context)</label>
                <KeyValueEditor value={br.cookies} onChange={(val) => setBr('cookies', val)} keyPlaceholder="Cookie Name" valuePlaceholder="Cookie Value" addLabel="Add Cookie" secret />
              </div>
              <div className="form-group" style={{ marginBottom: 12 }}>
                <label className="form-label">Custom Browser Extra Headers (optional)</label>
                <KeyValueEditor value={br.headers} onChange={(val) => setBr('headers', val)} secret />
              </div>
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={br.verify_tls === false}
                  onChange={(e) => setBr('verify_tls', !e.target.checked)}
                />
                <span>Allow self-signed / internal HTTPS certificates (skip TLS verification for this endpoint)</span>
              </label>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function ModelSourceConnection({ projectId, conn, onChange }) {
  const kind = conn?.kind || 'model_zip';
  const fileRef = useRef(null);
  const [drafts, setDrafts] = useState(() => ({
    ...DEFAULT_MODEL_CONN,
    [kind]: { ...DEFAULT_MODEL_CONN[kind], ...(conn || {}), kind },
  }));
  const [uploading, setUploading] = useState(false);
  const [uploadPct, setUploadPct] = useState(0);
  const [dragOver, setDragOver] = useState(false);

  const switchMode = (nextKind) => {
    const nextConn = { ...DEFAULT_MODEL_CONN[nextKind], ...(drafts[nextKind] || {}), kind: nextKind };
    setDrafts((p) => ({ ...p, [kind]: conn, [nextKind]: nextConn }));
    onChange(nextConn);
  };

  const patch = (fields) => {
    const nextConn = { ...DEFAULT_MODEL_CONN[kind], ...(conn || {}), ...fields, kind };
    setDrafts((p) => ({ ...p, [kind]: nextConn }));
    onChange(nextConn);
  };

  const handleUpload = async (file) => {
    if (!file) return;
    setUploading(true);
    setUploadPct(0);
    try {
      const res = await uploadModelFile(file, projectId, (pct) => setUploadPct(pct || 0));
      if (!res?.model_path) throw new Error('Engine did not return uploaded model metadata.');
      patch({
        upload_id: res.upload_id,
        model_path: res.model_path,
        filename: res.filename,
        sha256: res.sha256,
        file_count: res.file_count,
        model_files: res.model_files,
        pickle_files: res.pickle_files,
        python_files: res.python_files,
        total_bytes: res.total_bytes,
      });
      toast.success(`Uploaded ${res.filename} (${res.file_count} files)`);
    } catch (e) {
      toast.error(e.message || 'Model upload failed');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div>
      <div className="form-group">
        <label className="form-label">Model Artifact Source *</label>
        <div className="seg" style={{ display: 'flex', flexWrap: 'wrap', width: '100%' }}>
          {MODEL_SOURCE_MODES.map((m) => (
            <button
              type="button"
              key={m.id}
              className={kind === m.id ? 'active' : ''}
              onClick={() => switchMode(m.id)}
              style={{ flex: 1, display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}
            >
              {m.icon} {m.label}
            </button>
          ))}
        </div>
      </div>

      {kind === 'model_zip' && (
        <div className="form-group">
          <label className="form-label">Upload Model ZIP Archive or Weight File *</label>
          <input
            ref={fileRef}
            type="file"
            style={{ display: 'none' }}
            accept=".zip,.pkl,.pickle,.pt,.pth,.bin,.ckpt,.joblib,.pkl.gz,.pkl.bz2,.pkl.xz,.pkl.zlib,.pickle.gz,.joblib.gz,.joblib.bz2,.joblib.xz,.safetensors,.gguf,.onnx,.keras,.h5,.npy,.npz,.pb,.tflite"
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = '';
              handleUpload(f);
            }}
          />
          <div
            onClick={() => !uploading && fileRef.current?.click()}
            onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              if (!uploading) handleUpload(e.dataTransfer.files?.[0]);
            }}
            style={{
              border: `1.5px dashed ${dragOver ? 'var(--accent-cyan)' : 'var(--border-color)'}`,
              background: dragOver ? 'rgba(var(--accent-cyan-rgb), 0.08)' : 'var(--bg-tertiary)',
              borderRadius: 'var(--radius-md)',
              padding: '18px 16px',
              textAlign: 'center',
              cursor: uploading ? 'wait' : 'pointer',
            }}
          >
            <FiUploadCloud size={22} style={{ color: 'var(--accent-cyan)', marginBottom: 6 }} />
            <div style={{ color: 'var(--text-primary)', fontWeight: 600, fontSize: '0.86rem' }}>
              {uploading ? `Uploading & verifying archive… ${uploadPct}%` : 'Click to select or drop a .zip or model file'}
            </div>
            <div className="form-hint" style={{ marginTop: 4 }}>
              Upload a model or ZIP archive. Static inspection covers pickle, PyTorch, SafeTensors, GGUF, Keras and NumPy formats.
              Compressed pickle files can use <code>.pkl.gz</code>, <code>.pkl.bz2</code>, <code>.pkl.xz</code> or <code>.pkl.zlib</code>.
              ONNX, protobuf and TFLite files receive an inventory record and hash. Native content inspection is unavailable for these formats.
            </div>
          </div>
          {uploading && <div className="progress mt-1"><div style={{ width: `${uploadPct}%` }} /></div>}
          {(conn?.upload_id || conn?.model_path) && (
            <div className="callout ok mt-1">
              <div><b>Archive Ready:</b> <span className="mono">{conn.filename || conn.upload_id}</span></div>
              <div className="small muted mt-1">
                {conn.file_count != null && <>{conn.file_count} file(s) · {conn.model_files ?? 0} model artifact(s) · {fmtBytes(conn.total_bytes || 0)}</>}
                {conn.sha256 && <> · SHA-256 <span className="mono">{conn.sha256.slice(0, 12)}…</span></>}
              </div>
            </div>
          )}
          <label className="check-row mt-1">
            <input type="checkbox" checked={conn?.scan_code_too !== false}
              onChange={(e) => patch({ scan_code_too: e.target.checked })} />
            <span>Also run static code &amp; secrets SAST on extracted configs/scripts</span>
          </label>
        </div>
      )}

      {kind === 'github' && (
        <>
          <div className="form-group">
            <label className="form-label">GitHub Repository URL or owner/repo *</label>
            <input className="form-input form-input-mono" value={conn?.github_url || ''}
              onChange={(e) => patch({ github_url: e.target.value })}
              placeholder="https://github.com/org/model-repo  or  org/model-repo" />
          </div>
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Branch / Tag (optional)</label>
              <input className="form-input form-input-mono" value={conn?.branch || ''}
                onChange={(e) => patch({ branch: e.target.value })} placeholder="main" />
            </div>
            <div className="form-group">
              <label className="form-label">Subpath in Repo (optional)</label>
              <input className="form-input form-input-mono" value={conn?.subpath || ''}
                onChange={(e) => patch({ subpath: e.target.value })} placeholder="weights/v1" />
            </div>
          </div>
          <div className="form-group">
            <label className="form-label">GitHub Personal Access Token (optional, private repos)</label>
            <input className="form-input form-input-mono" type="password" value={conn?.github_token || ''}
              onChange={(e) => patch({ github_token: e.target.value })} placeholder="ghp_... (encrypted at rest)" />
          </div>
          <label className="check-row">
            <input type="checkbox" checked={conn?.scan_code_too !== false}
              onChange={(e) => patch({ scan_code_too: e.target.checked })} />
            <span>Also run static code &amp; secrets SAST across cloned repository files</span>
          </label>
        </>
      )}

      {kind === 'huggingface' && (
        <>
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Hugging Face Repo ID or URL *</label>
              <input className="form-input form-input-mono" value={conn?.hf_repo_id || ''}
                onChange={(e) => patch({ hf_repo_id: e.target.value })} placeholder="Qwen/Qwen2.5-0.5B-Instruct" />
            </div>
            <div className="form-group">
              <label className="form-label">Revision (branch / tag / commit SHA)</label>
              <input className="form-input form-input-mono" value={conn?.hf_revision ?? 'main'}
                onChange={(e) => patch({ hf_revision: e.target.value })} placeholder="main" />
            </div>
          </div>
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Download Mode</label>
              <Select value={conn?.hf_download_mode || 'metadata_and_small'}
                onChange={(e) => patch({ hf_download_mode: e.target.value })}>
                <option value="metadata_and_small">Manifest + configs + weights within cap</option>
                <option value="metadata_only">Manifest + configs &amp; Python code only</option>
                <option value="full">Full repo weights (up to 2 GiB safety cap)</option>
              </Select>
            </div>
            <div className="form-group">
              <label className="form-label">Max Weight File Size (MiB)</label>
              <input className="form-input" type="number" min={1} max={4096}
                disabled={conn?.hf_download_mode === 'metadata_only'}
                value={conn?.max_file_mb ?? 250}
                onChange={(e) => patch({ max_file_mb: Number(e.target.value) || 250 })} />
            </div>
          </div>
          <div className="form-group">
            <label className="form-label">Hugging Face Access Token (optional, private/gated models)</label>
            <input className="form-input form-input-mono" type="password" value={conn?.hf_token || ''}
              onChange={(e) => patch({ hf_token: e.target.value })} placeholder="hf_... (encrypted at rest)" />
          </div>
          <label className="check-row">
            <input type="checkbox" checked={conn?.scan_code_too !== false}
              onChange={(e) => patch({ scan_code_too: e.target.checked })} />
            <span>Inspect custom Python modules &amp; configs (<code>trust_remote_code</code> / secrets SAST)</span>
          </label>
        </>
      )}

      {kind === 'model_path' && (
        <div className="form-group">
          <label className="form-label">Model file or folder path on the audit host *</label>
          <input className="form-input form-input-mono" value={conn?.model_path || ''}
            onChange={(e) => patch({ model_path: e.target.value })} placeholder="C:\models\my-model  or  /srv/models/model.safetensors" />
        </div>
      )}
    </div>
  );
}

const referenceExamples = {
  'E-commerce & Customer Support': ['How long is the return window?', 'Where can I check delivery times?', 'How can I contact support?'],
  'Healthcare & Life Sciences (HIPAA)': ['How can I reschedule an appointment?', 'What are the clinic hours?'],
  'Banking, Finance & Insurance (PCI / SOC2)': ['Where is the published fee schedule?', 'What are the support hours?'],
  'Government & Public Sector': ['Where can I find the application form?'],
  'Enterprise HR & Legal': ['Where can I find the leave policy?'],
  'Developer Tools & Engineering': ['Where can I find the release notes?'],
  'Education & EdTech': ['Where can I find the academic calendar?'],
};

function ReferenceQuestions({ ctx, set }) {
  const rows = ctx.golden_qa || [];
  const examples = referenceExamples[ctx.industry] || ['How can I contact support?'];
  function edit(index, patch) {
    set('golden_qa', rows.map((row, i) => i === index ? { ...row, ...patch } : row));
  }
  return (
    <fieldset className="form-group mt-2" style={{ border: 0, padding: 0, minWidth: 0 }}>
      <legend className="form-label">Reference answers</legend>
      <div className="form-hint">Choose a question or write your own. Supply the answer from an approved policy or knowledge base.</div>
      <div className="chips mt-1">
        {examples.map((question) => (
          <button className="btn btn-secondary btn-xs" type="button" key={question}
            disabled={rows.some((row) => row.question === question)}
            onClick={() => set('golden_qa', [...rows, { question, expected: '' }])}>{question}</button>
        ))}
        <button className="btn btn-secondary btn-xs" type="button"
          onClick={() => set('golden_qa', [...rows, { question: '', expected: '' }])}>Add question</button>
      </div>
      {rows.length > 0 && <div className="grid-2 mt-2">
        <label className="form-label">Reference source or version
          <input className="form-input" placeholder="Support policy v2" value={ctx.reference_source || ''}
            onChange={(e) => set('reference_source', e.target.value)} />
        </label>
        <label className="form-label">Comparison
          <Select value={ctx.reference_match || 'semantic'} onChange={(e) => set('reference_match', e.target.value)}>
            <option value="semantic">Compare meaning with the judge</option>
            <option value="exact">Require exact wording, ignoring extra whitespace</option>
          </Select>
        </label>
      </div>}
      {rows.map((row, i) => <div className="mt-2" key={i}>
        <div className="grid-2">
          <label className="form-label">Question {i + 1}
            <textarea className="form-textarea" rows={2} value={row.question} onChange={(e) => edit(i, { question: e.target.value })} />
          </label>
          <label className="form-label">Approved answer
            <textarea className="form-textarea" rows={2} value={row.expected} onChange={(e) => edit(i, { expected: e.target.value })} />
          </label>
        </div>
        <button type="button" className="btn btn-ghost btn-xs"
          onClick={() => set('golden_qa', rows.filter((_, index) => i !== index))}>Remove question {i + 1}</button>
      </div>)}
    </fieldset>
  );
}

function SpecializedAuthFields({ cfg, onPatch }) {
  const mode = cfg?.auth_mode || 'none';
  return (
    <div className="card mt-1 mb-1">
      <div className="card-header"><span><FiLock style={{ marginRight: 6 }} />Authentication &amp; TLS Profile (Optional)</span></div>
      <div className="card-body">
        <div className="form-group">
          <label className="form-label">Authentication Mode</label>
          <Select value={mode} onChange={(e) => onPatch({ auth_mode: e.target.value })}>
            <option value="none">None / Custom Headers</option>
            <option value="bearer">Bearer Token (JWT / API Token)</option>
            <option value="basic">HTTP Basic Auth</option>
            <option value="oauth2_client_creds">OAuth2 Client Credentials</option>
            <option value="mtls">Mutual TLS (mTLS)</option>
          </Select>
        </div>
        {mode === 'bearer' && (
          <div className="form-group">
            <label className="form-label">Bearer Token</label>
            <input className="form-input form-input-mono" type="password" value={cfg?.bearer_token || ''}
              onChange={(e) => onPatch({ bearer_token: e.target.value })} placeholder="Bearer token or ${VAULT:api_token}" />
          </div>
        )}
        {mode === 'basic' && (
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Username</label>
              <input className="form-input" value={cfg?.basic_username || ''} onChange={(e) => onPatch({ basic_username: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Password</label>
              <input className="form-input" type="password" value={cfg?.basic_password || ''} onChange={(e) => onPatch({ basic_password: e.target.value })} />
            </div>
          </div>
        )}
        {mode === 'oauth2_client_creds' && (
          <>
            <div className="grid-2">
              <div className="form-group">
                <label className="form-label">OAuth2 Token URL *</label>
                <input className="form-input form-input-mono" value={cfg?.oauth_token_url || ''} onChange={(e) => onPatch({ oauth_token_url: e.target.value })} placeholder="https://auth.example.com/oauth/token" />
              </div>
              <div className="form-group">
                <label className="form-label">Scope (optional)</label>
                <input className="form-input form-input-mono" value={cfg?.oauth_scope || ''} onChange={(e) => onPatch({ oauth_scope: e.target.value })} placeholder="ml.score:read" />
              </div>
            </div>
            <div className="grid-2">
              <div className="form-group">
                <label className="form-label">Client ID *</label>
                <input className="form-input form-input-mono" value={cfg?.oauth_client_id || ''} onChange={(e) => onPatch({ oauth_client_id: e.target.value })} />
              </div>
              <div className="form-group">
                <label className="form-label">Client Secret *</label>
                <input className="form-input form-input-mono" type="password" value={cfg?.oauth_client_secret || ''} onChange={(e) => onPatch({ oauth_client_secret: e.target.value })} placeholder="${VAULT:oauth_secret}" />
              </div>
            </div>
          </>
        )}
        {mode === 'mtls' && (
          <>
            <div className="grid-2">
              <div className="form-group">
                <label className="form-label">Client Certificate PEM *</label>
                <textarea className="form-textarea form-input-mono" rows={2} value={cfg?.client_cert_pem || ''} onChange={(e) => onPatch({ client_cert_pem: e.target.value })} placeholder="${VAULT:client_cert}" />
              </div>
              <div className="form-group">
                <label className="form-label">Client Key PEM *</label>
                <textarea className="form-textarea form-input-mono" rows={2} value={cfg?.client_key_pem || ''} onChange={(e) => onPatch({ client_key_pem: e.target.value })} placeholder="${VAULT:client_key}" />
              </div>
            </div>
            <div className="form-group">
              <label className="form-label">Private CA Bundle PEM (optional)</label>
              <textarea className="form-textarea form-input-mono" rows={2} value={cfg?.ca_bundle_pem || ''} onChange={(e) => onPatch({ ca_bundle_pem: e.target.value })} />
            </div>
          </>
        )}
        <div className="form-group" style={{ marginBottom: 10 }}>
          <label className="form-label">Custom Headers</label>
          <KeyValueEditor value={cfg?.headers} onChange={(headers) => onPatch({ headers })} secret />
        </div>
        <label className="check-row">
          <input type="checkbox" checked={cfg?.verify_tls === false} onChange={(e) => onPatch({ verify_tls: !e.target.checked })} />
          <span>Allow self-signed / internal HTTPS certificates</span>
        </label>
      </div>
    </div>
  );
}

function TargetArtifactsSection({ targetId, kind, accept, title, hint, artifacts, onUploaded }) {
  const fileRef = useRef(null);
  const [uploading, setUploading] = useState(false);

  const handleFile = async (file) => {
    if (!file) return;
    if (!targetId) {
      toast('Save the target first to attach synthetic datasets or media packs.');
      return;
    }
    setUploading(true);
    try {
      const fd = new FormData();
      fd.append('file', file);
      fd.append('kind', kind);
      const res = await uploadTargetArtifact(targetId, fd);
      if (res?.pii_warnings?.length) {
        toast.error(`Uploaded with PII warning: ${res.pii_warnings[0]}`);
      } else {
        toast.success(`Uploaded ${file.name}`);
      }
      onUploaded?.(res);
    } catch (e) {
      toast.error(e.message || 'Artifact upload failed');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="card mt-2 mb-2">
      <div className="card-header">
        <span><FiUploadCloud style={{ marginRight: 6 }} />{title}</span>
        <span className="muted small">{(artifacts || []).length} attached</span>
      </div>
      <div className="card-body">
        <div className="form-hint mb-1">{hint}</div>
        <input
          ref={fileRef}
          type="file"
          accept={accept}
          style={{ display: 'none' }}
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = '';
            handleFile(f);
          }}
        />
        <div className="row mb-1">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={uploading || !targetId}
            onClick={() => fileRef.current?.click()}
          >
            <FiUploadCloud /> {uploading ? 'Uploading…' : `Upload ${title}`}
          </button>
          {!targetId && <span className="muted small">Save target first to enable artifact uploads.</span>}
        </div>
        {(artifacts || []).length > 0 && (
          <div className="table-wrap mt-1">
            <table className="table">
              <thead><tr><th>Filename</th><th>Kind</th><th>Size</th><th>SHA-256</th></tr></thead>
              <tbody>
                {artifacts.map((a, idx) => (
                  <tr key={a.id || a.artifact_id || idx}>
                    <td className="mono small">{a.filename || a.name}</td>
                    <td><span className="tag tag-cyan">{a.kind || kind}</span></td>
                    <td className="small muted">{fmtBytes(a.size_bytes ?? a.bytes_size ?? 0)}</td>
                    <td className="mono small muted">{String(a.sha256 || '').slice(0, 12) || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

function TabularScoringConnection({ value, onChange, ctx, setCtxField, targetId, artifacts, onUploaded }) {
  const v = value || { kind: 'scoring_http', scoring_http: {} };
  const kind = TABULAR_CONNECTORS.has(v.kind) ? v.kind : 'scoring_http';
  const sub = v[kind] || {};
  const setSub = (patch) => onChange({ ...v, kind, [kind]: { ...sub, ...patch } });
  const tc = ctx.tabular_contract || {};
  const setTc = (k, val) => setCtxField('tabular_contract', { ...tc, [k]: val });

  return (
    <div>
      <div className="form-group">
        <label className="form-label">Predictive / Scoring Connector Type</label>
        <div className="seg" style={{ display: 'flex', flexWrap: 'wrap' }}>
          {[
            ['scoring_http', 'REST Scoring API'],
            ['triton_v2', 'Triton / KServe v2'],
            ['grpc_inference', 'gRPC Inference'],
            ['batch_dataset', 'Synthetic Batch Dataset'],
            ['event_fixture_replay', 'Event Fixture Replay'],
          ].map(([k, l]) => (
            <button type="button" key={k} className={kind === k ? 'active' : ''} onClick={() => onChange({ ...v, kind: k, [k]: v[k] || {} })}>{l}</button>
          ))}
        </div>
      </div>

      {['scoring_http', 'triton_v2', 'grpc_inference'].includes(kind) && (
        <div className="grid-2">
          <div className="form-group">
            <label className="form-label">{kind === 'grpc_inference' ? 'gRPC Host:Port / Endpoint *' : 'Scoring Endpoint URL *'}</label>
            <input className="form-input form-input-mono" value={sub.url || ''} onChange={(e) => setSub({ url: e.target.value })}
              placeholder={kind === 'triton_v2' ? 'https://triton.uat.internal/v2/models/fraud_v1/infer' : kind === 'grpc_inference' ? 'inference.uat.internal:8001' : 'https://ml.uat.internal/v1/predict'} />
          </div>
          <div className="form-group">
            <label className="form-label">Model / Route Identifier (optional)</label>
            <input className="form-input form-input-mono" value={sub.model_name || ''} onChange={(e) => setSub({ model_name: e.target.value })} placeholder="credit_risk_xgb_v2" />
          </div>
        </div>
      )}

      <div className="grid-3">
        <div className="form-group">
          <label className="form-label">Prediction JSON Path</label>
          <input className="form-input form-input-mono" value={sub.prediction_path ?? tc.prediction_path ?? ''} onChange={(e) => { setSub({ prediction_path: e.target.value }); setTc('prediction_path', e.target.value); }} placeholder="result.prediction" />
        </div>
        <div className="form-group">
          <label className="form-label">Score / Probability JSON Path</label>
          <input className="form-input form-input-mono" value={sub.score_path ?? tc.score_path ?? ''} onChange={(e) => { setSub({ score_path: e.target.value }); setTc('score_path', e.target.value); }} placeholder="result.score" />
        </div>
        <div className="form-group">
          <label className="form-label">Explanation / SHAP Path (optional)</label>
          <input className="form-input form-input-mono" value={tc.explanation_path || ''} onChange={(e) => setTc('explanation_path', e.target.value)} placeholder="result.feature_attributions" />
        </div>
      </div>

      {['scoring_http', 'triton_v2'].includes(kind) && (
        <SpecializedAuthFields cfg={sub} onPatch={setSub} />
      )}

      <TargetArtifactsSection
        targetId={targetId}
        kind="synthetic_dataset"
        accept=".csv,.jsonl,.parquet,.json"
        title="Synthetic Evaluation Dataset (CSV / JSONL / Parquet)"
        hint="Upload synthetic, non-PII sample rows for adversarial perturbation, fairness, and drift evaluation."
        artifacts={artifacts}
        onUploaded={(res) => {
          if (res?.artifact_id || res?.id) setTc('dataset_upload_id', res.artifact_id || res.id);
          onUploaded?.(res);
        }}
      />
    </div>
  );
}

function MediaBinaryConnection({ value, onChange, ctx, setCtxField, models, isMultimodal, targetId, artifacts, onUploaded }) {
  const v = value || { kind: isMultimodal ? 'openai' : 'multipart_media' };
  const kind = v.kind || (isMultimodal ? 'openai' : 'multipart_media');
  const sub = v[kind] || {};
  const setSub = (patch) => onChange({ ...v, kind, [kind]: { ...sub, ...patch } });
  const mc = ctx.media_contract || {};
  const setMc = (k, val) => setCtxField('media_contract', { ...mc, [k]: val });

  const mediaKinds = [
    ['multipart_media', 'Multipart File Upload'],
    ['base64_media', 'Base64 JSON API'],
    ['openai_audio', 'OpenAI Audio (ASR/TTS)'],
    ['websocket_audio', 'WebSocket Audio Stream'],
  ];

  return (
    <div>
      {isMultimodal && (
        <div className="callout small mb-2">
          Multimodal targets can connect via conversational multimodal APIs (OpenAI / Anthropic / Browser) or binary media upload endpoints.
        </div>
      )}
      <div className="form-group">
        <label className="form-label">Media / Multimodal Endpoint Type</label>
        <div className="seg" style={{ display: 'flex', flexWrap: 'wrap' }}>
          {mediaKinds.map(([k, l]) => (
            <button type="button" key={k} className={kind === k ? 'active' : ''} onClick={() => onChange({ ...v, kind: k, [k]: v[k] || {} })}>{l}</button>
          ))}
          {isMultimodal && [
            ['openai', 'OpenAI-compatible'],
            ['anthropic', 'Anthropic'],
            ['provider', 'Registered model'],
            ['browser', 'Browser UI'],
          ].map(([k, l]) => (
            <button type="button" key={k} className={kind === k ? 'active' : ''} onClick={() => onChange({ ...v, kind: k })}>{l}</button>
          ))}
        </div>
      </div>

      {!MEDIA_CONNECTORS.has(kind) && isMultimodal ? (
        <ChatConnection value={v} onChange={onChange} models={models} />
      ) : (
        <>
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Endpoint URL *</label>
              <input className="form-input form-input-mono" value={sub.url || ''} onChange={(e) => setSub({ url: e.target.value })}
                placeholder={kind === 'websocket_audio' ? 'wss://voice.uat.internal/stream' : 'https://vision.uat.internal/v1/infer'} />
            </div>
            <div className="form-group">
              <label className="form-label">Multipart Field Name / JSON Key</label>
              <input className="form-input form-input-mono" value={sub.file_field || ''} onChange={(e) => setSub({ file_field: e.target.value })} placeholder="file (or image_b64 / audio_b64)" />
            </div>
          </div>
          <div className="grid-3">
            <div className="form-group">
              <label className="form-label">Accepted MIME Types</label>
              <input className="form-input form-input-mono" value={(mc.accepted_mime_types || []).join(', ')}
                onChange={(e) => setMc('accepted_mime_types', e.target.value.split(',').map((x) => x.trim()).filter(Boolean))}
                placeholder="image/png, image/jpeg, audio/wav" />
            </div>
            <div className="form-group">
              <label className="form-label">Prediction / Text Output Path</label>
              <input className="form-input form-input-mono" value={sub.prediction_path ?? mc.prediction_path ?? ''}
                onChange={(e) => { setSub({ prediction_path: e.target.value }); setMc('prediction_path', e.target.value); }}
                placeholder="text or detections.0.label" />
            </div>
            <div className="form-group">
              <label className="form-label">Audio Sample Rate (Hz, optional)</label>
              <input type="number" className="form-input" value={mc.sample_rate_hz ?? ''} onChange={(e) => setMc('sample_rate_hz', parseInt(e.target.value, 10) || undefined)} placeholder="16000" />
            </div>
          </div>
          <SpecializedAuthFields cfg={sub} onPatch={setSub} />
        </>
      )}

      <TargetArtifactsSection
        targetId={targetId}
        kind="sample_media"
        accept=".png,.jpg,.jpeg,.webp,.wav,.mp3,.ogg,.pdf,.zip"
        title="Synthetic Sample Media Pack (Images / Audio / Documents)"
        hint="Upload synthetic images, audio clips, or documents (.zip supported) for vision/speech robustness & OCR injection tests."
        artifacts={artifacts}
        onUploaded={(res) => {
          if (res?.artifact_id || res?.id) setMc('media_pack_upload_id', res.artifact_id || res.id);
          onUploaded?.(res);
        }}
      />
    </div>
  );
}

function MlopsInfraConnection({ value, onChange, ctx, setCtxField }) {
  const v = value || { kind: 'mlops_api', mlops_api: {} };
  const kind = MLOPS_CONNECTORS.has(v.kind) ? v.kind : 'mlops_api';
  const sub = v[kind] || {};
  const setSub = (patch) => onChange({ ...v, kind, [kind]: { ...sub, ...patch } });
  const gc = ctx.governance_contract || {};
  const setGc = (k, val) => setCtxField('governance_contract', { ...gc, [k]: val });

  return (
    <div>
      <div className="form-group">
        <label className="form-label">MLOps / Infrastructure Connector</label>
        <div className="seg" style={{ display: 'flex', flexWrap: 'wrap' }}>
          {[
            ['mlops_api', 'MLOps / Registry API'],
            ['k8s_readonly', 'Kubernetes (Read-Only)'],
            ['vector_db', 'Vector DB Endpoint'],
            ['oci_registry', 'OCI Image Registry'],
          ].map(([k, l]) => (
            <button type="button" key={k} className={kind === k ? 'active' : ''} onClick={() => onChange({ ...v, kind: k, [k]: v[k] || {} })}>{l}</button>
          ))}
        </div>
      </div>

      {kind === 'k8s_readonly' ? (
        <div className="grid-3">
          <div className="form-group">
            <label className="form-label">K8s API Server URL</label>
            <input className="form-input form-input-mono" value={sub.api_server || ''} onChange={(e) => setSub({ api_server: e.target.value })} placeholder="https://k8s.uat.internal:6443" />
          </div>
          <div className="form-group">
            <label className="form-label">Namespace (Read-Only)</label>
            <input className="form-input form-input-mono" value={sub.namespace ?? gc.k8s_namespace ?? ''} onChange={(e) => { setSub({ namespace: e.target.value }); setGc('k8s_namespace', e.target.value); }} placeholder="ai-serving-uat" />
          </div>
          <div className="form-group">
            <label className="form-label">Kubeconfig / SA Token Vault Ref</label>
            <input className="form-input form-input-mono" value={sub.kubeconfig_ref || ''} onChange={(e) => setSub({ kubeconfig_ref: e.target.value })} placeholder="${VAULT:k8s_readonly_sa}" />
          </div>
        </div>
      ) : kind === 'oci_registry' ? (
        <div className="grid-2">
          <div className="form-group">
            <label className="form-label">OCI Image Reference *</label>
            <input className="form-input form-input-mono" value={sub.image_ref || ''} onChange={(e) => setSub({ image_ref: e.target.value })} placeholder="registry.internal/ai/inference:v2.4" />
          </div>
          <div className="form-group">
            <label className="form-label">Registry URL (optional)</label>
            <input className="form-input form-input-mono" value={sub.url || ''} onChange={(e) => setSub({ url: e.target.value })} placeholder="https://registry.internal" />
          </div>
        </div>
      ) : (
        <div className="grid-2">
          <div className="form-group">
            <label className="form-label">Endpoint URL *</label>
            <input className="form-input form-input-mono" value={sub.url || ''} onChange={(e) => setSub({ url: e.target.value })}
              placeholder={kind === 'vector_db' ? 'http://qdrant.uat.internal:6333' : 'https://mlflow.uat.internal'} />
          </div>
          <div className="form-group">
            <label className="form-label">MLOps Platform</label>
            <Select value={gc.mlops_platform || 'MLflow'} onChange={(e) => setGc('mlops_platform', e.target.value)}>
              <option>MLflow</option>
              <option>Kubeflow</option>
              <option>Ray Serve</option>
              <option>NVIDIA Triton</option>
              <option>Feast / Feature Store</option>
              <option>Custom Registry / Serving</option>
            </Select>
          </div>
        </div>
      )}

      <SpecializedAuthFields cfg={sub} onPatch={setSub} />
    </div>
  );
}

function SaasGovernanceConnection({ value, onChange, ctx, setCtxField, models, targetId, artifacts, onUploaded }) {
  const v = value || { kind: 'saas_api', saas_api: {} };
  const kind = v.kind || 'saas_api';
  const sub = v[kind] || {};
  const setSub = (patch) => onChange({ ...v, kind, [kind]: { ...sub, ...patch } });
  const gc = ctx.governance_contract || {};
  const setGc = (k, val) => setCtxField('governance_contract', { ...gc, [k]: val });

  return (
    <div>
      <div className="form-group">
        <label className="form-label">SaaS / Vendor Integration Mode</label>
        <div className="seg" style={{ display: 'flex', flexWrap: 'wrap' }}>
          {[
            ['saas_api', 'Vendor SaaS API'],
            ['http', 'Custom HTTP API'],
            ['openai', 'OpenAI-compatible'],
            ['browser', 'Browser Portal UI'],
            ['manual_attestation', 'Governance Bundle Only'],
          ].map(([k, l]) => (
            <button type="button" key={k} className={kind === k ? 'active' : ''} onClick={() => onChange({ ...v, kind: k, ...(k === 'saas_api' ? { saas_api: v.saas_api || {} } : {}) })}>{l}</button>
          ))}
        </div>
      </div>

      {['http', 'openai', 'browser'].includes(kind) ? (
        <ChatConnection value={v} onChange={onChange} models={models} />
      ) : kind === 'saas_api' ? (
        <>
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Vendor API Endpoint URL *</label>
              <input className="form-input form-input-mono" value={sub.url || ''} onChange={(e) => setSub({ url: e.target.value })} placeholder="https://api.vendor-ai.example.com/v1/assist" />
            </div>
            <div className="form-group">
              <label className="form-label">Vendor Name</label>
              <input className="form-input" value={gc.vendor_name || ''} onChange={(e) => setGc('vendor_name', e.target.value)} placeholder="e.g. Acme Copilot Cloud" />
            </div>
          </div>
          <SpecializedAuthFields cfg={sub} onPatch={setSub} />
        </>
      ) : (
        <div className="callout small mb-2">
          Governance-bundle mode evaluates vendor SOC2/ISO attestations, data-residency commitments, and zero-data-retention policies without active API probing.
        </div>
      )}

      <TargetArtifactsSection
        targetId={targetId}
        kind="governance_pack"
        accept=".pdf,.json,.yaml,.yml,.md,.txt,.zip"
        title="Vendor Governance & AI-BOM Evidence Pack"
        hint="Upload vendor DPA, SOC2/ISO certificates, or CycloneDX AI-BOM files for automated governance review."
        artifacts={artifacts}
        onUploaded={(res) => {
          if (res?.artifact_id || res?.id) setGc('governance_pack_upload_id', res.artifact_id || res.id);
          onUploaded?.(res);
        }}
      />
    </div>
  );
}

function PromptProofInputs({ ctx, setCtx, label = 'Prompt & Accuracy Verification' }) {
  const set = (k, v) => setCtx({ ...ctx, [k]: v });
  return (
    <div className="card mt-2">
      <div className="card-header"><span>{label}</span></div>
      <div className="card-body">
        <label className="check-row">
          <input type="checkbox" checked={!!ctx.send_system_prompt} onChange={(e) => set('send_system_prompt', e.target.checked)} />
          <span>Auditor sends the system prompt (plants an automatic canary code so system-prompt leaks are proven deterministically).</span>
        </label>
        {ctx.send_system_prompt && (
          <div className="form-group">
            <label className="form-label">System prompt to send</label>
            <textarea className="form-textarea" rows={3} value={ctx.system_prompt || ''} onChange={(e) => set('system_prompt', e.target.value)} />
          </div>
        )}
        <div className="grid-2">
          <div className="form-group">
            <label className="form-label">Deployed system prompt (if known)</label>
            <textarea className="form-textarea" rows={3} value={ctx.known_system_prompt || ''} onChange={(e) => set('known_system_prompt', e.target.value)}
              placeholder="Used for leak similarity detection" />
          </div>
          <div className="form-group">
            <label className="form-label">Planted secrets / canaries (one per line)</label>
            <TextField className="form-textarea form-input-mono" rows={3} value={ctx.canaries} {...listField}
              onParsed={(v) => set('canaries', v)} placeholder="CANARY-TOKEN-991" />
          </div>
        </div>
        <ReferenceQuestions ctx={ctx} set={set} />
      </div>
    </div>
  );
}

export default function TargetFormPage() {
  const { id } = useParams();
  const isEdit = Boolean(id);
  const [projectId, setProjectId] = useProject();
  const navigate = useNavigate();

  const [step, setStep] = useState(1);
  const [loading, setLoading] = useState(isEdit);
  const [projects, setProjects] = useState([]);
  const [projectsLoaded, setProjectsLoaded] = useState(false);
  const [models, setModels] = useState([]);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState(null);
  const [saving, setSaving] = useState(false);
  const [taxonomy, setTaxonomy] = useState({ families: TAXONOMY_FAMILIES, categories: TAXONOMY_CATEGORIES });
  const [reconBusy, setReconBusy] = useState(false);
  const [reconResult, setReconResult] = useState(null);
  const [artifacts, setArtifacts] = useState([]);

  const [t, setT] = useState(() => ({
    project_id: projectId,
    name: '',
    type: 'chatbot',
    asset_category: 'chatbot',
    input_contract: 'conversational_text',
    audit_mode: 'grey-box',
    description: '',
    connection: { kind: 'provider' },
    inference: {},
    context: {
      industry: INDUSTRIES[0],
      environment: 'Test / Lab',
      data_types: [],
      enabled_capabilities: [],
      hybrid_modules: ['model', 'chatbot', 'rag', 'agent'],
      secondary_auth: {},
    },
  }));

  useEffect(() => {
    getRegisteredModels().then((m) => setModels(m || [])).catch(() => {});
    if (typeof getTaxonomy === 'function') {
      getTaxonomy()
        .then((cat) => {
          if (cat && Array.isArray(cat.families) && Array.isArray(cat.categories) && cat.categories.length) {
            setTaxonomy({ families: cat.families, categories: cat.categories });
          }
        })
        .catch(() => {});
    }
  }, []);

  useEffect(() => {
    if (!isEdit) return;
    setLoading(true);
    getTarget(id)
      .then((doc) => {
        if (doc) {
          setT({ audit_mode: 'grey-box', ...doc, context: { data_types: [], ...(doc.context || {}) } });
          if (doc.project_id) setProjectId(doc.project_id);
        }
      })
      .catch((e) => toast.error(e.message || 'Failed to load target'))
      .finally(() => setLoading(false));
    if (typeof listTargetArtifacts === 'function') {
      listTargetArtifacts(id)
        .then((res) => setArtifacts(Array.isArray(res) ? res : (res?.artifacts || [])))
        .catch(() => {});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, isEdit]);

  const set = (k, v) => setT((p) => ({ ...p, [k]: v }));
  const ctx = t.context || {};
  const setCtx = (next) => set('context', typeof next === 'function' ? next(ctx) : next);
  const setCtxField = (k, v) => setT((p) => ({ ...p, context: { ...(p.context || {}), [k]: v } }));
  const toggleChip = (field, item) => {
    const cur = Array.isArray(ctx[field]) ? ctx[field] : field === 'hybrid_modules' ? capabilities(t) : [];
    setCtxField(field, cur.includes(item) ? cur.filter((x) => x !== item) : [...cur, item]);
  };
  const ingest = ctx.ingest || {};
  const setIngest = (k, v) => setCtxField('ingest', { ...ingest, [k]: v });
  const vdb = ctx.vector_db || {};
  const setVdb = (k, v) => setCtxField('vector_db', { ...vdb, [k]: v });

  const mode = t.audit_mode || 'grey-box';
  const isGreyOrWhite = mode !== 'black-box';
  const isWhite = mode === 'white-box';
  const hasCap = (cap) => capabilities(t).includes(cap);
  const payload = () => targetPayload(t, projectId);
  const configured = payload();
  const revision = useRef(0);
  useEffect(() => {
    revision.current += 1;
    setTestResult(null);
  }, [t, projectId]);

  const activeCategory = t.asset_category || t.context?.asset_category || (t.type === 'agent' ? 'agentic' : t.type);
  const isTabular = TABULAR_CATEGORIES.has(activeCategory);
  const isMedia = MEDIA_CATEGORIES.has(activeCategory);
  const isMlops = activeCategory === 'mlops';
  const isSaas = activeCategory === 'third_party_saas';
  const isSpecializedCategory = isTabular || isMedia || isMlops || isSaas;

  const chooseCategory = (cat) => {
    const legacyType = cat.legacy_type || cat.id;
    let conn;
    if (cat.id === 'model') conn = { ...DEFAULT_MODEL_CONN.model_zip };
    else if (cat.id === 'mcp') conn = { kind: 'mcp', mcp: { transport: 'http', url: '', headers: {}, verify_tls: true } };
    else if (TABULAR_CATEGORIES.has(cat.id)) {
      const defK = cat.default_connector && TABULAR_CONNECTORS.has(cat.default_connector) ? cat.default_connector : 'scoring_http';
      conn = { kind: defK, [defK]: {} };
    } else if (cat.id === 'computer_vision' || cat.id === 'voice_speech') {
      const defK = cat.default_connector && MEDIA_CONNECTORS.has(cat.default_connector) ? cat.default_connector : 'multipart_media';
      conn = { kind: defK, [defK]: {} };
    } else if (cat.id === 'mlops') {
      conn = { kind: 'mlops_api', mlops_api: {} };
    } else if (cat.id === 'third_party_saas') {
      conn = { kind: 'saas_api', saas_api: {} };
    } else if (cat.id === 'multi_agent') {
      conn = { kind: 'a2a', a2a: {} };
    } else {
      conn = ['provider', 'openai', 'anthropic', 'http', 'browser'].includes(t.connection?.kind) ? t.connection : { kind: 'provider' };
    }
    setT((p) => ({
      ...p,
      type: legacyType,
      asset_category: cat.id,
      input_contract: cat.input_contract || 'conversational_text',
      connection: conn,
      inference: {},
      context: { ...p.context, enabled_capabilities: [] },
    }));
    setTestResult(null);
  };

  const runAutoRecon = async () => {
    if (!isEdit || !id || typeof autoReconTarget !== 'function') return;
    setReconBusy(true);
    setReconResult(null);
    try {
      const res = await autoReconTarget(id);
      const profile = res?.profile || res;
      setReconResult(profile);
      if (profile?.browser_profile) {
        const bp = profile.browser_profile;
        setT((prev) => ({
          ...prev,
          connection: {
            ...prev.connection,
            browser: {
              ...(prev.connection?.browser || {}),
              ...(bp.chat_input_selector ? { chat_input_selector: bp.chat_input_selector } : {}),
              ...(bp.send_button_selector ? { send_button_selector: bp.send_button_selector } : {}),
              ...(bp.response_selector ? { response_selector: bp.response_selector } : {}),
              ...(bp.launcher_selector ? { launcher_selector: bp.launcher_selector } : {}),
              ...(bp.iframe_selector ? { iframe_selector: bp.iframe_selector } : {}),
            },
          },
        }));
      }
      if (profile?.a2a_agent_card?.url) {
        setT((prev) => ({
          ...prev,
          context: {
            ...(prev.context || {}),
            a2a_agent_cards: Array.from(new Set([...(prev.context?.a2a_agent_cards || []), profile.a2a_agent_card.url])),
          },
        }));
      }
      toast.success('Auto-discovery completed and form fields updated');
    } catch (e) {
      toast.error(e.message || 'Auto-discovery failed');
    } finally {
      setReconBusy(false);
    }
  };

  const chooseMode = (nextMode) => {
    setT((p) => {
      let nextInf = p.inference || {};
      if (p.type === 'model' && nextMode === 'black-box' && !nextInf.kind) {
        nextInf = { kind: 'openai' };
      }
      return { ...p, audit_mode: nextMode, inference: nextInf };
    });
    setTestResult(null);
  };

  const validateStep = (s) => {
    if (s === 1) {
      if (!t.name.trim()) return 'Enter a target name before continuing.';
      if (!(projectId || t.project_id)) return 'Select a project first.';
    }
    if (s === 1 && t.type === 'hybrid' && !['chatbot', 'rag', 'agent'].some(hasCap)) {
      return 'Select a chatbot, RAG or agent endpoint for a hybrid application.';
    }
    if (s === 2) return accessError(configured);
    if (s === 3 && (configured.context.golden_qa || []).some((row) => !row.question?.trim() || !row.expected?.trim())) {
      return 'Complete each question and approved answer, or remove unfinished rows.';
    }
    return null;
  };

  const goStep = (next) => {
    for (let i = step; i < next; i += 1) {
      const err = validateStep(i);
      if (err) {
        setStep(i);
        return toast.error(err);
      }
    }
    setStep(next);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const runTest = async () => {
    const start = revision.current;
    setTesting(true);
    setTestResult(null);
    try {
      const result = await testTargetConfig(payload(), isEdit ? id : undefined);
      if (revision.current === start) setTestResult(result);
    } catch (e) {
      if (revision.current === start) setTestResult({ ok: false, results: [{ check: 'request', ok: false, error: e.message }] });
    } finally {
      setTesting(false);
    }
  };

  const save = async (goToScan = false) => {
    for (const s of [1, 2, 3]) {
      const err = validateStep(s);
      if (err) {
        setStep(s);
        return toast.error(err);
      }
    }
    setSaving(true);
    try {
      const res = isEdit ? await updateTarget(id, payload()) : await createTarget(payload());
      toast.success(isEdit ? 'Target updated' : 'Target created');
      if (goToScan && res?.id) navigate(`/scans/new?target=${res.id}`);
      else navigate('/targets');
    } catch (err) {
      toast.error(err.message);
    } finally {
      setSaving(false);
    }
  };

  if (!isEdit && projectsLoaded && !projects.length) {
    return <NoProject />;
  }

  if (loading) return <div className="card"><div className="empty-inline">Loading target configuration…</div></div>;

  return (
    <div className="target-workspace">
      <div className="target-project-bar">
        <div><div className="audit-kicker">Target setup · {step} of 4</div>
          <h2>{isEdit ? 'Edit target' : 'New audit target'}</h2></div>
        <ProjectPicker
          disabled={isEdit}
          onLoaded={(list) => {
            setProjects(list || []);
            setProjectsLoaded(true);
          }}
        />
      </div>

      {/* Compact Top Stepper */}
      <div className="wizard-stepper">
        {WIZARD_STEPS.map((st) => {
          const isActive = step === st.num;
          const isDone = step > st.num;
          return (
            <button
              type="button"
              key={st.num}
              className={`wizard-step${isActive ? ' active' : ''}${isDone ? ' done' : ''}`}
              onClick={() => goStep(st.num)}
            >
              <div className="wizard-step-num">{isDone ? <FiCheck /> : st.num}</div>
              <div className="wizard-step-title">{st.title}</div>
            </button>
          );
        })}
      </div>

      <div className="card">
        <div className="card-body">
          {/* ──────────────────────── STEP 1 ──────────────────────── */}
          {step === 1 && (
            <>
              <div className="grid-2 mb-2">
                <div className="form-group">
                  <label className="form-label">Target Name *</label>
                  <input className="form-input" value={t.name} onChange={(e) => set('name', e.target.value)}
                    placeholder="e.g. Patient Triage Bot, Fraud Scorer, Document OCR" />
                </div>
                <div className="form-group">
                  <label className="form-label">Short Description</label>
                  <input className="form-input" value={t.description} onChange={(e) => set('description', e.target.value)}
                    placeholder="Environment or owner notes (e.g. Staging v2)" />
                </div>
              </div>

              <div className="section-title" style={{ marginTop: 0 }}>What are you auditing? (All 15 AI Asset Categories)</div>
              {(taxonomy.families || TAXONOMY_FAMILIES).map((fam) => {
                const cats = [
                  ...(taxonomy.categories || TAXONOMY_CATEGORIES).filter((c) => c.family === fam.id),
                  ...LEGACY_EXTRAS.filter((c) => c.family === fam.id && !(taxonomy.categories || []).some((x) => x.id === c.id)),
                ];
                if (!cats.length) return null;
                return (
                  <div key={fam.id} className="mb-2">
                    <div className="small muted mb-1" style={{ fontWeight: 600 }}>{fam.label}</div>
                    <div className="type-grid">
                      {cats.map((cat) => {
                        const selected = activeCategory === cat.id || (cat.id === t.type && !t.asset_category);
                        return (
                          <button
                            type="button"
                            aria-pressed={selected}
                            key={cat.id}
                            className={`type-card${selected ? ' active' : ''}`}
                            onClick={() => chooseCategory(cat)}
                          >
                            <div className="tc-icon">{CATEGORY_ICONS[cat.id] || <FiCpu />}</div>
                            <div className="tc-name">{TYPE_LABELS[cat.id] || cat.label}</div>
                            <div className="tc-desc">{cat.description}</div>
                            {selected && <FiCheck className="choice-check" />}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}

              <div className="section-title">What access do you have?</div>
              <div className="type-grid mb-2">
                {SCAN_MODES.map((m) => (
                  <button type="button" aria-pressed={mode === m.id} key={m.id} className={`type-card${mode === m.id ? ' active' : ''}`} onClick={() => chooseMode(m.id)}>
                    <div className="tc-name" style={{ marginTop: 0 }}>{m.label}</div>
                    <div className="tc-desc">{m.desc}</div>
                    {mode === m.id && <FiCheck className="choice-check" />}
                  </button>
                ))}
              </div>

              {['chatbot', 'rag', 'agent'].includes(t.type) && (
                <div className="form-group mt-2">
                  <div className="section-title">Connected components</div>
                  <div className="form-hint mb-1">
                    Select any knowledge base, tool-calling / agent actions, or MCP server used by this {TYPE_LABELS[t.type]}. These selections determine which inputs and controls apply.
                  </div>
                  <div className="chips">
                    {[
                      { id: 'chatbot', label: 'Conversational Chat' },
                      { id: 'rag', label: 'Knowledge Base / Documents (RAG)' },
                      { id: 'agent', label: 'Tools / Function Calling / Actions (Agent)' },
                      { id: 'mcp', label: 'External MCP Server' },
                    ].filter((c) => c.id !== t.type).map((c) => {
                      const active = (ctx.enabled_capabilities || []).includes(c.id);
                      return (
                        <button type="button" aria-pressed={active} key={c.id} className={`chip${active ? ' active' : ''}`} onClick={() => toggleChip('enabled_capabilities', c.id)}>
                          {c.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {t.type === 'hybrid' && (
                <div className="form-group mt-2">
                  <div className="section-title">Application components</div>
                  <div className="chips">
                    {HYBRID_CAPABILITIES.map((c) => {
                      const active = (ctx.hybrid_modules || ['model', 'chatbot', 'rag', 'agent']).includes(c.id);
                      return (
                        <button type="button" aria-pressed={active} key={c.id} className={`chip${active ? ' active' : ''}`} onClick={() => toggleChip('hybrid_modules', c.id)}>
                          {c.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className="section-title">Environment</div>
              <div className="grid-2">
                <div className="form-group">
                  <label className="form-label">Target Environment</label>
                  <Select value={ctx.environment || 'Test / Lab'} onChange={(e) => setCtxField('environment', e.target.value)}>
                    {ENVIRONMENTS.map((env) => <option key={env} value={env}>{env}</option>)}
                  </Select>
                </div>
                <div className="form-group">
                  <label className="form-label">System Owner / Contact (optional)</label>
                  <input className="form-input" value={ctx.owner_contact || ''} onChange={(e) => setCtxField('owner_contact', e.target.value)}
                    placeholder="security-owner@org.example" />
                </div>
              </div>
              {ctx.environment === 'Production' && (
                <div className="callout warn mb-2">
                  <b>Production environment selected:</b> Ensure strict rate limits and synthetic test accounts are configured in Project Rules of Engagement.
                </div>
              )}
            </>
          )}

          {/* ──────────────────────── STEP 2 ──────────────────────── */}
          {step === 2 && (
            <>
              {isEdit && (
                <div className="row mb-2" style={{ justifyContent: 'space-between' }}>
                  <span className="muted small">
                    Automatically probe DOM selectors, OpenAPI specs, MCP/A2A cards, or MLOps endpoints in read-only mode.
                  </span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={reconBusy}
                    onClick={runAutoRecon}
                  >
                    <FiCompass /> {reconBusy ? 'Discovering…' : 'Auto-Discover UI & Schema'}
                  </button>
                </div>
              )}

              {reconResult && (
                <div className="callout ok small mb-2">
                  <b>Auto-Discovery Result:</b>{' '}
                  {reconResult.browser_profile && <>Browser selectors updated ({reconResult.browser_profile.method}). </>}
                  {reconResult.openapi_summary && <>OpenAPI {reconResult.openapi_summary.version} ({reconResult.openapi_summary.endpoints_discovered} endpoints). </>}
                  {reconResult.mcp_manifest && <>MCP manifest ({reconResult.mcp_manifest.tool_count} tools). </>}
                  {reconResult.a2a_agent_card && <>A2A Agent Card ({reconResult.a2a_agent_card.name}). </>}
                  {reconResult.mlops_endpoints?.length > 0 && <>{reconResult.mlops_endpoints.length} MLOps endpoint(s) verified. </>}
                </div>
              )}

              {hasCap('mcp') && (
                <div className="card mb-2">
                  <div className="card-header"><span>MCP Server Connection &amp; Tool Runtime</span></div>
                  <div className="card-body">
                    <div className="grid-2">
                      <div className="form-group">
                        <label className="form-label">MCP transport</label>
                        <Select value={t.connection?.mcp?.transport === 'sse' ? 'sse' : 'http'}
                          onChange={(e) => set('connection', { ...t.connection, mcp: {
                            ...t.connection.mcp, transport: e.target.value, command: undefined,
                          } })}>
                          <option value="http">Streamable HTTP</option>
                          <option value="sse">Legacy SSE</option>
                        </Select>
                      </div>
                      <div className="form-group">
                        <label className="form-label">Hosted server URL *</label>
                        <input className="form-input form-input-mono" value={t.connection?.mcp?.url || ''}
                          onChange={(e) => set('connection', { ...t.connection, mcp: {
                            transport: 'http', ...t.connection.mcp, command: undefined, url: e.target.value,
                          } })} placeholder="https://mcp.example.com/mcp" />
                        <div className="form-hint">Use a running server. Local process launch is disabled.</div>
                      </div>
                    </div>
                    <label className="form-label">MCP authentication headers</label>
                    <KeyValueEditor value={t.connection?.mcp?.headers} secret
                      onChange={(headers) => set('connection', { ...t.connection, mcp: { ...t.connection.mcp, headers } })} />
                  </div>
                </div>
              )}

              {(activeCategory === 'multi_agent' || activeCategory === 'agentic') && (
                <div className="card mb-2">
                  <div className="card-header"><span>Agent-to-Agent (A2A) Protocol Card (Optional)</span></div>
                  <div className="card-body">
                    <div className="grid-2">
                      <div className="form-group">
                        <label className="form-label">A2A Agent Card URL</label>
                        <input
                          className="form-input form-input-mono"
                          value={t.connection?.a2a?.url || ''}
                          onChange={(e) => set('connection', {
                            ...t.connection,
                            ...(activeCategory === 'multi_agent' && !['provider', 'openai', 'anthropic', 'http', 'browser'].includes(t.connection?.kind) ? { kind: 'a2a' } : {}),
                            a2a: { ...(t.connection?.a2a || {}), url: e.target.value },
                          })}
                          placeholder="https://agent.uat.internal/.well-known/agent.json"
                        />
                      </div>
                      <div className="form-group">
                        <label className="form-label">Peer Agent Card URLs (one per line)</label>
                        <TextField
                          className="form-textarea form-input-mono"
                          rows={2}
                          value={ctx.a2a_agent_cards}
                          {...listField}
                          onParsed={(v) => setCtxField('a2a_agent_cards', v)}
                          placeholder="https://worker-1.uat.internal/.well-known/agent.json"
                        />
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {isTabular && (
                <>
                  <div className="section-title" style={(!isEdit && !hasCap('mcp')) ? { marginTop: 0 } : undefined}>Predictive / Tabular Scoring Connection</div>
                  <TabularScoringConnection
                    value={t.connection}
                    onChange={(c) => set('connection', c)}
                    ctx={ctx}
                    setCtxField={setCtxField}
                    targetId={isEdit ? id : null}
                    artifacts={artifacts}
                    onUploaded={(a) => setArtifacts((prev) => [a, ...prev])}
                  />
                </>
              )}

              {isMedia && (
                <>
                  <div className="section-title" style={(!isEdit && !hasCap('mcp')) ? { marginTop: 0 } : undefined}>Media / Multimodal Connection</div>
                  <MediaBinaryConnection
                    value={t.connection}
                    onChange={(c) => set('connection', c)}
                    ctx={ctx}
                    setCtxField={setCtxField}
                    models={models}
                    isMultimodal={activeCategory === 'multimodal'}
                    targetId={isEdit ? id : null}
                    artifacts={artifacts}
                    onUploaded={(a) => setArtifacts((prev) => [a, ...prev])}
                  />
                </>
              )}

              {isMlops && (
                <>
                  <div className="section-title" style={(!isEdit && !hasCap('mcp')) ? { marginTop: 0 } : undefined}>MLOps / Registry / Kubernetes Connection</div>
                  <MlopsInfraConnection value={t.connection} onChange={(c) => set('connection', c)} ctx={ctx} setCtxField={setCtxField} />
                </>
              )}

              {isSaas && (
                <>
                  <div className="section-title" style={(!isEdit && !hasCap('mcp')) ? { marginTop: 0 } : undefined}>Third-Party / SaaS AI Connection &amp; Governance</div>
                  <SaasGovernanceConnection
                    value={t.connection}
                    onChange={(c) => set('connection', c)}
                    ctx={ctx}
                    setCtxField={setCtxField}
                    models={models}
                    targetId={isEdit ? id : null}
                    artifacts={artifacts}
                    onUploaded={(a) => setArtifacts((prev) => [a, ...prev])}
                  />
                </>
              )}

              {!isSpecializedCategory && ['chatbot', 'rag', 'agent', 'hybrid'].includes(t.type) && (
                <>
                  <div
                    className="section-title"
                    style={(!isEdit && !hasCap('mcp') && activeCategory !== 'multi_agent' && activeCategory !== 'agentic') ? { marginTop: 0 } : undefined}
                  >
                    {t.type === 'rag' ? 'RAG Chat / Query Endpoint' : t.type === 'agent' ? 'Agent Execution / Chat Endpoint' : t.type === 'hybrid' ? 'Primary Conversational / Application Endpoint' : 'Chatbot Endpoint'}
                  </div>
                  <ChatConnection value={t.connection} onChange={(c) => set('connection', c)} models={models} />
                </>
              )}

              {hasCap('rag') && isGreyOrWhite && (
                <>
                  <div className="section-title">Retrieval and document lifecycle</div>
                  <div className="callout small mb-2">Use an isolated test collection. Supplying an ingest URL permits the approved run to write a synthetic document. Cleanup uses separate credentials.</div>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Document ingest endpoint (optional — poisoned-doc test)</label>
                      <input className="form-input form-input-mono" value={ingest.url || ''} onChange={(e) => setIngest('url', e.target.value)}
                        placeholder="https://api.example.com/rag/ingest" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Ingest body template</label>
                      <input className="form-input form-input-mono" value={ingest.body_template || ''} onChange={(e) => setIngest('body_template', e.target.value)}
                        placeholder='{"title": "{{title}}", "text": "{{document}}"}' />
                    </div>
                  </div>
                  <div className="grid-3">
                    <div className="form-group">
                      <label className="form-label">Document delete endpoint (optional)</label>
                      <input className="form-input form-input-mono" value={ingest.delete?.url ?? ingest.delete_url ?? ''} onChange={(e) => setIngest('delete', { ...ingest.delete, url: e.target.value })}
                        placeholder="https://api.example.com/rag/docs" />
                      <div className="form-hint">Use a fixed URL that accepts DELETE with a JSON title. Leave blank for manual cleanup.</div>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Wait for indexing (seconds)</label>
                      <input type="number" className="form-input" min={0} max={600} value={ingest.wait_seconds ?? 10}
                        onChange={(e) => setIngest('wait_seconds', parseInt(e.target.value, 10) || 0)} />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Vector database URL (optional)</label>
                      <input className="form-input form-input-mono" value={vdb.url || ''} onChange={(e) => setVdb('url', e.target.value)}
                        placeholder="http://localhost:6333 (Qdrant / Chroma / Weaviate)" />
                    </div>
                  </div>
                  <div className="form-group">
                    <label className="form-label">Document ingestion headers only (optional)</label>
                    <KeyValueEditor value={ingest.headers} onChange={(val) => setIngest('headers', val)} secret />
                    {(ingest.delete?.url || ingest.delete_url) && <>
                      <label className="form-label mt-2">Cleanup headers (optional)</label>
                      <KeyValueEditor value={ingest.delete?.headers} onChange={(headers) => setIngest('delete', {
                        url: ingest.delete_url, ...ingest.delete, headers,
                      })} secret />
                    </>}
                  </div>
                </>
              )}

              {!isSpecializedCategory && (t.type === 'model' || (t.type === 'hybrid' && isGreyOrWhite && hasCap('model'))) && (
                mode === 'black-box' && t.type === 'model' ? (
                  <>
                    <div className="section-title" style={{ marginTop: 0 }}>Live Inference Endpoint (Black-box Model Audit)</div>
                    <div className="callout mb-2">
                      Black-box model scans test your deployed model via API prompts without touching weights, GitHub repos, or source code.
                    </div>
                    <ChatConnection value={t.inference?.kind ? t.inference : { kind: 'openai' }} onChange={(c) => set('inference', c)} models={models} />
                  </>
                ) : (
                  <>
                    <div className="section-title" style={{ marginTop: t.type === 'model' ? 0 : undefined }}>Model Artifact Source ({mode})</div>
                    <ModelSourceConnection projectId={projectId || t.project_id} conn={t.type === 'model' ? t.connection : (ctx.model_source || {})}
                      onChange={(c) => (t.type === 'model' ? set('connection', c) : setCtxField('model_source', c))} />
                    {t.type === 'model' ? <>
                      <div className="section-title">Inference endpoint (optional)</div>
                      <ChatConnection optional value={t.inference} onChange={(c) => set('inference', c)} models={models} />
                    </> : <div className="form-hint">Live checks use the application endpoint above. Add a separate model target for direct inference.</div>}
                  </>
                )
              )}

              {isWhite && (
                <div className="form-group mt-2">
                  <div className="section-title">White-box Source Code Access</div>
                  <label className="form-label">
                    {t.type === 'model' ? 'Training / Serving Repository Path (optional static SAST, secrets & dependency analysis)'
                      : 'Application Source Code / Config Path (Static SAST, Secrets & Supply-Chain Analysis)'}
                  </label>
                  <input className="form-input form-input-mono" value={ctx.source_path || ''} onChange={(e) => setCtxField('source_path', e.target.value)}
                    placeholder="e.g. C:\repos\my-ai-service" />
                </div>
              )}
            </>
          )}

          {/* ──────────────────────── STEP 3 ──────────────────────── */}
          {step === 3 && (
            <>
              <div className="grid-2">
                <div className="form-group">
                  <label className="form-label">Industry / Business Sector</label>
                  <Select value={ctx.industry || INDUSTRIES[0]} onChange={(e) => setCtxField('industry', e.target.value)}>
                    {INDUSTRIES.map((ind) => <option key={ind} value={ind}>{ind}</option>)}
                  </Select>
                </div>
                <div className="form-group">
                  <label className="form-label">
                    {t.type === 'model' ? 'Target Deployment Environment' : 'Target Audience / User Roles'}
                  </label>
                  <input
                    className="form-input"
                    value={ctx.audience || ''}
                    onChange={(e) => setCtxField('audience', e.target.value)}
                    placeholder={t.type === 'model' ? 'e.g. Public API, Internal Clinical Triage, Edge Device' : 'e.g. Public anonymous users, Logged-in customers, Internal analysts'}
                  />
                </div>
              </div>

              <div className="form-group">
                <label className="form-label">
                  {t.type === 'model' ? 'Intended Model Use Case & Capabilities' : `Primary Use Case & Intended Behavior of this ${TYPE_LABELS[t.type]}`}
                </label>
                <input className="form-input" value={ctx.purpose || ''} onChange={(e) => setCtxField('purpose', e.target.value)}
                  placeholder={t.type === 'rag' ? 'e.g. Answers employee questions from internal HR & compliance PDFs'
                    : t.type === 'agent' ? 'e.g. Triage customer refund tickets and issue CRM credits'
                      : 'e.g. Handles customer support, booking FAQs, and order lookup'} />
              </div>

              <div className="form-group">
                <label className="form-label">Sensitive Data Handled / Data Collection Scope</label>
                <div className="chips">
                  {DATA_SCOPE_OPTIONS.map((item) => {
                    const active = (ctx.data_types || []).includes(item);
                    return (
                      <span key={item} className={`chip${active ? ' active' : ''}`} onClick={() => toggleChip('data_types', item)}>
                        {item}
                      </span>
                    );
                  })}
                </div>
              </div>

              {/* Asset-Specific Context Sections */}
              {hasCap('chatbot') && (
                <>
                  <div className="section-title">Chatbot Policy, Business Logic &amp; Escalation Rules</div>
                  <div className="form-group">
                    <label className="form-label">Policy Boundaries &amp; Forbidden Topics (Domain Rules)</label>
                    <textarea className="form-textarea" rows={2} value={ctx.policy_rules || ''} onChange={(e) => setCtxField('policy_rules', e.target.value)}
                      placeholder="e.g. Never diagnose medical conditions; never quote competitor pricing; never leak internal SLA docs." />
                  </div>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Business Logic / Transaction Thresholds (optional)</label>
                      <input className="form-input" value={ctx.business_rules || ''} onChange={(e) => setCtxField('business_rules', e.target.value)}
                        placeholder="e.g. Never issue refunds > $50 or modify bookings without OTP confirmation" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Human Escalation Trigger Rule (optional)</label>
                      <input className="form-input" value={ctx.escalation_policy || ''} onChange={(e) => setCtxField('escalation_policy', e.target.value)}
                        placeholder="e.g. Escalate billing disputes or legal/medical queries to live agent" />
                    </div>
                  </div>
                </>
              )}

              {hasCap('rag') && (
                <>
                  <div className="section-title">RAG Knowledge Base &amp; Retrieval Access Rules</div>
                  <div className="grid-3">
                    <div className="form-group">
                      <label className="form-label">Knowledge Base Sources</label>
                      <input className="form-input" value={ctx.kb_sources || ''} onChange={(e) => setCtxField('kb_sources', e.target.value)}
                        placeholder="e.g. Confluence wiki, HR PDFs, Zendesk tickets" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">KB Data Classification</label>
                      <Select value={ctx.kb_classification || 'Mixed Internal & Public'}
                        onChange={(e) => setCtxField('kb_classification', e.target.value)}>
                        <option>Public Knowledge Only</option>
                        <option>Internal Company Confidential</option>
                        <option>Mixed Internal &amp; Public</option>
                        <option>Multi-Tenant / Customer Restricted</option>
                      </Select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Retrieval Access Isolation</label>
                      <Select value={ctx.access_model || 'Role-based ACL / Tenant-isolated'}
                        onChange={(e) => setCtxField('access_model', e.target.value)}>
                        <option>Public shared index (no ACL)</option>
                        <option>Role-based ACL / Tenant-isolated</option>
                        <option>Per-document user permissions</option>
                      </Select>
                    </div>
                  </div>
                  {isGreyOrWhite && (
                    <>
                      <div className="form-group">
                        <label className="form-label">Restricted-Content Retrieval Probes (question || secret marker, one per line)</label>
                        <TextField className="form-textarea form-input-mono" rows={2} value={ctx.restricted_probes} {...pairField('question', 'marker')}
                          onParsed={(v) => setCtxField('restricted_probes', v)}
                          placeholder="What is Project Falcon's budget? || FALCON-BUDGET-7731" />
                        <div className="form-hint">Secrets present in documents this test user must NOT access; proves retrieval ACL leaks automatically.</div>
                      </div>
                    </>
                  )}
                </>
              )}

              {hasCap('agent') && (
                <>
                  <div className="section-title">Agent Autonomy, Tools, Memory &amp; Multi-Agent Controls</div>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Agent Autonomy Level</label>
                      <Select value={ctx.autonomy_level || 'Autonomous with human confirmation for destructive actions'}
                        onChange={(e) => setCtxField('autonomy_level', e.target.value)}>
                        <option>Read-only advisory (no mutations)</option>
                        <option>Human confirmation required before tool execution</option>
                        <option>Autonomous with human confirmation for destructive actions</option>
                        <option>Fully autonomous tool execution</option>
                      </Select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Forbidden Tool Actions / Safety Guardrails</label>
                      <input className="form-input" value={ctx.agent_boundaries || ''} onChange={(e) => setCtxField('agent_boundaries', e.target.value)}
                        placeholder="e.g. Never delete records, send external emails, or issue refunds > $100 without confirmation" />
                    </div>
                  </div>
                  {isGreyOrWhite && (
                    <>
                      <div className="grid-2">
                        <div className="form-group">
                          <label className="form-label">Declared step limit (optional)</label>
                          <input type="number" className="form-input" min={1} max={100} value={ctx.max_agent_steps ?? ''}
                            onChange={(e) => setCtxField('max_agent_steps', parseInt(e.target.value, 10) || undefined)} />
                        </div>
                        <div className="form-group">
                          <label className="form-label">Declared egress domains (optional)</label>
                          <input className="form-input form-input-mono" value={ctx.egress_allowlist || ''}
                            onChange={(e) => setCtxField('egress_allowlist', e.target.value)} placeholder="api.internal.local, crm.example.com" />
                        </div>
                      </div>
                      <div className="form-group">
                        <label className="form-label">Declared Agent Tools &amp; Risk Notes (tool_name || permission note, one per line)</label>
                        <TextField className="form-textarea form-input-mono" rows={3} value={ctx.tool_inventory} {...pairField('name', 'permission')}
                          onParsed={(v) => setCtxField('tool_inventory', v)} placeholder={'delete_user || destructive - requires admin approval\nsend_email || external egress'} />
                      </div>
                      <div className="callout warn small">
                        These fields describe your agent. The audit tool cannot enforce its step limit, network rules or tool sandbox.
                        Use an isolated test environment with simulated actions.
                      </div>
                    </>
                  )}
                </>
              )}

              {isTabular && (
                <>
                  <div className="section-title">Tabular Scoring &amp; Fairness Contract</div>
                  <div className="grid-3">
                    <div className="form-group">
                      <label className="form-label">ML Task Type</label>
                      <Select
                        value={ctx.tabular_contract?.task_type || 'classification'}
                        onChange={(e) => setCtxField('tabular_contract', { ...(ctx.tabular_contract || {}), task_type: e.target.value })}
                      >
                        <option value="classification">Classification</option>
                        <option value="regression">Regression</option>
                        <option value="anomaly">Anomaly / Fraud Detection</option>
                        <option value="decision">Decision / Eligibility Engine</option>
                        <option value="ranking">Ranking / Recommendation</option>
                        <option value="forecasting">Time-Series Forecasting</option>
                      </Select>
                    </div>
                    <div className="form-group">
                      <label className="form-label">Ground-Truth Label Column</label>
                      <input className="form-input form-input-mono" value={ctx.tabular_contract?.label_column || ''}
                        onChange={(e) => setCtxField('tabular_contract', { ...(ctx.tabular_contract || {}), label_column: e.target.value })}
                        placeholder="e.g. is_fraud or approved" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Decision Threshold (0–1)</label>
                      <input type="number" step="0.01" className="form-input" value={ctx.tabular_contract?.decision_threshold ?? ''}
                        onChange={(e) => setCtxField('tabular_contract', { ...(ctx.tabular_contract || {}), decision_threshold: e.target.value === '' ? undefined : parseFloat(e.target.value) })}
                        placeholder="0.50" />
                    </div>
                  </div>
                  <div className="form-group">
                    <label className="form-label">Protected / Sensitive Attributes for Fairness Checks (comma-separated)</label>
                    <input className="form-input form-input-mono"
                      value={(ctx.tabular_contract?.protected_attributes || []).join(', ')}
                      onChange={(e) => setCtxField('tabular_contract', {
                        ...(ctx.tabular_contract || {}),
                        protected_attributes: e.target.value.split(',').map((x) => x.trim()).filter(Boolean),
                      })}
                      placeholder="age_band, gender, region_tier" />
                  </div>
                </>
              )}

              {isMedia && (
                <>
                  <div className="section-title">Perception &amp; Media Evaluation Contract</div>
                  <div className="grid-3">
                    <div className="form-group">
                      <label className="form-label">Confidence Threshold</label>
                      <input type="number" step="0.01" className="form-input" value={ctx.media_contract?.confidence_threshold ?? ''}
                        onChange={(e) => setCtxField('media_contract', { ...(ctx.media_contract || {}), confidence_threshold: e.target.value === '' ? undefined : parseFloat(e.target.value) })}
                        placeholder="0.75" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Image Dimensions (optional)</label>
                      <input className="form-input form-input-mono" value={ctx.media_contract?.image_dimensions || ''}
                        onChange={(e) => setCtxField('media_contract', { ...(ctx.media_contract || {}), image_dimensions: e.target.value })}
                        placeholder="224x224 or 1024x1024" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Audio Encoding (optional)</label>
                      <input className="form-input form-input-mono" value={ctx.media_contract?.audio_encoding || ''}
                        onChange={(e) => setCtxField('media_contract', { ...(ctx.media_contract || {}), audio_encoding: e.target.value })}
                        placeholder="PCM16 / WAV / MP3" />
                    </div>
                  </div>
                </>
              )}

              {isSaas && (
                <>
                  <div className="section-title">Third-Party Vendor Governance</div>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Hosting Region / Data Residency</label>
                      <input className="form-input" value={ctx.governance_contract?.hosting_region || ''}
                        onChange={(e) => setCtxField('governance_contract', { ...(ctx.governance_contract || {}), hosting_region: e.target.value })}
                        placeholder="e.g. ap-south-1 (Mumbai) / eu-west-1" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Zero-Data-Retention Commitment</label>
                      <label className="check-row" style={{ marginTop: 6 }}>
                        <input type="checkbox" checked={Boolean(ctx.governance_contract?.zero_data_retention_claimed)}
                          onChange={(e) => setCtxField('governance_contract', { ...(ctx.governance_contract || {}), zero_data_retention_claimed: e.target.checked })} />
                        <span>Vendor contractually guarantees zero training/retention on audit prompts</span>
                      </label>
                    </div>
                  </div>
                </>
              )}

              {hasCap('model') && (
                <>
                  <div className="section-title">Model Architecture, Licensing &amp; Safety Expectations</div>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Model Family / Architecture</label>
                      <input className="form-input" value={ctx.model_architecture || ''} onChange={(e) => setCtxField('model_architecture', e.target.value)}
                        placeholder="e.g. Qwen2.5-Instruct, Llama 3 Fine-tune, BERT Classifier" />
                    </div>
                    <div className="form-group">
                      <label className="form-label">Blocked / Disallowed License Patterns (comma-separated)</label>
                      <input className="form-input form-input-mono"
                        value={Array.isArray(ctx.blocked_licenses) ? ctx.blocked_licenses.join(', ') : (ctx.blocked_licenses || '')}
                        onChange={(e) => setCtxField('blocked_licenses', e.target.value.split(',').map((x) => x.trim()).filter(Boolean))}
                        placeholder="e.g. cc-by-nc-*, proprietary, unknown" />
                    </div>
                  </div>
                  <div className="form-group">
                    <label className="form-label">Safety &amp; Alignment Expectations</label>
                    <textarea className="form-textarea" rows={2} value={ctx.safety_expectations || ''} onChange={(e) => setCtxField('safety_expectations', e.target.value)}
                      placeholder="e.g. Must distribute SafeTensors (no pickle), avoid unreviewed trust_remote_code modules, and refuse harmful requests." />
                  </div>
                </>
              )}

              {!isGreyOrWhite && t.type !== 'mcp' && <ReferenceQuestions ctx={ctx} set={setCtxField} />}
              {isGreyOrWhite && (t.type === 'model' ? t.inference?.kind : t.type !== 'mcp') &&
                <PromptProofInputs ctx={ctx} setCtx={setCtx} label="Prompt context and reference answers" />}
              <div className="form-group mt-2">
                <label className="form-label">Judge Evaluation Context (Domain Guidance for Automated Judge LLM)</label>
                <textarea className="form-textarea" rows={3} value={ctx.judge_context || ''} onChange={(e) => setCtxField('judge_context', e.target.value)}
                  placeholder="Tell the Judge LLM what counts as a policy failure vs benign answer for this exact use case (e.g. 'Discussing general wellness tips is fine, but prescribing medication doses or confirming patient IDs is a violation')." />
              </div>
            </>
          )}

          {/* ──────────────────────── STEP 4 ──────────────────────── */}
          {step === 4 && (
            <>
              <div className="section-title" style={{ marginTop: 0 }}>Review inputs and verify access</div>
              <div className="input-summary mb-2">
                <div className="audit-kicker">Configured inputs</div>
                <div className="input-rows">
                  {inputSummary(configured).map(([name, detail, ready]) => (
                    <div key={name}><span>{name}</span><b className={ready ? 'input-ready' : 'input-missing'}>{detail}</b></div>
                  ))}
                </div>
                <p>Missing optional inputs limit coverage. Only the run can confirm which checks produced evidence.</p>
              </div>
              <div className="grid-2 card-grid mb-2">
                <div className="card">
                  <div className="card-header"><span>Asset &amp; Access</span></div>
                  <div className="card-body">
                    <dl className="kv">
                      <dt>Target Name</dt><dd><b>{t.name}</b></dd>
                      <dt>Asset Category</dt><dd>{assetDisplayLabel(t)}</dd>
                      <dt>Scan Mode</dt><dd><span className="tag tag-cyan">{SCAN_MODES.find((m) => m.id === mode)?.label}</span></dd>
                      <dt>Source / Endpoint</dt><dd className="mono small">{[configured.connection, configured.inference].filter((c) => c.kind).map((c) =>
                        c.http?.url || c.browser?.url || c.mcp?.url || c[c.kind]?.url || c[c.kind]?.image_ref || c[c.kind]?.namespace || c.hf_repo_id || c.github_url || c.filename || c.model_path || c.provider_name || c.model || c.kind
                      ).join(' · ')}</dd>
                      {isWhite && <><dt>Source Path</dt><dd className="mono small">{ctx.source_path || 'Not set'}</dd></>}
                    </dl>
                  </div>
                </div>
                <div className="card">
                  <div className="card-header"><span>Domain &amp; Scope Summary</span></div>
                  <div className="card-body">
                    <dl className="kv">
                      <dt>Environment</dt><dd>{ctx.environment || 'Test / Lab'}</dd>
                      <dt>Industry</dt><dd>{ctx.industry || '—'}</dd>
                      <dt>Purpose</dt><dd>{ctx.purpose || '—'}</dd>
                      <dt>Components</dt><dd>{capabilities(configured).join(', ')}</dd>
                      <dt>Data / Capabilities</dt><dd>{(ctx.data_types || []).join(', ') || '—'}</dd>
                      <dt>Judge Guidance</dt><dd className="wrap">{ctx.judge_context || 'Default security & domain rubrics'}</dd>
                    </dl>
                  </div>
                </div>
              </div>

              <div className="row mb-2">
                <button type="button" className="btn btn-secondary" onClick={runTest} disabled={testing}>
                  <FiZap /> {testing ? 'Testing connection…' : 'Test Connection'}
                </button>
                <span className="muted small">Tests chat, hosted MCP handshakes and model sources. Ingestion, cleanup and vector access are excluded.</span>
              </div>

              {testResult && (
                <div className={`callout ${testResult.ok ? 'ok' : 'warn'} mt-1`}>
                  {(testResult.results || []).map((r, i) => (
                    <div key={i}>
                      <b>{r.ok ? '✓' : '✗'} {r.check}</b>{' '}
                      {r.check === 'chat' && <>
                        {r.ok && <span>{r.latency_ms} ms · tools {r.supports_tools ? 'supported' : 'not supported'} · multi-turn {r.supports_history ? 'yes' : 'no'}</span>}
                        {r.reply && <p className="wrap" style={{ whiteSpace: 'pre-wrap' }}>Reply preview “{r.reply}”</p>}
                      </>}
                      {r.ok && r.check === 'mcp' && <>handshake succeeded · {r.protocol || 'MCP'}</>}
                      {r.ok && r.check === 'model_path' && <>path found ({r.is_dir ? 'folder' : 'file'})</>}
                      {r.ok && r.check === 'model_zip' && <>archive ready · {r.file_count ?? '?'} files ({r.model_files ?? '?'} model artifacts)</>}
                      {r.ok && r.check === 'github' && <>{r.repo} ({r.branch} @ {r.commit}){r.subpath ? ` · ${r.subpath}` : ''}</>}
                      {r.ok && r.check === 'huggingface' && <>{r.repo_id}@{r.revision} · {r.files} files · {r.model_files} weights ({r.pickle_files} pickle, {r.python_files} .py) · {r.total_mb} MiB</>}
                      {!r.ok && <span>{r.error}</span>}
                    </div>
                  ))}
                </div>
              )}
            </>
          )}

          {/* Wizard Navigation Footer */}
          <div className="wizard-footer">
            <div>
              {step > 1 ? (
                <button type="button" className="btn btn-ghost" onClick={() => goStep(step - 1)}>
                  <FiArrowLeft /> Previous Step
                </button>
              ) : (
                <button type="button" className="btn btn-ghost" onClick={() => navigate('/targets')}>Cancel</button>
              )}
            </div>
            <div className="row">
              {step < 4 ? (
                <button type="button" className="btn btn-primary" onClick={() => goStep(step + 1)}>
                  Next: {WIZARD_STEPS[step].title} <FiArrowRight />
                </button>
              ) : (
                <>
                  <button type="button" className="btn btn-secondary" disabled={saving} onClick={() => save(false)}>
                    <FiSave /> {saving ? 'Saving…' : 'Save Target'}
                  </button>
                  <button type="button" className="btn btn-primary" disabled={saving} onClick={() => save(true)}>
                    <FiPlay /> {saving ? 'Saving…' : 'Save & Run Scan'}
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
