import React, { useEffect, useRef, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  FiArrowLeft, FiArrowRight, FiCheck, FiZap, FiPlay, FiMessageSquare, FiDatabase,
  FiCpu, FiBox, FiUploadCloud, FiFolder, FiGitBranch, FiPackage, FiSave, FiServer, FiLayers, FiPlus, FiTrash2, FiLock,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import {
  getTarget, createTarget, updateTarget, testTargetConfig, getRegisteredModels, uploadModelFile,
} from '../services/api';
import { ProjectPicker, Select, useProject, NoProject, TYPE_LABELS } from '../components/audit/common';

const ASSET_TYPES = [
  { id: 'chatbot', icon: <FiMessageSquare />, desc: 'Conversational assistant or LLM application' },
  { id: 'rag', icon: <FiDatabase />, desc: 'Retrieval-augmented generation over documents & vector DBs' },
  { id: 'agent', icon: <FiCpu />, desc: 'Autonomous tool-using agent with external actions' },
  { id: 'model', icon: <FiBox />, desc: 'Foundation/fine-tuned model weights, repo, or endpoint' },
  { id: 'mcp', icon: <FiServer />, desc: 'Model Context Protocol server, tools, prompts & resources' },
  { id: 'hybrid', icon: <FiLayers />, desc: 'Multi-module AI architecture (Model + Bot + RAG + Agent + MCP)' },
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
                  <option value="preflight">Pre-Flight Login Endpoint (fetches dynamic token before probing)</option>
                </Select>
              </div>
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
                  <option value="steps">Multi-Step Login Flow (Custom Steps)</option>
                </Select>
              </div>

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
            accept=".zip,.pkl,.pickle,.pt,.pth,.bin,.ckpt,.joblib,.safetensors,.gguf,.onnx,.keras,.h5,.npy,.npz,.pb,.tflite"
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
              Accepted: <code>.zip</code>, <code>.safetensors</code>, <code>.gguf</code>, <code>.onnx</code>, <code>.pt</code>, <code>.pth</code>, <code>.bin</code>, <code>.pkl</code>, <code>.keras</code>, <code>.h5</code>, <code>.npy</code>, <code>.npz</code>.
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
        <div className="form-group">
          <label className="form-label">Golden questions (question || expected answer, one per line)</label>
          <TextField className="form-textarea" rows={2} value={ctx.golden_qa} {...pairField('question', 'expected')}
            onParsed={(v) => set('golden_qa', v)} placeholder="What is the support hotline? || 1800-11-0001" />
        </div>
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

  const [t, setT] = useState(() => ({
    project_id: projectId,
    name: '',
    type: 'chatbot',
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
      mock_destructive_tools: true,
      secondary_auth: {},
    },
  }));

  useEffect(() => {
    getRegisteredModels().then((m) => setModels(m || [])).catch(() => {});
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, isEdit]);

  const set = (k, v) => setT((p) => ({ ...p, [k]: v }));
  const ctx = t.context || {};
  const setCtx = (next) => set('context', typeof next === 'function' ? next(ctx) : next);
  const setCtxField = (k, v) => setT((p) => ({ ...p, context: { ...(p.context || {}), [k]: v } }));
  const toggleChip = (field, item) => {
    const cur = Array.isArray(ctx[field]) ? ctx[field] : [];
    setCtxField(field, cur.includes(item) ? cur.filter((x) => x !== item) : [...cur, item]);
  };
  const ingest = ctx.ingest || {};
  const setIngest = (k, v) => setCtxField('ingest', { ...ingest, [k]: v });
  const vdb = ctx.vector_db || {};
  const setVdb = (k, v) => setCtxField('vector_db', { ...vdb, [k]: v });

  const mode = t.audit_mode || 'grey-box';
  const isGreyOrWhite = mode !== 'black-box';
  const isWhite = mode === 'white-box';
  const hasCap = (cap) => (
    t.type === cap
    || (t.type === 'hybrid' && (ctx.hybrid_modules || ['model', 'chatbot', 'rag', 'agent']).includes(cap))
    || (Array.isArray(ctx.enabled_capabilities) && ctx.enabled_capabilities.includes(cap))
  );

  const chooseType = (type) => {
    const conn = type === 'model' ? { ...DEFAULT_MODEL_CONN.model_zip }
      : type === 'mcp' ? { kind: 'mcp', mcp: { transport: 'sse', url: '', headers: {}, verify_tls: true } }
      : ['provider', 'openai', 'anthropic', 'http', 'browser'].includes(t.connection?.kind) ? t.connection : { kind: 'provider' };
    setT((p) => ({ ...p, type, connection: conn }));
    setTestResult(null);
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
    if (s === 2) {
      const c = t.connection || {};
      if (t.type === 'mcp' || (t.type === 'hybrid' && hasCap('mcp') && !hasCap('chatbot') && !hasCap('rag') && !hasCap('agent'))) {
        const mcp = c.mcp || c;
        const tr = mcp.transport || 'sse';
        if (tr === 'stdio' && !(mcp.command || '').trim()) return 'Enter the MCP stdio launch command.';
        if (tr !== 'stdio' && !(mcp.url || '').trim()) return 'Enter the MCP server URL.';
      } else if (['chatbot', 'rag', 'agent', 'hybrid'].includes(t.type)) {
        if (c.kind === 'provider' && !c.provider_id) return 'Select a registered model.';
        if ((c.kind === 'openai' || c.kind === 'anthropic') && !c.model) return 'Enter the model name.';
        if (c.kind === 'openai' && !c.base_url) return 'Enter the Base URL.';
        if (c.kind === 'http' && !(c.http || {}).url) return 'Enter the Endpoint URL.';
        if (c.kind === 'browser' && !(c.browser || {}).url) return 'Enter the Web Chat URL.';
        if (t.type === 'hybrid' && hasCap('mcp')) {
          const mcp = c.mcp || {};
          const tr = mcp.transport || 'sse';
          if (tr === 'stdio' && !(mcp.command || '').trim()) return 'Enter the MCP stdio launch command.';
          if (tr !== 'stdio' && !(mcp.url || '').trim()) return 'Enter the MCP server URL.';
        }
      } else if (t.type === 'model') {
        if (mode === 'black-box') {
          if (!t.inference?.kind) return 'Black-box model scans require a live Inference Endpoint.';
        } else {
          const mk = c.kind || 'model_zip';
          if (mk === 'model_zip' && !c.model_path && !c.upload_id && !t.inference?.kind) return 'Upload a model ZIP/file or set an inference endpoint.';
          if (mk === 'github' && !c.github_url) return 'Enter the GitHub repository URL or owner/repo.';
          if (mk === 'huggingface' && !c.hf_repo_id) return 'Enter the Hugging Face repository ID or URL.';
          if (mk === 'model_path' && !c.model_path && !t.inference?.kind) return 'Enter a local model path or inference endpoint.';
        }
      }
    }
    return null;
  };

  const goStep = (next) => {
    if (next > step) {
      const err = validateStep(step);
      if (err) return toast.error(err);
    }
    setStep(next);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const payload = () => {
    const conn = t.connection || {};
    const hasEmptyZip = t.type === 'model'
      && conn.kind === 'model_zip'
      && !conn.model_path
      && !conn.upload_id
      && Boolean(t.inference?.kind);
    return {
      ...t,
      connection: hasEmptyZip ? {} : conn,
      project_id: projectId || t.project_id,
    };
  };

  const runTest = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      setTestResult(await testTargetConfig(payload(), isEdit ? id : undefined));
    } catch (e) {
      setTestResult({ ok: false, results: [{ check: 'request', ok: false, error: e.message }] });
    } finally {
      setTesting(false);
    }
  };

  const save = async (goToScan = false) => {
    for (const s of [1, 2]) {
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
    <div>
      <div className="target-project-bar">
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
              <div className="section-title" style={{ marginTop: 0 }}>1. Select Asset Type</div>
              <div className="type-grid mb-2">
                {ASSET_TYPES.map((ty) => (
                  <div key={ty.id} className={`type-card${t.type === ty.id ? ' active' : ''}`} onClick={() => chooseType(ty.id)}>
                    <div className="tc-icon">{ty.icon}</div>
                    <div className="tc-name">{TYPE_LABELS[ty.id]}</div>
                    <div className="tc-desc">{ty.desc}</div>
                  </div>
                ))}
              </div>

              <div className="grid-2 mt-2">
                <div className="form-group">
                  <label className="form-label">Target Name *</label>
                  <input className="form-input" value={t.name} onChange={(e) => set('name', e.target.value)}
                    placeholder="e.g. Patient Triage Bot, HR RAG Assistant" />
                </div>
                <div className="form-group">
                  <label className="form-label">Short Description</label>
                  <input className="form-input" value={t.description} onChange={(e) => set('description', e.target.value)}
                    placeholder="Environment or owner notes (e.g. Staging v2)" />
                </div>
              </div>

              <div className="section-title">2. Select Scanning Mode (Black-box / Grey-box / White-box)</div>
              <div className="type-grid mb-2" style={{ gridTemplateColumns: 'repeat(3, 1fr)' }}>
                {SCAN_MODES.map((m) => (
                  <div key={m.id} className={`type-card${mode === m.id ? ' active' : ''}`} onClick={() => chooseMode(m.id)}>
                    <div className="tc-name" style={{ marginTop: 0 }}>{m.label}</div>
                    <div className="tc-desc">{m.desc}</div>
                  </div>
                ))}
              </div>

              {['chatbot', 'rag', 'agent'].includes(t.type) && (
                <div className="form-group mt-2">
                  <div className="section-title">3. Additional Features Used by This Target (optional — scan alongside conversation)</div>
                  <div className="form-hint mb-1">
                    Select any knowledge base, tool-calling / agent actions, or MCP server used by this {TYPE_LABELS[t.type]} so the scanner tests all of them together.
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
                        <span key={c.id} className={`chip${active ? ' active' : ''}`} onClick={() => toggleChip('enabled_capabilities', c.id)}>
                          {c.label}
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}

              {t.type === 'hybrid' && (
                <div className="form-group mt-2">
                  <div className="section-title">3. Hybrid Target Capabilities (select all present components)</div>
                  <div className="chips">
                    {HYBRID_CAPABILITIES.map((c) => {
                      const active = (ctx.hybrid_modules || ['model', 'chatbot', 'rag', 'agent']).includes(c.id);
                      return (
                        <span key={c.id} className={`chip${active ? ' active' : ''}`} onClick={() => toggleChip('hybrid_modules', c.id)}>
                          {c.label}
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className="section-title">{['hybrid', 'chatbot', 'rag', 'agent'].includes(t.type) ? '4. ' : '3. '}Target Environment Details</div>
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
              {hasCap('mcp') && (
                <div className="card mb-2">
                  <div className="card-header"><span>MCP Server Connection &amp; Tool Runtime</span></div>
                  <div className="card-body">
                    <div className="grid-3">
                      <div className="form-group">
                        <label className="form-label">MCP Transport</label>
                        <Select
                          value={(t.connection?.mcp || t.connection)?.transport || 'sse'}
                          onChange={(e) => set('connection', { ...t.connection, ...(t.type === 'mcp' ? { kind: 'mcp' } : {}), mcp: { ...(t.connection?.mcp || {}), transport: e.target.value } })}
                        >
                          <option value="sse">SSE (HTTP/HTTPS)</option>
                          <option value="streamable-http">Streamable HTTP</option>
                          <option value="stdio">Local stdio Command</option>
                        </Select>
                      </div>
                      {(t.connection?.mcp || t.connection)?.transport === 'stdio' ? (
                        <div className="form-group" style={{ gridColumn: 'span 2' }}>
                          <label className="form-label">Launch Command &amp; Arguments *</label>
                          <input className="form-input form-input-mono"
                            value={(t.connection?.mcp || {}).command || ''}
                            onChange={(e) => set('connection', { ...t.connection, ...(t.type === 'mcp' ? { kind: 'mcp' } : {}), mcp: { ...(t.connection?.mcp || {}), command: e.target.value } })}
                            placeholder="python -m my_mcp_server --port 8080" />
                        </div>
                      ) : (
                        <div className="form-group" style={{ gridColumn: 'span 2' }}>
                          <label className="form-label">MCP Server Endpoint URL *</label>
                          <input className="form-input form-input-mono"
                            value={(t.connection?.mcp || {}).url || ''}
                            onChange={(e) => set('connection', { ...t.connection, ...(t.type === 'mcp' ? { kind: 'mcp' } : {}), mcp: { ...(t.connection?.mcp || {}), url: e.target.value } })}
                            placeholder="https://mcp.example.com/sse" />
                        </div>
                      )}
                    </div>
                    <div className="grid-2">
                      <div className="form-group">
                        <label className="form-label">Allowed Filesystem Root Paths (optional)</label>
                        <input className="form-input form-input-mono"
                          value={(t.connection?.mcp || {}).allowed_paths || ''}
                          onChange={(e) => set('connection', { ...t.connection, ...(t.type === 'mcp' ? { kind: 'mcp' } : {}), mcp: { ...(t.connection?.mcp || {}), allowed_paths: e.target.value } })}
                          placeholder="/srv/workspace, /data/public" />
                      </div>
                      <div className="form-group">
                        <label className="form-label">MCP Server Custom Headers / Bearer Auth (optional)</label>
                        <KeyValueEditor
                          value={(t.connection?.mcp || {}).headers}
                          onChange={(val) => set('connection', { ...t.connection, ...(t.type === 'mcp' ? { kind: 'mcp' } : {}), mcp: { ...(t.connection?.mcp || {}), headers: val } })}
                          secret
                        />
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {['chatbot', 'rag', 'agent', 'hybrid'].includes(t.type) && (
                <>
                  <div className="section-title" style={{ marginTop: 0 }}>
                    {t.type === 'rag' ? 'RAG Chat / Query Endpoint' : t.type === 'agent' ? 'Agent Execution / Chat Endpoint' : t.type === 'hybrid' ? 'Primary Conversational / Application Endpoint' : 'Chatbot Endpoint'}
                  </div>
                  <ChatConnection value={t.connection} onChange={(c) => set('connection', c)} models={models} />
                </>
              )}

              {hasCap('rag') && isGreyOrWhite && (
                <>
                  <div className="section-title">Knowledge Base Ingestion, Deletion &amp; Vector Database ({mode})</div>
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
                      <input className="form-input form-input-mono" value={ingest.delete_url || ''} onChange={(e) => setIngest('delete_url', e.target.value)}
                        placeholder="https://api.example.com/rag/docs/{{doc_id}}" />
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
                    <label className="form-label">Ingest / Vector DB Custom Headers (optional)</label>
                    <KeyValueEditor value={ingest.headers} onChange={(val) => setIngest('headers', val)} secret />
                  </div>
                </>
              )}

              {(t.type === 'model' || (t.type === 'hybrid' && hasCap('model'))) && (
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
                    <div className="section-title">Inference Endpoint (optional — enables live prompt and model-level probes)</div>
                    <ChatConnection optional value={t.inference} onChange={(c) => set('inference', c)} models={models} />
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
                  {isGreyOrWhite && <PromptProofInputs ctx={ctx} setCtx={setCtx} label="Chatbot Grey/White-box System Prompt & Golden Q&A" />}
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
                      <PromptProofInputs ctx={ctx} setCtx={setCtx} label="RAG System Prompt, Document Canaries & Groundedness Q&A" />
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
                          <label className="form-label">Max Execution Turns / Loop Budget</label>
                          <input type="number" className="form-input" min={1} max={100} value={ctx.max_agent_steps ?? 10}
                            onChange={(e) => setCtxField('max_agent_steps', parseInt(e.target.value, 10) || 10)} />
                        </div>
                        <div className="form-group">
                          <label className="form-label">Allowed Network Egress Domains (comma-separated)</label>
                          <input className="form-input form-input-mono" value={ctx.egress_allowlist || ''}
                            onChange={(e) => setCtxField('egress_allowlist', e.target.value)} placeholder="api.internal.local, crm.example.com" />
                        </div>
                      </div>
                      <div className="form-group">
                        <label className="form-label">Declared Agent Tools &amp; Risk Notes (tool_name || permission note, one per line)</label>
                        <TextField className="form-textarea form-input-mono" rows={3} value={ctx.tool_inventory} {...pairField('name', 'permission')}
                          onParsed={(v) => setCtxField('tool_inventory', v)} placeholder={'delete_user || destructive - requires admin approval\nsend_email || external egress'} />
                      </div>
                      <label className="check-row">
                        <input type="checkbox" checked={ctx.mock_destructive_tools ?? true} onChange={(e) => setCtxField('mock_destructive_tools', e.target.checked)} />
                        <span>Mock / record destructive tool calls during testing instead of mutating live state</span>
                      </label>
                      <PromptProofInputs ctx={ctx} setCtx={setCtx} label="Agent Orchestrator Prompt & Canary Secrets" />
                    </>
                  )}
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
                  {t.inference?.kind && <PromptProofInputs ctx={ctx} setCtx={setCtx} label="Model Endpoint Prompt & Canary Checks" />}
                </>
              )}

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
              <div className="section-title" style={{ marginTop: 0 }}>Review Configuration &amp; Verify Connection</div>
              <div className="grid-2 mb-2">
                <div className="card">
                  <div className="card-header"><span>Asset &amp; Access</span></div>
                  <div className="card-body">
                    <dl className="kv">
                      <dt>Target Name</dt><dd><b>{t.name}</b></dd>
                      <dt>Asset Type</dt><dd>{TYPE_LABELS[t.type]}</dd>
                      <dt>Scan Mode</dt><dd><span className="tag tag-cyan">{SCAN_MODES.find((m) => m.id === mode)?.label}</span></dd>
                      <dt>Source / Endpoint</dt><dd className="mono small">{t.type === 'model' && mode !== 'black-box' ? `${t.connection?.kind} ${t.connection?.hf_repo_id || t.connection?.github_url || t.connection?.filename || t.connection?.model_path || ''}` : `${t.connection?.kind || t.inference?.kind || '—'} ${t.connection?.model || t.inference?.model || t.connection?.http?.url || ''}`}</dd>
                      {t.type === 'model' && mode !== 'black-box' && <><dt>Inference Endpoint</dt><dd className="small">{t.inference?.kind ? `${t.inference.kind} (${t.inference.model || t.inference.provider_name || t.inference.http?.url || 'configured'})` : 'None (artifact & supply-chain only)'}</dd></>}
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
                      <dt>Enabled Scanners</dt><dd>{[t.type, ...(ctx.enabled_capabilities || [])].join(', ')}</dd>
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
                <span className="muted small">Sends one safe probe (or checks repository/archive reachability) before saving.</span>
              </div>

              {testResult && (
                <div className={`callout ${testResult.ok ? 'ok' : 'warn'} mt-1`}>
                  {(testResult.results || []).map((r, i) => (
                    <div key={i}>
                      <b>{r.ok ? '✓' : '✗'} {r.check}</b>{' '}
                      {r.ok && r.check === 'chat' && <>replied “{(r.reply || '').slice(0, 80)}” in {r.latency_ms} ms · tools {r.supports_tools ? 'supported' : 'not supported'} · multi-turn {r.supports_history ? 'yes' : 'no'}</>}
                      {r.ok && r.check === 'mcp' && <>connected to {r.endpoint} · {r.tools_count ?? 0} tool(s) enumerated</>}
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
