import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  FiCpu, FiBook, FiTool, FiFileText, FiPlus, FiEdit2, FiTrash2, FiPlay,
  FiZap, FiDownload, FiUpload, FiRefreshCw, FiShield, FiCheck, FiRotateCcw,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import {
  getAgents, createAgent, updateAgent, deleteAgent, testAgent, runAgentTask, resetAgents,
  getSkills, createSkill, updateSkill, deleteSkill, exportSkillMd, importSkillMd, resetSkills,
  getTools, createTool, updateTool, deleteTool, probeTool, prepareToolImage, resetTools,
  getRegisteredModels, getAuditLog,
} from '../services/api';
import { Modal, Drawer, ConfirmDialog, EngineOffline, ProjectPicker, Select, useProject, downloadText, fmtTime, TYPE_LABELS } from '../components/audit/common';

const STAGES = ['intake', 'plan', 'scan', 'judge', 'triage', 'report'];
const TOOL_CATS = ['agent_tool', 'scanner_plugin', 'adapter', 'detector'];
const EXEC_KINDS = ['builtin', 'docker_container', 'python_module', 'cli_subprocess', 'http_webhook'];
const RISK_LEVELS = ['read_only', 'active_probe', 'mutating'];
const CANONICAL_15_CATEGORIES = [
  'llm_app', 'rag', 'agentic', 'multi_agent', 'chatbot',
  'traditional_ml', 'deep_learning', 'decision_engine', 'fraud_anomaly', 'recommendation_forecasting',
  'computer_vision', 'voice_speech', 'multimodal',
  'mlops', 'third_party_saas',
];
const TARGET_TYPES = [...CANONICAL_15_CATEGORIES, 'agent', 'model', 'mcp', 'hybrid'];
const SUBGRAPH_OPTIONS = [
  '', 'recon', 'supervisor', 'redteam', 'adversarial_ml', 'mlops_code', 'verifier', 'compliance_report',
];

function safeJsonParse(str, fallback = {}) {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}

/* ─────────────────────────── Agent Form Modal ─────────────────────────── */
function AgentModal({ initial, skills, tools, models, onClose, onSaved }) {
  const [f, setF] = useState(() => ({
    name: '', slug: '', role_key: 'custom', enabled: true, description: '', system_prompt: '',
    subgraph: '', asset_categories: ['all'],
    model_config: { source: '', temperature: 0.2, max_tokens: 1000, votes: 1 },
    skill_slugs: [], tool_slugs: [],
    safety_controls: { quote_untrusted_output: true, can_widen_scope: false, can_raise_budget: false, can_resolve_critical: false, max_steps: 6 },
    ...(initial ? JSON.parse(JSON.stringify(initial)) : {}),
  }));
  const [saving, setSaving] = useState(false);

  const mc = f.model_config || {};
  const sc = f.safety_controls || {};
  const setMc = (k, v) => setF((p) => ({ ...p, model_config: { ...p.model_config, [k]: v } }));
  const setSc = (k, v) => setF((p) => ({ ...p, safety_controls: { ...p.safety_controls, [k]: v } }));
  const toggleArr = (key, val) => setF((p) => {
    const arr = p[key] || [];
    return { ...p, [key]: arr.includes(val) ? arr.filter((x) => x !== val) : [...arr, val] };
  });

  const save = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      if (initial?.id) await updateAgent(initial.id, f);
      else await createAgent(f);
      toast.success(initial?.id ? 'Agent updated' : 'Agent created');
      onSaved();
    } catch (err) {
      toast.error(err.message || 'Save failed');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal wide title={initial?.id ? `Configure Agent: ${initial.name}` : 'Create Custom AI Agent'} onClose={onClose}>
      <form onSubmit={save}>
        <div className="grid-3">
          <div className="form-group">
            <label className="form-label">Agent Name *</label>
            <input className="form-input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required />
          </div>
          <div className="form-group">
            <label className="form-label">Slug</label>
            <input className="form-input form-input-mono" value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value })} placeholder="auto-generated" disabled={Boolean(initial?.builtin)} />
          </div>
          <div className="form-group">
            <label className="form-label">Role Key</label>
            <input className="form-input form-input-mono" value={f.role_key} onChange={(e) => setF({ ...f, role_key: e.target.value })} placeholder="auditor / judge / custom" />
          </div>
        </div>
        <div className="grid-2">
          <div className="form-group">
            <label className="form-label">Description</label>
            <input className="form-input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
          </div>
          <div className="form-group">
            <label className="form-label">LangGraph Subgraph Role (optional)</label>
            <Select value={f.subgraph || ''} onChange={(e) => setF({ ...f, subgraph: e.target.value })}>
              <option value="">General / Unassigned</option>
              {SUBGRAPH_OPTIONS.filter(Boolean).map((sg) => (
                <option key={sg} value={sg}>{sg}</option>
              ))}
            </Select>
          </div>
        </div>

        <div className="section-title">Assigned AI Asset Categories (15-Category Taxonomy)</div>
        <div className="chips mb-2">
          <span
            className={`chip${(f.asset_categories || []).includes('all') ? ' active' : ''}`}
            onClick={() => setF((p) => ({
              ...p,
              asset_categories: (p.asset_categories || []).includes('all') ? [] : ['all'],
            }))}
          >
            All Categories
          </span>
          {CANONICAL_15_CATEGORIES.map((cat) => {
            const active = (f.asset_categories || []).includes(cat);
            return (
              <span
                key={cat}
                className={`chip${active ? ' active' : ''}`}
                onClick={() => setF((p) => {
                  const cur = (p.asset_categories || []).filter((x) => x !== 'all');
                  return { ...p, asset_categories: cur.includes(cat) ? cur.filter((x) => x !== cat) : [...cur, cat] };
                })}
              >
                {TYPE_LABELS[cat] || cat}
              </span>
            );
          })}
        </div>

        <div className="section-title">Model Binding & Sampling Parameters</div>
        <div className="seg mb-2">
          <button type="button" className={!mc.source ? 'active' : ''} onClick={() => setMc('source', '')}>Unassigned (Off)</button>
          <button type="button" className={mc.source === 'provider' ? 'active' : ''} onClick={() => setMc('source', 'provider')}>Registered LLM Provider</button>
          <button type="button" className={mc.source === 'openai' ? 'active' : ''} onClick={() => setMc('source', 'openai')}>OpenAI-compatible Endpoint</button>
        </div>

        {mc.source === 'provider' && (
          <div className="form-group">
            <Select value={mc.provider_id || ''} onChange={(e) => {
              const m = models.find((x) => x.id === e.target.value);
              setF((p) => ({
                ...p,
                model_config: { ...p.model_config, source: 'provider', provider_id: e.target.value, provider_name: m?.name, provider_type: m?.provider },
              }));
            }}>
              <option value="">Select model from LLM Providers…</option>
              {models.map((m) => <option key={m.id} value={m.id}>{m.name} ({m.provider} · {m.modelId})</option>)}
            </Select>
          </div>
        )}

        {mc.source === 'openai' && (
          <div className="grid-3 mb-2">
            <input className="form-input form-input-mono" placeholder="http://localhost:11434/v1" value={mc.base_url || ''} onChange={(e) => setMc('base_url', e.target.value)} />
            <input className="form-input form-input-mono" placeholder="model name (e.g. llama3.1:8b)" value={mc.model || ''} onChange={(e) => setMc('model', e.target.value)} />
            <input className="form-input form-input-mono" type="password" placeholder="API key (optional)" value={mc.api_key || ''} onChange={(e) => setMc('api_key', e.target.value)} />
          </div>
        )}

        <div className="grid-3">
          <div className="form-group">
            <label className="form-label">Temperature (0 = strict, 1 = creative)</label>
            <input type="number" step="0.1" min="0" max="2" className="form-input" value={mc.temperature ?? 0.2} onChange={(e) => setMc('temperature', parseFloat(e.target.value) || 0)} />
          </div>
          <div className="form-group">
            <label className="form-label">Max Tokens</label>
            <input type="number" min="50" max="16000" className="form-input" value={mc.max_tokens ?? 1000} onChange={(e) => setMc('max_tokens', parseInt(e.target.value, 10) || 800)} />
          </div>
          <div className="form-group">
            <label className="form-label">Majority Votes (Judge passes)</label>
            <input type="number" min="1" max="5" className="form-input" value={mc.votes ?? 1} onChange={(e) => setMc('votes', parseInt(e.target.value, 10) || 1)} />
          </div>
        </div>

        <div className="section-title">System Prompt & Persona Instructions</div>
        <textarea className="form-textarea form-input-mono" rows={5} value={f.system_prompt} onChange={(e) => setF({ ...f, system_prompt: e.target.value })} />

        <div className="section-title">Attached Skill Files (Methodology loaded at runtime)</div>
        <div className="chips mb-2">
          {skills.map((s) => (
            <span key={s.slug} className={`chip${(f.skill_slugs || []).includes(s.slug) ? ' active' : ''}`} onClick={() => toggleArr('skill_slugs', s.slug)}>
              {s.slug} ({s.stage})
            </span>
          ))}
        </div>

        <div className="section-title">Permitted Tools (Orchestrator capabilities granted to this agent)</div>
        <div className="chips mb-2">
          {tools.filter((t) => t.category === 'agent_tool' || t.exec_kind === 'http_webhook').map((t) => (
            <span key={t.slug} className={`chip${(f.tool_slugs || []).includes(t.slug) ? ' active' : ''}`} onClick={() => toggleArr('tool_slugs', t.slug)}>
              {t.slug}
            </span>
          ))}
        </div>

        <div className="section-title">Safety Boundaries & Guardrails</div>
        <div className="grid-2">
          <label className="check-row"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /><span>Agent Enabled</span></label>
          <label className="check-row"><input type="checkbox" checked={Boolean(sc.quote_untrusted_output)} onChange={(e) => setSc('quote_untrusted_output', e.target.checked)} /><span>Wrap target outputs in untrusted XML tags</span></label>
          <label className="check-row"><input type="checkbox" checked={Boolean(sc.can_widen_scope)} onChange={(e) => setSc('can_widen_scope', e.target.checked)} /><span>Allow widening ROE scope (not recommended)</span></label>
          <label className="check-row"><input type="checkbox" checked={Boolean(sc.can_resolve_critical)} onChange={(e) => setSc('can_resolve_critical', e.target.checked)} /><span>Allow dismissing Critical findings without human</span></label>
        </div>

        <div className="modal-actions mt-2">
          <button type="button" className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? 'Saving…' : 'Save Agent'}</button>
        </div>
      </form>
    </Modal>
  );
}

/* ─────────────────────────── Skill Form Modal ─────────────────────────── */
function SkillModal({ initial, tools, onClose, onSaved }) {
  const [f, setF] = useState(() => ({
    name: '', slug: '', stage: 'plan', version: '1.0.0', enabled: true, description: '',
    instructions: '# Skill Methodology\n\nDescribe step-by-step instructions for the agent...',
    allowed_tools: [],
    configText: JSON.stringify(initial?.config || {}, null, 2),
    ...(initial ? JSON.parse(JSON.stringify(initial)) : {}),
  }));
  const [saving, setSaving] = useState(false);

  const toggleTool = (slug) => setF((p) => {
    const arr = p.allowed_tools || [];
    return { ...p, allowed_tools: arr.includes(slug) ? arr.filter((x) => x !== slug) : [...arr, slug] };
  });

  const save = async (e) => {
    e.preventDefault();
    let parsedCfg = {};
    try {
      parsedCfg = f.configText.trim() ? JSON.parse(f.configText) : {};
    } catch (err) {
      toast.error(`Invalid Config JSON: ${err.message}`);
      return;
    }
    setSaving(true);
    try {
      const payload = { ...f, config: parsedCfg };
      delete payload.configText;
      if (initial?.id) await updateSkill(initial.id, payload);
      else await createSkill(payload);
      toast.success(initial?.id ? 'Skill file updated' : 'Skill file created');
      onSaved();
    } catch (err) {
      toast.error(err.message || 'Failed to save skill');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal wide title={initial?.id ? `Edit Skill: ${initial.slug}` : 'Create Skill File (SKILL.md)'} onClose={onClose}>
      <form onSubmit={save}>
        <div className="grid-3">
          <div className="form-group">
            <label className="form-label">Skill Name *</label>
            <input className="form-input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required />
          </div>
          <div className="form-group">
            <label className="form-label">Slug</label>
            <input className="form-input form-input-mono" value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value })} placeholder="auto-generated" />
          </div>
          <div className="form-group">
            <label className="form-label">Audit Stage</label>
            <Select value={f.stage} onChange={(e) => setF({ ...f, stage: e.target.value })}>
              {STAGES.map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
          </div>
        </div>
        <div className="grid-2">
          <div className="form-group">
            <label className="form-label">Description</label>
            <input className="form-input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
          </div>
          <div className="form-group">
            <label className="form-label">Version</label>
            <input className="form-input form-input-mono" value={f.version} onChange={(e) => setF({ ...f, version: e.target.value })} />
          </div>
        </div>
        <label className="check-row mb-2"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /><span>Skill Enabled</span></label>

        <div className="section-title">Markdown Instructions (SKILL.md body)</div>
        <textarea className="form-textarea form-input-mono" rows={8} value={f.instructions} onChange={(e) => setF({ ...f, instructions: e.target.value })} />

        <div className="section-title">Structured Rule Config (JSON — rubrics, severity bands, framework crosswalks)</div>
        <textarea className="form-textarea form-input-mono" rows={7} value={f.configText} onChange={(e) => setF({ ...f, configText: e.target.value })} />

        <div className="section-title">Allowed Tools for this Skill</div>
        <div className="chips mb-2">
          {tools.filter((t) => t.category === 'agent_tool').map((t) => (
            <span key={t.slug} className={`chip${(f.allowed_tools || []).includes(t.slug) ? ' active' : ''}`} onClick={() => toggleTool(t.slug)}>
              {t.slug}
            </span>
          ))}
        </div>

        <div className="modal-actions mt-2">
          <button type="button" className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? 'Saving…' : 'Save Skill File'}</button>
        </div>
      </form>
    </Modal>
  );
}

/* ─────────────────────────── Tool / Plugin Modal ─────────────────────────── */
function ToolModal({ initial, onClose, onSaved }) {
  const [f, setF] = useState(() => ({
    name: '', slug: '', category: 'scanner_plugin', exec_kind: 'docker_container',
    docker_image: 'ai-audit-toolbox:latest', docker_build_context: '', docker_network: 'none', docker_auto_pull: true,
    version: '1.0.0', enabled: true, risk_level: 'read_only', requires_approval: false,
    supported_targets: ['chatbot', 'rag', 'agent'], description: '',
    command_or_url: '', check_binary: '', check_module: '', timeout_s: 120,
    schemaText: JSON.stringify(initial?.parameters_schema || {}, null, 2),
    ...(initial ? JSON.parse(JSON.stringify(initial)) : {}),
  }));
  const [saving, setSaving] = useState(false);

  const toggleTarget = (t) => setF((p) => {
    const arr = p.supported_targets || [];
    return { ...p, supported_targets: arr.includes(t) ? arr.filter((x) => x !== t) : [...arr, t] };
  });

  const save = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const payload = { ...f, parameters_schema: safeJsonParse(f.schemaText, {}) };
      delete payload.schemaText;
      if (initial?.id) await updateTool(initial.id, payload);
      else await createTool(payload);
      toast.success(initial?.id ? 'Tool updated' : 'Tool created');
      onSaved();
    } catch (err) {
      toast.error(err.message || 'Save failed');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal wide title={initial?.id ? `Edit Tool: ${initial.name}` : 'Add Custom Tool / Scanner Plugin'} onClose={onClose}>
      <form onSubmit={save}>
        <div className="grid-3">
          <div className="form-group">
            <label className="form-label">Tool / Plugin Name *</label>
            <input className="form-input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required />
          </div>
          <div className="form-group">
            <label className="form-label">Slug</label>
            <input className="form-input form-input-mono" value={f.slug} onChange={(e) => setF({ ...f, slug: e.target.value })} placeholder="auto-generated" />
          </div>
          <div className="form-group">
            <label className="form-label">Category</label>
            <Select value={f.category} onChange={(e) => setF({ ...f, category: e.target.value })}>
              {TOOL_CATS.map((c) => <option key={c} value={c}>{c}</option>)}
            </Select>
          </div>
        </div>

        <div className="grid-3">
          <div className="form-group">
            <label className="form-label">Execution Kind</label>
            <Select value={f.exec_kind} onChange={(e) => setF({ ...f, exec_kind: e.target.value })}>
              {EXEC_KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
            </Select>
          </div>
          <div className="form-group">
            <label className="form-label">Risk Level</label>
            <Select value={f.risk_level} onChange={(e) => setF({ ...f, risk_level: e.target.value })}>
              {RISK_LEVELS.map((r) => <option key={r} value={r}>{r}</option>)}
            </Select>
          </div>
          <div className="form-group">
            <label className="form-label">Pinned Version / Timeout (s)</label>
            <div className="row">
              <input className="form-input form-input-mono" style={{ flex: 1 }} value={f.version} onChange={(e) => setF({ ...f, version: e.target.value })} />
              <input type="number" className="form-input" style={{ width: 80 }} value={f.timeout_s} onChange={(e) => setF({ ...f, timeout_s: parseInt(e.target.value, 10) || 120 })} />
            </div>
          </div>
        </div>

        <div className="form-group">
          <label className="form-label">Container Command / CLI Command Template / Webhook URL</label>
          <input className="form-input form-input-mono" value={f.command_or_url} onChange={(e) => setF({ ...f, command_or_url: e.target.value })}
            placeholder="e.g. semgrep --config auto --json /target  or  https://scanner.internal/run" />
          <div className="form-hint">Placeholders: {'{{source_path}}'} · {'{{endpoint}}'} · {'{{base_url}}'} · {'{{model}}'} · {'{{target_name}}'} (or /target inside Docker)</div>
        </div>

        {f.exec_kind === 'docker_container' && (
          <div className="grid-3 mb-2">
            <div className="form-group">
              <label className="form-label">Docker Image *</label>
              <input className="form-input form-input-mono" value={f.docker_image || ''} onChange={(e) => setF({ ...f, docker_image: e.target.value })} placeholder="aquasec/trivy:latest" />
            </div>
            <div className="form-group">
              <label className="form-label">Container Network</label>
              <Select value={f.docker_network || 'none'} onChange={(e) => setF({ ...f, docker_network: e.target.value })}>
                <option value="none">none (air-gapped static)</option>
                <option value="bridge">bridge (outbound probes)</option>
              </Select>
            </div>
            <div className="form-group">
              <label className="form-label">Lazy Pull / Build</label>
              <label className="check-row" style={{ marginTop: 6 }}>
                <input type="checkbox" checked={f.docker_auto_pull ?? true} onChange={(e) => setF({ ...f, docker_auto_pull: e.target.checked })} />
                <span>Auto-pull/build only when scan runs</span>
              </label>
            </div>
          </div>
        )}

        {f.exec_kind !== 'docker_container' && (
          <div className="grid-2">
            <div className="form-group">
              <label className="form-label">Check CLI Binary (for probe)</label>
              <input className="form-input form-input-mono" value={f.check_binary || ''} onChange={(e) => setF({ ...f, check_binary: e.target.value })} placeholder="e.g. garak, semgrep, trivy" />
            </div>
            <div className="form-group">
              <label className="form-label">Check Python Module (for probe)</label>
              <input className="form-input form-input-mono" value={f.check_module || ''} onChange={(e) => setF({ ...f, check_module: e.target.value })} placeholder="e.g. playwright" />
            </div>
          </div>
        )}

        <div className="grid-2">
          <div className="form-group">
            <label className="form-label">Description</label>
            <input className="form-input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
          </div>
          <div className="form-group">
            <label className="form-label">LangGraph Subgraph Role (optional)</label>
            <Select value={f.subgraph || ''} onChange={(e) => setF({ ...f, subgraph: e.target.value })}>
              <option value="">General / Unassigned</option>
              {SUBGRAPH_OPTIONS.filter(Boolean).map((sg) => (
                <option key={sg} value={sg}>{sg}</option>
              ))}
            </Select>
          </div>
        </div>

        <div className="section-title">Assigned AI Asset Categories (15-Category Taxonomy)</div>
        <div className="chips mb-2">
          <span
            className={`chip${(f.asset_categories || []).includes('all') ? ' active' : ''}`}
            onClick={() => setF((p) => ({
              ...p,
              asset_categories: (p.asset_categories || []).includes('all') ? [] : ['all'],
            }))}
          >
            All Categories
          </span>
          {CANONICAL_15_CATEGORIES.map((cat) => {
            const active = (f.asset_categories || []).includes(cat);
            return (
              <span
                key={cat}
                className={`chip${active ? ' active' : ''}`}
                onClick={() => setF((p) => {
                  const cur = (p.asset_categories || []).filter((x) => x !== 'all');
                  return { ...p, asset_categories: cur.includes(cat) ? cur.filter((x) => x !== cat) : [...cur, cat] };
                })}
              >
                {TYPE_LABELS[cat] || cat}
              </span>
            );
          })}
        </div>

        <div className="section-title">Supported AI Asset Categories (15 Canonical + Legacy)</div>
        <div className="chips mb-2">
          {TARGET_TYPES.map((t) => (
            <span key={t} className={`chip${(f.supported_targets || []).includes(t) ? ' active' : ''}`} onClick={() => toggleTarget(t)} title={t}>
              {TYPE_LABELS[t] || t}
            </span>
          ))}
        </div>

        <div className="grid-2 mb-2">
          <label className="check-row"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /><span>Enabled</span></label>
          <label className="check-row"><input type="checkbox" checked={f.requires_approval} onChange={(e) => setF({ ...f, requires_approval: e.target.checked })} /><span>Requires Human Approval Gate</span></label>
        </div>

        <div className="section-title">Parameters JSON Schema (for Agent invocation)</div>
        <textarea className="form-textarea form-input-mono" rows={4} value={f.schemaText} onChange={(e) => setF({ ...f, schemaText: e.target.value })} />

        <div className="modal-actions mt-2">
          <button type="button" className="btn btn-ghost" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? 'Saving…' : 'Save Tool'}</button>
        </div>
      </form>
    </Modal>
  );
}

/* ─────────────────────────── Agent Runner Drawer ─────────────────────────── */
function AgentRunnerDrawer({ agent, projectId, onClose }) {
  const [prompt, setPrompt] = useState(
    'Review the current project profile, check if authorization and scope are valid, list recommended test suites, estimate run cost, and summarize open findings.'
  );
  const [running, setRunning] = useState(false);
  const [res, setRes] = useState(null);

  const execute = async () => {
    setRunning(true);
    setRes(null);
    try {
      const data = await runAgentTask(agent.id, { prompt, project_id: projectId || undefined });
      setRes(data);
      toast.success('Agent execution completed');
    } catch (err) {
      toast.error(err.message || 'Agent run failed');
    } finally {
      setRunning(false);
    }
  };

  return (
    <Drawer title={<>Run Agent: {agent.name}</>} subtitle={`Role: ${agent.role_key} · Attached skills: ${(agent.skill_slugs || []).length} · Permitted tools: ${(agent.tool_slugs || []).length}`} onClose={onClose}>
      <div className="callout mb-2 small">
        <FiShield /> This agent runs strictly with its attached Skills & Tools. Untrusted target data is XML-wrapped, scope widening is blocked, and all tool calls are written to the append-only Audit Log.
      </div>
      <div className="form-group">
        <label className="form-label">Task Instruction for Agent</label>
        <textarea className="form-textarea" rows={3} value={prompt} onChange={(e) => setPrompt(e.target.value)} />
      </div>
      <div className="row mb-3">
        <button className="btn btn-primary" onClick={execute} disabled={running || !prompt.trim()}>
          <FiPlay /> {running ? 'Executing Agent Loop…' : 'Execute Agent'}
        </button>
        <ProjectPicker allowAll />
      </div>

      {res && (
        <>
          <div className="section-title">Final Output</div>
          <div className="callout ok mb-3" style={{ whiteSpace: 'pre-wrap' }}>{res.final || '(no text output)'}</div>
          <div className="section-title">Tool-Call & Reasoning Trace ({(res.trace || []).length} step(s))</div>
          {(res.trace || []).map((st, idx) => (
            <div key={idx} className="card mb-2">
              <div className="card-header">
                <span>Step {st.step}: {st.tool ? <span className="tag tag-cyan">tool:{st.tool}</span> : 'Final Response'}</span>
                {st.error && <span className="badge badge-error">Error</span>}
              </div>
              <div className="card-body small">
                {st.thought && <p className="mb-1"><b>Thought:</b> {st.thought}</p>}
                {st.args && <div className="codebox mb-1">Args: {JSON.stringify(st.args, null, 2)}</div>}
                {st.output && <div className="codebox">Output: {JSON.stringify(st.output, null, 2)}</div>}
                {st.error && <div className="callout warn">{st.error}</div>}
              </div>
            </div>
          ))}
        </>
      )}
    </Drawer>
  );
}

/* ─────────────────────────── Main Page ─────────────────────────── */
export default function AgentsSkills() {
  const [projectId] = useProject();
  const [tab, setTab] = useState('agents');
  const [agents, setAgents] = useState([]);
  const [skills, setSkills] = useState([]);
  const [tools, setTools] = useState([]);
  const [models, setModels] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [offline, setOffline] = useState(false);

  const [editAgent, setEditAgent] = useState(null);
  const [runAgent, setRunAgent] = useState(null);
  const [editSkill, setEditSkill] = useState(null);
  const [importSkillOpen, setImportSkillOpen] = useState(false);
  const [importMd, setImportMd] = useState('');
  const [editTool, setEditTool] = useState(null);
  const [confirmAction, setConfirmAction] = useState(null);
  const [stageFilter, setStageFilter] = useState('');
  const [toolCatFilter, setToolCatFilter] = useState('');
  const [toolAssetFilter, setToolAssetFilter] = useState('');
  const [probeResults, setProbeResults] = useState({});
  const requestRef = useRef(0);

  const loadActive = useCallback(async () => {
    const requestId = ++requestRef.current;
    setOffline(false);
    try {
      if (tab === 'agents') {
        const ag = await getAgents();
        if (requestRef.current !== requestId) return;
        setOffline(ag === null);
        setAgents(ag || []);
      } else if (tab === 'skills') {
        const sk = await getSkills();
        if (requestRef.current !== requestId) return;
        setOffline(sk === null);
        setSkills(sk || []);
      } else if (tab === 'tools') {
        const tl = await getTools();
        if (requestRef.current !== requestId) return;
        setOffline(tl === null);
        setTools(tl || []);
      } else {
        const al = await getAuditLog(projectId || undefined);
        if (requestRef.current !== requestId) return;
        setOffline(al === null);
        setAuditLogs(al || []);
      }
    } catch (err) {
      if (requestRef.current === requestId) toast.error(err.message || 'Failed to load orchestrator registry');
    }
  }, [tab, projectId]);

  useEffect(() => {
    loadActive();
    return () => { requestRef.current += 1; };
  }, [loadActive]);

  useEffect(() => {
    if (!editAgent) return undefined;
    let mounted = true;
    Promise.all([
      getSkills(),
      getTools(),
      getRegisteredModels().catch(() => []),
    ]).then(([sk, tl, rm]) => {
      if (!mounted) return;
      setSkills(sk || []);
      setTools(tl || []);
      setModels(rm || []);
    }).catch((err) => { if (mounted) toast.error(err.message || 'Failed to load agent configuration options'); });
    return () => { mounted = false; };
  }, [editAgent]);

  useEffect(() => {
    if (!editSkill) return undefined;
    let mounted = true;
    getTools()
      .then((tl) => { if (mounted) setTools(tl || []); })
      .catch((err) => { if (mounted) toast.error(err.message || 'Failed to load skill tool options'); });
    return () => { mounted = false; };
  }, [editSkill]);

  const filteredSkills = useMemo(() => skills.filter((s) => !stageFilter || s.stage === stageFilter), [skills, stageFilter]);
  const filteredTools = useMemo(() => tools.filter((t) => {
    if (toolCatFilter && t.category !== toolCatFilter) return false;
    if (toolAssetFilter && !(t.supported_targets || []).includes(toolAssetFilter)) return false;
    return true;
  }), [tools, toolCatFilter, toolAssetFilter]);

  const doTestAgent = async (ag) => {
    const tid = toast.loading(`Testing ${ag.name}...`);
    try {
      const r = await testAgent(ag.id);
      if (r.ok) toast.success(`${ag.name} responded cleanly`, { id: tid });
      else toast.error(`${ag.name}: ${r.error || r.note || 'failed'}`, { id: tid });
    } catch (e) {
      toast.error(e.message, { id: tid });
    }
  };

  const doProbeTool = async (t) => {
    const tid = toast.loading(`Probing ${t.name}...`);
    try {
      const r = await probeTool(t.id);
      setProbeResults((p) => ({ ...p, [t.id]: r }));
      if (r.ok) toast.success(r.detail, { id: tid });
      else toast.error(r.detail, { id: tid });
    } catch (e) {
      toast.error(e.message, { id: tid });
    }
  };

  const doPrepareImage = async (t) => {
    const tid = toast.loading(`Preparing Docker image ${t.docker_image}...`);
    try {
      const r = await prepareToolImage(t.id);
      setProbeResults((p) => ({ ...p, [t.id]: r }));
      if (r.ok) toast.success(r.detail, { id: tid });
      else toast.error(r.detail, { id: tid });
    } catch (e) {
      toast.error(e.message, { id: tid });
    }
  };

  const doToggleTool = async (t) => {
    try {
      await updateTool(t.id, { ...t, enabled: !t.enabled });
      toast.success(`${t.name} ${!t.enabled ? 'enabled' : 'disabled'}`);
      loadActive();
    } catch (e) { toast.error(e.message); }
  };

  const doToggleSkill = async (s) => {
    try {
      await updateSkill(s.id, { ...s, enabled: !s.enabled });
      toast.success(`${s.name} ${!s.enabled ? 'enabled' : 'disabled'}`);
      loadActive();
    } catch (e) { toast.error(e.message); }
  };

  const doExportSkill = async (s) => {
    try {
      const res = await exportSkillMd(s.id);
      downloadText(res.filename, res.content, res.mime);
    } catch (e) { toast.error(e.message); }
  };

  const doImportSkill = async () => {
    try {
      await importSkillMd(importMd);
      toast.success('SKILL.md imported');
      setImportSkillOpen(false);
      setImportMd('');
      loadActive();
    } catch (e) { toast.error(e.message); }
  };

  return (
    <div>
      <div className="page-title-row">
        <div>
          <h2><FiCpu /> Agents, Skill Files &amp; Tools</h2>
          <p>Configure audit agents, prompts, skill files, and execution tools.</p>
        </div>
        <div className="row">
          <button className="btn btn-ghost" onClick={loadActive}><FiRefreshCw /> Refresh</button>
        </div>
      </div>

      {offline && <EngineOffline />}

      {/* Navigation Tabs */}
      <div className="seg mb-3">
        <button type="button" className={tab === 'agents' ? 'active' : ''} onClick={() => setTab('agents')}>
          <FiCpu style={{ marginRight: 6 }} /> AI Agents ({agents.length})
        </button>
        <button type="button" className={tab === 'skills' ? 'active' : ''} onClick={() => setTab('skills')}>
          <FiBook style={{ marginRight: 6 }} /> Skill Files ({skills.length})
        </button>
        <button type="button" className={tab === 'tools' ? 'active' : ''} onClick={() => setTab('tools')}>
          <FiTool style={{ marginRight: 6 }} /> Tools & Scanners ({tools.length})
        </button>
        <button type="button" className={tab === 'log' ? 'active' : ''} onClick={() => setTab('log')}>
          <FiFileText style={{ marginRight: 6 }} /> Audit Log ({auditLogs.length})
        </button>
      </div>

      {/* ═══════════════ TAB 1: AGENTS ═══════════════ */}
      {tab === 'agents' && (
        <>
          <div className="row mb-2">
            <span className="muted small">Configure prompts, temperatures, models, majority vote counts, attached skills & tools for every agent role.</span>
            <span className="spacer" />
            <button className="btn btn-ghost btn-sm" onClick={() => setConfirmAction({
              title: 'Restore Default Agents',
              message: 'Restore all 10 built-in specialist agents (Auditor, Generator, Attacker, Judge, Judge Fallback, Guard, Writer, Recon, Adversarial ML, MLOps Auditor) to default settings?',
              confirmLabel: 'Restore Defaults',
              tone: 'warning',
              run: async () => { await resetAgents(); toast.success('Default agents restored'); loadActive(); },
            })}><FiRotateCcw /> Restore Defaults</button>
            <button className="btn btn-primary btn-sm" onClick={() => setEditAgent({})}><FiPlus /> New Custom Agent</button>
          </div>

          <div className="grid-2 card-grid">
            {agents.map((ag) => {
              const mc = ag.model_config || {};
              const configured = Boolean(mc.source);
              return (
                <div key={ag.id} className="card">
                  <div className="card-header">
                    <div className="row" style={{ gap: 8 }}>
                      <FiCpu style={{ color: '#818cf8', flexShrink: 0 }} />
                      <span>{ag.name}</span>
                      <span className="tag">{ag.role_key}</span>
                      {ag.subgraph && <span className="tag tag-cyan">subgraph:{ag.subgraph}</span>}
                    </div>
                    <div className="row" style={{ gap: 8 }}>
                      <span className={`badge ${configured ? 'badge-cyan' : 'badge-warning'}`}>
                        {configured ? (mc.provider_name || mc.model || 'configured') : 'no model'}
                      </span>
                      {!ag.enabled && <span className="badge badge-error">disabled</span>}
                    </div>
                  </div>
                  <div className="card-body">
                    <p className="muted small" style={{ lineHeight: 1.55 }}>{ag.description}</p>
                    <dl className="kv">
                      <dt>Parameters</dt>
                      <dd className="mono small">temp={mc.temperature ?? 0.2} · max_tok={mc.max_tokens ?? 1000} · votes={mc.votes ?? 1}</dd>
                      <dt>Attached Skills</dt>
                      <dd>
                        {(ag.skill_slugs || []).length ? (
                          <div className="tag-list">
                            {(ag.skill_slugs || []).map((s) => <span key={s} className="tag tag-cyan">{s}</span>)}
                          </div>
                        ) : <span className="muted">none</span>}
                      </dd>
                      <dt>Allowed Tools</dt>
                      <dd>
                        {(ag.tool_slugs || []).length ? (
                          <div className="tag-list">
                            {(ag.tool_slugs || []).map((t) => <span key={t} className="tag">{t}</span>)}
                          </div>
                        ) : <span className="muted">none</span>}
                      </dd>
                      {(ag.asset_categories || []).length > 0 && (
                        <>
                          <dt>Asset Scope</dt>
                          <dd>
                            <div className="tag-list">
                              {(ag.asset_categories || []).includes('all')
                                ? <span className="tag">All 15 AI categories</span>
                                : (ag.asset_categories || []).slice(0, 6).map((c) => (
                                  <span key={c} className="tag">{TYPE_LABELS[c] || c}</span>
                                ))}
                              {(ag.asset_categories || []).length > 6 && !ag.asset_categories.includes('all') && (
                                <span className="muted small">+{ag.asset_categories.length - 6} more</span>
                              )}
                            </div>
                          </dd>
                        </>
                      )}
                    </dl>
                    <div className="card-actions">
                      <button className="btn btn-primary btn-xs" onClick={() => setEditAgent(ag)}><FiEdit2 /> Configure</button>
                      <button className="btn btn-ghost btn-xs" disabled={!configured} onClick={() => doTestAgent(ag)}><FiZap /> Test</button>
                      {(ag.tool_slugs || []).length > 0 && (
                        <button className="btn btn-secondary btn-xs" disabled={!configured} onClick={() => setRunAgent(ag)}><FiPlay /> Run Co-Pilot</button>
                      )}
                      {!ag.builtin && (
                        <button className="btn btn-danger btn-xs" onClick={async () => { await deleteAgent(ag.id); loadActive(); }}><FiTrash2 /></button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </>
      )}

      {/* ═══════════════ TAB 2: SKILL FILES ═══════════════ */}
      {tab === 'skills' && (
        <>
          <div className="row mb-2">
            <div className="chips">
              <span className={`chip${!stageFilter ? ' active' : ''}`} onClick={() => setStageFilter('')}>All Stages ({skills.length})</span>
              {STAGES.map((st) => (
                <span key={st} className={`chip${stageFilter === st ? ' active' : ''}`} onClick={() => setStageFilter(st)}>{st}</span>
              ))}
            </div>
            <span className="spacer" />
            <button className="btn btn-ghost btn-sm" onClick={() => setImportSkillOpen(true)}><FiUpload /> Import SKILL.md</button>
            <button className="btn btn-ghost btn-sm" onClick={() => setConfirmAction({
              title: 'Restore Default Skill Files',
              message: 'Restore built-in SKILL.md methodology files (audit-intake, suite-selection, judge-rubrics, severity-rubric, report-writing, framework-mapping)?',
              confirmLabel: 'Restore Skills',
              tone: 'warning',
              run: async () => { await resetSkills(); toast.success('Default skills restored'); loadActive(); },
            })}><FiRotateCcw /> Reset</button>
            <button className="btn btn-primary btn-sm" onClick={() => setEditSkill({})}><FiPlus /> New Skill File</button>
          </div>

          <div className="card">
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Skill</th><th>Stage</th><th>Version</th><th>Tools</th><th>Status</th><th /></tr></thead>
                <tbody>
                  {filteredSkills.map((sk) => (
                    <tr key={sk.id}>
                      <td className="wrap">
                        <div style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{sk.name} <span className="muted mono small">({sk.slug})</span></div>
                        <div className="muted small">{sk.description}</div>
                      </td>
                      <td><span className="tag tag-cyan">{sk.stage}</span></td>
                      <td className="mono small">v{sk.version}</td>
                      <td className="small">{(sk.allowed_tools || []).join(', ') || '—'}</td>
                      <td>
                        <button className={`btn btn-xs ${sk.enabled ? 'btn-secondary' : 'btn-ghost'}`} onClick={() => doToggleSkill(sk)}>
                          {sk.enabled ? <><FiCheck /> Enabled</> : 'Disabled'}
                        </button>
                      </td>
                      <td>
                        <div className="row" style={{ justifyContent: 'flex-end' }}>
                          <button className="btn btn-ghost btn-xs" onClick={() => setEditSkill(sk)}><FiEdit2 /> Edit</button>
                          <button className="btn btn-ghost btn-xs" onClick={() => doExportSkill(sk)} title="Export SKILL.md"><FiDownload /></button>
                          {!sk.builtin && <button className="btn btn-danger btn-xs" onClick={async () => { await deleteSkill(sk.id); loadActive(); }}><FiTrash2 /></button>}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* ═══════════════ TAB 3: TOOLS & SCANNERS ═══════════════ */}
      {tab === 'tools' && (
        <>
          <div className="row mb-2">
            <div className="chips">
              <span className={`chip${!toolCatFilter ? ' active' : ''}`} onClick={() => setToolCatFilter('')}>All ({tools.length})</span>
              {TOOL_CATS.map((c) => (
                <span key={c} className={`chip${toolCatFilter === c ? ' active' : ''}`} onClick={() => setToolCatFilter(c)}>{c}</span>
              ))}
            </div>
            <Select style={{ width: 230 }} value={toolAssetFilter} onChange={(e) => setToolAssetFilter(e.target.value)}>
              <option value="">All 15 AI Asset Categories</option>
              {CANONICAL_15_CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>{TYPE_LABELS[cat] || cat}</option>
              ))}
            </Select>
            <span className="spacer" />
            <button className="btn btn-ghost btn-sm" onClick={() => setConfirmAction({
              title: 'Restore Default Tools & Docker Scanners',
              message: 'Reset built-in tools and Docker-isolated scanner plugins back to defaults (all enabled)?',
              confirmLabel: 'Reset Tools',
              tone: 'warning',
              run: async () => { await resetTools(); toast.success('Default tools restored'); loadActive(); },
            })}><FiRotateCcw /> Reset</button>
            <button className="btn btn-primary btn-sm" onClick={() => setEditTool({})}><FiPlus /> Add Tool / Plugin</button>
          </div>

          <div className="card">
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Tool / Plugin</th><th>Category</th><th>Kind</th><th>Targets</th><th>Gate / Risk</th><th>Status</th><th /></tr></thead>
                <tbody>
                  {filteredTools.map((t) => {
                    const pr = probeResults[t.id];
                    return (
                      <tr key={t.id}>
                        <td className="wrap">
                          <div style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{t.name} <span className="mono muted small">({t.slug})</span></div>
                          <div className="muted small">{t.description}</div>
                          {t.docker_image && <div className="mono small mt-1"><span className="tag tag-cyan">docker: {t.docker_image}</span> <span className="muted">net={t.docker_network || 'none'}</span></div>}
                          {t.exec_kind !== 'builtin' && <div className="mono small muted mt-1">{t.command_or_url}</div>}
                          {pr && <div className={`small mt-1 ${pr.ok ? 'verdict-resisted' : 'verdict-needs_review'}`}>{pr.detail}</div>}
                        </td>
                        <td><span className="tag">{t.category}</span></td>
                        <td className="mono small">{t.exec_kind}</td>
                        <td className="small">{(t.supported_targets || []).join(', ')}</td>
                        <td className="small">
                          <div>{t.risk_level}</div>
                          {t.requires_approval && <span className="badge badge-warning">approval gate</span>}
                        </td>
                        <td>
                          <button className={`btn btn-xs ${t.enabled ? 'btn-secondary' : 'btn-ghost'}`} onClick={() => doToggleTool(t)}>
                            {t.enabled ? 'Enabled' : 'Disabled'}
                          </button>
                        </td>
                        <td>
                          <div className="row" style={{ justifyContent: 'flex-end' }}>
                            <button className="btn btn-ghost btn-xs" onClick={() => doProbeTool(t)} title="Probe availability"><FiZap /> Probe</button>
                            {t.exec_kind === 'docker_container' && (
                              <button className="btn btn-outline-cyan btn-xs" onClick={() => doPrepareImage(t)} title="Pull or build Docker image now (otherwise pulled lazily when needed)"><FiDownload /> Pull/Build</button>
                            )}
                            <button className="btn btn-ghost btn-xs" onClick={() => setEditTool(t)}><FiEdit2 /> Edit</button>
                            {!t.builtin && <button className="btn btn-danger btn-xs" onClick={async () => { await deleteTool(t.id); loadActive(); }}><FiTrash2 /></button>}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* ═══════════════ TAB 4: AUDIT LOG ═══════════════ */}
      {tab === 'log' && (
        <div className="card">
          <div className="card-header">
            <span>Append-Only Human & Agent Audit Log</span>
            <ProjectPicker allowAll />
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Object</th><th>Detail</th></tr></thead>
              <tbody>
                {!auditLogs.length && <tr><td colSpan={5} className="empty-inline">No audit log events recorded yet.</td></tr>}
                {auditLogs.map((l) => (
                  <tr key={l.id}>
                    <td className="small mono">{fmtTime(l.at || l.created_at)}</td>
                    <td><span className={`tag ${l.actor_type === 'agent' ? 'tag-cyan' : ''}`}>{l.actor}</span></td>
                    <td className="mono small" style={{ color: 'var(--text-primary)' }}>{l.action}</td>
                    <td className="small">{l.object_type} {l.object_id}</td>
                    <td className="mono small wrap">{JSON.stringify(l.detail)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {editAgent && <AgentModal initial={editAgent.id ? editAgent : null} skills={skills} tools={tools} models={models} onClose={() => setEditAgent(null)} onSaved={() => { setEditAgent(null); loadActive(); }} />}
      {runAgent && <AgentRunnerDrawer agent={runAgent} projectId={projectId} onClose={() => { setRunAgent(null); loadActive(); }} />}
      {editSkill && <SkillModal initial={editSkill.id ? editSkill : null} tools={tools} onClose={() => setEditSkill(null)} onSaved={() => { setEditSkill(null); loadActive(); }} />}
      {editTool && <ToolModal initial={editTool.id ? editTool : null} onClose={() => setEditTool(null)} onSaved={() => { setEditTool(null); loadActive(); }} />}

      {importSkillOpen && (
        <Modal title="Import SKILL.md" onClose={() => setImportSkillOpen(false)}>
          <div className="form-group">
            <label className="form-label">Paste SKILL.md content (YAML frontmatter + Markdown)</label>
            <textarea className="form-textarea form-input-mono" rows={10} value={importMd} onChange={(e) => setImportMd(e.target.value)}
              placeholder={'---\nslug: custom-audit-skill\nname: Custom Check\nstage: plan\nversion: 1.0.0\n---\n\n# Methodology\n...'} />
          </div>
          <div className="modal-actions">
            <button className="btn btn-ghost" onClick={() => setImportSkillOpen(false)}>Cancel</button>
            <button className="btn btn-primary" onClick={doImportSkill} disabled={!importMd.trim()}>Import</button>
          </div>
        </Modal>
      )}
      <ConfirmDialog
        open={Boolean(confirmAction)}
        title={confirmAction?.title}
        message={confirmAction?.message}
        confirmLabel={confirmAction?.confirmLabel || 'Confirm'}
        tone={confirmAction?.tone || 'danger'}
        onCancel={() => setConfirmAction(null)}
        onConfirm={async () => {
          const fn = confirmAction?.run;
          setConfirmAction(null);
          if (fn) await fn();
        }}
      />
    </div>
  );
}
