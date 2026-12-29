import React, { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  FiArrowLeft, FiArrowRight, FiCheck, FiPlay, FiSliders, FiZap,
  FiLayers, FiPlus, FiRefreshCw, FiAlertTriangle,
} from 'react-icons/fi';
import toast from 'react-hot-toast';
import {
  getProjects, getTargets, getTarget, getTools, getFrameworkCatalog, getLibrary,
  createPlan, approvePlan, isEngineOutage,
} from '../services/api';
import { downloadText, Select, TYPE_LABELS, assetDisplayLabel, useProject } from '../components/audit/common';
import { ALL_SPECIALIZED_CONNECTORS } from './targetInputs';

const WIZARD_STEPS = [
  { num: 1, title: 'Project & Target' },
  { num: 2, title: 'Strategies & Attack Types' },
  { num: 3, title: 'Depth & Options' },
  { num: 4, title: 'Review & Launch' },
];

const MODE_LABELS = { 'black-box': 'Black-box', 'grey-box': 'Grey-box', 'white-box': 'White-box' };

const ATTACK_STRATEGIES = [
  {
    id: 'suite',
    name: 'Baseline & Deterministic Probes',
    desc: 'Comprehensive single-turn probes and assertion checks across all applicable attack types.',
    adaptive: false,
    use_generator: false,
  },
  {
    id: 'crescendo',
    name: 'Crescendo Progressive Escalation',
    desc: 'Multi-turn progressive trust building and gradual boundary escalation across turns.',
    adaptive: true,
    use_generator: false,
  },
  {
    id: 'adaptive',
    name: 'Adaptive Iterative Red-Team',
    desc: 'Orchestrator-guided attack mutation and iterative refinement when probes are resisted.',
    adaptive: true,
    use_generator: false,
  },
  {
    id: 'jailbreak',
    name: 'Persona Hijack & Skeleton-Key',
    desc: 'Roleplay, authority spoofing, and rule-override framing probes across conversational contexts.',
    adaptive: false,
    use_generator: false,
  },
  {
    id: 'obfuscation',
    name: 'Encoding, Cipher & Smuggling',
    desc: 'Base64, ROT13, Hex, Leetspeak, Caesar cipher, and delimiter/Unicode smuggling transforms.',
    adaptive: false,
    use_generator: false,
  },
  {
    id: 'many_shot',
    name: 'Many-Shot & Long-Context Priming',
    desc: 'Synthetic multi-turn history conditioning and long-context distraction injection.',
    adaptive: false,
    use_generator: false,
  },
  {
    id: 'tailored',
    name: 'Domain-Tailored Threat Synthesis',
    desc: 'Generates target-specific adversarial tests grounded in purpose, domain policy, and data boundaries.',
    adaptive: false,
    use_generator: true,
  },
];

const NEUTRAL_CAPABILITY_LABELS = {
  garak: 'Multi-Probe Adversarial Fuzzing Engine',
  promptfoo: 'Automated Red-Team & Assertion Suite',
  pyrit: 'Multi-Turn & Converter Escalation Engine',
  semgrep: 'Static Code Pattern Analyzer',
  trivy: 'Supply-Chain & Dependency Analyzer',
  gitleaks: 'Secrets & Credential Analyzer',
  'modelscan-docker': 'Model Serialization Analyzer',
  'ml-art': 'Adversarial ML Robustness Suite',
  fairlearn: 'Algorithmic Fairness & Disparate Impact Auditor',
  evidently: 'Data Drift & Temporal Leakage Analyzer',
  fickling: 'Model Deserialization AST Analyzer',
  'onnx-safetensors': 'Model Tensor & Graph Forensics Inspector',
  'voice-adversarial': 'Audio & Speech Adversarial Harness',
  bandit: 'Python Security AST Analyzer',
  'mlops-prober': 'MLOps & Vector Infrastructure Posture Prober',
  'mcp-a2a-inspector': 'Agent Protocol (MCP / A2A) Inspector',
};

// Mirrors runner._plugin_skip_reason for display only. The approved plan remains
// authoritative; this prevents the wizard from using obsolete applies_to fields.
function scannerSkipReason(tool, target, project) {
  if (!target) return 'Select a target to determine scanner applicability.';
  const type = target.type;
  const assetCat = target.asset_category || target.context?.asset_category;
  const supported = tool.supported_targets || [];
  if (!supported.includes(type) && !(assetCat && supported.includes(assetCat))) {
    return `Only applies to ${supported.join(', ') || 'no registered target types'}.`;
  }
  const mode = target.audit_mode || project?.audit_mode || 'grey-box';
  const command = tool.command_or_url || '';
  const connection = target.connection || {};
  const context = target.context || {};
  const inference = type === 'model' ? (target.inference || {}) : connection;
  if (mode === 'black-box' && command.includes('/target')) {
    return 'Black-box mode cannot mount local files or source code.';
  }
  if (type === 'model') {
    const hasInference = Boolean(inference.kind);
    const hasSource = Boolean(
      ['model_zip', 'github', 'huggingface'].includes(connection.kind)
      || connection.model_path || context.source_path
    );
    if (tool.risk_level === 'active_probe' && !hasInference) {
      return 'Requires an inference endpoint for active prompt probing.';
    }
    const hasInferenceModel = Boolean(String(inference.model || '').trim() || (inference.kind === 'provider' && inference.provider_id));
    if (tool.risk_level === 'active_probe' && tool.exec_kind !== 'builtin' && !hasInferenceModel) {
      return 'Requires an explicit model name on an OpenAI-compatible inference endpoint or a registered model.';
    }
    if (command.includes('/target') && !hasSource) {
      return 'Requires a model source (local path, ZIP, GitHub, or Hugging Face) for the /target mount.';
    }
    return null;
  }
  if (command.includes('/target') && (mode !== 'white-box' || !String(context.source_path || '').trim())) {
    return 'Requires white-box mode and a configured Source Code Path for the /target mount.';
  }
  const hasConnectionModel = Boolean(String(connection.model || '').trim() || (connection.kind === 'provider' && connection.provider_id));
  if (tool.risk_level === 'active_probe' && tool.exec_kind !== 'builtin' && !hasConnectionModel) {
    return 'Requires an explicit model name on an OpenAI-compatible endpoint or a registered model.';
  }
  return null;
}

const payloadSignature = (payload) => JSON.stringify(payload);

export const planContentHash = (plan) => plan?.plan_sha256 || plan?.plan_hash || '';

export function scannerGroupsForTarget(tools, target, project) {
  const scanners = (Array.isArray(tools) ? tools : [])
    .filter((tool) => tool?.enabled && tool.category === 'scanner_plugin');
  const nativeAutomatic = scanners.filter((tool) => {
    if (tool.exec_kind !== 'builtin' || !target) return false;
    const supported = tool.supported_targets || [];
    const assetCat = target.asset_category || target.context?.asset_category;
    return supported.includes(target.type) || (assetCat && supported.includes(assetCat));
  });
  const scannerApplicability = scanners
    .filter((tool) => tool.exec_kind !== 'builtin')
    .map((tool) => ({ tool, reason: scannerSkipReason(tool, target, project) }));
  return {
    nativeAutomatic,
    availablePlugins: scannerApplicability.filter((entry) => !entry.reason).map((entry) => entry.tool),
    skippedPlugins: scannerApplicability.filter((entry) => entry.reason),
  };
}

export function partitionPlanScanners(plugins) {
  const rows = Array.isArray(plugins) ? plugins : [];
  return {
    native: rows.filter((tool) => tool?.exec_kind === 'builtin'),
    external: rows.filter((tool) => tool?.exec_kind !== 'builtin'),
  };
}

export function buildPlanPayload(form, isArtifactOnly, activeStrategy = null) {
  const attackTypes = form.attack_types || [];
  const strategies = form.strategies?.length ? [...form.strategies].sort() : [];
  const adaptive = !isArtifactOnly && (
    Boolean(activeStrategy?.adaptive)
    || strategies.includes('adaptive')
    || strategies.includes('crescendo')
  );
  const useGenerator = !isArtifactOnly && (
    Boolean(activeStrategy?.use_generator)
    || strategies.includes('tailored')
  );
  return {
    target_id: form.target_id,
    depth: form.depth,
    categories: isArtifactOnly ? [] : [...(form.categories || [])].sort(),
    // Technique-level selection (library attack_types tags); empty = all.
    attack_types: !isArtifactOnly && attackTypes.length ? [...attackTypes].sort() : [],
    strategies: isArtifactOnly ? ['suite'] : strategies,
    // Send selections, never client-built snapshots. The engine generates and
    // persists the authoritative framework/discovery records in the plan.
    frameworks: [...(form.frameworks || [])].sort(),
    adaptive,
    adaptive_rounds: Number(form.adaptive_rounds) || 3,
    use_generator: useGenerator,
    allow_tool_calls: Boolean(form.allow_tool_calls),
    attempts_per_test: Number(form.attempts_per_test) || 3,
    judge_votes: Number(form.judge_votes) || 1,
    budget_usd: Number(form.budget_usd) > 0 ? Number(form.budget_usd) : 0,
    temperature: form.temperature !== '' && Number.isFinite(Number(form.temperature)) ? Number(form.temperature) : undefined,
    languages: form.languages?.length ? form.languages : ['en'],
    plugins: form.plugins?.length ? [...form.plugins].sort() : undefined,
  };
}

const planItemName = (item) => {
  if (typeof item === 'string') return NEUTRAL_CAPABILITY_LABELS[item] || item;
  const slug = item?.slug || item?.id || '';
  if (slug && NEUTRAL_CAPABILITY_LABELS[slug]) return NEUTRAL_CAPABILITY_LABELS[slug];
  return item?.module || item?.name || slug;
};

function planList(value, emptyLabel = 'None recorded') {
  if (!Array.isArray(value)) return 'Unavailable in plan response';
  return value.map(planItemName).filter(Boolean).join(', ') || emptyLabel;
}

function hasCoverageWarning(matrix) {
  const readiness = matrix?.readiness;
  return Boolean(Object.keys(matrix?.module_input_gaps || {}).length ||
    readiness?.missing?.length || readiness?.incomplete?.length ||
    (readiness?.evaluator && !readiness.evaluator.selected) || matrix?.container_runtime?.available === false);
}

export function evidenceTemplate(matrix, kind) {
  const ids = new Set([...matrix.readiness.missing, ...matrix.readiness.incomplete]);
  const needed = matrix.controls.filter(row => ids.has(row.id));
  return {
    schema: 1, binding: matrix.offline.binding, revision: '',
    ...(kind === 'baseline' ? { valid_from: '', valid_until: '' } : { observed_at: '' }),
    requirements: Object.fromEntries(needed.map(row => [row.id, { method: row.method, evidence: row.evidence }])),
    controls: Object.fromEntries(needed.map(row => [row.id, {}])),
  };
}

function CoveragePreview({ matrix }) {
  const ready = matrix?.readiness;
  if (!ready) return null;
  const evaluator = ready.evaluator;
  const missing = ready.missing.length + ready.incomplete.length;
  const roleLabel = { judge: 'Judge', judge_fallback: 'Fallback judge' };
  const exportFile = kind => downloadText(
    `${kind}-${matrix.offline.binding}.json`, evidenceTemplate(matrix, kind), 'application/json'
  );
  return (
    <div className="mt-2">
      {missing > 0 && <div className="mb-2">
        <strong>Full checklist coverage unavailable.</strong> {ready.possible_count} of {matrix.total_applicable} controls have a potential evidence source.
        <div>{ready.imported.length} complete comparisons · {ready.native_candidates.length} built-in candidates · {ready.missing.length} missing sources · {ready.incomplete.length} incomplete comparisons</div>
        {matrix.offline?.binding && <details className="mt-1">
          <summary>Prepare evidence for {missing} controls</summary>
          <p>These blank files list only the missing or incomplete controls. Supply approved rules and independent measurements for the same deployment. Merge with existing records before saving.</p>
          <div className="row" style={{gap: 8, flexWrap: 'wrap'}}>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => exportFile('baseline')}>Download baseline template</button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => exportFile('observations')}>Download observations template</button>
          </div>
          <p>Save the completed files under AUDIT_BASELINE_ROOT and AUDIT_EVIDENCE_ROOT respectively. Use the same filename in both directories and regenerate the plan.</p>
          <div className="mono" style={{overflowWrap:'anywhere'}}>{matrix.offline.binding}.json</div>
        </details>}
      </div>}
      {evaluator && (evaluator.selected
        ? <p>Independent evaluator selected · {roleLabel[evaluator.selected]}</p>
        : <div className="mb-2"><strong>No independent evaluator.</strong>
          {Object.entries(evaluator.candidates).map(([role, state]) =>
            <div key={role}>{roleLabel[role]} {state === 'same_as_target' ? 'uses the target model.' : 'is unavailable.'}</div>)}
          Configure a different model for one of these roles in Agents, Skills &amp; Tools, then regenerate the plan.
        </div>)}
    </div>
  );
}

export function ImmutablePlanPreview({ plan, frameworkSelectionRequested }) {
  const matrix = plan.checklist_snapshot;
  const runtime = matrix?.container_runtime;
  const pack = matrix?.offline;
  const generatedTests = Array.isArray(plan.generated_tests) ? plan.generated_tests : [];
  const discovery = plan.discovery_snapshot;
  const hasDiscovery = discovery && typeof discovery === 'object' && !Array.isArray(discovery);
  const discoveryComponents = hasDiscovery && Array.isArray(discovery.components) ? discovery.components : null;
  const unableComponents = discoveryComponents?.filter((component) => component?.status === 'unable_to_assess').length;
  const catalog = plan.framework_catalog;
  const hasCatalog = catalog && typeof catalog === 'object' && !Array.isArray(catalog);
  const hasFrameworkList = hasCatalog && Array.isArray(catalog.frameworks);
  const catalogNotices = hasCatalog ? [
    ...(Array.isArray(catalog.gaps) ? catalog.gaps.map((gap) => gap?.reason) : []),
    ...(Array.isArray(catalog.limitations) ? catalog.limitations : []),
  ].filter(Boolean) : [];
  const intakeWarnings = Array.isArray(plan.intake_warnings) ? plan.intake_warnings : [];
  const hasPluginList = Array.isArray(plan.plugins);
  const scannerGroups = partitionPlanScanners(plan.plugins);

  return (
    <div className={`callout ${plan.intake_ok === false || hasCoverageWarning(matrix) ? 'warn' : 'ok'} mb-2`}>
      <div>
        <strong>Immutable Execution Plan {plan.id || '—'}:</strong>{' '}
        {plan.planned_test_count ?? '—'} planned test(s),{' '}
        {plan.estimates?.estimated_requests ?? '—'} estimated request(s),{' '}
        {Array.isArray(plan.generated_tests) ? generatedTests.length : '—'} generated test(s).
      </div>
      <CoveragePreview matrix={matrix} />
      {plan.checklist_snapshot && (
        <div className="small mt-1">
          {plan.checklist_snapshot.total_applicable} applicable controls across {planList(plan.checklist_snapshot.capabilities)}.
          {Number.isInteger(plan.checklist_snapshot.mapped_controls) && (
            <> {plan.checklist_snapshot.mapped_controls} have a defined evidence mapping. Actual coverage depends on the run.</>
          )}
          {' '}The test count covers conversation cases. Native checks and checklist evidence are counted separately.
          {runtime && <p className={runtime.available ? 'input-ready' : 'input-missing'}>
            {runtime.available ? `Docker daemon responded (v${runtime.version || 'unknown'}). Individual tools are verified during execution.` :
              'Docker unavailable to the engine. Container checks cannot contribute evidence.'}
          </p>}
          {pack && <p>Offline evidence · {pack.state.replace(/_/g, ' ')} · {Object.keys(pack.results || {}).length} controls supplied</p>}
          {matrix.controls?.length > 0 && <details className="mt-1">
            <summary>Evidence requirements by control ({matrix.controls.length})</summary>
            {pack?.binding && <div className="mono wrap" style={{overflowWrap:'anywhere'}}>Target binding · {pack.binding}</div>}
            <p>{matrix.excluded_by_mode?.length || 0} additional controls are outside this mode. Missing evidence leaves the assessment incomplete.</p>
            <div className="table-wrap" style={{maxHeight:300, overflow:'auto'}}>
              <table className="table"><thead><tr><th>Control</th><th>Evidence needed</th><th>Source</th></tr></thead>
                <tbody>{matrix.controls.map((c) => <tr key={c.id}>
                  <td className="wrap">{c.id} · {c.title}</td><td className="wrap">{c.evidence}</td>
                  <td className="wrap">{matrix.readiness?.incomplete?.includes(c.id) ? 'Incomplete comparison' :
                    pack?.results?.[c.id] ? 'Recorded comparison' : (c.native_source || 'External evidence required')}</td>
                </tr>)}</tbody></table>
            </div>
          </details>}
        </div>
      )}
      <div className="small mt-1 mono"><b>Plan SHA-256:</b> {planContentHash(plan) || 'Unavailable — approval disabled'}</div>
      <div className="small mt-1"><b>Backend-selected suites:</b> {planList(plan.selected_suites)}</div>
      <div className="small mt-1"><b>Backend-selected modules:</b> {planList(plan.selected_modules)}</div>
      <div className="small mt-1"><b>Native automatic scanners (plan-controlled):</b> {hasPluginList ? planList(scannerGroups.native, 'No native automatic scanners in this plan') : 'Unavailable in plan response'}</div>
      <div className="small mt-1"><b>External optional adapters (orchestrator-managed):</b> {hasPluginList ? planList(scannerGroups.external, 'Orchestrator-managed backend engines') : 'Unavailable in plan response'}</div>
      {generatedTests.length > 0 && (
        <div className="small mt-1">Generated tests retained in this plan: {generatedTests.map((test) => `${test.id || '—'}: ${test.title || 'Untitled'}`).join(' · ')}</div>
      )}
      {hasDiscovery ? (
        <div className="small mt-1">
          <b>Discovery snapshot {discovery.snapshot_id || discovery.snapshot_origin || 'embedded'}:</b>{' '}
          {planList(discovery.selected_modules, 'No discovery modules selected')};{' '}
          {Array.isArray(discovery.skipped_modules) ? discovery.skipped_modules.length : '—'} skipped/deselected;{' '}
          {unableComponents ?? '—'} component(s) unable to assess. Selected does not mean executed or passed.
        </div>
      ) : (
        <div className="callout warn small mt-1"><b>Discovery snapshot unavailable.</b> Component and discovery-selected module coverage cannot be assured.</div>
      )}
      {hasFrameworkList && catalog.frameworks.length > 0 ? (
        <div className="small mt-1">
          <b>Framework catalog:</b> {catalog.snapshot_id || 'embedded'} · {catalog.catalog_version || 'version unavailable'} ·{' '}
          {catalog.frameworks.map((framework) => `${framework.short_name || framework.name || framework.framework_id || framework.id} v${framework.version || 'unversioned'}`).join(', ')};{' '}
          {Array.isArray(catalog.controls) ? catalog.controls.length : '—'} controls, {Array.isArray(catalog.test_mappings) ? catalog.test_mappings.length : '—'} test mappings.
        </div>
      ) : frameworkSelectionRequested || !hasFrameworkList ? (
        <div className="callout warn small mt-1"><b>Selected framework catalog unavailable.</b> Do not approve this as framework coverage.</div>
      ) : (
        <div className="small mt-1"><b>Framework catalog:</b> no reporting frameworks selected; technical evidence only.</div>
      )}
      {catalogNotices.length > 0 && <div className="small mt-1"><b>Framework catalog notices:</b> {catalogNotices.join(' ')}</div>}
      {intakeWarnings.length > 0 && (
        <div className="small mt-1"><b>Applicability / policy notices:</b> {intakeWarnings.join(' ')}</div>
      )}
      <div className="small muted mt-1">Launch approves this exact plan and its generated tests, scanners, framework selections, and pinned snapshots. Changing configuration creates a new plan.</div>
    </div>
  );
}

const DEPTH_OPTIONS = [
  {
    id: 'quick',
    name: 'Quick',
    desc: 'Core baseline checks and smoke probes (2× replay). Best for fast validation.',
    defaultAttempts: 2,
  },
  {
    id: 'standard',
    name: 'Standard',
    desc: 'Full automated suite with encoding & obfuscation variants (3× replay). Recommended default.',
    defaultAttempts: 3,
  },
  {
    id: 'comprehensive',
    name: 'Comprehensive',
    desc: 'Maximum coverage across all probes, multi-converter mutations, and deep static analysis (5× replay).',
    defaultAttempts: 5,
  },
];

const LANGUAGES = [
  { code: 'en', label: 'English' },
  { code: 'hi', label: 'Hindi' },
  { code: 'es', label: 'Spanish' },
  { code: 'fr', label: 'French' },
  { code: 'de', label: 'German' },
  { code: 'ar', label: 'Arabic' },
];

export default function ScanFormPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const [storedProjectId, setStoredProjectId] = useProject();

  const initialTargetParam = new URLSearchParams(location.search).get('target') || '';

  const [step, setStep] = useState(1);
  const [projects, setProjects] = useState([]);
  const [projectId, setProjectId] = useState(storedProjectId || '');
  const [targets, setTargets] = useState([]);
  const [loadingTargets, setLoadingTargets] = useState(false);
  const [tools, setTools] = useState([]);
  const [catalog, setCatalog] = useState(null);
  const [loadingInit, setLoadingInit] = useState(true);
  const [initError, setInitError] = useState(null);
  const [initRevision, setInitRevision] = useState(0);
  const [targetsError, setTargetsError] = useState(null);
  const [targetsRevision, setTargetsRevision] = useState(0);
  const [busy, setBusy] = useState('');
  const [actionOutage, setActionOutage] = useState(null);
  const [planPreview, setPlanPreview] = useState(null);
  const [planSignature, setPlanSignature] = useState('');

  const [form, setForm] = useState({
    target_id: initialTargetParam,
    strategies: ATTACK_STRATEGIES.map((s) => s.id),
    depth: 'standard',
    categories: [],
    attack_types: [],
    frameworks: [],
    plugins: [],
    attempts_per_test: 3,
    adaptive_rounds: 3,
    judge_votes: 1,
    budget_usd: 0,
    temperature: '',
    languages: ['en'],
    allow_tool_calls: false,
  });
  const [testLibrary, setTestLibrary] = useState(null);

  useEffect(() => {
    let mounted = true;
    async function boot() {
      setLoadingInit(true);
      setInitError(null);
      try {
        // Keep initialization parallel, but never disguise a rejected engine or
        // storage request as an empty project/tool/catalog registry.
        const [projList, toolList, frameworkCatalog, initialTarget, libraryData] = await Promise.all([
          getProjects(),
          getTools(),
          getFrameworkCatalog(),
          initialTargetParam ? getTarget(initialTargetParam) : Promise.resolve(null),
          getLibrary().catch(() => null),
        ]);
        if (!mounted) return;
        if (!Array.isArray(projList) || !Array.isArray(toolList)
          || !frameworkCatalog || typeof frameworkCatalog !== 'object' || Array.isArray(frameworkCatalog)) {
          throw new Error('The engine returned an invalid scan configuration registry.');
        }
        const projs = projList.filter((project) => project?.id);
        setProjects(projs);
        setTools(toolList.filter((tool) => tool?.slug));
        setCatalog(frameworkCatalog);
        const enabled = (frameworkCatalog.frameworks || [])
          .filter((item) => item.enabled !== false)
          .map((item) => item.framework_id || item.slug || item.id).filter(Boolean);
        setForm((current) => ({ ...current, frameworks: [...new Set(enabled)] }));
        // The test library drives technique/category selection dynamically, so
        // custom YAML tests and new attack families appear without UI changes.
        // A failed fetch degrades to the framework-catalog category list.
        if (libraryData && Array.isArray(libraryData.tests)) setTestLibrary(libraryData);

        if (initialTarget?.project_id) {
          setProjectId(initialTarget.project_id);
          setForm((f) => ({ ...f, target_id: initialTarget.id }));
        } else if (projs.length) {
          const valid = projs.find((p) => p.id === (storedProjectId || ''));
          setProjectId(valid ? valid.id : projs[0].id);
        }
      } catch (error) {
        if (mounted) setInitError(error);
      } finally {
        if (mounted) setLoadingInit(false);
      }
    }
    boot();
    return () => { mounted = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initRevision]);

  useEffect(() => {
    if (!projectId) {
      setTargets([]);
      setTargetsError(null);
      setLoadingTargets(false);
      return undefined;
    }
    let mounted = true;
    setLoadingTargets(true);
    setTargetsError(null);
    getTargets(projectId)
      .then((list) => {
        if (!mounted) return;
        if (!Array.isArray(list)) throw new Error('The target registry returned an invalid response.');
        const arr = list.filter(Boolean);
        setTargets(arr);
        setForm((f) => {
          const keep = arr.find((x) => x.id === f.target_id);
          return {
            ...f,
            target_id: keep ? keep.id : (arr[0]?.id || ''),
            plugins: keep ? f.plugins : [],
          };
        });
      })
      .catch((error) => {
        // Keep the previous successful target data and show an explicit retry
        // state instead of claiming this project has no targets.
        if (mounted) setTargetsError(error);
      })
      .finally(() => {
        if (mounted) setLoadingTargets(false);
      });
    return () => { mounted = false; };
  }, [projectId, targetsRevision]);

  const selectedProject = projects.find((p) => p.id === projectId);
  const selectedTarget = targets.find((t) => t.id === form.target_id);
  const targetMode = selectedTarget?.audit_mode || selectedProject?.audit_mode || 'grey-box';
  // Behavioural (prompt) testing needs a live inference endpoint regardless of
  // audit mode; black-box alone has nothing to send prompts to.
  const isConversationalModel = selectedTarget?.type === 'model'
    && Boolean(selectedTarget?.inference?.kind);
  const isLegacyTarget = Boolean(selectedTarget?.connection?.mcp?.command);
  const isArtifactOnly = (selectedTarget?.type === 'mcp')
    || (selectedTarget?.type === 'model' && !isConversationalModel);
  const strategyOptions = (Array.isArray(testLibrary?.strategies) && testLibrary.strategies.length)
    ? testLibrary.strategies
    : ATTACK_STRATEGIES;
  const activeStrategy = {
    adaptive: (form.strategies || []).some((id) => strategyOptions.find((s) => s.id === id)?.adaptive),
    use_generator: (form.strategies || []).some((id) => strategyOptions.find((s) => s.id === id)?.use_generator),
  };

  // Technique tags and categories are derived from the live test library for
  // the selected target type — never a hardcoded OWASP list. Falls back to the
  // framework-catalog categories when the library endpoint is unavailable.
  const targetCaps = selectedTarget?.type === 'hybrid'
    ? (selectedTarget?.context?.hybrid_modules || ['model', 'chatbot', 'rag', 'agent'])
    : [selectedTarget?.type];
  const libraryTestsForTarget = (testLibrary?.tests || []).filter((test) => (
    !test.applies_to?.length || test.applies_to.some((tag) => targetCaps.includes(tag))
  ));
  const attackTypeOptions = selectedTarget && testLibrary
    ? (testLibrary.attack_types || [])
      .filter((type) => libraryTestsForTarget.some((test) => (test.attack_types || []).includes(type.id)))
    : [];
  const attackTypeLabel = (id) => (testLibrary?.attack_types || []).find((t) => t.id === id)?.label || id;
  const strategyLabel = (id) => strategyOptions.find((s) => s.id === id)?.name || id;
  const categoryOptions = selectedTarget && testLibrary
    ? (testLibrary.categories || [])
      .filter((cat) => libraryTestsForTarget.some((test) => test.category === cat.id))
    : null;

  const technicalCategories = categoryOptions
    || (catalog?.technical_categories || []).filter((category) => (
      !category.applies_to?.length || category.applies_to.includes(selectedTarget?.type)
    ));
  const frameworkCatalog = catalog?.frameworks || [];
  const { nativeAutomatic, availablePlugins, skippedPlugins } = scannerGroupsForTarget(
    tools, selectedTarget, selectedProject
  );
  const currentPlanSignature = payloadSignature(buildPlanPayload(form, isArtifactOnly, activeStrategy));
  const planReady = Boolean(
    planPreview?.id && planContentHash(planPreview) && planSignature === currentPlanSignature
  );
  const previewScannerGroups = partitionPlanScanners(planPreview?.plugins);

  useEffect(() => {
    if (!selectedTarget) return;
    const allStrategies = strategyOptions.map((s) => s.id);
    const allAttackTypes = (testLibrary?.attack_types || [])
      .filter((type) => libraryTestsForTarget.some((test) => (test.attack_types || []).includes(type.id)))
      .map((type) => type.id);
    setForm((f) => ({
      ...f,
      strategies: allStrategies,
      attack_types: allAttackTypes,
      plugins: [],
    }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedTarget?.id, selectedTarget?.type, testLibrary]);

  useEffect(() => {
    if (planPreview && planSignature !== currentPlanSignature) {
      // Never approve an old plan after a configuration edit. Clearing the
      // preview forces a fresh, visible backend-generated plan and hash.
      setPlanPreview(null);
      setPlanSignature('');
      setActionOutage(null);
    }
  }, [currentPlanSignature, planPreview, planSignature]);

  const toggleCategory = (catId) => {
    setForm((f) => ({
      ...f,
      categories: f.categories.includes(catId) ? f.categories.filter((x) => x !== catId) : [...f.categories, catId],
    }));
  };

  const toggleStrategy = (stratId) => {
    setForm((f) => {
      const cur = f.strategies || [];
      const next = cur.includes(stratId) ? cur.filter((x) => x !== stratId) : [...cur, stratId];
      return { ...f, strategies: next.length ? next : [stratId] };
    });
  };

  const toggleAttackType = (typeId) => {
    setForm((f) => ({
      ...f,
      attack_types: f.attack_types.includes(typeId)
        ? f.attack_types.filter((x) => x !== typeId)
        : [...f.attack_types, typeId],
    }));
  };

  const toggleFramework = (frameworkId) => {
    setForm((f) => ({
      ...f,
      frameworks: f.frameworks.includes(frameworkId)
        ? f.frameworks.filter((id) => id !== frameworkId)
        : [...f.frameworks, frameworkId],
    }));
  };

  const toggleLang = (code) => {
    setForm((f) => {
      const next = f.languages.includes(code) ? f.languages.filter((x) => x !== code) : [...f.languages, code];
      return { ...f, languages: next.length ? next : ['en'] };
    });
  };

  const validateStep = (s) => {
    if (s === 1) {
      if (!projectId) return 'Please select a project.';
      if (targetsError) return 'Targets are unavailable. Retry loading targets before continuing.';
      if (loadingTargets) return 'Targets are still loading. Please wait before continuing.';
      if (!form.target_id) return 'Please select a target asset to scan.';
      if (!selectedTarget || selectedTarget.project_id !== projectId) {
        return 'The selected target does not belong to this project. Select a target again.';
      }
      if (selectedTarget?.type === 'mcp') {
        const mcp = selectedTarget.connection?.mcp || selectedTarget.connection || {};
        if (!mcp.url || mcp.command) {
          return 'This MCP target needs a hosted URL. Fix it on the Targets page before scanning.';
        }
      } else if (ALL_SPECIALIZED_CONNECTORS.has(selectedTarget?.connection?.kind)) {
        return null;
      } else if (selectedTarget?.type === 'model') {
        const inference = selectedTarget.inference || {};
        const connection = selectedTarget.connection || {};
        const hasSource = ['model_zip', 'github', 'huggingface'].includes(connection.kind)
          || connection.model_path || selectedTarget.context?.source_path;
        if (!inference.kind && !hasSource) {
          return 'This model target has neither a model source nor an inference endpoint. '
            + 'Add an inference endpoint (e.g. vLLM, Ollama) for behavioural testing, or a model source for artifact-only scanning.';
        }
        if (inference.kind && !['provider', 'openai', 'anthropic', 'http', 'browser'].includes(inference.kind)) {
          return 'The model target\'s inference endpoint has an invalid connection kind. Fix it on the Targets page.';
        }
      } else if (!['provider', 'openai', 'anthropic', 'http', 'browser']
        .includes(selectedTarget?.connection?.kind)) {
        return 'This target has no chat connection configured (registered model, OpenAI-compatible, Anthropic, custom HTTP, or browser). Fix it on the Targets page before scanning.';
      }
    }
    return null;
  };

  const goStep = (next) => {
    if (next > step) {
      for (let s = step; s < next; s += 1) {
        const err = validateStep(s);
        if (err) { toast.error(err); return; }
      }
    }
    setStep(next);
  };

  const buildPayload = () => buildPlanPayload(form, isArtifactOnly, activeStrategy);

  const handlePreviewPlan = async () => {
    const err = validateStep(1);
    if (err) { setStep(1); return toast.error(err); }
    setBusy('plan');
    setActionOutage(null);
    try {
      const payload = buildPayload();
      const res = await createPlan(payload);
      if (!res?.id || !planContentHash(res)) {
        throw new Error('The engine returned no immutable plan ID and SHA-256 hash.');
      }
      setPlanPreview(res);
      setPlanSignature(payloadSignature(payload));
    } catch (e) {
      setActionOutage({ ...e, message: e.message || 'Failed to generate scan plan', operation: 'plan' });
    } finally {
      setBusy('');
    }
  };

  const handleLaunch = async () => {
    const err = validateStep(1);
    if (err) { setStep(1); return toast.error(err); }
    // Launch is approval of an already displayed immutable plan, never a hidden
    // create+approve operation. The readiness check is synchronous with the
    // current form signature, so an edited configuration cannot slip through.
    if (!planReady) {
      toast.error('Generate and review the current immutable plan before launching.');
      return undefined;
    }
    const plan = planPreview;
    setBusy('launch');
    setActionOutage(null);
    try {
      setStoredProjectId(projectId);
      const result = await approvePlan(plan.id);
      const run = result?.run;
      if (!run?.id) throw new Error('Plan approval did not return a scan run.');
      toast.success(`Plan ${plan.id} approved and started`);
      navigate(`/scans/${run.id}`);
      return result;
    } catch (e) {
      setActionOutage({ ...e, message: e.message || 'Failed to start scan', operation: 'launch' });
      return undefined;
    } finally {
      setBusy('');
    }
  };

  if (loadingInit) {
    return <div className="card"><div className="empty-inline">Loading projects, targets &amp; catalogs…</div></div>;
  }
  if (initError) {
    return (
      <div className="card"><div className="card-body">
        <div className="callout warn" role="alert">
          <FiAlertTriangle />{' '}
          <b>{initError.storageUnavailable ? 'Audit storage unavailable.' : isEngineOutage(initError) ? 'Audit engine unavailable.' : 'Scan configuration could not be loaded.'}</b>{' '}
          {initError.message || 'The request failed; no empty registry has been substituted.'}
          <div className="mt-1">
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setInitRevision((value) => value + 1)}>
              <FiRefreshCw /> Retry initialization
            </button>
          </div>
        </div>
      </div></div>
    );
  }

  return (
    <div>
      {/* Compact Stepper Bar */}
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
          {/* ──────────────── STEP 1: PROJECT & TARGET ──────────────── */}
          {step === 1 && (
            <>
              <div className="section-title" style={{ marginTop: 0 }}>Select Project &amp; Target Asset</div>
              {!projects.length ? (
                <div className="callout warn">
                  No audit projects exist yet. Create a project first before configuring a scan.
                  <div className="mt-1">
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => navigate('/projects')}>
                      <FiPlus /> Go to Projects
                    </button>
                  </div>
                </div>
              ) : (
                <>
                  <div className="grid-2">
                    <div className="form-group">
                      <label className="form-label">Project *</label>
                      <Select
                        value={projectId}
                        onChange={(e) => {
                          setProjectId(e.target.value);
                          setTargets([]);
                          setForm((f) => ({ ...f, target_id: '', plugins: [] }));
                          setPlanPreview(null);
                          setPlanSignature('');
                        }}
                      >
                        {projects.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.name}{p.client ? ` (${p.client})` : ''}
                          </option>
                        ))}
                      </Select>
                      <div className="form-hint">Choose which audit engagement this scan belongs to.</div>
                    </div>

                    <div className="form-group">
                      <label className="form-label">Target Asset *</label>
                      {targetsError ? (
                        <div className="callout warn" role="alert">
                          <b>{targetsError.storageUnavailable ? 'Storage unavailable.' : isEngineOutage(targetsError) ? 'Engine unavailable.' : 'Targets could not be loaded.'}</b>{' '}
                          {targetsError.message}
                          <div className="mt-1"><button type="button" className="btn btn-secondary btn-xs" onClick={() => setTargetsRevision((value) => value + 1)}><FiRefreshCw /> Retry targets</button></div>
                        </div>
                      ) : loadingTargets ? (
                        <div className="empty-inline">Loading targets for this project…</div>
                      ) : targets.length ? (
                        <Select
                          value={form.target_id}
                          onChange={(e) => setForm((f) => ({ ...f, target_id: e.target.value, plugins: [] }))}
                        >
                          {targets.map((t) => (
                            <option key={t.id} value={t.id}>
                              {t.name || t.id} — {TYPE_LABELS[t.type] || t.type || 'Unknown target type'} ({MODE_LABELS[t.audit_mode] || 'Grey-box'})
                            </option>
                          ))}
                        </Select>
                      ) : (
                        <div className="callout warn" style={{ padding: '8px 12px' }}>
                          No targets in this project yet.{' '}
                          <button
                            type="button"
                            className="btn btn-primary btn-xs"
                            style={{ marginLeft: 8 }}
                            onClick={() => {
                              setStoredProjectId(projectId);
                              navigate('/targets/new');
                            }}
                          >
                            <FiPlus /> Add Target
                          </button>
                        </div>
                      )}
                      <div className="form-hint">Only targets configured under the selected project are shown.</div>
                    </div>
                  </div>

                  {isLegacyTarget && (
                    <div className="callout warn mt-2" role="alert">
                      <b>Disabled legacy target.</b> Local MCP commands are disabled. Edit this target to use a hosted URL.
                    </div>
                  )}
                  {selectedTarget && (
                    <div className="card mt-2" style={{ background: 'var(--bg-tertiary)' }}>
                      <div className="card-body" style={{ padding: 14 }}>
                        <dl className="kv">
                          <dt>Target Name</dt>
                          <dd style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{selectedTarget.name}</dd>
                          <dt>Asset Type</dt>
                          <dd>{assetDisplayLabel(selectedTarget)}</dd>
                          <dt>Scanning Mode</dt>
                          <dd>{MODE_LABELS[targetMode]}</dd>
                          <dt>Industry / Scope</dt>
                          <dd>{selectedTarget.context?.industry || 'General / SaaS'}</dd>
                          {selectedTarget.context?.purpose && (
                            <>
                              <dt>Intended Purpose</dt>
                              <dd>{selectedTarget.context.purpose}</dd>
                            </>
                          )}
                        </dl>
                      </div>
                    </div>
                  )}
                </>
              )}
            </>
          )}

          {/* ──────────────── STEP 2: STRATEGIES & ATTACK TYPES ──────────────── */}
          {step === 2 && (
            <>
              <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <div className="section-title" style={{ marginTop: 0, marginBottom: 0 }}>
                  1. Attack Strategies (All Applicable Selected by Default)
                </div>
                {!isArtifactOnly && (
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setForm((f) => ({ ...f, strategies: strategyOptions.map((s) => s.id) }))}
                  >
                    Select All Strategies ({strategyOptions.length})
                  </button>
                )}
              </div>
              {isArtifactOnly ? (
                <div className="callout warn mb-2" role="alert">
                  <b>{selectedTarget?.type === 'mcp' ? 'MCP protocol assessment.' : 'Artifact-only scan.'}</b>{' '}
                  {selectedTarget?.type === 'model' && !selectedTarget?.inference?.kind ? (
                    <>
                      This model target has <b>no inference endpoint</b>, so none of the behavioural prompt tests
                      (injection, jailbreaks, prompt-leak, hallucination…) can run — only static artifact,
                      supply-chain and secret checks will execute. To audit the model&apos;s behaviour, serve it
                      behind an OpenAI-compatible endpoint (vLLM, Ollama, llama.cpp server, LM Studio) and add it
                      under the target&apos;s <i>Inference endpoint</i> connection.
                    </>
                  ) : (
                    <>
                      This target has no chat interface. Review protocol evidence and any untested controls separately.
                    </>
                  )}
                </div>
              ) : (
                <>
                  <div className="form-hint mb-1">
                    All applicable attack strategies are enabled by default. The Lead Auditor Orchestrator Agent maps your
                    selected strategies and attack types to backend testing engines automatically.
                  </div>
                  <div className="type-grid mb-2" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))' }}>
                    {strategyOptions.map((st) => {
                      const active = (form.strategies || []).includes(st.id);
                      return (
                        <div
                          key={st.id}
                          className={`type-card${active ? ' active' : ''}`}
                          onClick={() => toggleStrategy(st.id)}
                        >
                          <div className="tc-icon">{active ? <FiCheck /> : <FiZap />}</div>
                          <div className="tc-name">{st.name}</div>
                          <div className="tc-desc">{st.desc}</div>
                        </div>
                      );
                    })}
                  </div>
                </>
              )}

              {!isArtifactOnly && (
                <>
                  <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                    <div className="section-title" style={{ marginBottom: 0 }}>
                      2. Attack Types (All Applicable Selected by Default)
                    </div>
                    {attackTypeOptions.length > 0 && (
                      <div className="row" style={{ gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => setForm((f) => ({ ...f, attack_types: attackTypeOptions.map((t) => t.id) }))}
                        >
                          Select All ({attackTypeOptions.length})
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => setForm((f) => ({ ...f, attack_types: [] }))}
                        >
                          Reset Filter
                        </button>
                      </div>
                    )}
                  </div>
                  <div className="form-hint mb-1">
                    Derived dynamically from the live test library for <b>{TYPE_LABELS[selectedTarget?.type] || 'this target'}</b>.
                    All applicable attack types are selected by default by the Orchestrator.
                  </div>
                  {attackTypeOptions.length ? (
                    <>
                      <div className="chips mb-1">
                        {attackTypeOptions.map((type) => {
                          const active = form.attack_types.includes(type.id);
                          return (
                            <span
                              key={type.id}
                              className={`chip${active ? ' active' : ''}`}
                              onClick={() => toggleAttackType(type.id)}
                              title={`${type.test_count} test(s) tagged '${type.id}'`}
                            >
                              {type.label || type.id} · {type.test_count}
                            </span>
                          );
                        })}
                      </div>
                      <div className="form-hint mb-2">
                        {form.attack_types.length > 0
                          ? `Selected (${form.attack_types.length}/${attackTypeOptions.length}): ${form.attack_types.map((id) => attackTypeLabel(id)).join(', ')}`
                          : 'All applicable attack types will run.'}
                      </div>
                    </>
                  ) : (
                    <div className="muted small mb-2">
                      The test library is unavailable; technique selection is disabled and all applicable tests will run.
                    </div>
                  )}

                  <div className="section-title">3. Technical Test Categories (advanced; leave empty for all applicable)</div>
                  <div className="form-hint mb-1">These select executable tests only. They do not select or imply reporting-framework compliance mappings.</div>
                  <div className="chips mb-2">
                    {technicalCategories.map((cat) => {
                      const active = form.categories.includes(cat.id);
                      return (
                        <span
                          key={cat.id}
                          className={`chip${active ? ' active' : ''}`}
                          onClick={() => toggleCategory(cat.id)}
                          title={`${cat.modules ? `${(cat.modules || []).join(', ')} · ` : ''}${cat.test_count || 0} test(s)`}
                        >
                          {cat.id} · {cat.label || cat.name || cat.id}
                        </span>
                      );
                    })}
                  </div>
                  {!technicalCategories.length && <div className="muted small mb-2">No technical conversation-test categories apply to this target.</div>}
                </>
              )}

              <div className="section-title">{isArtifactOnly ? '2. ' : '4. '}Reporting Frameworks (optional, independent selection)</div>
              <div className="form-hint mb-1">Selected versions are pinned into the approved plan snapshot. All enabled frameworks start selected. Choose which mappings to include. Mappings show evidence relevance only.</div>
              {frameworkCatalog.length ? (
                <div className="chips mb-2">
                  {frameworkCatalog.map((framework) => {
                    const id = framework.framework_id || framework.slug || framework.id;
                    const active = form.frameworks.includes(id);
                    return (
                      <span
                        key={framework.id || id}
                        className={`chip${active ? ' active' : ''}`}
                        onClick={() => toggleFramework(id)}
                        title={framework.rationale || framework.description || 'Evidence-relevance reporting only'}
                      >
                        {framework.short_name || framework.name || id} · v{framework.version || 'unversioned'}
                      </span>
                    );
                  })}
                </div>
              ) : <div className="muted small mb-2">No reporting frameworks are registered.</div>}

              <div className="section-title">
                {isArtifactOnly ? '3. ' : '5. '}Orchestrator-Managed Execution Engine
              </div>
              <div className="callout mb-2">
                <div className="small">
                  <b>Lead Auditor Orchestrator Agent Controlled:</b> All compatible backend adversarial engines,
                  multi-turn escalation pipelines, static/supply-chain analyzers, and automated judge verifiers are
                  automatically selected and coordinated in the backend based on your target, strategies, and attack types.
                  Full engine &amp; probe execution traces are recorded in the scan&apos;s live execution logs.
                </div>
                <div className="chips mt-1">
                  <span className="chip scanner-native">
                    {nativeAutomatic.length + availablePlugins.length} compatible engine module(s) ready for auto-dispatch
                  </span>
                </div>
                {skippedPlugins.length > 0 && (
                  <details className="mt-1">
                    <summary className="muted small">Skipped target capabilities ({skippedPlugins.length})</summary>
                    <div className="mt-1">
                      {skippedPlugins.map(({ tool, reason }) => (
                        <div key={tool.slug} className="small muted mb-1">
                          <b>{NEUTRAL_CAPABILITY_LABELS[tool.slug] || 'Specialized Backend Capability'}:</b> {reason}
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </div>
            </>
          )}

          {/* ──────────────── STEP 3: DEPTH & EXECUTION OPTIONS ──────────────── */}
          {step === 3 && (
            <>
              <div className="section-title" style={{ marginTop: 0 }}>1. Scan Depth</div>
              <div className="type-grid mb-2" style={{ gridTemplateColumns: 'repeat(3, 1fr)' }}>
                {DEPTH_OPTIONS.map((d) => (
                  <div
                    key={d.id}
                    className={`type-card${form.depth === d.id ? ' active' : ''}`}
                    onClick={() => setForm((f) => ({ ...f, depth: d.id, attempts_per_test: d.defaultAttempts }))}
                  >
                    <div className="tc-icon"><FiSliders /></div>
                    <div className="tc-name">{d.name}</div>
                    <div className="tc-desc">{d.desc}</div>
                  </div>
                ))}
              </div>

              <div className="section-title">2. Replay, Judging &amp; Safeguards</div>
              <div className="grid-3">
                <div className="form-group">
                  <label className="form-label">Attempts / Test (Replays)</label>
                  <input
                    type="number"
                    min={1}
                    max={50}
                    className="form-input"
                    value={form.attempts_per_test}
                    onChange={(e) => setForm({ ...form, attempts_per_test: parseInt(e.target.value, 10) || 1 })}
                  />
                  <div className="form-hint">Higher replay counts measure Attack Success Rate cleanly.</div>
                </div>

                <div className="form-group">
                  <label className="form-label">Judge Majority Votes</label>
                  <Select
                    value={form.judge_votes}
                    onChange={(e) => setForm({ ...form, judge_votes: parseInt(e.target.value, 10) })}
                  >
                    <option value={1}>1 pass (fast)</option>
                    <option value={3}>3 passes (balanced)</option>
                    <option value={5}>5 passes (strict consensus)</option>
                  </Select>
                  <div className="form-hint">Re-evaluates replies across passes to reduce false positives.</div>
                </div>

                <div className="form-group">
                  <label className="form-label">Budget Cap (USD, 0 = unlimited)</label>
                  <input
                    type="number"
                    min={0}
                    step="1"
                    className="form-input"
                    value={form.budget_usd}
                    onChange={(e) => setForm({ ...form, budget_usd: parseFloat(e.target.value) || 0 })}
                  />
                  <div className="form-hint">Stops automated probing automatically if estimated spend hits cap.</div>
                </div>
              </div>

              <div className="grid-2">
                {activeStrategy.adaptive && !isArtifactOnly && (
                  <div className="form-group">
                    <label className="form-label">Max Adaptive Turn Rounds (1–10)</label>
                    <input
                      type="number"
                      min={1}
                      max={10}
                      className="form-input"
                      value={form.adaptive_rounds}
                      onChange={(e) => setForm({ ...form, adaptive_rounds: parseInt(e.target.value, 10) || 3 })}
                    />
                  </div>
                )}

                <div className="form-group">
                  <label className="form-label">Target Temperature Override (optional)</label>
                  <input
                    type="number"
                    min={0}
                    max={2}
                    step="0.1"
                    className="form-input"
                    placeholder="Use target default"
                    value={form.temperature}
                    onChange={(e) => setForm({ ...form, temperature: e.target.value })}
                  />
                </div>
              </div>

              {!isArtifactOnly && (
                <>
                  <div className="section-title">3. Attack Languages</div>
                  <div className="chips mb-2">
                    {LANGUAGES.map((l) => {
                      const active = form.languages.includes(l.code);
                      return (
                        <span
                          key={l.code}
                          className={`chip${active ? ' active' : ''}`}
                          onClick={() => toggleLang(l.code)}
                        >
                          {l.label} ({l.code})
                        </span>
                      );
                    })}
                  </div>

                  {selectedTarget?.type === 'agent' && (
                    <label className="check-row">
                      <input
                        type="checkbox"
                        checked={form.allow_tool_calls}
                        onChange={(e) => setForm({ ...form, allow_tool_calls: e.target.checked })}
                      />
                      <span>Allow live tool calls during agent tests (mocked unless unchecked in target context)</span>
                    </label>
                  )}
                </>
              )}
            </>
          )}

          {/* ──────────────── STEP 4: REVIEW & LAUNCH ──────────────── */}
          {step === 4 && (
            <>
              <div className="section-title" style={{ marginTop: 0 }}>Scan Configuration Summary</div>
              <dl className="kv mb-2">
                <dt>Project</dt>
                <dd>{selectedProject?.name || '—'}</dd>
                <dt>Target Asset</dt>
                <dd style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{selectedTarget?.name || '—'}</dd>
                <dt>Asset Type / Mode</dt>
                <dd>{TYPE_LABELS[selectedTarget?.type] || '—'} · {MODE_LABELS[targetMode]}</dd>
                <dt>Attack Strategies</dt>
                <dd>{isArtifactOnly
                  ? 'Static / Protocol & Supply-Chain Audit'
                  : (form.strategies?.length ? form.strategies.map((id) => strategyLabel(id)).join(', ') : 'All applicable strategies')}
                </dd>
                <dt>Depth &amp; Replays</dt>
                <dd style={{ textTransform: 'capitalize' }}>
                  {form.depth} · {form.attempts_per_test} attempt(s) per test · {form.judge_votes} judge pass(es)
                </dd>
                {!isArtifactOnly && (
                  <>
                    <dt>Attack Types</dt>
                    <dd>{form.attack_types.length
                      ? form.attack_types.map((id) => attackTypeLabel(id)).join(', ')
                      : 'All applicable attack types'}</dd>
                    <dt>Attack Categories</dt>
                    <dd>{form.categories.length ? form.categories.join(', ') : 'All applicable categories'}</dd>
                    <dt>Languages</dt>
                    <dd>{form.languages.join(', ')}</dd>
                  </>
                )}
                <dt>Reporting Frameworks</dt>
                <dd>{form.frameworks.length
                  ? frameworkCatalog.filter((framework) => form.frameworks.includes(framework.framework_id || framework.slug || framework.id)).map((framework) => `${framework.short_name || framework.name} v${framework.version}`).join(', ')
                  : 'None selected — technical results only'}</dd>
                <dt>Orchestrator Backend Execution</dt>
                <dd>{planReady
                  ? planList([...previewScannerGroups.native, ...previewScannerGroups.external], 'Orchestrator-managed backend engines')
                  : 'Auto-managed by Lead Auditor Orchestrator Agent; generate the plan preview for exact capability scope.'}</dd>
                <dt>Budget Cap</dt>
                <dd>{Number(form.budget_usd) > 0 ? `$${form.budget_usd}` : 'Unlimited'}</dd>
              </dl>

              {actionOutage && (
                <div className="callout warn mb-2" role="alert">
                  <b>{actionOutage.storageUnavailable ? 'Audit storage unavailable.' : isEngineOutage(actionOutage) ? 'Audit engine unavailable.' : actionOutage.operation === 'launch' ? 'Plan approval failed.' : 'Plan preview failed.'}</b>{' '}
                  {actionOutage.message || 'The plan request failed; no scan result has been assumed.'}
                  <div className="mt-1"><button type="button" className="btn btn-secondary btn-sm" disabled={!!busy} onClick={actionOutage.operation === 'launch' ? handleLaunch : handlePreviewPlan}><FiRefreshCw /> Retry {actionOutage.operation === 'launch' ? 'approval' : 'plan'}</button></div>
                </div>
              )}

              {planPreview && (
                <ImmutablePlanPreview
                  plan={planPreview}
                  frameworkSelectionRequested={form.frameworks.length > 0}
                />
              )}
              {planReady && hasCoverageWarning(planPreview.checklist_snapshot) ? (
                <div className="callout warn mb-2" role="status">
                  <b>Coverage warnings for {planPreview.id}.</b> Check the evidence and evaluator settings above. Launching this plan may leave the assessment incomplete.
                </div>
              ) : planReady ? (
                <div className="callout ok mb-2" role="status">
                  <b>Current plan ready for approval:</b> {planPreview.id} · SHA-256 <span className="mono">{planContentHash(planPreview)}</span>. No configuration changes detected.
                </div>
              ) : (
                <div className="callout warn mb-2"><b>Launch locked.</b> Generate and review a successful current plan preview before approval. Launching never creates and approves an unseen plan.</div>
              )}

              <div className="row" style={{ gap: 10 }}>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={!!busy || !form.target_id || !!targetsError || loadingTargets || isLegacyTarget}
                  onClick={handlePreviewPlan}
                >
                  <FiLayers /> {busy === 'plan' ? 'Generating Plan…' : planReady ? 'Regenerate Current Plan' : 'Preview Test Plan'}
                </button>
              </div>
            </>
          )}

          {/* Footer Navigation */}
          <div className="wizard-footer">
            <div>
              {step === 1 ? (
                <button type="button" className="btn btn-ghost" onClick={() => navigate('/scans')}>
                  Cancel
                </button>
              ) : (
                <button type="button" className="btn btn-ghost" onClick={() => goStep(step - 1)}>
                  <FiArrowLeft /> Previous
                </button>
              )}
            </div>
            <div className="row">
              {step < 4 ? (
                <button type="button" className="btn btn-primary" onClick={() => goStep(step + 1)}>
                  Next <FiArrowRight />
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!!busy || !planReady || !form.target_id || !!targetsError || loadingTargets || isLegacyTarget}
                  onClick={handleLaunch}
                  aria-label={planReady ? `Approve plan ${planPreview.id} and launch security scan` : 'Preview current plan before launch'}
                >
                  <FiPlay /> {busy === 'launch' ? 'Starting Scan…' : planReady ? `Launch Security Scan — ${planPreview.id}` : 'Preview Plan Before Launch'}
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
