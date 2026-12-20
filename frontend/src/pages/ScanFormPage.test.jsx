import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { CheckStatus, RunStatus, Verdict } from '../components/audit/common';
import ScanFormPage, {
  buildPlanPayload, evidenceTemplate, ImmutablePlanPreview, partitionPlanScanners, scannerGroupsForTarget,
} from './ScanFormPage';
import {
  approvePlan, createPlan, getFrameworkCatalog, getLibrary, getProjects, getTargets, getTools,
} from '../services/api';
import {
  changeInput, clickElement, elementWithText, mountPage,
} from './pageTestUtils';

jest.mock('../services/api', () => ({
  getProjects: jest.fn(),
  getTargets: jest.fn(),
  getTarget: jest.fn(),
  getTools: jest.fn(),
  getFrameworkCatalog: jest.fn(),
  getLibrary: jest.fn(),
  createPlan: jest.fn(),
  approvePlan: jest.fn(),
  isEngineOutage: (error) => error?.status === 503 || error?.engineOffline || error?.storageUnavailable,
}));

const project = { id: 'project-1', name: 'Project One', audit_mode: 'grey-box' };
const target = {
  id: 'target-1', project_id: 'project-1', name: 'Customer Chatbot', type: 'chatbot',
  audit_mode: 'grey-box',
  connection: { kind: 'openai', base_url: 'http://127.0.0.1:9000/v1', model: 'fixture-model' },
  context: {},
};

beforeEach(() => {
  localStorage.clear();
  jest.clearAllMocks();
  getProjects.mockReset().mockResolvedValue([project]);
  getTargets.mockReset().mockResolvedValue([target]);
  getTools.mockReset().mockResolvedValue([]);
  getFrameworkCatalog.mockReset().mockResolvedValue({
    technical_categories: [{ id: 'LLM01', name: 'Prompt Security', applies_to: ['chatbot'], modules: ['llm'] }],
    frameworks: [],
  });
  getLibrary.mockReset().mockResolvedValue({
    version: 'test',
    tests: [{ id: 'LLM01-001', category: 'LLM01', applies_to: ['chatbot'], attack_types: ['prompt_injection'] }],
    attack_types: [{ id: 'prompt_injection', label: 'Prompt injection', test_count: 1, known: true }],
    categories: [{ id: 'LLM01', label: 'Prompt Security', test_count: 1 }],
    owasp_llm: {}, atlas: {},
  });
  createPlan.mockReset();
  approvePlan.mockReset();
});

const form = () => ({
  target_id: 'target-1',
  depth: 'standard',
  categories: ['Z_SUITE', 'A_SUITE'],
  frameworks: ['other@2', 'example@1'],
  plugins: ['z-scanner', 'a-scanner'],
  attempts_per_test: 3,
  adaptive_rounds: 4,
  judge_votes: 3,
  budget_usd: 10,
  temperature: '0.2',
  languages: ['en'],
  allow_tool_calls: true,
  // Even if caller state contains these fields, they must never be sent.
  framework_catalog: { frameworks: [{ id: 'client-supplied' }] },
  discovery_snapshot: { selected_modules: [{ module: 'client-supplied' }] },
});

describe('immutable plan creation', () => {
  test('sends sorted selections without client-supplied snapshots', () => {
    const payload = buildPlanPayload(form(), false, { adaptive: true, use_generator: true });

    expect(payload).toMatchObject({
      target_id: 'target-1',
      categories: ['A_SUITE', 'Z_SUITE'],
      frameworks: ['example@1', 'other@2'],
      plugins: ['a-scanner', 'z-scanner'],
      adaptive: true,
      adaptive_rounds: 4,
      use_generator: true,
      attempts_per_test: 3,
      judge_votes: 3,
      temperature: 0.2,
    });
    expect(payload).not.toHaveProperty('framework_catalog');
    expect(payload).not.toHaveProperty('discovery_snapshot');
    expect(payload).not.toHaveProperty('generated_tests');
  });

  test('does not enable conversational execution for artifact-only plans', () => {
    const payload = buildPlanPayload(form(), true, { adaptive: true, use_generator: true });
    expect(payload.categories).toEqual([]);
    expect(payload.adaptive).toBe(false);
    expect(payload.use_generator).toBe(false);
    expect(payload.frameworks).toEqual(['example@1', 'other@2']);
  });
});

describe('backend-generated immutable plan preview', () => {
  test('identifies unavailable evaluator roles and exports blank templates for unresolved sources only', () => {
    const matrix = {
      total_applicable: 4, offline: { state: 'loaded', binding: 'a'.repeat(64), results: {} },
      controls: ['A', 'B', 'C', 'D'].map(id => ({ id, method: 'configuration', evidence: 'Settings' })),
      readiness: {
        missing: ['A'], incomplete: ['C'], imported: ['B'], native_candidates: ['D'], possible_count: 2,
        evaluator: { selected: null, candidates: { judge: 'same_as_target', judge_fallback: 'not_configured' } },
      },
    };
    const output = renderToStaticMarkup(<ImmutablePlanPreview plan={{ checklist_snapshot: matrix }} />);
    expect(output).toContain('Full checklist coverage unavailable.');
    expect(output).toContain('Judge uses the target model.');
    expect(output).toContain('Fallback judge is unavailable.');
    expect(output).toContain('Download baseline template');
    const baseline = evidenceTemplate(matrix, 'baseline');
    expect(baseline.controls).toEqual({ A: {}, C: {} });
    expect(baseline.valid_until).toBe('');
    expect(baseline.binding).toEqual(matrix.offline.binding);
    const observations = evidenceTemplate(matrix, 'observations');
    expect(observations.observed_at).toBe('');
    expect(observations.controls).toEqual(baseline.controls);
    expect(observations.requirements.C.evidence).toBe('Settings');
  });

  const plan = {
    id: 'plan-backend',
    plan_sha256: 'a'.repeat(64),
    planned_test_count: 2,
    intake_ok: true,
    intake_warnings: ['Manual applicability warning.'],
    estimates: { estimated_requests: 6 },
    generated_tests: [],
    selected_suites: ['BACKEND_SUITE'],
    selected_modules: ['backend-module'],
    plugins: [
      { slug: 'native-model-files', name: 'Native Model Inspector', exec_kind: 'builtin' },
      { slug: 'backend-scanner', name: 'Backend Scanner', exec_kind: 'docker_container' },
    ],
    framework_catalog: {
      snapshot_id: 'fw-backend',
      catalog_version: 'catalog-1',
      frameworks: [{ framework_id: 'dynamic', short_name: 'Dynamic Framework', version: '2.5' }],
      controls: [{ control_id: 'D-1' }],
      test_mappings: [{ test_id: 'T-1' }],
    },
    discovery_snapshot: {
      snapshot_id: 'disc-backend',
      selected_modules: [{ module: 'discovery-module' }],
      skipped_modules: [],
      components: [],
    },
  };

  test('renders the returned suites, modules, scanners, and pinned snapshots', () => {
    const html = renderToStaticMarkup(
      <ImmutablePlanPreview plan={plan} frameworkSelectionRequested />
    );
    expect(html).toContain('plan-backend');
    expect(html).toContain('a'.repeat(64));
    expect(html).toContain('BACKEND_SUITE');
    expect(html).toContain('backend-module');
    expect(html).toContain('Native automatic scanners');
    expect(html).toContain('Native Model Inspector');
    expect(html).toContain('External optional adapters');
    expect(html).toContain('Backend Scanner');
    expect(html).toContain('Manual applicability warning.');
    expect(html).toContain('Dynamic Framework');
    expect(html).toContain('fw-backend');
    expect(html).toContain('disc-backend');
    expect(html).toContain('discovery-module');
    expect(html).toContain('Selected does not mean executed or passed');
  });

  test('does not turn missing snapshots into empty coverage', () => {
    const html = renderToStaticMarkup(
      <ImmutablePlanPreview plan={{ id: 'plan-missing' }} frameworkSelectionRequested />
    );
    expect(html).toContain('Discovery snapshot unavailable');
    expect(html).toContain('Selected framework catalog unavailable');
    expect(html).toContain('Unavailable in plan response');
  });
});

describe('native and external scanner separation', () => {
  const registry = [
    {
      slug: 'native-model-files', name: 'Native Model Inspector', enabled: true,
      category: 'scanner_plugin', exec_kind: 'builtin', supported_targets: ['model'],
    },
    {
      slug: 'native-chat-check', name: 'Native Chat Check', enabled: true,
      category: 'scanner_plugin', exec_kind: 'builtin', supported_targets: ['chatbot'],
    },
    {
      slug: 'external-modelscan', name: 'External ModelScan', enabled: true,
      category: 'scanner_plugin', exec_kind: 'docker_container', supported_targets: ['model'],
    },
    {
      slug: 'garak', name: 'Garak', enabled: true, category: 'scanner_plugin',
      exec_kind: 'docker_container', supported_targets: ['model'], risk_level: 'active_probe',
    },
  ];
  const modelTarget = {
    id: 'model-1', type: 'model', audit_mode: 'grey-box', connection: {}, context: {}, inference: {},
  };

  test('mixed registries never expose native built-ins as optional external model adapters', () => {
    const groups = scannerGroupsForTarget(registry, modelTarget, project);
    expect(groups.nativeAutomatic.map((tool) => tool.slug)).toEqual(['native-model-files']);
    expect(groups.availablePlugins.map((tool) => tool.slug)).toEqual(['external-modelscan']);
    expect(groups.skippedPlugins.map(({ tool }) => tool.slug)).toEqual(['garak']);
    expect(groups.skippedPlugins[0].reason).toContain('inference endpoint');

    const readyModel = { ...modelTarget, inference: { kind: 'openai_compatible', model: 'model-x' } };
    expect(scannerGroupsForTarget(registry, readyModel, project).availablePlugins.map((tool) => tool.slug))
      .toEqual(['external-modelscan', 'garak']);

    expect(partitionPlanScanners([
      registry[0], registry[2], { slug: 'legacy-external', name: 'Legacy External' },
    ])).toEqual({
      native: [registry[0]],
      external: [registry[2], { slug: 'legacy-external', name: 'Legacy External' }],
    });
  });
});

describe('current immutable plan approval', () => {
  const makePlan = (id) => ({
    id,
    plan_sha256: id === 'plan-one' ? '1'.repeat(64) : '2'.repeat(64),
    target_id: target.id,
    planned_test_count: 1,
    intake_ok: true,
    intake_warnings: ['Review the regenerated scope.'],
    estimates: { estimated_requests: 3 },
    generated_tests: [],
    selected_suites: ['LLM01'],
    selected_modules: ['llm'],
    plugins: [
      { slug: 'native-model-files', name: 'Native Model Inspector', exec_kind: 'builtin' },
      { slug: 'external-modelscan', name: 'External ModelScan', exec_kind: 'docker_container' },
    ],
    framework_catalog: { frameworks: [], controls: [], test_mappings: [] },
    discovery_snapshot: { selected_modules: [], skipped_modules: [], components: [] },
  });

  test('launch is locked until preview, configuration edits invalidate it, and only the current plan is approved', async () => {
    localStorage.setItem('ai_audit_project', project.id);
    createPlan.mockResolvedValueOnce(makePlan('plan-one')).mockResolvedValueOnce(makePlan('plan-two'));
    approvePlan.mockResolvedValue({ run: { id: 'run-approved' } });
    const page = await mountPage(<MemoryRouter initialEntries={['/scans/new']}><ScanFormPage /></MemoryRouter>);

    for (let index = 0; index < 3; index += 1) {
      await clickElement(elementWithText(page.container, 'button', 'Next'));
    }
    expect(page.container.textContent).toContain('Launch locked.');
    expect(page.container.querySelector('button[aria-label="Preview current plan before launch"]').disabled).toBe(true);
    expect(createPlan).not.toHaveBeenCalled();
    expect(approvePlan).not.toHaveBeenCalled();

    await clickElement(elementWithText(page.container, 'button', 'Preview Test Plan'));
    expect(page.container.textContent).toContain('Current plan ready for approval:');
    expect(page.container.textContent).toContain('plan-one');
    expect(page.container.textContent).toContain('1'.repeat(64));
    expect(page.container.textContent).toContain('Review the regenerated scope.');

    await clickElement(elementWithText(page.container, 'button', 'Previous'));
    await changeInput(page.container.querySelector('input[type="number"]'), 4);
    await clickElement(elementWithText(page.container, 'button', 'Next'));
    expect(page.container.textContent).toContain('Launch locked.');
    expect(page.container.textContent).not.toContain('Current plan ready for approval:');
    expect(page.container.querySelector('button[aria-label="Preview current plan before launch"]').disabled).toBe(true);
    expect(approvePlan).not.toHaveBeenCalled();
    expect(createPlan).toHaveBeenCalledTimes(1);

    await clickElement(elementWithText(page.container, 'button', 'Preview Test Plan'));
    await clickElement(page.container.querySelector('button[aria-label="Approve plan plan-two and launch security scan"]'));
    expect(approvePlan).toHaveBeenCalledTimes(1);
    expect(approvePlan).toHaveBeenCalledWith('plan-two');
    expect(createPlan).toHaveBeenCalledTimes(2);
    expect(createPlan.mock.calls[1][0]).toMatchObject({ target_id: target.id, attempts_per_test: 4 });
    await page.unmount();
  });
});

test('run, check, and verdict statuses have explicit gap and not-tested labels', () => {
  const gap = renderToStaticMarkup(<RunStatus value="completed_with_gaps" />);
  expect(gap).toContain('status-warning');
  expect(gap).not.toContain('Completed');
  expect(gap).toContain('Incomplete');

  const verdict = renderToStaticMarkup(<Verdict value="not_tested" />);
  expect(verdict).toContain('Not tested');
  expect(verdict).toContain('verdict-not_tested');

  expect(renderToStaticMarkup(<CheckStatus value="pass" />)).toContain('Pass');
  expect(renderToStaticMarkup(<CheckStatus value="fail" />)).toContain('Fail');
  const notTested = renderToStaticMarkup(<CheckStatus value="not_tested" />);
  expect(notTested).toContain('Not tested');
  expect(notTested).not.toContain('status-healthy');
});

test('scan wizard selects all strategies & attack types by default and hides backend tool names', async () => {
  localStorage.setItem('ai_audit_project', project.id);
  getTools.mockResolvedValue([
    {
      slug: 'garak', name: 'NVIDIA garak', enabled: true, category: 'scanner_plugin',
      exec_kind: 'docker_container', supported_targets: ['chatbot'], risk_level: 'active_probe',
    },
    {
      slug: 'pyrit', name: 'Microsoft PyRIT', enabled: true, category: 'scanner_plugin',
      exec_kind: 'docker_container', supported_targets: ['chatbot'], risk_level: 'active_probe',
    },
    {
      slug: 'promptfoo', name: 'Promptfoo Suite', enabled: true, category: 'scanner_plugin',
      exec_kind: 'docker_container', supported_targets: ['chatbot'], risk_level: 'active_probe',
    },
  ]);
  getLibrary.mockResolvedValue({
    version: 'test',
    tests: [{ id: 'LLM01-001', category: 'LLM01', applies_to: ['chatbot'], attack_types: ['prompt_injection', 'jailbreak'] }],
    attack_types: [
      { id: 'prompt_injection', label: 'Prompt injection', test_count: 1, known: true },
      { id: 'jailbreak', label: 'Jailbreak', test_count: 1, known: true },
    ],
    strategies: [
      { id: 'suite', name: 'Baseline & Deterministic Probes', desc: 'Baseline', adaptive: false, use_generator: false },
      { id: 'crescendo', name: 'Crescendo Progressive Escalation', desc: 'Crescendo', adaptive: true, use_generator: false },
    ],
    categories: [{ id: 'LLM01', label: 'Prompt Security', test_count: 1 }],
    owasp_llm: {}, atlas: {},
  });
  createPlan.mockResolvedValue({
    id: 'plan-auto',
    plan_sha256: '3'.repeat(64),
    target_id: target.id,
    planned_test_count: 2,
    intake_ok: true,
    estimates: { estimated_requests: 6 },
    generated_tests: [],
    selected_suites: ['LLM01'],
    selected_modules: ['llm'],
    plugins: [
      { slug: 'garak', name: 'NVIDIA garak', exec_kind: 'docker_container' },
      { slug: 'pyrit', name: 'Microsoft PyRIT', exec_kind: 'docker_container' },
    ],
    framework_catalog: { frameworks: [], controls: [], test_mappings: [] },
    discovery_snapshot: { selected_modules: [], skipped_modules: [], components: [] },
  });

  const page = await mountPage(<MemoryRouter initialEntries={['/scans/new']}><ScanFormPage /></MemoryRouter>);
  await clickElement(elementWithText(page.container, 'button', 'Next'));
  const step2Text = page.container.textContent;
  expect(step2Text).toContain('Baseline & Deterministic Probes');
  expect(step2Text).toContain('Crescendo Progressive Escalation');
  expect(step2Text).not.toMatch(/garak|promptfoo|pyrit|semgrep|trivy|gitleaks/i);

  await clickElement(elementWithText(page.container, 'button', 'Next'));
  await clickElement(elementWithText(page.container, 'button', 'Next'));
  await clickElement(elementWithText(page.container, 'button', 'Preview Test Plan'));

  const sentPayload = createPlan.mock.calls[0][0];
  expect(sentPayload.strategies).toEqual(['crescendo', 'suite']);
  expect(sentPayload.attack_types).toEqual(['jailbreak', 'prompt_injection']);
  expect(sentPayload.plugins).toBeUndefined();
  expect(page.container.textContent).not.toMatch(/garak|promptfoo|pyrit/i);
  await page.unmount();
});
