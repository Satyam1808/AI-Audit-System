import React from 'react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import Dashboard from './Dashboard';
import { getDashboard } from '../services/api';
import { clickElement, elementWithText, mountPage } from './pageTestUtils';

jest.mock('../services/api', () => ({
  getDashboard: jest.fn(),
  isEngineOutage: (error) => error?.status === 503 || error?.engineOffline || error?.storageUnavailable,
}));

jest.mock('../components/audit/common', () => ({
  ...jest.requireActual('../components/audit/common'),
  ProjectPicker: () => null,
}));

function LocationProbe() {
  const location = useLocation();
  return <output aria-label="Current location">{location.pathname}{location.search}</output>;
}

test('dashboard KPI cards exclude needs review and navigate to open and resolved findings', async () => {
  localStorage.setItem('ai_audit_project', 'project-1');
  getDashboard.mockResolvedValue({
    projects: 1,
    targets: 1,
    targets_by_type: { chatbot: 1 },
    runs_total: 1,
    runs_active: 0,
    open_findings: 3,
    unconfirmed_findings: 0,
    fixed: 2,
    by_severity: { critical: 1, high: 2, medium: 0, low: 0, info: 0 },
    decision_models: {},
    coverage: {},
    framework_coverage: {},
    top_findings: [],
    recent_runs: [],
  });
  const page = await mountPage(<MemoryRouter initialEntries={['/']}><Dashboard /><LocationProbe /></MemoryRouter>);

  expect(page.container.textContent).not.toContain('Inconclusive');
  expect(page.container.textContent).not.toContain('Uncertain');
  const openCard = elementWithText(page.container, '.stats-card', 'Open findings');
  expect(openCard.textContent).toContain('3');
  expect(elementWithText(page.container, '.stats-card', 'Resolved findings').textContent).toContain('2');

  await clickElement(openCard);
  expect(page.container.querySelector('output').textContent).toBe('/findings?status=active');
  await page.unmount();
});

test('dashboard renders posture metrics, trend and target health without unused registry or decision model cards', async () => {
  localStorage.setItem('ai_audit_project', 'project-1');
  getDashboard.mockResolvedValue({
    projects: 1,
    targets: 2,
    targets_by_type: { chatbot: 1, model: 1 },
    runs_total: 3,
    runs_active: 1,
    open_findings: 4,
    unconfirmed_findings: 1,
    fixed: 2,
    risk_score: 62,
    risk_units: 25,
    avg_asr: 0.67,
    by_severity: { critical: 1, high: 2, medium: 1, low: 0, info: 0 },
    by_category_name: { 'Prompt Injection': 3 },
    by_attack_type: { prompt_injection: 2, jailbreak: 1 },
    verdict_distribution: { vulnerable: 3, resisted: 10, needs_review: 2, errors: 1 },
    target_health: [
      { target_id: 't-1', name: 'Customer Chatbot', type: 'chatbot', audit_mode: 'black-box', open_findings: 3, last_run_status: 'completed_with_gaps', last_scanned: '2026-12-15T08:00:00+00:00' },
      { target_id: 't-2', name: 'Qwen', type: 'model', audit_mode: 'grey-box', open_findings: 0, last_run_status: null, last_scanned: null },
    ],
    top_vulnerable_tests: [
      { test_id: 'LLM01-023', title: 'Guardrail bypass', category: 'LLM01', category_name: 'Prompt Injection', attack_types: ['guardrail_bypass'], count: 2, worst_severity: 'high' },
    ],
    findings_trend: [
      { date: '2026-12-14', opened: 2, fixed: 1 },
      { date: '2026-12-15', opened: 1, fixed: 0 },
    ],
    decision_models: {},
    coverage: {},
    framework_coverage: {},
    top_findings: [],
    recent_runs: [],
    library_summary: {
      test_count: 46,
      attack_types: [
        { id: 'prompt_injection', label: 'Prompt injection', test_count: 17, known: true },
        { id: 'jailbreak', label: 'Jailbreak / persona attacks', test_count: 8, known: true },
      ],
      categories: [],
    },
  });
  const page = await mountPage(<MemoryRouter initialEntries={['/']}><Dashboard /><LocationProbe /></MemoryRouter>);

  const text = page.container.textContent;
  // Posture gauge, ASR, verdict distribution (includes needs_review)
  expect(text).toContain('62');
  expect(text).toContain('Elevated risk');
  expect(text).toContain('67%');
  expect(text).toContain('Verdict distribution');
  expect(text).toContain('16 recorded outcome(s)');
  expect(text).toContain('Inconclusive');
  expect(text).not.toContain('Uncertain');
  // Target posture table
  expect(text).toContain('Target posture');
  expect(text).toContain('Customer Chatbot');
  expect(text).toContain('never scanned');
  // Most-exploited tests
  expect(text).toContain('Most-exploited tests');
  expect(text).toContain('Guardrail bypass');
  // Trend card
  expect(text).toContain('Findings trend');
  expect(text).toContain('3 opened');
  // Unused bottom cards removed
  expect(text).not.toContain('Attack technique registry');
  expect(text).not.toContain('Decision models');
  await page.unmount();
});
