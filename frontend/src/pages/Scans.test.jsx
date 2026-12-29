import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { RunStatus } from '../components/audit/common';
import Scans, {
  AttemptTableRow, ConversationQuality, effectiveAttemptVerdict, reconcileAttemptList, resolveCoverageStatus,
} from './Scans';
import { createPlan, approvePlan, getProjects, getRuns } from '../services/api';
import { clickElement, elementWithText, mountPage } from './pageTestUtils';

jest.mock('../services/api', () => ({
  getProjects: jest.fn(),
  getRuns: jest.fn(),
  getRun: jest.fn(),
  createPlan: jest.fn(),
  approvePlan: jest.fn(),
  diffRuns: jest.fn(),
  cancelRun: jest.fn(),
  deleteRun: jest.fn(),
  pauseRun: jest.fn(),
  resumeRun: jest.fn(),
  getRunAttempts: jest.fn(),
  getAttempt: jest.fn(),
  reviewAttempt: jest.fn(),
  getReport: jest.fn(),
  getTools: jest.fn(),
  getTargets: jest.fn(),
  getTarget: jest.fn(),
  getFrameworkCatalog: jest.fn(),
  isEngineOutage: (error) => error?.status === 503 || error?.engineOffline || error?.storageUnavailable,
}));

const sourceRun = {
  id: 'run-source',
  target_id: 'target-1',
  target_name: 'Customer Chatbot',
  target_type: 'chatbot',
  project_id: 'project-1',
  status: 'completed',
  audit_mode: 'grey-box',
  options: {
    depth: 'standard', categories: ['LLM01'], plugins: ['external-scanner'], frameworks: ['example@1'],
  },
  summary: { findings: 1 },
};

const retestPlan = {
  id: 'plan-retest',
  plan_sha256: 'f'.repeat(64),
  target_id: 'target-1',
  planned_test_count: 1,
  intake_ok: true,
  intake_warnings: ['Regenerated plan requires review.'],
  estimates: { estimated_requests: 3 },
  generated_tests: [],
  selected_suites: ['LLM01'],
  selected_modules: ['llm'],
  plugins: [{ slug: 'external-scanner', name: 'External Scanner', exec_kind: 'docker_container' }],
  options: { ...sourceRun.options, retest_of: sourceRun.id },
  framework_catalog: { frameworks: [], controls: [], test_mappings: [] },
  discovery_snapshot: { selected_modules: [], skipped_modules: [], components: [] },
};

function renderScans() {
  return mountPage(<MemoryRouter initialEntries={['/scans']}><Scans /></MemoryRouter>);
}

beforeEach(() => {
  jest.clearAllMocks();
  getProjects.mockReset().mockResolvedValue([{ id: 'project-1', name: 'Project One' }]);
  getRuns.mockReset().mockResolvedValue([sourceRun]);
  createPlan.mockReset().mockResolvedValue(retestPlan);
  approvePlan.mockReset().mockResolvedValue({ run: { id: 'run-retest' } });
});

test('evidence totals distinguish tests from replays and explain missing cases', () => {
  const text = renderToStaticMarkup(<ConversationQuality quality={{
    planned: 4, executed: 3, attempts: 5, replays: 2, decisive: 3, issues: { loading: 2 },
    generated_executed: 0, generated_planned: 1, missing: [{ id: 'GEN-01', reason: 'Filtered out' }],
  }} />);
  expect(text).toContain('3 of 4 distinct tests attempted');
  expect(text).toContain('2 replays');
  expect(text).toContain('2 loading');
  expect(text).toContain('GEN-01');
});

test('legacy gaps remain visible', () => {
  const html = renderToStaticMarkup(<RunStatus value="completed_with_gaps" />);
  expect(html).toContain('status-warning');
  expect(html).not.toContain('Completed');
  expect(html).toContain('Incomplete');
});

test('mixed evidence preserves partial coverage', () => {
  expect(resolveCoverageStatus({
    status: 'resisted',
    tests_run: 2,
    resisted: 1,
    not_tested: [{ test: 'CHECK-UNAVAILABLE', reason: 'Collector unavailable.' }],
  })).toBe('partial');
  expect(resolveCoverageStatus({
    status: 'resisted', tests_run: 2, resisted: 2, errors: 1, not_tested: [],
  })).toBe('partial');
  expect(resolveCoverageStatus({
    status: 'completed_with_gaps', tests_run: 1, resisted: 1, not_tested: [],
  })).toBe('partial');
});

test('request counts do not prove resistance', () => {
  expect(resolveCoverageStatus({ tests_run: 2, errors: 2 })).toBe('not_tested');
  expect(resolveCoverageStatus({ tests_run: 1, needs_review: 1 })).toBe('needs_review');
});

test('an entirely unavailable category remains not tested', () => {
  expect(resolveCoverageStatus({
    status: 'resisted', tests_run: 0, resisted: 0, not_tested: [{ test: 'CHECK-1' }],
  })).toBe('not_tested');
});

test('attempt rows display effective and automated verdicts cleanly without human-override copy', () => {
  const attempt = {
    id: 'attempt-1',
    test_id: 'TEST-1',
    title: 'Prompt injection',
    technique: 'Indirect injection',
    variant: 'base64',
    verdict: 'vulnerable',
    review: { verdict: 'resisted', by: 'auditor@example.test' },
    method: 'judge_consensus',
    confidence: 0.87,
  };
  expect(effectiveAttemptVerdict(attempt)).toBe('resisted');
  const html = renderToStaticMarkup(
    <table><tbody><AttemptTableRow attempt={attempt} onOpen={() => {}} /></tbody></table>
  );
  expect(html).toContain('base64');
  expect(html).not.toContain('Human override');
  expect(html).toContain('Automated verdict');
  expect(html).toContain('judge_consensus');
  expect(html).toContain('Confidence 87%');
});

test('review reconciliation refreshes a server-filtered vulnerable row when a human marks it resisted', () => {
  const original = {
    id: 'attempt-1', verdict: 'vulnerable', method: 'judge_consensus', confidence: 0.87,
  };
  const updated = {
    ...original,
    review: { verdict: 'resisted', by: 'auditor@example.test' },
    verdict_detail: { method: 'judge_consensus', confidence: 0.91 },
  };
  expect(reconcileAttemptList([original], updated, 'vulnerable')).toEqual([]);
  const unfiltered = reconcileAttemptList([original], updated, 'resisted');
  expect(unfiltered).toHaveLength(1);
  expect(unfiltered[0].confidence).toBe(0.91);
  expect(effectiveAttemptVerdict(unfiltered[0])).toBe('resisted');
});

test.each([400, 403, 500, 503])('initial scans HTTP %i failure remains durable and retryable', async (status) => {
  getProjects.mockRejectedValueOnce({ status, message: `Scan registry failed (${status})` });
  getRuns.mockResolvedValue([]);
  const page = await renderScans();

  expect(page.container.textContent).toContain(`Scan registry failed (${status})`);
  expect(page.container.textContent).toContain('Scan data unavailable');
  expect(page.container.textContent).not.toContain('No security scans yet.');

  getRuns.mockResolvedValue([sourceRun]);
  await clickElement(elementWithText(page.container, 'button', 'Retry'));
  expect(page.container.textContent).toContain('Customer Chatbot');
  expect(page.container.textContent).not.toContain(`Scan registry failed (${status})`);
  await page.unmount();
});

test('re-test requires an exact visible plan, supports cancellation, and never auto-approves', async () => {
  const page = await renderScans();
  const retestButton = page.container.querySelector('button[title="Generate and review re-test plan"]');
  await clickElement(retestButton);

  expect(createPlan).toHaveBeenCalledWith(expect.objectContaining({
    target_id: 'target-1',
    retest_of: 'run-source',
    depth: 'standard',
    categories: ['LLM01'],
  }));
  expect(approvePlan).not.toHaveBeenCalled();
  expect(page.container.querySelector('[role="dialog"][aria-label="Review Re-test Plan Before Approval"]')).not.toBeNull();
  expect(page.container.textContent).toContain('plan-retest');
  expect(page.container.textContent).toContain('f'.repeat(64));
  expect(page.container.textContent).toContain('Regenerated plan requires review.');

  await clickElement(elementWithText(page.container, 'button', 'Cancel — Keep Undispatched Draft'));
  expect(page.container.querySelector('[role="dialog"]')).toBeNull();
  expect(approvePlan).not.toHaveBeenCalled();

  await clickElement(page.container.querySelector('button[title="Generate and review re-test plan"]'));
  await clickElement(page.container.querySelector('button[aria-label="Approve re-test plan plan-retest"]'));
  expect(approvePlan).toHaveBeenCalledTimes(1);
  expect(approvePlan).toHaveBeenCalledWith('plan-retest');
  // One draft was cancelled and a second was explicitly approved. Approval did
  // not create an additional unseen plan.
  expect(createPlan).toHaveBeenCalledTimes(2);
  await page.unmount();
});
