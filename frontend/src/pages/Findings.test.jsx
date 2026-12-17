import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import Findings, {
  findingMatchesStatus, isUnconfirmedFinding, normalizeFindingStatusFilter,
} from './Findings';
import { getFindings, getTargets } from '../services/api';
import {
  clickElement, elementWithText, mountPage,
} from './pageTestUtils';

jest.mock('../services/api', () => ({
  getFindings: jest.fn(),
  getTargets: jest.fn(),
  updateFinding: jest.fn(),
  deleteFinding: jest.fn(),
  isEngineOutage: (error) => error?.status === 503 || error?.engineOffline || error?.storageUnavailable,
}));

jest.mock('../components/audit/common', () => ({
  ...jest.requireActual('../components/audit/common'),
  ProjectPicker: () => null,
}));

const finding = (id, status, validationStatus, severity, title) => ({
  id,
  status,
  validation_status: validationStatus,
  severity,
  title,
  target_id: 'target-1',
  target_name: 'Target One',
  category: 'LLM01',
  test_id: `TEST-${id}`,
  occurrences: 1,
  frameworks: {},
  evidence: [],
  notes: [],
});

const mixedRecords = [
  finding('F-OPEN', 'open', 'confirmed', 'high', 'Confirmed open weakness'),
  finding('F-REVIEW', 'unconfirmed', 'unconfirmed', 'critical', 'Judge-only review item'),
  finding('F-UNCERTAIN', 'open', 'uncertain', 'medium', 'Open-looking uncertain item'),
  finding('F-FIXED', 'fixed', 'unconfirmed', 'low', 'Closed historical item'),
];

function renderFindings(route = '/findings') {
  localStorage.setItem('ai_audit_project', 'project-1');
  return mountPage(<MemoryRouter initialEntries={[route]}><Findings /></MemoryRouter>);
}

beforeEach(() => {
  localStorage.clear();
  getFindings.mockReset();
  getTargets.mockReset();
  getTargets.mockResolvedValue([]);
});

test('all open findings appear together without a separate review queue or uncertain banner', async () => {
  getFindings.mockResolvedValue(mixedRecords);
  const page = await renderFindings();

  expect(page.container.textContent).toContain('Confirmed open weakness');
  expect(page.container.textContent).toContain('Judge-only review item');
  expect(page.container.textContent).toContain('Open-looking uncertain item');
  expect(page.container.textContent).not.toContain('Closed historical item');
  expect(page.container.textContent).not.toContain('Review queue');
  expect(page.container.textContent).not.toContain('Needs review');
  expect(Array.from(page.container.querySelectorAll('.stats-value')).map((node) => node.textContent))
    .toEqual(['1', '1', '1', '0', '0']);

  const row = elementWithText(page.container, 'tr', 'Judge-only review item');
  await clickElement(row);
  expect(document.body.textContent).not.toContain('Needs review — unconfirmed finding.');
  await page.unmount();
});

test('legacy unconfirmed or needs_review query aliases resolve cleanly to active open findings', async () => {
  getFindings.mockResolvedValue(mixedRecords);
  const page = await renderFindings('/findings?status=unconfirmed');
  expect(page.container.textContent).toContain('Confirmed open weakness');
  expect(normalizeFindingStatusFilter('needs_review')).toBe('active');
  expect(findingMatchesStatus(mixedRecords[1], 'active')).toBe(true);
  expect(findingMatchesStatus(mixedRecords[2], 'active')).toBe(true);
  expect(isUnconfirmedFinding(mixedRecords[1])).toBe(false);
  expect(isUnconfirmedFinding(mixedRecords[3])).toBe(false);
  await page.unmount();
});

test.each([400, 403, 500, 503])('initial findings HTTP %i failure stays unavailable and retryable, not empty', async (status) => {
  getFindings.mockRejectedValueOnce({ status, message: `Findings request failed (${status})` });
  const page = await renderFindings();

  expect(page.container.textContent).toContain('Findings request failed');
  expect(page.container.textContent).toContain('Retry findings');
  expect(page.container.textContent).not.toContain('No findings match.');
  expect(page.container.textContent).toContain('no empty queue has been substituted');

  getFindings.mockResolvedValueOnce([mixedRecords[0]]);
  await clickElement(elementWithText(page.container, 'button', 'Retry findings'));
  expect(page.container.textContent).toContain('Confirmed open weakness');
  expect(page.container.textContent).not.toContain('Findings request failed');
  await page.unmount();
});
