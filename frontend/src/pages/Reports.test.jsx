import React from 'react';
import { MemoryRouter, useLocation, useNavigate } from 'react-router-dom';
import Reports from './Reports';
import { downloadText } from '../components/audit/common';
import { getReport, getRun, getRuns, getRoles, getTargets, downloadReportFile } from '../services/api';
import { clickElement, elementWithText, mountPage } from './pageTestUtils';

jest.mock('../services/api', () => ({
  getReport: jest.fn(),
  getRun: jest.fn(),
  getRuns: jest.fn(),
  getRoles: jest.fn(),
  getTargets: jest.fn(),
  downloadReportFile: jest.fn(),
  isEngineOutage: (error) => error?.status === 503 || error?.engineOffline || error?.storageUnavailable,
}));

jest.mock('../components/audit/common', () => ({
  ...jest.requireActual('../components/audit/common'),
  ProjectPicker: () => null,
  downloadText: jest.fn(),
}));

const runOne = {
  id: 'run-one', project_id: 'project-b', target_id: 'target-b', target_name: 'Target B',
  target_type: 'chatbot', status: 'completed', options: { depth: 'standard' }, summary: { findings: 1 },
};
const runTwo = {
  id: 'run-two', project_id: 'project-c', target_id: 'target-c', target_name: 'Target C',
  target_type: 'rag', status: 'completed_with_gaps', options: { depth: 'quick' }, summary: {},
};

function ReportHarness() {
  const navigate = useNavigate();
  const location = useLocation();
  return (
    <>
      <Reports />
      <button type="button" onClick={() => navigate('/reports?run=run-two')}>Open second report</button>
      <output aria-label="Current location">{location.pathname}{location.search}</output>
    </>
  );
}

function renderReports() {
  localStorage.setItem('ai_audit_project', 'project-old');
  return mountPage(<MemoryRouter initialEntries={['/reports?run=run-one']}><ReportHarness /></MemoryRouter>);
}

function mockRunResolution() {
  getRun.mockImplementation((id) => Promise.resolve({ 'run-one': runOne, 'run-two': runTwo }[id]));
  getRuns.mockImplementation(({ project_id: projectId }) => Promise.resolve(
    projectId === 'project-b' ? [runOne] : projectId === 'project-c' ? [runTwo] : []
  ));
  getReport.mockImplementation(({ run_id: runId }) => Promise.resolve({
    content: `<h1>Exact report ${runId}</h1>`, ai_summary_used: false,
  }));
}

beforeEach(() => {
  localStorage.clear();
  jest.clearAllMocks();
  getRun.mockReset();
  getRuns.mockReset();
  getReport.mockReset();
  getRoles.mockReset().mockResolvedValue({ roles: {} });
  getTargets.mockReset().mockResolvedValue([]);
  downloadReportFile.mockReset();
});

test('exports the selected scan as a JSON CycloneDX 1.7 AI BOM without using the writer', async () => {
  mockRunResolution();
  const page = await renderReports();
  const content = { bomFormat: 'CycloneDX', specVersion: '1.7' };
  getReport.mockResolvedValueOnce({ content, filename: 'example.cdx.json' });
  await clickElement(elementWithText(page.container, 'button', 'Export'));
  await clickElement(elementWithText(document.body, 'button', 'AI BOM · CycloneDX 1.7'));
  expect(getReport).toHaveBeenLastCalledWith(expect.objectContaining({
    project_id: 'project-b', run_id: 'run-one', format: 'cyclonedx', ai: undefined,
  }));
  expect(downloadText).toHaveBeenCalledWith('example.cdx.json', content, 'application/vnd.cyclonedx+json');
  await page.unmount();
});

test('deep links resolve and select the exact project before preview, then react to query changes', async () => {
  mockRunResolution();
  const page = await renderReports();

  expect(getRun).toHaveBeenCalledWith('run-one');
  expect(getRuns).toHaveBeenCalledWith({ project_id: 'project-b' }, 5000);
  expect(getReport).toHaveBeenCalledWith(expect.objectContaining({
    project_id: 'project-b', run_id: 'run-one', report_type: 'consolidated', format: 'html',
  }));
  expect(getRun.mock.invocationCallOrder[0]).toBeLessThan(getRuns.mock.invocationCallOrder[0]);
  expect(getRuns.mock.invocationCallOrder[0]).toBeLessThan(getReport.mock.invocationCallOrder[0]);
  expect(localStorage.getItem('ai_audit_project')).toBe('project-b');
  expect(page.container.querySelector('iframe').getAttribute('srcdoc')).toContain('Exact report run-one');
  expect(page.container.querySelector('iframe').getAttribute('sandbox')).not.toContain('allow-scripts');

  await clickElement(elementWithText(page.container, 'button', 'Open second report'));
  expect(getRun).toHaveBeenLastCalledWith('run-two');
  expect(getRuns).toHaveBeenLastCalledWith({ project_id: 'project-c' }, 5000);
  expect(getReport).toHaveBeenLastCalledWith(expect.objectContaining({
    project_id: 'project-c', run_id: 'run-two', report_type: 'consolidated', format: 'html',
  }));
  expect(localStorage.getItem('ai_audit_project')).toBe('project-c');
  expect(page.container.querySelector('iframe').getAttribute('srcdoc')).toContain('Exact report run-two');
  expect(page.container.querySelector('iframe').getAttribute('srcdoc')).not.toContain('Exact report run-one');
  await page.unmount();
});

test.each([400, 403, 404, 500, 503])('requested-run HTTP %i failure is durable and never substitutes another run', async (status) => {
  getRun.mockRejectedValue({ status, message: `Requested run failed (${status})` });
  const page = await renderReports();

  expect(page.container.textContent).toContain(`Requested run failed (${status})`);
  expect(page.container.textContent).toContain('Requested run run-one is unavailable.');
  expect(page.container.textContent).not.toContain('No completed scans in this project yet.');
  expect(getRuns).not.toHaveBeenCalled();
  expect(getReport).not.toHaveBeenCalled();
  if (status === 403) expect(page.container.textContent).toContain('Report access denied.');
  if (status === 404) expect(page.container.textContent).toContain('Requested report run was not found.');
  expect(elementWithText(page.container, 'button', 'Retry')).toBeTruthy();
  await page.unmount();
});

test('a not-found deep link can retry and then previews only the resolved run', async () => {
  getRun.mockRejectedValueOnce({ status: 404, message: 'Run missing.' }).mockResolvedValueOnce(runOne);
  getRuns.mockResolvedValue([runOne]);
  getReport.mockResolvedValue({ content: '<h1>Recovered exact report</h1>' });
  const page = await renderReports();

  expect(getReport).not.toHaveBeenCalled();
  await clickElement(elementWithText(page.container, 'button', 'Retry'));
  expect(getRun).toHaveBeenCalledTimes(2);
  expect(getReport).toHaveBeenCalledWith(expect.objectContaining({
    project_id: 'project-b', run_id: 'run-one', report_type: 'consolidated',
  }));
  expect(page.container.querySelector('iframe').getAttribute('srcdoc')).toContain('Recovered exact report');
  await page.unmount();
});

test('a project-run registry failure blocks automatic preview until its explicit retry succeeds', async () => {
  getRun.mockResolvedValue(runOne);
  getRuns.mockRejectedValueOnce({ status: 500, message: 'Project run list failed.' }).mockResolvedValueOnce([runOne]);
  getReport.mockResolvedValue({ content: '<h1>Preview after registry retry</h1>' });
  const page = await renderReports();

  expect(page.container.textContent).toContain('Project run list failed.');
  expect(page.container.textContent).not.toContain('No completed scans in this project yet.');
  expect(getReport).not.toHaveBeenCalled();
  await clickElement(elementWithText(page.container, 'button', 'Retry'));
  expect(getReport).toHaveBeenCalledWith(expect.objectContaining({
    project_id: 'project-b', run_id: 'run-one', report_type: 'consolidated',
  }));
  expect(page.container.querySelector('iframe').getAttribute('srcdoc')).toContain('Preview after registry retry');
  await page.unmount();
});

test.each([400, 403, 500, 503])('initial report preview HTTP %i failure remains visible and retryable', async (status) => {
  getRun.mockResolvedValue(runOne);
  getRuns.mockResolvedValue([runOne]);
  getReport.mockRejectedValueOnce({ status, message: `Preview failed (${status})` })
    .mockResolvedValueOnce({ content: `<h1>Recovered ${status}</h1>` });
  const page = await renderReports();

  expect(page.container.textContent).toContain(`Preview failed (${status})`);
  expect(page.container.querySelector('iframe')).toBeNull();
  await clickElement(elementWithText(page.container, 'button', 'Retry'));
  expect(getReport).toHaveBeenCalledTimes(2);
  expect(page.container.querySelector('iframe').getAttribute('srcdoc')).toContain(`Recovered ${status}`);
  await page.unmount();
});
