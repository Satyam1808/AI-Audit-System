import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import TargetFormPage from './TargetFormPage';
import { getProject, getProjects, getRegisteredModels, getTarget } from '../services/api';
import { changeInput, clickElement, elementWithText, mountPage } from './pageTestUtils';

jest.mock('../services/api', () => ({
  getProjects: jest.fn(),
  getProject: jest.fn(),
  getTarget: jest.fn(),
  getRegisteredModels: jest.fn(),
  createTarget: jest.fn(),
  updateTarget: jest.fn(),
  testTarget: jest.fn(),
  uploadModel: jest.fn(),
  previewTargetChecklist: jest.fn(),
  getTargetChecklistPreview: jest.fn(),
  isEngineOutage: () => false,
}));

const { previewTargetChecklist } = require('../services/api');

beforeEach(() => {
  jest.clearAllMocks();
  getProjects.mockResolvedValue([{ id: 'proj-1', name: 'Project One', audit_mode: 'grey-box' }]);
  getProject.mockResolvedValue({ id: 'proj-1', name: 'Project One', audit_mode: 'grey-box' });
  getRegisteredModels.mockResolvedValue([]);
  getTarget.mockResolvedValue(null);
  previewTargetChecklist.mockResolvedValue({
    total_controls: 40,
    ready: 18,
    missing_prerequisites: 22,
    by_module: {},
  });
});

test('TargetFormPage supports asset types including mcp and hybrid plus optional login credentials and custom headers', async () => {
  const { container, unmount } = await mountPage(
    <MemoryRouter initialEntries={['/targets/new?project=proj-1']}>
      <TargetFormPage />
    </MemoryRouter>,
  );
  try {
    expect(container.textContent).toContain('MCP server');
    expect(container.textContent).toContain('Hybrid AI system');
    // Chatbot shows optional RAG, Agent, and MCP feature toggles without checklist codes
    expect(container.textContent).toContain('Knowledge Base / Documents (RAG)');
    expect(container.textContent).toContain('Tools / Function Calling / Actions (Agent)');
    expect(container.textContent).not.toMatch(/\b(?:IAM|BOT|RAG|AGT|GOV|MOD|INF|API|DATA|MCP)-\d+/);

    // Toggle RAG feature on Chatbot before advancing
    const ragChip = elementWithText(container, 'button', 'Knowledge Base / Documents (RAG)');
    expect(ragChip).toBeTruthy();
    await clickElement(ragChip);

    // Fill Target Name * before advancing Step 1 -> Step 2
    const nameInput = container.querySelector('input.form-input');
    expect(nameInput).toBeTruthy();
    await changeInput(nameInput, 'Demo Web Chatbot');

    const nextBtn = elementWithText(container, 'button', 'Next');
    expect(nextBtn).toBeTruthy();
    await clickElement(nextBtn);

    // Switch connection kind to Browser UI (Playwright)
    const browserBtn = elementWithText(container, 'button', 'Browser UI (Playwright)');
    expect(browserBtn).toBeTruthy();
    await clickElement(browserBtn);

    expect(container.textContent).toContain('Website Login Credentials, Cookies');
    expect(container.textContent).toContain('Does this website require authentication before chat access?');
    const triggerBtn = elementWithText(container, 'button', 'No Login Required (Public Website)');
    expect(triggerBtn).toBeTruthy();
    await clickElement(triggerBtn);
    const formOption = elementWithText(document.body, 'button', 'Website Login Form (Username & Password)');
    expect(formOption).toBeTruthy();
    await clickElement(formOption);

    expect(container.textContent).toContain('Login Page URL');
    expect(container.textContent).toContain('Username / Email');
    expect(container.textContent).toContain('Password');
    expect(container.textContent).toContain('Add Header');
    expect(container.textContent).toContain('Allow self-signed / internal HTTPS certificates');

    // Switch to OpenAI-compatible API and confirm self-signed TLS toggle works
    const openaiBtn = elementWithText(container, 'button', 'OpenAI-compatible API');
    expect(openaiBtn).toBeTruthy();
    await clickElement(openaiBtn);
    expect(container.textContent).toContain('Allow self-signed / internal HTTPS certificates');
    const tlsCheckbox = container.querySelector('input[type="checkbox"]');
    expect(tlsCheckbox).toBeTruthy();
    expect(tlsCheckbox.checked).toBe(false);
    await clickElement(tlsCheckbox);
    expect(tlsCheckbox.checked).toBe(true);
  } finally {
    await unmount();
  }
});
