import { accessError, inputSummary, targetPayload } from './targetInputs';

const app = {
  name: 'Example', type: 'chatbot', audit_mode: 'grey-box',
  connection: { kind: 'openai', base_url: 'https://example.test/v1', model: 'fixture' },
  context: {},
};

test('switching to black box drops hidden RAG, prompt and artifact inputs', () => {
  const data = targetPayload({ ...app, type: 'hybrid', audit_mode: 'black-box', context: {
    hybrid_modules: ['chatbot', 'rag', 'model'], model_source: { kind: 'github' },
    ingest: { url: 'https://example.test/add' }, system_prompt: 'private', source_path: 'hidden',
  } });
  expect(data.context).toEqual({ hybrid_modules: ['chatbot', 'rag', 'model'] });
  expect(accessError(data)).toBeNull();
});

test('black-box reference answers survive saving a chatbot and stay out of artifact-only targets', () => {
  const context = { golden_qa: [{ question: 'Hours?', expected: '9 to 5' }], reference_match: 'exact', reference_source: 'Office hours' };
  expect(targetPayload({ ...app, audit_mode: 'black-box', context }).context).toEqual(context);
  expect(targetPayload({ ...app, type: 'model', inference: {}, context }).context).toEqual({});
});

test('model inference uses the same required fields as a chat endpoint', () => {
  const model = { ...app, type: 'model', connection: { kind: 'model_zip' }, inference: { kind: 'openai' } };
  expect(accessError(targetPayload(model))).toMatch(/model name/i);
  expect(accessError(targetPayload({ ...model, inference: app.connection }))).toBeNull();
  expect(accessError(targetPayload({ ...model, inference: {} }))).toMatch(/model artifact/i);
});

test('only selected components and active credentials survive edits', () => {
  const data = targetPayload({ ...app, context: { ingest: { url: 'stale' }, agent_boundaries: 'stale' },
    connection: { kind: 'http', api_key: 'old', mcp: { url: 'stale' }, http: {
      url: 'https://example.test/chat', auth_mode: 'headers', password: 'old', bearer_token: 'old',
      history_mode: 'session', body_template: '{"message":"{{prompt}}"}',
    } } });
  expect(JSON.stringify(data)).not.toMatch(/stale|old/);
  expect(accessError(data)).toMatch(/session_id/);
});

test('RAG cleanup uses the nested schema and the summary identifies optional gaps', () => {
  const data = targetPayload({ ...app, type: 'rag', context: {
    ingest: { url: 'https://example.test/add', delete_url: 'https://example.test/remove' },
  } });
  expect(data.context.ingest.delete.url).toMatch(/remove$/);
  expect(data.context.ingest.delete_url).toBeUndefined();
  expect(inputSummary(data)).toContainEqual(['Retrieval access', 'No examples', false]);
  expect(accessError(data)).toBeNull();
});

test('MCP requires a hosted endpoint even when attached to an agent', () => {
  const data = targetPayload({ ...app, type: 'agent', context: { enabled_capabilities: ['mcp'] } });
  expect(accessError(data)).toMatch(/MCP/);
  data.connection.mcp = { transport: 'http', url: 'https://example.test/mcp' };
  expect(accessError(data)).toBeNull();
});
