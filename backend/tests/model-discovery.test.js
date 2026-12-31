const test = require('node:test');
const assert = require('node:assert/strict');

const { discoverModelsFromEndpoint } = require('../routes/llm');

test('discovers OpenAI / vLLM / custom models from /models with Bearer auth', async () => {
  const calls = [];
  const httpClient = {
    async get(url, opts) {
      calls.push({ url, headers: opts.headers });
      return {
        status: 200,
        data: {
          data: [
            { id: 'qwen2.5:7b' },
            { id: 'gpt-4o-mini' },
            { id: 'gpt-4o-mini' }, // duplicate
          ],
        },
      };
    },
  };

  const res = await discoverModelsFromEndpoint({
    provider: 'custom',
    baseUrl: 'http://localhost:8080/v1/',
    apiKey: 'sk-test-123',
    httpClient,
  });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'http://localhost:8080/v1/models');
  assert.equal(calls[0].headers.Authorization, 'Bearer sk-test-123');
  assert.equal(res.count, 2);
  assert.deepEqual(res.models.map((m) => m.id), ['gpt-4o-mini', 'qwen2.5:7b']);
});

test('discovers Ollama models from /api/tags without requiring an API key', async () => {
  const calls = [];
  const httpClient = {
    async get(url) {
      calls.push(url);
      return {
        status: 200,
        data: {
          models: [{ name: 'llama3.2:latest' }, { name: 'mistral:7b' }],
        },
      };
    },
  };

  const res = await discoverModelsFromEndpoint({
    provider: 'ollama',
    baseUrl: 'http://localhost:11434/v1',
    httpClient,
  });

  assert.equal(calls[0], 'http://localhost:11434/api/tags');
  assert.deepEqual(res.models.map((m) => m.id), ['llama3.2:latest', 'mistral:7b']);
});

test('discovers Anthropic models with x-api-key and anthropic-version headers', async () => {
  const calls = [];
  const httpClient = {
    async get(url, opts) {
      calls.push({ url, headers: opts.headers });
      return {
        status: 200,
        data: {
          data: [{ id: 'claude-3-7-sonnet-20250219', display_name: 'Claude 3.7 Sonnet' }],
        },
      };
    },
  };

  const res = await discoverModelsFromEndpoint({
    provider: 'anthropic',
    baseUrl: 'https://api.anthropic.com',
    apiKey: 'sk-ant-test',
    httpClient,
  });

  assert.equal(calls[0].url, 'https://api.anthropic.com/v1/models');
  assert.equal(calls[0].headers['x-api-key'], 'sk-ant-test');
  assert.equal(calls[0].headers['anthropic-version'], '2023-06-01');
  assert.equal(res.models[0].id, 'claude-3-7-sonnet-20250219');
  assert.equal(res.models[0].label, 'claude-3-7-sonnet-20250219 — Claude 3.7 Sonnet');
});

test('discovers Google Gemini models, strips models/ prefix, and filters non-generative models', async () => {
  const calls = [];
  const httpClient = {
    async get(url, opts) {
      calls.push({ url, headers: opts.headers });
      return {
        status: 200,
        data: {
          models: [
            { name: 'models/gemini-2.0-flash', displayName: 'Gemini 2.0 Flash', supportedGenerationMethods: ['generateContent'] },
            { name: 'models/text-embedding-004', displayName: 'Embedding', supportedGenerationMethods: ['embedContent'] },
          ],
        },
      };
    },
  };

  const res = await discoverModelsFromEndpoint({
    provider: 'google',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    apiKey: 'AIza-test-key',
    httpClient,
  });

  assert.equal(calls[0].headers['x-goog-api-key'], 'AIza-test-key');
  assert.deepEqual(res.models.map((m) => m.id), ['gemini-2.0-flash']);
});

test('rejects invalid URLs and surfaces clear auth errors on HTTP 401', async () => {
  await assert.rejects(
    () => discoverModelsFromEndpoint({ provider: 'openai', baseUrl: 'ftp://bad.example.com' }),
    /http:\/\/ or https:\/\//i
  );

  const failingClient = {
    async get() {
      const err = new Error('Unauthorized');
      err.response = { status: 401, data: { error: { message: 'Invalid API key' } } };
      throw err;
    },
  };

  await assert.rejects(
    () => discoverModelsFromEndpoint({
      provider: 'openai',
      baseUrl: 'https://api.openai.com/v1',
      apiKey: 'bad',
      httpClient: failingClient,
    }),
    /Authentication failed \(HTTP 401\)/i
  );
});

test('attaches per-request insecure httpsAgent only when verifyTls is false', async () => {
  const seenOpts = [];
  const httpClient = {
    async get(_url, opts) {
      seenOpts.push(opts);
      return { status: 200, data: { data: [{ id: 'internal-llm' }] } };
    },
  };

  await discoverModelsFromEndpoint({
    provider: 'custom',
    baseUrl: 'https://internal-llm.local/v1',
    verifyTls: true,
    httpClient,
  });
  await discoverModelsFromEndpoint({
    provider: 'custom',
    baseUrl: 'https://internal-llm.local/v1',
    verifyTls: false,
    httpClient,
  });

  assert.equal(seenOpts[0].httpsAgent, undefined);
  assert.ok(seenOpts[1].httpsAgent);
  assert.equal(seenOpts[1].httpsAgent.options.rejectUnauthorized, false);
});
