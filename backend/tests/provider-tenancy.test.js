process.env.NODE_ENV = 'test';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const Module = require('node:module');
const axios = require('axios');

const { globalErrorHandler } = require('../middleware/errorHandler');
const { requireEngineServiceOrganization } = require('../server');

const PROVIDER_ID = '507f1f77bcf86cd799439011';
const ROUTE_PATH = require.resolve('../routes/llm');

function responseRecorder() {
  return {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    },
  };
}

function loadProviderRouter(model, axios) {
  const originalLoad = Module._load;
  delete require.cache[ROUTE_PATH];

  Module._load = function (request, parent, isMain) {
    if (parent?.filename === ROUTE_PATH) {
      if (request === '../models/LLMProvider') return model;
      if (request === 'axios') return axios;
      if (request === '../config/db') {
        return {
          requireMongo: (_req, _res, next) => next(),
          sendMongoUnavailable: (res) => res.status(503).json({ success: false }),
          isMongoUnavailableError: () => false,
        };
      }
    }
    return originalLoad.call(this, request, parent, isMain);
  };

  try {
    return require(ROUTE_PATH);
  } finally {
    Module._load = originalLoad;
  }
}

async function invokeRoute(router, options = {}) {
  const method = (options.method || 'GET').toLowerCase();
  const path = options.path || '/';
  let matchedLayer = null;

  for (const layer of router.stack) {
    if (layer.route && layer.route.methods[method] && layer.match(path)) {
      matchedLayer = layer;
      break;
    }
  }
  assert.ok(matchedLayer, `No route matched ${method.toUpperCase()} ${path}`);

  const req = {
    method: method.toUpperCase(),
    path,
    params: { ...matchedLayer.params },
    query: options.query || {},
    body: options.body || {},
    headers: options.headers || {},
    user: options.user || {
      sub: 'tenant-user',
      role: 'operator',
      organizationId: options.organizationId || 'org-a',
    },
  };
  const res = responseRecorder();
  let routeError = null;

  for (const layer of matchedLayer.route.stack) {
    let nextCalled = false;
    let nextError = null;
    // Call the handler directly so its returned promise can be awaited without
    // opening an HTTP listener or requiring an Express application instance.
    await layer.handle(req, res, (error) => {
      nextCalled = true;
      nextError = error || null;
    });
    if (nextError) {
      routeError = nextError;
      break;
    }
    if (!nextCalled) break;
  }

  if (routeError) globalErrorHandler(routeError, req, res, () => {});
  return { req, res };
}

function leanFind(records, onFilter) {
  return (filter) => {
    onFilter(filter);
    const query = {
      sort() {
        return query;
      },
      skip() {
        return query;
      },
      limit() {
        return query;
      },
      async lean() {
        return records;
      },
    };
    return query;
  };
}

function emptyStats() {
  return [{ totals: [], byProvider: [], byStatus: [] }];
}

function openAIResponse() {
  return {
    data: {
      model: 'test-model',
      choices: [{ message: { role: 'assistant', content: 'tenant-ok' } }],
      usage: { prompt_tokens: 2, completion_tokens: 3, total_tokens: 5 },
    },
  };
}

function chatBody() {
  return { messages: [{ role: 'user', content: 'Hello' }] };
}

function providerPin(overrides = {}) {
  return {
    version: 1,
    providerId: PROVIDER_ID,
    providerType: 'openai',
    baseUrl: 'https://provider.invalid',
    modelId: 'test-model',
    organizationId: 'org-a',
    ...overrides,
  };
}

function engineUser(organizationId = 'org-a') {
  return { sub: 'audit-engine', service: true, organizationId };
}

test('provider list and stats are tenant-scoped, with legacy docs limited to default', async () => {
  const findFilters = [];
  const countFilters = [];
  const model = {
    find: leanFind([], (filter) => findFilters.push(filter)),
    async countDocuments(filter) {
      countFilters.push(filter);
      return 0;
    },
  };
  const axios = { post: async () => assert.fail('List must not call Axios') };
  const router = loadProviderRouter(model, axios);

  await invokeRoute(router, { organizationId: 'org-a' });
  assert.deepEqual(findFilters[0], { organizationId: 'org-a' });
  assert.deepEqual(countFilters[0], { organizationId: 'org-a' });

  await invokeRoute(router, { organizationId: 'default' });
  const legacyScope = {
    $or: [
      { organizationId: 'default' },
      { organizationId: { $exists: false } },
    ],
  };
  assert.deepEqual(findFilters[1], legacyScope);
  assert.deepEqual(countFilters[1], legacyScope);

  await invokeRoute(router, { organizationId: 'org-b' });
  assert.deepEqual(findFilters[2], { organizationId: 'org-b' });
  assert.equal(JSON.stringify(findFilters[2]).includes('$exists'), false);

  const aggregatePipelines = [];
  const statsRouter = loadProviderRouter(
    {
      async aggregate(pipeline) {
        aggregatePipelines.push(pipeline);
        return emptyStats();
      },
    },
    axios
  );
  await invokeRoute(statsRouter, {
    path: '/stats/overview',
    organizationId: 'org-a',
  });
  await invokeRoute(statsRouter, {
    path: '/stats/overview',
    organizationId: 'default',
  });
  assert.deepEqual(aggregatePipelines[0][0], { $match: { organizationId: 'org-a' } });
  assert.deepEqual(aggregatePipelines[1][0], { $match: legacyScope });
});

test('provider get uses an organization-qualified ID lookup and cross-tenant IDs are 404', async () => {
  const filters = [];
  const owned = { _id: PROVIDER_ID, organizationId: 'org-a', name: 'owned' };
  const model = {
    async findOne(filter) {
      filters.push(filter);
      return filter.$and[0].organizationId === 'org-a' ? owned : null;
    },
    // Detect any regression to an unscoped legacy lookup.
    async findById() {
      return owned;
    },
  };
  const router = loadProviderRouter(model, {
    post: async () => assert.fail('Get must not call Axios'),
  });

  const ownResult = await invokeRoute(router, {
    path: `/${PROVIDER_ID}`,
    organizationId: 'org-a',
  });
  assert.equal(ownResult.res.statusCode, 200);
  assert.equal(ownResult.res.body.data, owned);

  const crossTenant = await invokeRoute(router, {
    path: `/${PROVIDER_ID}`,
    organizationId: 'org-b',
  });
  assert.equal(crossTenant.res.statusCode, 404);
  assert.deepEqual(filters, [
    { $and: [{ organizationId: 'org-a' }, { _id: PROVIDER_ID }] },
    { $and: [{ organizationId: 'org-b' }, { _id: PROVIDER_ID }] },
  ]);
});

test('provider create assigns the caller organization and ignores client ownership', async () => {
  let created;
  const model = {
    async create(document) {
      created = document;
      return document;
    },
  };
  const router = loadProviderRouter(model, {
    post: async () => assert.fail('Create must not call Axios'),
  });

  const result = await invokeRoute(router, {
    method: 'POST',
    organizationId: 'org-a',
    body: {
      name: 'Tenant provider',
      provider: 'openai',
      baseUrl: 'https://provider.invalid/',
      apiKey: 'encrypted-by-the-real-model',
      modelId: 'test-model',
      organizationId: 'attacker-org',
      tenantId: 'attacker-org',
      owner: 'attacker',
    },
  });

  assert.equal(result.res.statusCode, 201);
  assert.equal(created.organizationId, 'org-a');
  assert.equal(Object.hasOwn(created, 'tenantId'), false);
  assert.equal(Object.hasOwn(created, 'owner'), false);
});

test('cross-tenant test and chat return 404 before decryption, credentials, Axios, or usage writes', async () => {
  let decryptCalls = 0;
  let axiosCalls = 0;
  let usageWrites = 0;
  const foreignProvider = {
    _id: PROVIDER_ID,
    organizationId: 'org-b',
    provider: 'openai',
    baseUrl: 'https://provider.invalid',
    modelId: 'test-model',
    maxTokens: 100,
    temperature: 0,
    isActive: true,
    getDecryptedKey() {
      decryptCalls += 1;
      return 'foreign-secret';
    },
    async save() {},
  };
  const model = {
    async findOne() {
      return null;
    },
    async findById() {
      return foreignProvider;
    },
    async findOneAndUpdate() {
      usageWrites += 1;
    },
  };
  const router = loadProviderRouter(model, {
    post: async () => {
      axiosCalls += 1;
      return openAIResponse();
    },
  });

  for (const action of ['test', 'chat']) {
    const result = await invokeRoute(router, {
      method: 'POST',
      path: `/${PROVIDER_ID}/${action}`,
      organizationId: 'org-a',
      body: action === 'chat' ? chatBody() : {},
    });
    assert.equal(result.res.statusCode, 404, action);
  }
  assert.equal(decryptCalls, 0);
  assert.equal(axiosCalls, 0);
  assert.equal(usageWrites, 0);
});

test('same-tenant chat decrypts only after ownership and scopes its usage write', async () => {
  let decryptCalls = 0;
  let axiosCalls = 0;
  let usageFilter;
  let usageUpdate;
  const provider = {
    _id: PROVIDER_ID,
    organizationId: 'org-a',
    provider: 'openai',
    baseUrl: 'https://provider.invalid',
    modelId: 'test-model',
    maxTokens: 100,
    temperature: 0,
    isActive: true,
    getDecryptedKey() {
      decryptCalls += 1;
      return 'tenant-secret';
    },
  };
  const model = {
    async findOne(filter) {
      assert.deepEqual(filter, {
        $and: [{ organizationId: 'org-a' }, { _id: PROVIDER_ID }],
      });
      return provider;
    },
    async findOneAndUpdate(filter, update) {
      usageFilter = filter;
      usageUpdate = update;
      return provider;
    },
  };
  const router = loadProviderRouter(model, {
    post: async (_url, _body, config) => {
      axiosCalls += 1;
      assert.equal(config.headers.Authorization, 'Bearer tenant-secret');
      return openAIResponse();
    },
  });

  const result = await invokeRoute(router, {
    method: 'POST',
    path: `/${PROVIDER_ID}/chat`,
    organizationId: 'org-a',
    body: chatBody(),
  });

  assert.equal(result.res.statusCode, 200);
  assert.equal(result.res.body.data.message.content, 'tenant-ok');
  assert.equal(decryptCalls, 1);
  assert.equal(axiosCalls, 1);
  assert.deepEqual(usageFilter, {
    $and: [{ organizationId: 'org-a' }, { _id: PROVIDER_ID }],
  });
  assert.deepEqual(usageUpdate, {
    $inc: { usageCount: 1, totalTokensUsed: 5 },
  });
});

test('engine provider pins are enforced before decryption while browser pin fields are ignored', async () => {
  let decryptCalls = 0;
  let axiosCalls = 0;
  const provider = {
    _id: PROVIDER_ID,
    organizationId: 'org-a',
    provider: 'openai',
    baseUrl: 'https://provider.invalid',
    modelId: 'test-model',
    maxTokens: 100,
    temperature: 0,
    isActive: true,
    getDecryptedKey() {
      decryptCalls += 1;
      return 'pinned-secret';
    },
  };
  const model = {
    async findOne() {
      return provider;
    },
    async findOneAndUpdate() {
      return provider;
    },
  };
  const router = loadProviderRouter(model, {
    post: async (url, body) => {
      axiosCalls += 1;
      assert.equal(url, 'https://provider.invalid/chat/completions');
      assert.equal(body.model, 'test-model');
      return openAIResponse();
    },
  });

  const engineResult = await invokeRoute(router, {
    method: 'POST',
    path: `/${PROVIDER_ID}/chat`,
    user: engineUser(),
    body: { ...chatBody(), executionProviderPin: providerPin() },
  });
  assert.equal(engineResult.res.statusCode, 200);

  // A browser cannot make its untrusted snapshot authoritative or redirect the
  // owned provider. The normal browser chat contract remains compatible.
  const browserResult = await invokeRoute(router, {
    method: 'POST',
    path: `/${PROVIDER_ID}/chat`,
    organizationId: 'org-a',
    body: {
      ...chatBody(),
      executionProviderPin: providerPin({
        baseUrl: 'https://attacker.invalid',
        modelId: 'attacker-model',
      }),
    },
  });
  assert.equal(browserResult.res.statusCode, 200);
  assert.equal(decryptCalls, 2);
  assert.equal(axiosCalls, 2);
});

test('every pinned destination or tenant mutation fails closed before secrets or prompts leave Node', async () => {
  let decryptCalls = 0;
  let axiosCalls = 0;
  let usageWrites = 0;
  const provider = {
    _id: PROVIDER_ID,
    organizationId: 'org-a',
    provider: 'openai',
    baseUrl: 'https://provider.invalid',
    modelId: 'test-model',
    maxTokens: 100,
    temperature: 0,
    isActive: true,
    getDecryptedKey() {
      decryptCalls += 1;
      return 'must-not-be-decrypted';
    },
  };
  const model = {
    async findOne() {
      return provider;
    },
    async findOneAndUpdate() {
      usageWrites += 1;
    },
  };
  const router = loadProviderRouter(model, {
    post: async () => {
      axiosCalls += 1;
      return openAIResponse();
    },
  });

  const mutations = [
    ['providerId', '507f1f77bcf86cd799439012'],
    ['providerType', 'custom'],
    ['baseUrl', 'https://redirected.invalid'],
    ['modelId', 'different-model'],
    ['organizationId', 'org-b'],
  ];
  for (const [field, value] of mutations) {
    const result = await invokeRoute(router, {
      method: 'POST',
      path: `/${PROVIDER_ID}/chat`,
      user: engineUser(),
      body: { ...chatBody(), executionProviderPin: providerPin({ [field]: value }) },
    });
    assert.equal(result.res.statusCode, 409, field);
    assert.match(result.res.body.error.message, /changed after approval/);
    assert.equal(JSON.stringify(result.res.body).includes('must-not-be-decrypted'), false);
  }

  const unsupported = await invokeRoute(router, {
    method: 'POST',
    path: `/${PROVIDER_ID}/chat`,
    user: engineUser(),
    body: { ...chatBody(), executionProviderPin: providerPin({ version: 2 }) },
  });
  assert.equal(unsupported.res.statusCode, 400);
  assert.equal(decryptCalls, 0);
  assert.equal(axiosCalls, 0);
  assert.equal(usageWrites, 0);
});

test('empty or malformed OpenAI 200 responses are errors and structured tool calls remain valid', async () => {
  let usageWrites = 0;
  const provider = {
    _id: PROVIDER_ID,
    organizationId: 'org-a',
    provider: 'openai',
    baseUrl: 'https://provider.invalid',
    modelId: 'test-model',
    maxTokens: 100,
    temperature: 0,
    isActive: true,
    getDecryptedKey() {
      return 'response-fixture-secret';
    },
  };
  const responses = [
    {},
    { choices: [] },
    { choices: [{ message: { role: 'assistant', content: '' } }] },
    {
      choices: [{
        message: {
          role: 'assistant',
          content: '',
          tool_calls: [{ function: { name: 'structured_tool', arguments: '{}' } }],
        },
      }],
      usage: { total_tokens: 1 },
    },
  ];
  const model = {
    async findOne() {
      return provider;
    },
    async findOneAndUpdate() {
      usageWrites += 1;
    },
  };
  const router = loadProviderRouter(model, {
    post: async () => ({ data: responses.shift() }),
  });

  for (const expected of [502, 502, 502, 200]) {
    const result = await invokeRoute(router, {
      method: 'POST',
      path: `/${PROVIDER_ID}/chat`,
      organizationId: 'org-a',
      body: chatBody(),
    });
    assert.equal(result.res.statusCode, expected);
    if (expected === 502) {
      assert.match(result.res.body.error.message, /target response error/);
      assert.equal(result.res.body.error.message.includes('response-fixture-secret'), false);
    } else {
      assert.equal(result.res.body.data.message.content, '');
      assert.equal(result.res.body.data.message.tool_calls[0].function.name, 'structured_tool');
    }
  }
  assert.equal(usageWrites, 1, 'malformed responses must not count as successful usage');
});

test('provider connection test does not manufacture OK for missing choices', async () => {
  const provider = {
    _id: PROVIDER_ID,
    organizationId: 'org-a',
    provider: 'openai',
    baseUrl: 'https://provider.invalid',
    modelId: 'test-model',
    isActive: true,
    status: 'unknown',
    lastError: '',
    getDecryptedKey() {
      return 'test-secret';
    },
    async save() {},
  };
  const model = {
    async findOne() {
      return provider;
    },
  };
  const router = loadProviderRouter(model, {
    post: async () => ({ data: { choices: [] } }),
  });
  const result = await invokeRoute(router, {
    method: 'POST',
    path: `/${PROVIDER_ID}/test`,
    organizationId: 'org-a',
  });
  assert.equal(result.res.statusCode, 200);
  assert.equal(result.res.body.success, false);
  assert.equal(provider.status, 'error');
  assert.match(provider.lastError, /missing or empty choices/);
  assert.equal(JSON.stringify(result.res.body).includes('"response":"OK"'), false);
});

test('real Axios never follows pinned provider 307/308 redirects to another loopback origin', async (t) => {
  const primaryRequests = [];
  const redirectedRequests = [];
  let activeCase;
  let captureOrigin;

  async function requestSnapshot(req) {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    return {
      method: req.method,
      url: req.url,
      headers: { ...req.headers },
      body: Buffer.concat(chunks).toString('utf8'),
    };
  }

  async function listenLoopback(server) {
    await new Promise((resolve, reject) => {
      const onError = (error) => reject(error);
      server.once('error', onError);
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', onError);
        resolve();
      });
    });
    return `http://127.0.0.1:${server.address().port}`;
  }

  async function closeLoopback(server) {
    if (!server.listening) return;
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  }

  function successPayload(providerType) {
    if (providerType === 'ollama') {
      return {
        message: { role: 'assistant', content: 'redirect-followed' },
        prompt_eval_count: 1,
        eval_count: 1,
      };
    }
    if (providerType === 'anthropic') {
      return {
        content: [{ type: 'text', text: 'redirect-followed' }],
        usage: { input_tokens: 1, output_tokens: 1 },
      };
    }
    return openAIResponse().data;
  }

  const primary = http.createServer(async (req, res) => {
    primaryRequests.push(await requestSnapshot(req));
    res.writeHead(activeCase.redirectStatus, {
      Location: `${captureOrigin}/captured/${activeCase.id}`,
      'Content-Type': 'text/plain',
    });
    res.end('approved-origin-redirect');
  });
  const capture = http.createServer(async (req, res) => {
    redirectedRequests.push(await requestSnapshot(req));
    // A followed redirect must not be masked by a secondary upstream failure.
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(successPayload(activeCase.providerType)));
  });
  t.after(async () => {
    await closeLoopback(primary);
    await closeLoopback(capture);
  });

  const primaryOrigin = await listenLoopback(primary);
  captureOrigin = await listenLoopback(capture);
  // Use the real Axios redirect implementation, but bypass any host proxy so
  // this test is strictly limited to the two loopback origins.
  const loopbackAxios = axios.create({ proxy: false });

  for (const redirectStatus of [307, 308]) {
    for (const action of ['chat', 'test']) {
      for (const providerType of ['ollama', 'anthropic', 'openai']) {
        await t.test(`${action} ${providerType} rejects HTTP ${redirectStatus}`, async () => {
          const id = `${action}-${providerType}-${redirectStatus}`;
          const prompt = `approved-prompt-${id}`;
          const secret = `provider-key-${id}`;
          activeCase = { id, providerType, redirectStatus };
          const primaryCount = primaryRequests.length;
          const redirectedCount = redirectedRequests.length;
          let decryptCalls = 0;
          let usageWrites = 0;
          let statusSaves = 0;
          const provider = {
            _id: PROVIDER_ID,
            organizationId: 'org-a',
            provider: providerType,
            baseUrl: primaryOrigin,
            modelId: 'test-model',
            maxTokens: 100,
            temperature: 0,
            isActive: true,
            status: 'unknown',
            lastError: '',
            getDecryptedKey() {
              decryptCalls += 1;
              return secret;
            },
            async save() {
              statusSaves += 1;
            },
          };
          const model = {
            async findOne() {
              return provider;
            },
            async findOneAndUpdate() {
              usageWrites += 1;
              return provider;
            },
          };
          const router = loadProviderRouter(model, loopbackAxios);
          const isChat = action === 'chat';
          const result = await invokeRoute(router, {
            method: 'POST',
            path: `/${PROVIDER_ID}/${action}`,
            ...(isChat ? { user: engineUser() } : { organizationId: 'org-a' }),
            body: isChat ? {
              messages: [{ role: 'user', content: prompt }],
              executionProviderPin: providerPin({
                providerType,
                baseUrl: primaryOrigin,
              }),
            } : {},
          });

          if (isChat) {
            assert.equal(result.res.statusCode, 502);
            assert.equal(result.res.body.success, false);
            assert.equal(statusSaves, 0);
          } else {
            assert.equal(result.res.statusCode, 200);
            assert.equal(result.res.body.success, false);
            assert.equal(provider.status, 'error');
            assert.equal(statusSaves, 1, 'only the error status may be saved');
          }
          assert.equal(decryptCalls, 1, 'the owned provider request must reach Axios');
          assert.equal(usageWrites, 0, 'a redirect must never count as successful usage');
          assert.equal(primaryRequests.length, primaryCount + 1);
          assert.equal(
            redirectedRequests.length,
            redirectedCount,
            'the second origin must receive zero requests'
          );

          const approvedRequest = primaryRequests[primaryCount];
          const expectedPath = providerType === 'ollama'
            ? '/api/chat'
            : providerType === 'anthropic' ? '/v1/messages' : '/chat/completions';
          assert.equal(approvedRequest.url, expectedPath);
          assert.ok(approvedRequest.body.includes(
            isChat ? prompt : 'Hello, respond with one word.'
          ));
          if (providerType === 'anthropic') {
            assert.equal(approvedRequest.headers['x-api-key'], secret);
          } else if (providerType === 'openai') {
            assert.equal(approvedRequest.headers.authorization, `Bearer ${secret}`);
          } else {
            assert.equal(JSON.stringify(approvedRequest).includes(secret), false);
          }

          // These are redundant with the zero-request assertion, but make any
          // regression report explicitly identify prompt/key disclosure.
          const redirectedWireData = JSON.stringify(redirectedRequests.slice(redirectedCount));
          assert.equal(redirectedWireData.includes(prompt), false);
          assert.equal(redirectedWireData.includes(secret), false);
          const responseWireData = JSON.stringify(result.res.body);
          assert.equal(responseWireData.includes(prompt), false);
          assert.equal(responseWireData.includes(secret), false);
        });
      }
    }
  }
  assert.equal(redirectedRequests.length, 0);
});

test('engine service identity requires a valid explicit service organization', async () => {
  const deniedHeaders = [
    {},
    { 'x-service-organization': '' },
    { 'x-service-organization': 'bad org' },
    { 'x-service-organization': ['org-a', 'org-b'] },
    // A different identity header must never supply/default the service tenant.
    { 'x-audit-organization': 'org-a' },
  ];

  for (const headers of deniedHeaders) {
    const req = { headers };
    const res = responseRecorder();
    let nextCalls = 0;
    await requireEngineServiceOrganization(req, res, () => {
      nextCalls += 1;
    });
    assert.equal(nextCalls, 0);
    assert.equal(res.statusCode, 403);
    assert.equal(res.body.error.code, 'SERVICE_ORGANIZATION_REQUIRED');
    assert.equal(req.user, undefined);
  }

  const req = { headers: { 'x-service-organization': 'org-a' } };
  const res = responseRecorder();
  let nextCalls = 0;
  await requireEngineServiceOrganization(req, res, () => {
    nextCalls += 1;
  });
  assert.equal(nextCalls, 1);
  assert.equal(res.body, null);
  assert.deepEqual(req.user, {
    sub: 'audit-engine',
    service: true,
    organizationId: 'org-a',
  });
});
