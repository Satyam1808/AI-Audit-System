const test = require('node:test');
const assert = require('node:assert/strict');

const { createAuditProxy } = require('../server');

function request(overrides = {}) {
  return {
    method: 'GET',
    path: '/projects',
    headers: {},
    query: {},
    body: undefined,
    user: { sub: 'test-user' },
    ...overrides,
  };
}

function responseRecorder() {
  return {
    statusCode: null,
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

test('engine transport failures return safe structured 503 for navigation GETs', async () => {
  const internalUrl = 'http://engine-user:engine-password@engine.internal:8000';
  const proxy = createAuditProxy({
    engineUrl: internalUrl,
    serviceToken: 'service-token-must-not-leak',
    httpRequest: async () => {
      const error = new Error(`connect ECONNREFUSED ${internalUrl}`);
      error.code = 'ECONNREFUSED';
      throw error;
    },
  });
  const res = responseRecorder();

  await proxy(request(), res);

  assert.equal(res.statusCode, 503);
  assert.equal(res.body.success, false);
  assert.equal(res.body.engineOffline, true);
  assert.equal(res.body.error.code, 'ENGINE_OFFLINE');
  assert.equal(Object.hasOwn(res.body, 'data'), false);
  const serialized = JSON.stringify(res.body);
  assert.doesNotMatch(serialized, /engine\.internal|engine-password|service-token-must-not-leak/);
});

test('engine storage failures map to storageUnavailable 503 without internal details', async () => {
  const proxy = createAuditProxy({
    engineUrl: 'http://engine.internal:8000',
    serviceToken: 'private-service-token',
    httpRequest: async () => {
      const error = new Error('engine returned storage failure');
      error.response = {
        status: 500,
        data: {
          success: false,
          error: {
            code: 'STORAGE_UNAVAILABLE',
            message: 'mongodb://db-user:db-password@database.internal/details',
          },
        },
      };
      throw error;
    },
  });
  const res = responseRecorder();

  await proxy(request(), res);

  assert.equal(res.statusCode, 503);
  assert.equal(res.body.success, false);
  assert.equal(res.body.storageUnavailable, true);
  assert.equal(res.body.error.code, 'STORAGE_UNAVAILABLE');
  assert.doesNotMatch(JSON.stringify(res.body), /database\.internal|db-password|engine\.internal/);
});

test('explicit storage failure cannot pass through as HTTP 200 empty data', async () => {
  const proxy = createAuditProxy({
    engineUrl: 'http://engine.internal:8000',
    serviceToken: 'service-token',
    httpRequest: async () => ({
      status: 200,
      data: { success: true, data: [], storageUnavailable: true },
    }),
  });
  const res = responseRecorder();

  await proxy(request(), res);

  assert.equal(res.statusCode, 503);
  assert.equal(res.body.success, false);
  assert.equal(res.body.error.code, 'STORAGE_UNAVAILABLE');
  assert.equal(res.body.storageUnavailable, true);
});

test('ordinary engine errors retain their status and response shape', async () => {
  const engineBody = { detail: 'Project not found' };
  const proxy = createAuditProxy({
    engineUrl: 'http://engine.internal:8000',
    serviceToken: 'service-token',
    httpRequest: async () => {
      const error = new Error('not found');
      error.response = { status: 404, data: engineBody };
      throw error;
    },
  });
  const res = responseRecorder();

  await proxy(request({ path: '/projects/missing' }), res);

  assert.equal(res.statusCode, 404);
  assert.equal(res.body, engineBody);
});

test('proxy preserves normal responses and report/navigation/action timeouts', async () => {
  const calls = [];
  const proxy = createAuditProxy({
    engineUrl: 'http://engine.internal:8000/',
    serviceToken: 'service-token',
    navigationTimeoutMs: 12000,
    reportTimeoutMs: 181000,
    httpRequest: async (config) => {
      calls.push(config);
      return { status: 200, data: { success: true, data: [{ id: 'one' }] } };
    },
  });

  const reportRes = responseRecorder();
  await proxy(request({ path: '/reports', query: { run_id: 'run-1' } }), reportRes);
  const navigationRes = responseRecorder();
  await proxy(request({ path: '/projects' }), navigationRes);
  const actionBody = { target_id: 'target-1' };
  const actionRes = responseRecorder();
  await proxy(request({ method: 'POST', path: '/runs', body: actionBody }), actionRes);

  assert.deepEqual(reportRes.body, { success: true, data: [{ id: 'one' }] });
  assert.deepEqual(calls.map((call) => call.timeout), [181000, 12000, 300000]);
  assert.equal(calls[0].url, 'http://engine.internal:8000/api/audit/reports');
  assert.deepEqual(calls[0].params, { run_id: 'run-1' });
  assert.equal(calls[2].data, actionBody);
  assert.equal(calls[0].data, undefined);
});

test('binary model uploads are streamed with service guards and original content metadata', async () => {
  let forwarded;
  const proxy = createAuditProxy({
    engineUrl: 'http://engine.internal:8000',
    serviceToken: 'engine-service-token',
    apiKey: 'platform-api-key',
    httpRequest: async (config) => {
      forwarded = config;
      return { status: 201, data: { id: 'target-1' } };
    },
  });
  const req = request({
    method: 'POST',
    path: '/targets/upload-model',
    headers: {
      'content-type': 'application/octet-stream',
      'content-length': '4096',
    },
    query: { filename: 'model.bin' },
  });
  const res = responseRecorder();

  await proxy(req, res);

  assert.equal(res.statusCode, 201);
  assert.deepEqual(res.body, { id: 'target-1' });
  assert.equal(forwarded.data, req);
  assert.equal(forwarded.timeout, 300000);
  assert.equal(forwarded.headers['Content-Type'], 'application/octet-stream');
  assert.equal(forwarded.headers['Content-Length'], '4096');
  assert.equal(forwarded.headers['x-service-token'], 'engine-service-token');
  assert.equal(forwarded.headers['x-api-key'], 'platform-api-key');
  assert.equal(forwarded.headers['x-audit-user'], 'test-user');
});
