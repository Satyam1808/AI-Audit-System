const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { once } = require('node:events');

const app = require('../server');
const { signToken, verifyToken } = require('../middleware/session');

function request(port, path, options = {}) {
  const body = options.body === undefined ? null : JSON.stringify(options.body);
  const headers = { ...(options.headers || {}) };
  if (process.env.AUDIT_API_KEY) headers['x-api-key'] = process.env.AUDIT_API_KEY;
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = Buffer.byteLength(body);
  }

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method: options.method || 'GET',
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          try {
            resolve({ status: res.statusCode, body: JSON.parse(text) });
          } catch (error) {
            reject(new Error(`Expected JSON response, received: ${text}`));
          }
        });
      }
    );
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

test('health, login, provider, and audit routes fail explicitly while MongoDB is down', async (t) => {
  // This is an isolated ephemeral test listener, not the user's development or
  // production service. Importing app does not run startup or connect to Mongo.
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(
    () =>
      new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      })
  );
  const { port } = server.address();
  const token = signToken('outage-test-user');
  const authHeaders = { Authorization: `Bearer ${token}` };

  const health = await request(port, '/api/health');
  assert.equal(health.status, 503);
  assert.equal(health.body.ready, false);
  assert.equal(health.body.data.status, 'not_ready');
  assert.equal(health.body.error.code, 'MONGODB_UNAVAILABLE');

  const login = await request(port, '/api/auth/login', {
    method: 'POST',
    body: { username: 'outage-test-user', password: 'not-used-offline' },
  });
  assert.equal(login.status, 503);
  assert.equal(login.body.success, false);
  assert.equal(login.body.storageUnavailable, true);

  const providers = await request(port, '/api/llm/providers', { headers: authHeaders });
  assert.equal(providers.status, 503);
  assert.equal(providers.body.success, false);
  assert.equal(providers.body.storageUnavailable, true);
  assert.equal(Object.hasOwn(providers.body, 'data'), false);

  const audit = await request(port, '/api/audit/projects', { headers: authHeaders });
  assert.equal(audit.status, 503);
  assert.equal(audit.body.success, false);
  assert.equal(audit.body.storageUnavailable, true);
  assert.equal(Object.hasOwn(audit.body, 'data'), false);
});

test('stateless HMAC session token format remains compatible', () => {
  const token = signToken('session-test-user');
  assert.equal(token.split('.').length, 3);
  const claims = verifyToken(token);
  assert.equal(claims.sub, 'session-test-user');
  assert.equal(typeof claims.iat, 'number');
  assert.equal(typeof claims.exp, 'number');
});
