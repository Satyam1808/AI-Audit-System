const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const User = require('../models/User');
const {
  createRequireAuth,
  signToken,
  verifyToken,
} = require('../middleware/session');
const {
  providerAccess,
  requireOrganization,
} = require('../middleware/rbac');
const {
  DEFAULT_ORGANIZATION_ID,
} = require('../organizations');
const { migrateLegacyUsers } = require('../routes/auth');
const { createAuditProxy, isProviderServiceRoute } = require('../server');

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

function fakeUserModel(user) {
  return {
    async findOne() {
      return typeof user === 'function' ? user() : user;
    },
  };
}

function legacyTokenWithClaims(claims) {
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const header = encode({ alg: 'HS256', typ: 'AUDIT' });
  const payload = encode(claims);
  const signature = crypto
    .createHmac('sha256', process.env.AUTH_TOKEN_SECRET || 'dev-auth-secret-change-me')
    .update(`${header}.${payload}`)
    .digest('base64url');
  return `${header}.${payload}.${signature}`;
}

async function invoke(middleware, req) {
  const res = responseRecorder();
  const next = { calls: 0, error: null };
  await middleware(req, res, (error) => {
    next.calls += 1;
    next.error = error || null;
  });
  return { res, next };
}

test('legacy tokens resolve current Mongo role/org and ignore all client identity headers', async () => {
  const token = signToken('legacy-user');
  assert.deepEqual(Object.keys(verifyToken(token)).sort(), ['exp', 'iat', 'sub']);
  const requireAuth = createRequireAuth({
    UserModel: fakeUserModel({
      username: 'LegacyUser',
      email: 'legacy@example.test',
      role: 'AUDITOR',
      organizationId: 'org-from-db',
      isActive: true,
    }),
    isReady: () => true,
  });
  const req = {
    headers: {
      authorization: `Bearer ${token}`,
      'x-audit-user': 'spoofed-user',
      'x-audit-role': 'admin',
      'x-audit-organization': 'spoofed-org',
    },
  };

  const { res, next } = await invoke(requireAuth, req);
  assert.equal(next.calls, 1);
  assert.equal(next.error, null);
  assert.equal(res.statusCode, null);
  assert.deepEqual(req.user, {
    sub: 'LegacyUser',
    role: 'auditor',
    organizationId: 'org-from-db',
  });
});

test('even signed legacy/extra token claims cannot override current DB privileges', async () => {
  const now = Math.floor(Date.now() / 1000);
  const token = legacyTokenWithClaims({
    sub: 'case-insensitive-user',
    role: 'admin',
    organizationId: 'attacker-org',
    iat: now,
    exp: now + 3600,
  });
  let currentRole = 'operator';
  const requireAuth = createRequireAuth({
    UserModel: fakeUserModel(() => ({
      username: 'Case-Insensitive-User',
      role: currentRole,
      organizationId: 'db-org',
    })),
    isReady: () => true,
  });
  const req = { headers: { authorization: `Bearer ${token}` } };

  await invoke(requireAuth, req);
  assert.equal(req.user.role, 'operator');
  assert.equal(req.user.organizationId, 'db-org');
  currentRole = 'viewer';
  await invoke(requireAuth, req);
  assert.equal(req.user.role, 'viewer');
});

test('missing, inactive, and malformed DB users cannot access protected routes', async () => {
  const token = signToken('user');
  for (const testCase of [
    { user: null, status: 401, code: 'SESSION_USER_NOT_FOUND' },
    { user: { username: 'user', role: 'admin', isActive: false }, status: 403, code: 'SESSION_USER_INACTIVE' },
    { user: { username: 'user', role: 'admin', organizationId: 'bad org' }, status: 403, code: 'SESSION_USER_INVALID' },
  ]) {
    const requireAuth = createRequireAuth({
      UserModel: fakeUserModel(testCase.user),
      isReady: () => true,
    });
    const { res, next } = await invoke(requireAuth, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(next.calls, 0);
    assert.equal(res.statusCode, testCase.status);
    assert.equal(res.body.error.code, testCase.code);
  }
});

test('legacy Mongo users receive deterministic defaults without a data rewrite', async () => {
  const requireAuth = createRequireAuth({
    UserModel: fakeUserModel({ username: 'legacy', role: undefined, organizationId: undefined }),
    isReady: () => true,
  });
  const req = { headers: { authorization: `Bearer ${signToken('legacy')}` } };
  const { next } = await invoke(requireAuth, req);
  assert.equal(next.calls, 1);
  assert.deepEqual(req.user, {
    sub: 'legacy',
    role: 'operator',
    organizationId: DEFAULT_ORGANIZATION_ID,
  });
});

test('session user lookup preserves strict MongoDB 503 behavior', async () => {
  let queried = false;
  const requireAuth = createRequireAuth({
    UserModel: {
      async findOne() {
        queried = true;
        return null;
      },
    },
    isReady: () => false,
  });
  const { res, next } = await invoke(requireAuth, {
    headers: { authorization: `Bearer ${signToken('outage-user')}` },
  });
  assert.equal(queried, false);
  assert.equal(next.calls, 0);
  assert.equal(res.statusCode, 503);
  assert.equal(res.body.error.code, 'MONGODB_UNAVAILABLE');
  assert.equal(res.body.storageUnavailable, true);
});

test('user schema normalizes roles and defaults organization without database writes', async () => {
  const user = new User({
    username: 'schema-user',
    email: 'schema@example.test',
    passwordHash: 'not-persisted',
    role: 'ADMIN',
  });
  await user.validate();
  assert.equal(user.role, 'admin');
  assert.equal(user.organizationId, DEFAULT_ORGANIZATION_ID);
  assert.equal(user.isActive, true);

  const legacyUsers = [{
    username: 'MigratedUser',
    email: 'MIGRATED@EXAMPLE.TEST',
    passwordHash: 'original-hash',
    role: 'VIEWER',
  }];
  const created = [];
  const UserModel = {
    async createCollection() {},
    async findOne() { return null; },
    async create(document) { created.push(document); return document; },
  };
  await migrateLegacyUsers({ UserModel, legacyUsers });
  assert.equal(created[0].role, 'viewer');
  assert.equal(created[0].organizationId, DEFAULT_ORGANIZATION_ID);
  assert.equal(created[0].passwordHash, 'original-hash');
});

test('audit proxy strips spoofed headers and forwards only canonical DB identity', async () => {
  let forwarded;
  const proxy = createAuditProxy({
    engineUrl: 'http://engine.internal:8000',
    serviceToken: 'engine-service-token',
    httpRequest: async (config) => {
      forwarded = config;
      return { status: 200, data: { success: true } };
    },
  });
  const req = {
    method: 'GET',
    path: '/projects',
    query: {},
    body: undefined,
    headers: {
      'x-audit-user': 'attacker',
      'x-audit-role': 'admin',
      'x-audit-organization': 'attacker-org',
      'x-api-key': 'attacker-key',
    },
    user: { sub: 'db-user', role: 'auditor', organizationId: 'db-org' },
  };
  const res = responseRecorder();
  await proxy(req, res, () => {});
  assert.equal(res.statusCode, 200);
  assert.equal(forwarded.headers['x-audit-user'], 'db-user');
  assert.equal(forwarded.headers['x-audit-role'], 'auditor');
  assert.equal(forwarded.headers['x-audit-organization'], 'db-org');
  assert.notEqual(forwarded.headers['x-api-key'], 'attacker-key');
});

test('engine service route matching is limited to provider GET and POST chat', () => {
  const allowed = [
    { method: 'GET', path: '/api/llm/providers' },
    { method: 'GET', path: '/api/llm/providers/provider-id' },
    { method: 'POST', path: '/api/llm/providers/provider-id/chat' },
  ];
  const denied = [
    { method: 'POST', path: '/api/llm/providers' },
    { method: 'POST', path: '/api/llm/providers/provider-id/test' },
    { method: 'DELETE', path: '/api/llm/providers/provider-id/chat' },
    { method: 'GET', path: '/api/audit/projects' },
    { method: 'POST', path: '/api/audit/runs' },
  ];
  for (const req of allowed) assert.equal(isProviderServiceRoute(req), true, JSON.stringify(req));
  for (const req of denied) assert.equal(isProviderServiceRoute(req), false, JSON.stringify(req));
});

test('provider RBAC allows reads for every role and mutations/chat only for admin/operator', async () => {
  for (const role of ['admin', 'operator', 'auditor', 'viewer']) {
    const read = await invoke(providerAccess, {
      method: 'GET',
      originalUrl: '/api/llm/providers',
      user: { sub: role, role, organizationId: 'org-a' },
    });
    assert.equal(read.next.calls, 1, `${role} read`);

    for (const route of [
      { method: 'POST', originalUrl: '/api/llm/providers' },
      { method: 'PATCH', originalUrl: '/api/llm/providers/id/toggle' },
      { method: 'POST', originalUrl: '/api/llm/providers/id/test' },
      { method: 'POST', originalUrl: '/api/llm/providers/id/chat' },
    ]) {
      const result = await invoke(providerAccess, {
        ...route,
        user: { sub: role, role, organizationId: 'org-a' },
      });
      const allowed = role === 'admin' || role === 'operator';
      assert.equal(result.next.calls, allowed ? 1 : 0, `${role} ${route.originalUrl}`);
      assert.equal(result.res.statusCode, allowed ? null : 403);
    }
  }
});

test('service identity cannot mutate providers or enter the audit proxy', async () => {
  for (const route of [
    { method: 'GET', originalUrl: '/api/llm/providers' },
    { method: 'POST', originalUrl: '/api/llm/providers/id/chat' },
  ]) {
    const result = await invoke(providerAccess, {
      ...route,
      user: { sub: 'audit-engine', service: true },
    });
    assert.equal(result.next.calls, 1);
  }
  const mutation = await invoke(providerAccess, {
    method: 'POST',
    originalUrl: '/api/llm/providers',
    user: { sub: 'audit-engine', service: true },
  });
  assert.equal(mutation.next.calls, 0);
  assert.equal(mutation.res.statusCode, 403);

  const audit = await invoke(requireOrganization, {
    user: { sub: 'audit-engine', service: true },
  });
  assert.equal(audit.next.calls, 0);
  assert.equal(audit.res.statusCode, 403);
});
