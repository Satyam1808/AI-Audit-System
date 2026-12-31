const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const express = require('express');
const mongoose = require('mongoose');

const authRoutes = require('../routes/auth');
const User = require('../models/User');
const { hashPassword, verifyPassword, signToken } = require('../middleware/session');

function createHarness(initialUsers) {
  const docs = initialUsers.map((u) => {
    const record = { ...u };
    record.save = async () => record;
    return record;
  });

  const origFindOne = User.findOne;
  const origFind = User.find;
  const origReadyDesc = Object.getOwnPropertyDescriptor(mongoose.connection, 'readyState');

  Object.defineProperty(mongoose.connection, 'readyState', {
    configurable: true,
    get: () => 1,
  });

  const matches = (doc, query) => {
    for (const [k, v] of Object.entries(query || {})) {
      if (v instanceof RegExp) {
        if (!v.test(String(doc[k] || ''))) return false;
      } else if (doc[k] !== v) {
        return false;
      }
    }
    return true;
  };

  User.findOne = async (query) => docs.find((d) => matches(d, query)) || null;
  User.find = (query) => {
    const matched = docs.filter((d) => matches(d, query));
    return {
      select() { return this; },
      sort() { return this; },
      async lean() { return matched.map((d) => ({ ...d })); },
    };
  };

  const app = express();
  app.use(express.json());
  app.use('/api/auth', authRoutes);

  return {
    docs,
    app,
    restore() {
      User.findOne = origFindOne;
      User.find = origFind;
      if (origReadyDesc) Object.defineProperty(mongoose.connection, 'readyState', origReadyDesc);
      else delete mongoose.connection.readyState;
    },
  };
}

async function request(server, method, path, { token, body } = {}) {
  const { port } = server.address();
  const payload = body !== undefined ? JSON.stringify(body) : undefined;
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method,
        headers: {
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
      },
      (res) => {
        let raw = '';
        res.on('data', (chunk) => { raw += chunk; });
        res.on('end', () => {
          try {
            resolve({ status: res.statusCode, json: JSON.parse(raw) });
          } catch {
            resolve({ status: res.statusCode, raw });
          }
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

test('self-service change-password validates current/new passwords and updates MongoDB hash', async () => {
  const initialHash = hashPassword('OldStrong#Pass1');
  const h = createHarness([
    { username: 'admin', email: 'admin@example.test', role: 'admin', organizationId: 'org_default', isActive: true, passwordHash: initialHash },
  ]);
  const server = h.app.listen(0);
  try {
    const token = signToken('admin');

    const badCurrent = await request(server, 'POST', '/api/auth/change-password', {
      token,
      body: { currentPassword: 'WrongPassword!', newPassword: 'NewStrong#Pass2' },
    });
    assert.equal(badCurrent.status, 400);
    assert.equal(badCurrent.json.error.code, 'INVALID_CURRENT_PASSWORD');
    assert.equal(h.docs[0].passwordHash, initialHash);

    const weakNew = await request(server, 'POST', '/api/auth/change-password', {
      token,
      body: { currentPassword: 'OldStrong#Pass1', newPassword: 'changeme' },
    });
    assert.equal(weakNew.status, 400);
    assert.equal(weakNew.json.error.code, 'WEAK_NEW_PASSWORD');

    const samePw = await request(server, 'POST', '/api/auth/change-password', {
      token,
      body: { currentPassword: 'OldStrong#Pass1', newPassword: 'OldStrong#Pass1' },
    });
    assert.equal(samePw.status, 400);
    assert.equal(samePw.json.error.code, 'PASSWORD_UNCHANGED');

    const okRes = await request(server, 'POST', '/api/auth/change-password', {
      token,
      body: { currentPassword: 'OldStrong#Pass1', newPassword: 'NewStrong#Pass2' },
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.success, true);
    assert.ok(okRes.json.data.token);
    assert.equal(verifyPassword('NewStrong#Pass2', h.docs[0].passwordHash), true);
    assert.equal(verifyPassword('OldStrong#Pass1', h.docs[0].passwordHash), false);
  } finally {
    server.close();
    h.restore();
  }
});

test('admin reset-password enforces admin role and organization isolation', async () => {
  const h = createHarness([
    { username: 'admin', email: 'admin@org1.test', role: 'admin', organizationId: 'org_one', isActive: true, passwordHash: hashPassword('AdminPass#123') },
    { username: 'alice', email: 'alice@org1.test', role: 'operator', organizationId: 'org_one', isActive: true, passwordHash: hashPassword('AlicePass#123') },
    { username: 'bob', email: 'bob@org2.test', role: 'operator', organizationId: 'org_two', isActive: true, passwordHash: hashPassword('BobPass#123') },
  ]);
  const server = h.app.listen(0);
  try {
    const adminToken = signToken('admin');
    const aliceToken = signToken('alice');

    const nonAdminList = await request(server, 'GET', '/api/auth/users', { token: aliceToken });
    assert.equal(nonAdminList.status, 403);

    const nonAdminReset = await request(server, 'POST', '/api/auth/admin/reset-password', {
      token: aliceToken,
      body: { username: 'admin', newPassword: 'ResetStrong#99' },
    });
    assert.equal(nonAdminReset.status, 403);

    const adminList = await request(server, 'GET', '/api/auth/users', { token: adminToken });
    assert.equal(adminList.status, 200);
    assert.deepEqual(adminList.json.data.users.map((u) => u.username), ['admin', 'alice']);

    const crossOrg = await request(server, 'POST', '/api/auth/admin/reset-password', {
      token: adminToken,
      body: { username: 'bob', newPassword: 'ResetStrong#99' },
    });
    assert.equal(crossOrg.status, 404);

    const sameOrg = await request(server, 'POST', '/api/auth/admin/reset-password', {
      token: adminToken,
      body: { username: 'alice', newPassword: 'ResetStrong#99' },
    });
    assert.equal(sameOrg.status, 200);
    assert.equal(verifyPassword('ResetStrong#99', h.docs[1].passwordHash), true);
  } finally {
    server.close();
    h.restore();
  }
});
