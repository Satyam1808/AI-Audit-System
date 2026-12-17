const test = require('node:test');
const assert = require('node:assert/strict');

const { seed, run } = require('../seed_db');

const VALID_PASSWORD = 'unique-test-bootstrap-password';

function testLogger() {
  const lines = [];
  return {
    lines,
    log: (message) => lines.push(String(message)),
    warn: (message) => lines.push(String(message)),
    error: (message) => lines.push(String(message)),
  };
}

function fakeUserModel(initialDocuments = []) {
  const documents = initialDocuments.map((document) => ({ ...document }));
  return {
    documents,
    createCalls: [],
    async createCollection() {},
    async findOne(query) {
      if (query.role) return documents.find((document) => document.role === query.role) || null;
      if (query.$or) {
        return (
          documents.find((document) =>
            query.$or.some((condition) => {
              if (condition.username instanceof RegExp) {
                return condition.username.test(document.username || '');
              }
              if (condition.email) return document.email === condition.email;
              return false;
            })
          ) || null
        );
      }
      return null;
    },
    async create(document) {
      this.createCalls.push(document);
      documents.push({ ...document });
      return document;
    },
  };
}

test('seeder rejects missing and placeholder passwords before connecting or writing', async () => {
  const originalPassword = process.env.AUDIT_ADMIN_PASSWORD;
  delete process.env.AUDIT_ADMIN_PASSWORD;
  let connectCalls = 0;
  let closeCalls = 0;

  try {
    for (const password of [undefined, '', '12345', 'change-me-now']) {
      const UserModel = fakeUserModel();
      const options = {
        UserModel,
        legacyUsers: [],
        logger: testLogger(),
        connectDB: async () => {
          connectCalls += 1;
        },
        closeConnection: async () => {
          closeCalls += 1;
        },
      };
      if (password !== undefined) options.adminPassword = password;

      await assert.rejects(
        () => seed(options),
        (error) => {
          assert.equal(error.code, 'ADMIN_BOOTSTRAP_PASSWORD_REQUIRED');
          return true;
        }
      );
      assert.equal(UserModel.createCalls.length, 0);
    }
  } finally {
    if (originalPassword === undefined) delete process.env.AUDIT_ADMIN_PASSWORD;
    else process.env.AUDIT_ADMIN_PASSWORD = originalPassword;
  }

  assert.equal(connectCalls, 0);
  assert.equal(closeCalls, 0);
});

test('seeder never resets an existing admin password or hash', async () => {
  const existingAdmin = {
    username: 'admin',
    email: 'admin@example.test',
    passwordHash: 'existing-password-hash-must-survive',
    role: 'admin',
  };
  const UserModel = fakeUserModel([existingAdmin]);
  const logger = testLogger();
  let closeCalls = 0;

  const result = await seed({
    UserModel,
    legacyUsers: [],
    adminPassword: VALID_PASSWORD,
    logger,
    connectDB: async () => {},
    closeConnection: async () => {
      closeCalls += 1;
    },
  });

  assert.deepEqual(result.bootstrap, { created: false });
  assert.equal(UserModel.createCalls.length, 0);
  assert.deepEqual(UserModel.documents[0], existingAdmin);
  assert.equal(closeCalls, 1);
  assert.match(logger.lines.join('\n'), /no password reset was performed/);
  assert.equal(logger.lines.join('\n').includes(VALID_PASSWORD), false);
});

test('seeder creates only a missing admin and never logs passwords or credentialed URIs', async () => {
  const UserModel = fakeUserModel();
  const logger = testLogger();
  const secretUri = 'mongodb://seed-user:seed-uri-password@mongo.internal:27017/node-database';
  let receivedConnectionOptions;
  let closeCalls = 0;

  const result = await seed({
    UserModel,
    legacyUsers: [],
    adminPassword: VALID_PASSWORD,
    mongoUri: secretUri,
    dbName: 'python-effective-database',
    logger,
    connectDB: async (_uri, options) => {
      receivedConnectionOptions = options;
    },
    closeConnection: async () => {
      closeCalls += 1;
    },
  });

  assert.deepEqual(result.migration, { migrated: 0, skipped: 0 });
  assert.deepEqual(result.bootstrap, { created: true });
  assert.equal(UserModel.createCalls.length, 1);
  assert.equal(UserModel.documents[0].role, 'admin');
  assert.match(UserModel.documents[0].passwordHash, /^scrypt\$/);
  assert.notEqual(UserModel.documents[0].passwordHash, VALID_PASSWORD);
  assert.equal(receivedConnectionOptions.dbName, 'python-effective-database');
  assert.equal(closeCalls, 1);

  const output = logger.lines.join('\n');
  assert.equal(output.includes(VALID_PASSWORD), false);
  assert.equal(output.includes(secretUri), false);
  assert.equal(output.includes('seed-uri-password'), false);
});

test('seed CLI runner returns nonzero and sanitizes connection failures', async () => {
  const logger = testLogger();
  const secretUri = 'mongodb://seed-user:connection-password@mongo.internal:27017/audit';
  let closeCalls = 0;

  const exitCode = await run({
    adminPassword: VALID_PASSWORD,
    mongoUri: secretUri,
    logger,
    connectDB: async () => {
      throw new Error(`Driver failed with ${secretUri}`);
    },
    closeConnection: async () => {
      closeCalls += 1;
    },
  });

  assert.equal(exitCode, 1);
  assert.equal(closeCalls, 1);
  const output = logger.lines.join('\n');
  assert.match(output, /Database seed failed/);
  assert.equal(output.includes(secretUri), false);
  assert.equal(output.includes('connection-password'), false);
  assert.equal(output.includes(VALID_PASSWORD), false);
});
