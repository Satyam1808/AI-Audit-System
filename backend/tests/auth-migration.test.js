const test = require('node:test');
const assert = require('node:assert/strict');

const authRoutes = require('../routes/auth');
const {
  migrateLegacyUsers,
  bootstrapInitialAdmin,
  syncUsersToMongoDB,
} = authRoutes;
const User = require('../models/User');
const { canonicalUser, isActiveUser } = require('../organizations');
const {
  createRequireAuth,
  hashPassword,
  signToken,
} = require('../middleware/session');

function fakeUserModel(initialDocuments = []) {
  const documents = initialDocuments.map((document) => ({ ...document }));
  const createCalls = [];
  const readinessCalls = [];

  function matches(document, condition) {
    if (condition.username instanceof RegExp) {
      return condition.username.test(document.username || '');
    }
    if (condition.username !== undefined) return document.username === condition.username;
    if (condition.email !== undefined) return document.email === condition.email;
    if (condition.role !== undefined) return document.role === condition.role;
    return false;
  }

  return {
    documents,
    createCalls,
    readinessCalls,
    async createCollection() { readinessCalls.push('createCollection'); },
    async ensureIndexes() { readinessCalls.push('ensureIndexes'); },
    async findOne(query) {
      if (query.$or) {
        return documents.find((document) => query.$or.some((condition) => matches(document, condition))) || null;
      }
      return documents.find((document) => matches(document, query)) || null;
    },
    async create(document) {
      createCalls.push(document);
      documents.push({ ...document });
      return document;
    },
  };
}

const silentLogger = { log() {}, warn() {} };

test('legacy migration never overwrites an existing Mongo username or email', async () => {
  const mongoDocument = {
    username: 'ExistingAdmin',
    email: 'existing@example.test',
    passwordHash: 'mongo-password-hash-must-survive',
    role: 'admin',
    customData: 'leave-untouched',
  };
  const UserModel = fakeUserModel([mongoDocument]);

  const result = await migrateLegacyUsers({
    UserModel,
    legacyUsers: [
      {
        username: 'existingadmin',
        email: 'different@example.test',
        passwordHash: 'legacy-hash-must-not-replace-mongo',
        role: 'operator',
      },
      {
        username: 'DifferentUser',
        email: 'existing@example.test',
        passwordHash: 'another-legacy-hash',
        role: 'operator',
      },
    ],
  });

  assert.deepEqual(result, { migrated: 0, skipped: 2 });
  assert.equal(UserModel.createCalls.length, 0);
  assert.deepEqual(UserModel.documents[0], mongoDocument);
});

test('legacy migration inserts a missing user with the original password hash verbatim', async () => {
  const UserModel = fakeUserModel();
  const legacyHash = 'scrypt$0123456789abcdef0123456789abcdef$legacy-hash-value';

  const result = await migrateLegacyUsers({
    UserModel,
    legacyUsers: [
      {
        username: 'MigratedUser',
        email: 'MIGRATED@EXAMPLE.TEST',
        passwordHash: legacyHash,
        role: 'operator',
      },
    ],
  });

  assert.deepEqual(result, { migrated: 1, skipped: 0 });
  assert.equal(UserModel.createCalls.length, 1);
  assert.equal(UserModel.createCalls[0].passwordHash, legacyHash);
  assert.equal(UserModel.createCalls[0].email, 'migrated@example.test');
});

test('legacy migration prepares collection and unique indexes before any user write', async () => {
  const UserModel = fakeUserModel();
  const result = await migrateLegacyUsers({
    UserModel,
    legacyUsers: [{
      username: 'ReadinessUser',
      email: 'readiness@example.test',
      passwordHash: 'preserved-readiness-hash',
      role: 'operator',
    }],
  });
  assert.deepEqual(result, { migrated: 1, skipped: 0 });
  assert.deepEqual(UserModel.readinessCalls, ['createCollection', 'ensureIndexes']);
  assert.equal(UserModel.createCalls.length, 1);
  assert.equal(User.schema.options.autoCreate, false);
  assert.equal(User.schema.options.autoIndex, false);
});

test('startup sync migrates a legacy admin before considering environment bootstrap', async () => {
  const UserModel = fakeUserModel();
  const legacyHash = 'legacy-admin-hash';

  const result = await syncUsersToMongoDB({
    UserModel,
    legacyUsers: [
      {
        username: 'LegacyAdmin',
        email: 'legacy-admin@example.test',
        passwordHash: legacyHash,
        role: 'admin',
      },
    ],
    adminUsername: 'EnvironmentAdmin',
    adminPassword: 'environment-bootstrap-password',
    logger: silentLogger,
  });

  assert.deepEqual(result.migration, { migrated: 1, skipped: 0 });
  assert.deepEqual(result.bootstrap, { created: false });
  assert.equal(UserModel.createCalls.length, 1);
  assert.equal(UserModel.documents[0].username, 'LegacyAdmin');
  assert.equal(UserModel.documents[0].passwordHash, legacyHash);
});

test('initial admin bootstrap creates once and never replaces an existing admin', async () => {
  const UserModel = fakeUserModel();
  const options = {
    UserModel,
    adminUsername: 'InitialAdmin',
    adminEmail: 'initial-admin@example.test',
    adminPassword: 'bootstrap-only-password',
    logger: silentLogger,
  };

  const first = await bootstrapInitialAdmin(options);
  const hashAfterFirstCreate = UserModel.documents[0].passwordHash;
  const second = await bootstrapInitialAdmin(options);

  assert.deepEqual(first, { created: true });
  assert.deepEqual(second, { created: false });
  assert.equal(UserModel.createCalls.length, 1);
  assert.equal(UserModel.documents.length, 1);
  assert.equal(UserModel.documents[0].role, 'admin');
  assert.equal(UserModel.documents[0].passwordHash, hashAfterFirstCreate);
});

function authResponseRecorder() {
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

test('every migrated disabled representation stays disabled in the model, login, and sessions', async () => {
  const password = 'correct-disabled-user-password';
  const passwordHash = hashPassword(password);
  const createdAt = '2020-01-02T03:04:05.000Z';
  const updatedAt = '2021-02-03T04:05:06.000Z';
  const disabledAt = '2022-03-04T05:06:07.000Z';
  const states = [
    { username: 'DisabledIsActive', state: { isActive: false } },
    { username: 'DisabledActive', state: { active: false } },
    { username: 'DisabledTimestamp', state: { isActive: true, active: true, disabledAt } },
  ];
  const UserModel = fakeUserModel();

  const result = await migrateLegacyUsers({
    UserModel,
    legacyUsers: states.map(({ username, state }, index) => ({
      username,
      email: `${username.toLowerCase()}@example.test`,
      passwordHash,
      role: 'operator',
      createdAt,
      updatedAt,
      ...state,
    })),
  });

  assert.deepEqual(result, { migrated: 3, skipped: 0 });
  const documents = UserModel.createCalls.map((document) => new User(document));
  for (const [index, document] of documents.entries()) {
    await document.validate();
    assert.equal(document.createdAt.toISOString(), createdAt);
    assert.equal(document.updatedAt.toISOString(), updatedAt);
    assert.equal(isActiveUser(document), false, states[index].username);
    assert.equal(canonicalUser(document), null, states[index].username);
  }
  assert.equal(documents[2].disabledAt.toISOString(), disabledAt);

  const loginRoute = authRoutes.stack.find((layer) => layer.route?.path === '/login');
  assert.ok(loginRoute, 'login route must exist');
  const loginHandler = loginRoute.route.stack[loginRoute.route.stack.length - 1].handle;
  const originalFindOne = User.findOne;

  try {
    for (const document of documents) {
      // Exercise the real login handler with the correct password. The account
      // state alone must produce the same non-enumerating 401 as bad credentials.
      User.findOne = async () => document;
      const res = authResponseRecorder();
      let routeError = null;
      await loginHandler(
        { body: { username: document.username, password } },
        res,
        (error) => {
          routeError = error;
        }
      );
      assert.equal(routeError, null);
      assert.equal(res.statusCode, 401, document.username);
      assert.equal(res.body.error.message, 'Invalid username or password.');

      const requireCurrentUser = createRequireAuth({
        UserModel: { findOne: async () => document },
        isReady: () => true,
      });
      const sessionRes = authResponseRecorder();
      let sessionNextCalls = 0;
      await requireCurrentUser(
        { headers: { authorization: `Bearer ${signToken(document.username)}` } },
        sessionRes,
        () => {
          sessionNextCalls += 1;
        }
      );
      assert.equal(sessionNextCalls, 0, document.username);
      assert.equal(sessionRes.statusCode, 403, document.username);
      assert.equal(sessionRes.body.error.code, 'SESSION_USER_INACTIVE', document.username);
    }
  } finally {
    User.findOne = originalFindOne;
  }
});

test('initial admin bootstrap rejects missing and placeholder passwords without writes', async () => {
  for (const adminPassword of [null, '', '12345', 'change-me-now', 'change-me-use-a-strong-password']) {
    const UserModel = fakeUserModel();
    await assert.rejects(
      () =>
        bootstrapInitialAdmin({
          UserModel,
          adminPassword,
          logger: silentLogger,
        }),
      (error) => {
        assert.equal(error.code, 'ADMIN_BOOTSTRAP_PASSWORD_REQUIRED');
        assert.doesNotMatch(error.message, /12345|change-me-now/);
        return true;
      }
    );
    assert.equal(UserModel.createCalls.length, 0);
  }
});

test('an existing admin deployment does not require or consume a bootstrap password', async () => {
  const existingAdmin = {
    username: 'ExistingAdmin',
    email: 'existing-admin@example.test',
    passwordHash: 'existing-hash-must-not-change',
    role: 'admin',
  };
  const UserModel = fakeUserModel([existingAdmin]);

  const result = await bootstrapInitialAdmin({
    UserModel,
    adminPassword: null,
    logger: silentLogger,
  });

  assert.deepEqual(result, { created: false });
  assert.equal(UserModel.createCalls.length, 0);
  assert.deepEqual(UserModel.documents[0], existingAdmin);
});
