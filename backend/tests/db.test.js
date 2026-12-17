const test = require('node:test');
const assert = require('node:assert/strict');

const connectDB = require('../config/db');
const {
  connectWithRetry,
  createMongoReadyMiddleware,
  resolveMongoDatabase,
} = require('../config/db');

test('MongoDB startup retries are bounded and reject without leaking URI credentials', async () => {
  let attempts = 0;
  const warnings = [];
  const secretUri = 'mongodb://startup-user:startup-password@mongo.internal:27017/audit';

  await assert.rejects(
    () =>
      connectWithRetry(
        async () => {
          attempts += 1;
          const error = new Error(`Could not connect to ${secretUri}`);
          error.name = 'MongoServerSelectionError';
          throw error;
        },
        {
          maxAttempts: 3,
          retryDelayMs: 0,
          sleep: async () => {},
          logger: { warn: (message) => warnings.push(message) },
        }
      ),
    (error) => {
      assert.equal(error.code, 'MONGODB_UNAVAILABLE');
      assert.match(error.message, /after 3 connection attempts/);
      return true;
    }
  );

  assert.equal(attempts, 3);
  assert.equal(warnings.length, 2);
  assert.doesNotMatch(warnings.join('\n'), /startup-password|mongo\.internal/);
});

test('MongoDB startup retry stops after a successful connection', async () => {
  let attempts = 0;
  const delays = [];
  const expectedConnection = { readyState: 1 };

  const connection = await connectWithRetry(
    async () => {
      attempts += 1;
      if (attempts < 3) throw new Error('not ready');
      return expectedConnection;
    },
    {
      maxAttempts: 5,
      retryDelayMs: 25,
      sleep: async (delay) => delays.push(delay),
      logger: { warn: () => {} },
    }
  );

  assert.equal(connection, expectedConnection);
  assert.equal(attempts, 3);
  assert.deepEqual(delays, [25, 25]);
});

test('effective Mongo database matches Python override, URI, and default rules', () => {
  const mismatchedUri = 'mongodb://user:password@mongo.internal:27017/node-uri-database';

  assert.equal(resolveMongoDatabase(mismatchedUri, 'shared-python-database'), 'shared-python-database');
  assert.equal(resolveMongoDatabase(mismatchedUri, ''), 'node-uri-database');
  assert.equal(resolveMongoDatabase('mongodb://mongo.internal:27017', ''), 'ai-audit-llm');
  assert.equal(resolveMongoDatabase(undefined, undefined), 'ai-audit-llm');
});

test('MONGODB_DB overrides a mismatched URI path in effective Mongoose options', async () => {
  const originalDatabase = process.env.MONGODB_DB;
  const secretUri = 'mongodb://db-user:db-password@mongo.internal:27017/node-mismatch';
  const expectedConnection = { name: 'injected-no-network-connection' };
  let receivedOptions;

  process.env.MONGODB_DB = 'python-effective-database';
  try {
    const connection = await connectDB(secretUri, {
      maxAttempts: 1,
      connect: async (_uri, options) => {
        receivedOptions = options;
        return expectedConnection;
      },
    });

    assert.equal(connection, expectedConnection);
    assert.equal(receivedOptions.dbName, 'python-effective-database');
    assert.notEqual(receivedOptions.dbName, 'node-mismatch');
  } finally {
    if (originalDatabase === undefined) delete process.env.MONGODB_DB;
    else process.env.MONGODB_DB = originalDatabase;
  }
});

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

test('Mongo readiness middleware returns structured 503 instead of empty success data', () => {
  const middleware = createMongoReadyMiddleware(() => false);
  const res = responseRecorder();
  let nextCalled = false;

  middleware({}, res, () => {
    nextCalled = true;
  });

  assert.equal(nextCalled, false);
  assert.equal(res.statusCode, 503);
  assert.equal(res.body.success, false);
  assert.equal(res.body.ready, false);
  assert.equal(res.body.storageUnavailable, true);
  assert.equal(res.body.error.code, 'MONGODB_UNAVAILABLE');
  assert.equal(Object.hasOwn(res.body, 'data'), false);
});

test('Mongo readiness middleware allows requests only while connected', () => {
  const middleware = createMongoReadyMiddleware(() => true);
  const res = responseRecorder();
  let nextCalled = false;

  middleware({}, res, () => {
    nextCalled = true;
  });

  assert.equal(nextCalled, true);
  assert.equal(res.statusCode, null);
});
