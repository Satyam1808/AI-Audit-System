const test = require('node:test');
const assert = require('node:assert/strict');

const { ensureProviderStorage } = require('../server');

function providerModel(error) {
  const calls = [];
  return {
    calls,
    async createCollection() {
      calls.push('createCollection');
      if (error) throw error;
    },
    async ensureIndexes() {
      calls.push('ensureIndexes');
    },
  };
}

test('provider storage is explicitly ready before startup serves requests', async () => {
  const model = providerModel();
  await ensureProviderStorage(model);
  assert.deepEqual(model.calls, ['createCollection', 'ensureIndexes']);
});

test('an existing provider collection is benign but indexes remain mandatory', async () => {
  const error = new Error('already exists');
  error.code = 48;
  const model = providerModel(error);
  await ensureProviderStorage(model);
  assert.deepEqual(model.calls, ['createCollection', 'ensureIndexes']);
});

test('provider collection readiness failure aborts before index or request work', async () => {
  const model = providerModel(new Error('driver detail must not be treated as success'));
  await assert.rejects(() => ensureProviderStorage(model), /driver detail/);
  assert.deepEqual(model.calls, ['createCollection']);
});
