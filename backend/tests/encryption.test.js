const test = require('node:test');
const assert = require('node:assert/strict');
const CryptoJS = require('crypto-js');

const ENCRYPTION_MODULE = require.resolve('../middleware/encryption');
const PROVIDER_MODULE = require.resolve('../models/LLMProvider');
const VALID_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

function loadEncryption() {
  delete require.cache[ENCRYPTION_MODULE];
  return require(ENCRYPTION_MODULE);
}

function withKey(value, callback) {
  const original = process.env.ENCRYPTION_KEY;
  if (value === undefined) delete process.env.ENCRYPTION_KEY;
  else process.env.ENCRYPTION_KEY = value;
  try {
    return callback();
  } finally {
    if (original === undefined) delete process.env.ENCRYPTION_KEY;
    else process.env.ENCRYPTION_KEY = original;
  }
}

test('encryption module imports without a key or a warning', () => {
  withKey(undefined, () => {
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (message) => warnings.push(message);
    try {
      assert.doesNotThrow(loadEncryption);
    } finally {
      console.warn = originalWarn;
    }
    assert.deepEqual(warnings, []);
  });
});

test('missing, weak, and placeholder keys fail closed before credential operations', () => {
  const invalidKeys = [
    undefined,
    '',
    'short',
    'fallback-key-change-me',
    'change-me-generate-a-64-hex-char-key',
    'dev-only-insecure-change-me-0123456789abcdef0123456789abcdef',
  ];
  const { encrypt, decrypt, checkReadiness } = loadEncryption();

  for (const key of invalidKeys) {
    withKey(key, () => {
      for (const operation of [() => encrypt('provider-secret'), () => decrypt('legacy-ciphertext'), checkReadiness]) {
        assert.throws(operation, (error) => {
          assert.equal(error.code, 'ENCRYPTION_KEY_INVALID');
          assert.match(error.message, /ENCRYPTION_KEY/);
          if (key) assert.equal(error.message.includes(key), false);
          return true;
        });
      }
    });
  }
});

test('a strong explicit key supports GCM and legacy credential round trips', () => {
  withKey(VALID_KEY, () => {
    const { encrypt, decrypt, checkReadiness } = loadEncryption();
    assert.deepEqual(checkReadiness(), { status: 'ready' });
    const plaintext = 'provider-api-key-that-must-not-leak';
    const encrypted = encrypt(plaintext);

    assert.match(encrypted, /^v2\./);
    assert.equal(encrypted.includes(plaintext), false);
    assert.equal(decrypt(encrypted), plaintext);

    const legacy = CryptoJS.AES.encrypt('legacy-provider-api-key', VALID_KEY).toString();
    assert.equal(decrypt(legacy), 'legacy-provider-api-key');
  });
});

test('malformed or unauthentic ciphertext returns only a sanitized error', () => {
  withKey(VALID_KEY, () => {
    const { decrypt } = loadEncryption();
    const ciphertext = 'v2.not-a-valid-iv.not-a-valid-tag.sensitive-ciphertext';

    assert.throws(
      () => decrypt(ciphertext),
      (error) => {
        assert.equal(error.code, 'CREDENTIAL_DECRYPTION_FAILED');
        assert.equal(error.message, 'Provider credential decryption failed.');
        assert.equal(error.message.includes(ciphertext), false);
        return true;
      }
    );
  });
});

test('provider model propagates decryption failures and defers storage init', () => {
  withKey(VALID_KEY, () => {
    const { encrypt } = loadEncryption();
    delete require.cache[PROVIDER_MODULE];
    const LLMProvider = require(PROVIDER_MODULE);
    const plaintext = 'provider-model-secret-that-must-not-leak';
    const provider = new LLMProvider({ apiKey: encrypt(plaintext) });

    assert.equal(provider.getDecryptedKey(), plaintext);
    assert.equal(LLMProvider.schema.options.autoCreate, false);
    assert.equal(LLMProvider.schema.options.autoIndex, false);
    withKey('different-strong-key-0123456789abcdef0123456789abcdef0123456789', () => {
      assert.throws(
        () => provider.getDecryptedKey(),
        (error) => error.code === 'CREDENTIAL_DECRYPTION_FAILED' && !error.message.includes(plaintext)
      );
    });
    provider.apiKey = 'unauthenticated-ciphertext';
    assert.throws(
      () => provider.getDecryptedKey(),
      (error) => error.code === 'CREDENTIAL_DECRYPTION_FAILED'
    );
  });
});
