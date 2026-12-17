/**
 * Credential vault for provider API keys.
 *
 * AES-256-GCM with a random IV per record (node:crypto), key derived via
 * scrypt from a required, strong ENCRYPTION_KEY environment secret. Format:
 *   v2.<iv_b64>.<tag_b64>.<ciphertext_b64>
 *
 * Legacy records produced by the old crypto-js passphrase implementation
 * are still decryptable (format "U2FsdGVkX1..."). Configuration is validated
 * lazily so importing models is safe, but every credential operation fails
 * closed when the secret is missing, weak, or a known placeholder.
 */

const crypto = require('crypto');
const CryptoJS = require('crypto-js');

const MIN_ENCRYPTION_KEY_BYTES = 32;
let cachedSecret = null;
let cachedKey = null;

function invalidKeyError() {
  const error = new Error(
    'Provider credential encryption is unavailable: set ENCRYPTION_KEY to a strong, non-placeholder secret of at least 32 characters.'
  );
  error.code = 'ENCRYPTION_KEY_INVALID';
  return error;
}

function operationError(operation) {
  const error = new Error(`Provider credential ${operation} failed.`);
  error.code = operation === 'encryption' ? 'CREDENTIAL_ENCRYPTION_FAILED' : 'CREDENTIAL_DECRYPTION_FAILED';
  return error;
}

function vaultConfiguration() {
  const secret = process.env.ENCRYPTION_KEY;
  const normalized = typeof secret === 'string' ? secret.trim() : '';
  const isPlaceholder = /change[-_ ]?me|placeholder|fallback-key|(?:^|[-_\s])insecure(?:$|[-_\s])/i.test(
    normalized
  );

  if (
    !normalized ||
    isPlaceholder ||
    Buffer.byteLength(secret, 'utf8') < MIN_ENCRYPTION_KEY_BYTES
  ) {
    throw invalidKeyError();
  }

  if (secret !== cachedSecret || !cachedKey) {
    cachedKey = crypto.scryptSync(secret, 'ai-audit-vault-v1', 32);
    cachedSecret = secret;
  }
  return { key: cachedKey, secret };
}

/**
 * Encrypt plaintext using AES-256-GCM.
 * @param {string} text plaintext
 * @returns {string} v2.<iv>.<tag>.<ciphertext> (base64 parts)
 */
function encrypt(text) {
  const { key } = vaultConfiguration();
  if (!text) return text;

  try {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `v2.${iv.toString('base64')}.${tag.toString('base64')}.${ciphertext.toString('base64')}`;
  } catch {
    throw operationError('encryption');
  }
}

/**
 * Decrypt a vault record. Handles both the GCM (v2.*) format and legacy
 * crypto-js AES ciphertext without exposing driver/crypto internals.
 */
function decrypt(ciphertext) {
  const { key, secret } = vaultConfiguration();
  if (!ciphertext) return ciphertext;

  try {
    let plaintext;
    if (ciphertext.startsWith('v2.')) {
      const [, ivB64, tagB64, dataB64] = ciphertext.split('.');
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
      decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
      plaintext = Buffer.concat([
        decipher.update(Buffer.from(dataB64, 'base64')),
        decipher.final(),
      ]).toString('utf8');
    } else {
      const bytes = CryptoJS.AES.decrypt(ciphertext, secret);
      plaintext = bytes.toString(CryptoJS.enc.Utf8);
    }

    // Non-empty vault records must never silently turn into empty credentials
    // after authentication failure or decryption with the wrong passphrase.
    if (!plaintext) throw new Error('Empty credential');
    return plaintext;
  } catch {
    throw operationError('decryption');
  }
}

function checkReadiness() {
  vaultConfiguration();
  return { status: 'ready' };
}

module.exports = { encrypt, decrypt, checkReadiness };
