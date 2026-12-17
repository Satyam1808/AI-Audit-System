#!/usr/bin/env node
/* Validate local-launch secrets without printing their values. */
const fs = require('fs');
const path = require('path');
const dotenv = require('dotenv');

const envPath = path.join(__dirname, '..', '.env');
const fileConfig = fs.existsSync(envPath)
  ? dotenv.parse(fs.readFileSync(envPath, 'utf8'))
  : {};
const required = [
  'ENCRYPTION_KEY',
  'AUTH_TOKEN_SECRET',
  'AUDIT_API_KEY',
  'ENGINE_SERVICE_TOKEN',
];
const invalid = required.filter((name) => {
  const configured = process.env[name] !== undefined ? process.env[name] : fileConfig[name];
  const value = typeof configured === 'string' ? configured.trim() : '';
  const placeholder = /change[-_ ]?me|replace[-_ ]?with|placeholder|fallback-key|(?:^|[-_\s])insecure(?:$|[-_\s])/i.test(value);
  return Buffer.byteLength(value, 'utf8') < 32 || placeholder;
});

if (invalid.length) {
  console.error(
    `[CONFIG] Missing, weak, or placeholder local secrets: ${invalid.join(', ')}. ` +
    'Set independent high-entropy values of at least 32 characters in backend/.env.'
  );
  process.exit(1);
}
console.log('[CONFIG] Required encryption, session, and backend/engine gateway secrets are configured.');
