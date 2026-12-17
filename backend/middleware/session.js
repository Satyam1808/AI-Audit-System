/**
 * Stateless session tokens and password hashing.
 *
 * Tokens retain the existing HMAC-SHA256 `header.payload.signature` format and
 * are presented as `Authorization: Bearer <token>`. Credentials themselves are
 * authenticated only against MongoDB; AUDIT_ADMIN_USERNAME/PASSWORD are used
 * solely by the explicit initial-admin bootstrap in routes/auth.js.
 */

const crypto = require('crypto');
const User = require('../models/User');
const {
  isMongoReady,
  isMongoUnavailableError,
  sendMongoUnavailable,
} = require('../config/db');
const { canonicalUser } = require('../organizations');

const SESSION_TTL = Number(process.env.SESSION_TTL_SECONDS || 60 * 60 * 12); // 12h
const ADMIN_USERNAME = process.env.AUDIT_ADMIN_USERNAME || 'admin';

// scrypt already powers the credential vault in encryption.js — reuse the
// primitive with a random salt for new hashes. Legacy fixed-salt hashes remain
// verifiable so users migrated from users.json can still log in.
const LEGACY_PASSWORD_SALT = 'ai-audit-auth-v1';

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}

function verifyPassword(password, stored) {
  if (typeof password !== 'string' || typeof stored !== 'string' || !password || !stored) {
    return false;
  }

  const parts = stored.split('$');
  let salt = LEGACY_PASSWORD_SALT;
  let expectedHash = stored;

  if (parts.length === 3 && parts[0] === 'scrypt') {
    [, salt, expectedHash] = parts;
    if (!/^[a-f0-9]{32}$/i.test(salt)) return false;
  } else if (parts.length !== 1) {
    return false;
  }

  if (!/^[a-f0-9]{128}$/i.test(expectedHash)) return false;

  let actualHash;
  try {
    actualHash = crypto.scryptSync(password, salt, 64);
  } catch {
    return false;
  }
  const expected = Buffer.from(expectedHash, 'hex');
  return actualHash.length === expected.length && crypto.timingSafeEqual(actualHash, expected);
}

// ─── token codec ────────────────────────────────────────────────────────
const _b64 = (buf) => Buffer.from(buf).toString('base64url');

function signToken(username) {
  const header = _b64(JSON.stringify({ alg: 'HS256', typ: 'AUDIT' }));
  const payload = _b64(
    JSON.stringify({
      sub: username,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + SESSION_TTL,
    })
  );
  const signingInput = `${header}.${payload}`;
  const sig = crypto
    .createHmac('sha256', process.env.AUTH_TOKEN_SECRET || 'dev-auth-secret-change-me')
    .update(signingInput)
    .digest('base64url');
  return `${signingInput}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;

  const expected = crypto
    .createHmac('sha256', process.env.AUTH_TOKEN_SECRET || 'dev-auth-secret-change-me')
    .update(`${header}.${payload}`)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  let claims;
  try {
    claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) return null;
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || claims.exp * 1000 < Date.now()) {
    return null;
  }
  return claims;
}

// ─── Express middleware ─────────────────────────────────────────────────
function exactCaseInsensitive(value) {
  const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`^${escaped}$`, 'i');
}

function sessionError(res, status, code, message) {
  return res.status(status).json({
    success: false,
    error: { code, message },
  });
}

/**
 * Verify the legacy-compatible token, then resolve its subject against the
 * current MongoDB record. Role and organization claims are deliberately
 * ignored: existing tokens remain valid, while privilege and tenant changes
 * take effect on the very next request.
 */
function createRequireAuth(options = {}) {
  const UserModel = options.UserModel || User;
  const isReady = options.isReady || isMongoReady;
  const sendUnavailable = options.sendUnavailable || sendMongoUnavailable;

  return async function requireCurrentUser(req, res, next) {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    const claims = token ? verifyToken(token) : null;
    if (!claims || typeof claims.sub !== 'string' || !claims.sub.trim()) {
      return sessionError(res, 401, 'UNAUTHORIZED', 'Unauthorized — please log in.');
    }

    if (!isReady()) return sendUnavailable(res);

    try {
      const dbUser = await UserModel.findOne({ username: exactCaseInsensitive(claims.sub.trim()) });
      if (!dbUser) {
        return sessionError(
          res,
          401,
          'SESSION_USER_NOT_FOUND',
          'Session user no longer exists.'
        );
      }

      const actor = canonicalUser(dbUser);
      if (!actor) {
        const active = dbUser.isActive !== false && dbUser.active !== false && !dbUser.disabledAt;
        return sessionError(
          res,
          403,
          active ? 'SESSION_USER_INVALID' : 'SESSION_USER_INACTIVE',
          active
            ? 'Session user has invalid role or organization data.'
            : 'Session user is inactive.'
        );
      }

      req.user = actor;
      // Keep the full current record private to the auth route for compatible
      // email/profile responses. Downstream authorization uses only req.user.
      req.authUser = dbUser;
      return next();
    } catch (err) {
      if (isMongoUnavailableError(err)) return sendUnavailable(res);
      return next(err);
    }
  };
}

const requireAuth = createRequireAuth();

module.exports = {
  signToken,
  verifyToken,
  hashPassword,
  verifyPassword,
  requireAuth,
  createRequireAuth,
  SESSION_TTL,
  ADMIN_USERNAME,
};
