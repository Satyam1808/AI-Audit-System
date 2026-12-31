/**
 * Authentication & Registration endpoints.
 *
 * POST /api/auth/register              -> { token, user, expiresIn }
 * POST /api/auth/signup                -> alias for register
 * POST /api/auth/login                 -> { token, user, expiresIn }
 * POST /api/auth/logout                -> 200 (client discards the token; stateless)
 * GET  /api/auth/me                    -> current session (guarded by requireAuth)
 * POST /api/auth/change-password       -> self-service password reset (requireAuth)
 * GET  /api/auth/users                 -> list org users (admin only)
 * POST /api/auth/admin/reset-password  -> reset org user password (admin only)
 *
 * MongoDB is the only authentication source. backend/data/users.json is read
 * only by the explicit startup migration below; it is never used for login and
 * is never rewritten or deleted.
 */

const express = require('express');
const fs = require('fs');
const path = require('path');
const rateLimit = require('express-rate-limit');
const User = require('../models/User');
const {
  DEFAULT_ORGANIZATION_ID,
  canonicalUser,
  isActiveUser,
  normalizeOrganizationId,
  normalizeRole,
} = require('../organizations');
const {
  requireMongo,
  sendMongoUnavailable,
  isMongoUnavailableError,
} = require('../config/db');
const {
  signToken,
  requireAuth,
  hashPassword,
  verifyPassword,
  SESSION_TTL,
  ADMIN_USERNAME,
} = require('../middleware/session');

const router = express.Router();
const USERS_FILE = path.join(__dirname, '../data/users.json');

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

function exactCaseInsensitive(value) {
  const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`^${escaped}$`, 'i');
}

/** Read the legacy file without creating, modifying, or deleting it. */
function loadLegacyUsers(usersFile = USERS_FILE) {
  if (!fs.existsSync(usersFile)) return [];

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(usersFile, 'utf8'));
  } catch {
    const error = new Error('Legacy user migration failed: backend/data/users.json is not valid JSON.');
    error.code = 'LEGACY_USERS_INVALID';
    throw error;
  }

  if (!Array.isArray(parsed)) {
    const error = new Error('Legacy user migration failed: backend/data/users.json must contain an array.');
    error.code = 'LEGACY_USERS_INVALID';
    throw error;
  }
  return parsed;
}

function normalizeLegacyUser(user, index) {
  const valid =
    user &&
    typeof user === 'object' &&
    typeof user.username === 'string' &&
    user.username.trim().length >= 3 &&
    typeof user.email === 'string' &&
    user.email.trim().length > 0 &&
    typeof user.passwordHash === 'string' &&
    user.passwordHash.length > 0;

  if (!valid) {
    const error = new Error(`Legacy user migration failed: user at index ${index} is incomplete.`);
    error.code = 'LEGACY_USERS_INVALID';
    throw error;
  }

  const normalized = {
    username: user.username.trim(),
    email: user.email.trim().toLowerCase(),
    // Preserve the original hash verbatim so existing passwords keep working.
    passwordHash: user.passwordHash,
    role: normalizeRole(user.role || 'operator', 'operator'),
    organizationId: normalizeOrganizationId(user.organizationId, DEFAULT_ORGANIZATION_ID),
  };

  // Do not let defaults or Mongoose strict mode erase legacy account state.
  // In particular, each of these disabled representations is independently
  // enforced by both login and current-session authentication.
  for (const field of ['isActive', 'active', 'disabledAt', 'createdAt', 'updatedAt']) {
    if (Object.prototype.hasOwnProperty.call(user, field)) normalized[field] = user[field];
  }

  return normalized;
}

async function ensureUserCollection(UserModel) {
  if (typeof UserModel.createCollection !== 'function') return;
  try {
    await UserModel.createCollection();
  } catch (err) {
    // Creating an already existing collection is benign; all other failures
    // must abort startup rather than silently deferring migration.
    if (err.code !== 48 && err.codeName !== 'NamespaceExists') throw err;
  }
  // Unique identity guards are startup prerequisites, not a best-effort lazy
  // side effect of model import. In particular, they exist before legacy writes.
  if (typeof UserModel.ensureIndexes === 'function') await UserModel.ensureIndexes();
}

/**
 * One-shot startup migration. Existing MongoDB records always win: no update,
 * replacement, password rehash, or overwrite is performed for a conflict.
 */
async function migrateLegacyUsers(options = {}) {
  const UserModel = options.UserModel || User;
  const legacyUsers =
    options.legacyUsers === undefined
      ? loadLegacyUsers(options.usersFile || USERS_FILE)
      : options.legacyUsers;

  if (!Array.isArray(legacyUsers)) {
    const error = new Error('Legacy user migration failed: users must be an array.');
    error.code = 'LEGACY_USERS_INVALID';
    throw error;
  }

  await ensureUserCollection(UserModel);

  let migrated = 0;
  let skipped = 0;
  for (let index = 0; index < legacyUsers.length; index += 1) {
    const localUser = normalizeLegacyUser(legacyUsers[index], index);
    const existing = await UserModel.findOne({
      $or: [
        { username: exactCaseInsensitive(localUser.username) },
        { email: localUser.email },
      ],
    });

    if (existing) {
      skipped += 1;
      continue;
    }

    try {
      await UserModel.create(localUser);
      migrated += 1;
    } catch (err) {
      // Another backend instance may have migrated the same user first. Its
      // MongoDB record remains authoritative and is deliberately not changed.
      if (err.code === 11000) {
        skipped += 1;
        continue;
      }
      throw err;
    }
  }

  return { migrated, skipped };
}

const ADMIN_PASSWORD_PLACEHOLDERS = new Set([
  '12345',
  'admin',
  'changeme',
  'change-me',
  'change-me-now',
  'password',
]);

/** Validate without ever including the supplied password in an error. */
function requireAdminBootstrapPassword(value) {
  const normalized = typeof value === 'string' ? value.trim() : '';
  const isPlaceholder =
    ADMIN_PASSWORD_PLACEHOLDERS.has(normalized.toLowerCase()) ||
    /^change[-_ ]?me(?:$|[-_ ])/i.test(normalized);

  if (!normalized || isPlaceholder) {
    const error = new Error(
      'Initial admin creation requires AUDIT_ADMIN_PASSWORD to be set to a non-placeholder value; no admin was created.'
    );
    error.code = 'ADMIN_BOOTSTRAP_PASSWORD_REQUIRED';
    throw error;
  }
  return value;
}

/**
 * Explicit initial-admin bootstrap. Environment credentials are consulted only
 * here, and only when MongoDB contains no admin at all. This is never called by
 * the login handler. Existing-user deployments do not need the bootstrap
 * password, but initial creation always fails closed without it.
 */
async function bootstrapInitialAdmin(options = {}) {
  const UserModel = options.UserModel || User;
  const adminUsername = options.adminUsername || ADMIN_USERNAME;
  const adminEmail = options.adminEmail || 'admin@ai-audit.local';
  const logger = options.logger || console;

  const adminExists = await UserModel.findOne({ role: 'admin' });
  if (adminExists) return { created: false };

  const conflictingUser = await UserModel.findOne({
    $or: [
      { username: exactCaseInsensitive(adminUsername) },
      { email: adminEmail },
    ],
  });
  if (conflictingUser) {
    const error = new Error(
      'Initial admin bootstrap cannot continue because its username or email already belongs to a non-admin MongoDB user.'
    );
    error.code = 'ADMIN_BOOTSTRAP_CONFLICT';
    throw error;
  }

  const suppliedPassword =
    options.adminPassword !== undefined ? options.adminPassword : process.env.AUDIT_ADMIN_PASSWORD;
  const adminPassword = requireAdminBootstrapPassword(suppliedPassword);

  try {
    await UserModel.create({
      username: adminUsername,
      email: adminEmail,
      passwordHash: hashPassword(adminPassword),
      role: 'admin',
      organizationId: DEFAULT_ORGANIZATION_ID,
    });
    if (typeof logger.log === 'function') {
      logger.log(`[DB] Initial MongoDB admin '${adminUsername}' created by explicit bootstrap.`);
    }
    return { created: true };
  } catch (err) {
    if (err.code === 11000) {
      // A concurrent startup may have completed the same bootstrap. Accept it
      // only if an admin now exists; never update the winning record.
      const adminNowExists = await UserModel.findOne({ role: 'admin' });
      if (adminNowExists) return { created: false };
    }
    throw err;
  }
}

/** Explicit startup entry point; no Mongoose connection-event hooks remain. */
async function syncUsersToMongoDB(options = {}) {
  const migration = await migrateLegacyUsers(options);
  const bootstrap = await bootstrapInitialAdmin(options);
  return { migration, bootstrap };
}

// Rate-limiting for auth routes.
const authLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: { message: 'Too many authentication attempts. Try again in a minute.' },
  },
});

// Logout remains stateless so an operator can always discard a local session.
router.post('/logout', (_req, res) => {
  res.json({ success: true });
});

// Every credential/session lookup below requires the system of record.
router.use(requireMongo);

// ─── Register / Signup Endpoint ──────────────────────────────
async function handleRegister(req, res) {
  const { username, email, password } = req.body || {};
  const role = 'operator';

  if (!username || typeof username !== 'string' || username.trim().length < 3) {
    return res.status(400).json({
      success: false,
      error: { message: 'Username must be at least 3 characters.' },
    });
  }

  if (!email || typeof email !== 'string' || !email.includes('@')) {
    return res.status(400).json({
      success: false,
      error: { message: 'Please provide a valid email address.' },
    });
  }

  if (!password || typeof password !== 'string' || password.length < 6) {
    return res.status(400).json({
      success: false,
      error: { message: 'Password must be at least 6 characters.' },
    });
  }

  const cleanUsername = username.trim();
  const cleanEmail = email.trim().toLowerCase();

  if (cleanUsername.toLowerCase() === ADMIN_USERNAME.toLowerCase()) {
    return res.status(409).json({
      success: false,
      error: { message: 'Username is reserved for system administrator.' },
    });
  }

  const existing = await User.findOne({
    $or: [
      { username: exactCaseInsensitive(cleanUsername) },
      { email: cleanEmail },
    ],
  });
  if (existing) {
    return res.status(409).json({
      success: false,
      error: { message: 'Username or email already exists in database.' },
    });
  }

  const passwordHash = hashPassword(password);
  await User.create({
    username: cleanUsername,
    email: cleanEmail,
    passwordHash,
    role,
    organizationId: DEFAULT_ORGANIZATION_ID,
  });

  const token = signToken(cleanUsername);
  return res.status(201).json({
    success: true,
    data: {
      token,
      user: {
        username: cleanUsername,
        email: cleanEmail,
        role,
        organizationId: DEFAULT_ORGANIZATION_ID,
      },
      storage: 'mongodb',
      expiresIn: SESSION_TTL,
    },
  });
}

router.post('/register', authLimiter, asyncHandler(handleRegister));
router.post('/signup', authLimiter, asyncHandler(handleRegister));

// ─── Login Endpoint ──────────────────────────────────────────
router.post(
  '/login',
  authLimiter,
  asyncHandler(async (req, res) => {
    const { username, password } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({
        success: false,
        error: { message: 'Username and password are required.' },
      });
    }

    const cleanUser = String(username).trim();
    const dbUser = await User.findOne({
      $or: [
        { username: exactCaseInsensitive(cleanUser) },
        { email: cleanUser.toLowerCase() },
      ],
    });

    if (!dbUser || !isActiveUser(dbUser) || !verifyPassword(password, dbUser.passwordHash)) {
      return res.status(401).json({
        success: false,
        error: { message: 'Invalid username or password.' },
      });
    }

    const actor = canonicalUser(dbUser);
    if (!actor) {
      return res.status(403).json({
        success: false,
        error: {
          code: 'SESSION_USER_INVALID',
          message: 'User has invalid role or organization data.',
        },
      });
    }

    return res.json({
      success: true,
      data: {
        token: signToken(actor.sub),
        user: {
          username: actor.sub,
          email: dbUser.email,
          role: actor.role,
          organizationId: actor.organizationId,
        },
        storage: 'mongodb',
        expiresIn: SESSION_TTL,
      },
    });
  })
);

router.get(
  '/me',
  requireAuth,
  asyncHandler(async (req, res) => {
    // requireAuth has just resolved this record; returning its canonical actor
    // avoids trusting token role/org claims or performing a second stale read.
    const dbUser = req.authUser;
    if (!dbUser) {
      return res.status(401).json({
        success: false,
        error: { code: 'SESSION_USER_NOT_FOUND', message: 'Session user no longer exists.' },
      });
    }

    return res.json({
      success: true,
      data: {
        user: {
          username: req.user.sub,
          email: dbUser.email,
          role: req.user.role,
          organizationId: req.user.organizationId,
        },
      },
    });
  })
);

function validateNewPassword(password) {
  if (typeof password !== 'string' || !password.trim()) {
    return 'New password is required.';
  }
  if (password.length < 8) {
    return 'New password must be at least 8 characters long.';
  }
  if (password.length > 128) {
    return 'New password must be at most 128 characters long.';
  }
  const normalized = password.trim().toLowerCase();
  if (
    ADMIN_PASSWORD_PLACEHOLDERS.has(normalized) ||
    /^change[-_ ]?me(?:$|[-_ ])/i.test(normalized)
  ) {
    return 'Please choose a stronger, non-placeholder password.';
  }
  return null;
}

// ─── Self-Service Change / Reset Password ────────────────────
router.post(
  '/change-password',
  authLimiter,
  requireAuth,
  asyncHandler(async (req, res) => {
    const dbUser = req.authUser;
    if (!dbUser) {
      return res.status(401).json({
        success: false,
        error: { code: 'SESSION_USER_NOT_FOUND', message: 'Session user no longer exists.' },
      });
    }

    const { currentPassword, newPassword } = req.body || {};
    if (typeof currentPassword !== 'string' || !currentPassword) {
      return res.status(400).json({
        success: false,
        error: { code: 'CURRENT_PASSWORD_REQUIRED', message: 'Current password is required.' },
      });
    }

    if (!verifyPassword(currentPassword, dbUser.passwordHash)) {
      return res.status(400).json({
        success: false,
        error: { code: 'INVALID_CURRENT_PASSWORD', message: 'Current password is incorrect.' },
      });
    }

    const pwError = validateNewPassword(newPassword);
    if (pwError) {
      return res.status(400).json({
        success: false,
        error: { code: 'WEAK_NEW_PASSWORD', message: pwError },
      });
    }

    if (verifyPassword(newPassword, dbUser.passwordHash)) {
      return res.status(400).json({
        success: false,
        error: { code: 'PASSWORD_UNCHANGED', message: 'New password must be different from your current password.' },
      });
    }

    dbUser.passwordHash = hashPassword(newPassword);
    dbUser.updatedAt = new Date();
    await dbUser.save();

    return res.json({
      success: true,
      data: {
        message: 'Password updated successfully.',
        token: signToken(req.user.sub),
        expiresIn: SESSION_TTL,
      },
    });
  })
);

// ─── Admin: List Organization Users ──────────────────────────
router.get(
  '/users',
  requireAuth,
  asyncHandler(async (req, res) => {
    if (req.user.role !== 'admin') {
      return res.status(403).json({
        success: false,
        error: { code: 'FORBIDDEN', message: 'Administrator role is required to view users.' },
      });
    }

    const users = await User.find({ organizationId: req.user.organizationId })
      .select('username email role organizationId isActive active disabledAt createdAt updatedAt')
      .sort({ username: 1 })
      .lean();

    return res.json({
      success: true,
      data: {
        users: users.map((u) => ({
          username: u.username,
          email: u.email,
          role: u.role,
          organizationId: u.organizationId,
          isActive: isActiveUser(u),
          updatedAt: u.updatedAt,
        })),
      },
    });
  })
);

// ─── Admin: Reset Any Organization User Password ─────────────
router.post(
  '/admin/reset-password',
  authLimiter,
  requireAuth,
  asyncHandler(async (req, res) => {
    if (req.user.role !== 'admin') {
      return res.status(403).json({
        success: false,
        error: { code: 'FORBIDDEN', message: 'Administrator role is required to reset user passwords.' },
      });
    }

    const { username, newPassword } = req.body || {};
    if (typeof username !== 'string' || !username.trim()) {
      return res.status(400).json({
        success: false,
        error: { code: 'USERNAME_REQUIRED', message: 'Target username is required.' },
      });
    }

    const pwError = validateNewPassword(newPassword);
    if (pwError) {
      return res.status(400).json({
        success: false,
        error: { code: 'WEAK_NEW_PASSWORD', message: pwError },
      });
    }

    const targetUser = await User.findOne({
      username: exactCaseInsensitive(username.trim()),
      organizationId: req.user.organizationId,
    });
    if (!targetUser) {
      return res.status(404).json({
        success: false,
        error: { code: 'USER_NOT_FOUND', message: 'User not found in your organization.' },
      });
    }

    targetUser.passwordHash = hashPassword(newPassword);
    targetUser.updatedAt = new Date();
    await targetUser.save();

    return res.json({
      success: true,
      data: {
        message: `Password reset for '${targetUser.username}'.`,
        username: targetUser.username,
      },
    });
  })
);

// A disconnect can occur after the readiness middleware but before a query.
router.use((err, _req, res, next) => {
  if (isMongoUnavailableError(err)) return sendMongoUnavailable(res);
  return next(err);
});

module.exports = router;
module.exports.syncUsersToMongoDB = syncUsersToMongoDB;
module.exports.migrateLegacyUsers = migrateLegacyUsers;
module.exports.bootstrapInitialAdmin = bootstrapInitialAdmin;
module.exports.requireAdminBootstrapPassword = requireAdminBootstrapPassword;
module.exports.loadLegacyUsers = loadLegacyUsers;
