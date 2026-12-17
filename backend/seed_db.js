/**
 * Opt-in initial database seeder for AI System Audit Tool.
 *
 * Usage:
 *   AUDIT_ADMIN_PASSWORD='<strong unique password>' node seed_db.js [username]
 *
 * The password is required from the environment before any connection or write.
 * This command uses the same read-only legacy migration and create-only admin
 * bootstrap as normal startup. It never resets a password, rewrites users.json,
 * modifies .env, prints credentials, or prints a credentialed MongoDB URI.
 */

require('dotenv').config();
const mongoose = require('mongoose');

const connectDB = require('./config/db');
const {
  syncUsersToMongoDB,
  requireAdminBootstrapPassword,
} = require('./routes/auth');

const DEFAULT_MONGO_URI = 'mongodb://localhost:27017/ai-audit-llm';
const SAFE_ERROR_CODES = new Set([
  'MONGODB_UNAVAILABLE',
  'LEGACY_USERS_INVALID',
  'ADMIN_BOOTSTRAP_CONFLICT',
  'ADMIN_BOOTSTRAP_PASSWORD_REQUIRED',
]);

function safeSeedErrorMessage(error) {
  return error && SAFE_ERROR_CODES.has(error.code)
    ? error.message
    : 'Database seed failed. No credentials or connection details were displayed.';
}

async function seed(options = {}) {
  const suppliedPassword =
    options.adminPassword !== undefined ? options.adminPassword : process.env.AUDIT_ADMIN_PASSWORD;
  // This must remain before connection, collection creation, and migration.
  const adminPassword = requireAdminBootstrapPassword(suppliedPassword);
  const logger = options.logger || console;
  const mongoUri = options.mongoUri || process.env.MONGODB_URI || DEFAULT_MONGO_URI;
  const adminUsername = options.adminUsername || process.env.AUDIT_ADMIN_USERNAME || 'admin';
  const connect = options.connectDB || connectDB;
  const syncUsers = options.syncUsersToMongoDB || syncUsersToMongoDB;
  const closeConnection = options.closeConnection || (() => mongoose.connection.close());
  const connectionOptions = {
    maxAttempts: 1,
    serverSelectionTimeoutMS: 5000,
    logger,
  };
  if (options.dbName !== undefined) connectionOptions.dbName = options.dbName;

  try {
    await connect(mongoUri, connectionOptions);
    if (typeof logger.log === 'function') logger.log('[SEED] Connected to MongoDB.');

    const syncOptions = { adminUsername, adminPassword, logger };
    if (options.UserModel) syncOptions.UserModel = options.UserModel;
    if (options.adminEmail) syncOptions.adminEmail = options.adminEmail;
    if (options.legacyUsers !== undefined) syncOptions.legacyUsers = options.legacyUsers;
    if (options.usersFile) syncOptions.usersFile = options.usersFile;

    const result = await syncUsers(syncOptions);
    if (typeof logger.log === 'function') {
      logger.log(
        `[SEED] Legacy migration complete: ${result.migration.migrated} migrated, ` +
          `${result.migration.skipped} existing/skipped.`
      );
      logger.log(
        result.bootstrap.created
          ? '[SEED] Initial admin created. The supplied password was not stored or displayed.'
          : '[SEED] Existing admin left unchanged; no password reset was performed.'
      );
    }
    return result;
  } finally {
    // Await cleanup so the CLI's exit status cannot bypass an open connection.
    await closeConnection();
  }
}

/** Return a process exit code without terminating in finally or hiding errors. */
async function run(options = {}) {
  const logger = options.logger || console;
  try {
    await seed(options);
    return 0;
  } catch (error) {
    if (typeof logger.error === 'function') {
      logger.error(`[SEED] ${safeSeedErrorMessage(error)}`);
    }
    return 1;
  }
}

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.length > 1) {
    console.error(
      '[SEED] Pass the initial password only through AUDIT_ADMIN_PASSWORD, not a command-line argument.'
    );
    process.exitCode = 1;
  } else {
    run({ adminUsername: args[0] }).then((exitCode) => {
      process.exitCode = exitCode;
    });
  }
}

module.exports = { seed, run, safeSeedErrorMessage };
