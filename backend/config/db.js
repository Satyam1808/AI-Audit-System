/**
 * Mandatory MongoDB connection and readiness helpers.
 *
 * Startup connection attempts are bounded. A failed connection is never
 * treated as a successful startup, and database-backed routes return 503
 * whenever Mongoose is not connected.
 */

const mongoose = require('mongoose');

const DEFAULT_MAX_ATTEMPTS = 5;
const DEFAULT_RETRY_DELAY_MS = 5000;
const DEFAULT_SERVER_SELECTION_TIMEOUT_MS = 3000;
const DEFAULT_MONGODB_DB = 'ai-audit-llm';

// Do not let operations sit in Mongoose's buffer while the system of record is
// unavailable. Readiness middleware handles normal outages; this also makes a
// connection loss during an in-flight operation fail explicitly.
mongoose.set('bufferCommands', false);

let connectionPromise = null;

function positiveInteger(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 1 ? Math.floor(parsed) : fallback;
}

function nonNegativeNumber(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

function isMongoReady() {
  return mongoose.connection.readyState === 1;
}

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Retry an injected connection function a finite number of times.
 * Keeping this small and injectable makes startup failure behavior testable
 * without connecting to or changing a real database.
 */
async function connectWithRetry(connect, options = {}) {
  const maxAttempts = positiveInteger(options.maxAttempts, DEFAULT_MAX_ATTEMPTS);
  const retryDelayMs = nonNegativeNumber(options.retryDelayMs, DEFAULT_RETRY_DELAY_MS);
  const sleep = options.sleep || wait;
  const logger = options.logger || console;
  let lastError;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await connect();
    } catch (err) {
      lastError = err;
      if (attempt < maxAttempts) {
        // Deliberately log only the error type: connection errors can contain
        // the configured URI, whose user-info may include credentials.
        const errorType = err && err.name ? err.name : 'Error';
        if (logger && typeof logger.warn === 'function') {
          logger.warn(
            `[DB] MongoDB connection attempt ${attempt}/${maxAttempts} failed (${errorType}). ` +
              `Retrying in ${retryDelayMs}ms.`
          );
        }
        await sleep(retryDelayMs);
      }
    }
  }

  const error = new Error(
    `MongoDB is required but unavailable after ${maxAttempts} connection attempt${maxAttempts === 1 ? '' : 's'}.`
  );
  error.code = 'MONGODB_UNAVAILABLE';
  error.cause = lastError;
  throw error;
}

/**
 * Match the Python engine's effective-database policy: MONGODB_DB wins over
 * the URI path, an otherwise usable URI path is retained, and deployments
 * without either use ai-audit-llm rather than Mongoose's `test` default.
 * This helper never throws or includes the URI in an error.
 */
function resolveMongoDatabase(uri, configuredDatabase) {
  const explicit = typeof configuredDatabase === 'string' ? configuredDatabase.trim() : '';
  if (explicit) return explicit;

  try {
    const pathname = new URL(String(uri || '')).pathname.replace(/^\//, '');
    if (pathname) {
      try {
        return decodeURIComponent(pathname);
      } catch {
        return pathname;
      }
    }
  } catch {
    // The driver reports malformed URIs through the sanitized retry error.
  }
  return DEFAULT_MONGODB_DB;
}

/**
 * Connect to MongoDB, sharing concurrent startup attempts and rejecting after
 * a bounded retry sequence. There is intentionally no background success path.
 */
async function connectDB(uri, options = {}) {
  if (isMongoReady()) return mongoose.connection;
  if (connectionPromise) return connectionPromise;

  const configuredDatabase =
    options.dbName !== undefined ? options.dbName : process.env.MONGODB_DB;
  const connectionOptions = {
    // Explicit dbName is authoritative in the MongoDB driver, including when
    // the URI names a different database.
    dbName: resolveMongoDatabase(uri, configuredDatabase),
    serverSelectionTimeoutMS: positiveInteger(
      options.serverSelectionTimeoutMS || process.env.MONGODB_SERVER_SELECTION_TIMEOUT_MS,
      DEFAULT_SERVER_SELECTION_TIMEOUT_MS
    ),
    heartbeatFrequencyMS: 10000,
  };
  const connect = options.connect || ((connectionUri) => mongoose.connect(connectionUri, connectionOptions));

  connectionPromise = connectWithRetry(() => connect(uri, connectionOptions), {
    maxAttempts: positiveInteger(
      options.maxAttempts || process.env.MONGODB_CONNECT_MAX_ATTEMPTS,
      DEFAULT_MAX_ATTEMPTS
    ),
    retryDelayMs: nonNegativeNumber(
      options.retryDelayMs !== undefined
        ? options.retryDelayMs
        : process.env.MONGODB_RETRY_DELAY_MS,
      DEFAULT_RETRY_DELAY_MS
    ),
    sleep: options.sleep,
    logger: options.logger,
  });

  try {
    return await connectionPromise;
  } finally {
    connectionPromise = null;
  }
}

function sendMongoUnavailable(res, options = {}) {
  const payload = {
    success: false,
    ready: false,
    error: {
      code: 'MONGODB_UNAVAILABLE',
      message: 'MongoDB is unavailable. Please try again after the database connection is restored.',
    },
    storageUnavailable: true,
  };

  if (options.readiness) {
    payload.data = {
      status: 'not_ready',
      database: { status: 'unavailable' },
    };
  }

  return res.status(503).json(payload);
}

function createMongoReadyMiddleware(isReady = isMongoReady) {
  return function mongoReadyMiddleware(_req, res, next) {
    if (isReady()) return next();
    return sendMongoUnavailable(res);
  };
}

const requireMongo = createMongoReadyMiddleware();

/**
 * Identify connection/storage errors without classifying provider API network
 * failures (for example an offline Ollama endpoint) as MongoDB outages.
 */
function isMongoUnavailableError(err) {
  if (!isMongoReady()) return true;
  if (!err) return false;

  const errorNames = new Set([
    'MongooseServerSelectionError',
    'MongoServerSelectionError',
    'MongoNetworkError',
    'MongoNetworkTimeoutError',
    'MongoNotConnectedError',
    'MongoTimeoutError',
  ]);
  if (errorNames.has(err.name)) return true;

  // Replica-set failovers can surface as MongoServerError while the Mongoose
  // readyState is still changing. These codes denote primary/step-down or
  // shutdown conditions rather than data validation errors.
  if (err.name === 'MongoServerError' && [91, 189, 11600, 11602, 13435, 13436].includes(err.code)) {
    return true;
  }

  return err.name === 'MongooseError' && /buffering is disabled|not connected/i.test(err.message || '');
}

// Connection event handlers intentionally avoid logging the MongoDB URI.
mongoose.connection.on('connected', () => {
  console.log(`✅ [DB] MongoDB connected successfully to ${mongoose.connection.name}`);
});

mongoose.connection.on('error', (err) => {
  console.error(`[DB] MongoDB connection error (${err && err.name ? err.name : 'Error'}).`);
});

mongoose.connection.on('disconnected', () => {
  console.warn('[DB] MongoDB disconnected; readiness is now failing and automatic reconnect is active.');
});

module.exports = connectDB;
module.exports.connectWithRetry = connectWithRetry;
module.exports.resolveMongoDatabase = resolveMongoDatabase;
module.exports.DEFAULT_MONGODB_DB = DEFAULT_MONGODB_DB;
module.exports.isMongoReady = isMongoReady;
module.exports.isMongoUnavailableError = isMongoUnavailableError;
module.exports.requireMongo = requireMongo;
module.exports.createMongoReadyMiddleware = createMongoReadyMiddleware;
module.exports.sendMongoUnavailable = sendMongoUnavailable;
