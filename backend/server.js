/**
 * AI Audit LLM Service — Express Server
 *
 * Central entry point. Wires up middleware, routes, the mandatory MongoDB
 * system of record, global error handling, and graceful shutdown.
 */

require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');
const axios = require('axios');
const crypto = require('crypto');
const mongoose = require('mongoose');

const connectDB = require('./config/db');
const {
  isMongoReady,
  isMongoUnavailableError,
  requireMongo,
  sendMongoUnavailable,
} = require('./config/db');
const apiKeyAuth = require('./middleware/auth');
const { requireAuth } = require('./middleware/session');
const { providerAccess, requireOrganization } = require('./middleware/rbac');
const { canonicalUser, isValidOrganizationId } = require('./organizations');
const { checkReadiness: checkProviderVaultReadiness } = require('./middleware/encryption');
const authRoutes = require('./routes/auth');
const LLMProvider = require('./models/LLMProvider');
const healthRoutes = require('./routes/health');
const llmRoutes = require('./routes/llm');
const { notFoundHandler, globalErrorHandler } = require('./middleware/errorHandler');

// ─── Initialise Express ───
const app = express();
const PORT = process.env.PORT || 5000;

// Honour X-Forwarded-For from a single reverse proxy so express-rate-limit
// keys on the real client IP instead of warning on every proxied request.
app.set('trust proxy', 1);

if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
  // Loud, once per boot: this disables TLS verification for EVERY outbound
  // HTTPS call (providers, engine), not just one self-signed endpoint.
  console.warn(
    '[security] NODE_TLS_REJECT_UNAUTHORIZED=0 is set: TLS certificate verification is disabled platform-wide. ' +
      'Remove it and trust the specific CA of any internal endpoint instead.'
  );
}

// ════════════════════════════════════════════════════════════
// Middleware stack
// ════════════════════════════════════════════════════════════

// Security headers
app.use(helmet());

// CORS — allow all origins in dev, restrict in production
app.use(
  cors({
    origin: process.env.NODE_ENV === 'production' ? process.env.ALLOWED_ORIGINS?.split(',') : '*',
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  })
);

// Request logging
app.use(morgan(process.env.NODE_ENV === 'production' ? 'combined' : 'dev'));

// Body parsing
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Rate limiting — generous default for the polling dashboard; tighten for prod.
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: Number(process.env.RATE_LIMIT_MAX || 1500),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: { message: 'Too many requests, please try again later.' },
  },
});
app.use(limiter);

// Optional API key auth (active only when AUDIT_API_KEY is set)
app.use(apiKeyAuth);

// Authentication endpoints — always reachable so the console can log in.
// Credential routes perform their own mandatory MongoDB readiness check.
app.use('/api/auth', authRoutes);

// Service token shared with the audit engine. The engine uses it to call the
// registered-model chat proxy (so provider API keys never leave this vault).
// Fixed value from ENGINE_SERVICE_TOKEN, otherwise a fresh random token per boot
// that is forwarded to the engine on every proxied request.
const ENGINE_SERVICE_TOKEN =
  process.env.ENGINE_SERVICE_TOKEN || crypto.randomBytes(32).toString('hex');

function isEngineServiceCall(req) {
  const tok = req.headers['x-service-token'];
  if (!tok || typeof tok !== 'string' || tok.length !== ENGINE_SERVICE_TOKEN.length) return false;
  return crypto.timingSafeEqual(Buffer.from(tok), Buffer.from(ENGINE_SERVICE_TOKEN));
}

function isProviderServiceRoute(req) {
  const providerCollection = /^\/api\/llm\/providers(?:\/|$)/.test(req.path);
  const providerChat = /^\/api\/llm\/providers\/[^/]+\/chat\/?$/.test(req.path);
  return (req.method === 'GET' && providerCollection) || (req.method === 'POST' && providerChat);
}

// A valid service token authenticates the engine, not a tenant. Require the
// engine's explicit organization binding and never fall back to another header
// or to the deterministic legacy default organization.
function requireEngineServiceOrganization(req, res, next) {
  const organizationId = req.headers['x-service-organization'];
  if (!isValidOrganizationId(organizationId)) {
    return res.status(403).json({
      success: false,
      error: {
        code: 'SERVICE_ORGANIZATION_REQUIRED',
        message: 'A valid x-service-organization header is required.',
      },
    });
  }

  req.user = { sub: 'audit-engine', service: true, organizationId };
  return next();
}

// Everything after this line requires a current MongoDB-backed session, except
// the health check and the engine's narrowly-scoped provider GET/chat calls.
// A service token never authenticates the audit gateway proxy.
app.use((req, res, next) => {
  if (req.path === '/api/health' || req.path.startsWith('/api/health/')) return next();
  if (isProviderServiceRoute(req) && isEngineServiceCall(req)) {
    return requireEngineServiceOrganization(req, res, next);
  }
  return requireAuth(req, res, next);
});

// MongoDB is mandatory for all protected API operations. Health remains
// reachable and is handled separately below so it can explicitly report 503.
app.use((req, res, next) => {
  if (req.path === '/api/health' || req.path.startsWith('/api/health/')) return next();
  return requireMongo(req, res, next);
});

// ════════════════════════════════════════════════════════════
// Routes
// ════════════════════════════════════════════════════════════

app.use('/api/health', (req, res, next) => {
  if (!isMongoReady()) return sendMongoUnavailable(res, { readiness: true });
  return next();
});
app.use('/api/health', healthRoutes);
app.use('/api/llm/providers', providerAccess, llmRoutes);

// ─── Audit Engine Gateway Proxy ───
const AUDIT_ENGINE_URL = process.env.AUDIT_ENGINE_URL || 'http://127.0.0.1:8000';

function payloadCode(payload) {
  if (!payload || typeof payload !== 'object') return undefined;
  return (
    payload.code ||
    payload.error?.code ||
    (typeof payload.detail === 'object' ? payload.detail?.code : undefined)
  );
}

function isStorageUnavailablePayload(payload, status) {
  if (!payload) return false;
  if (typeof payload === 'string') {
    return status === 503 && /storage|database|mongodb/i.test(payload);
  }

  const code = String(payloadCode(payload) || '').toUpperCase();
  if (['STORAGE_UNAVAILABLE', 'MONGODB_UNAVAILABLE', 'DATABASE_UNAVAILABLE'].includes(code)) {
    return true;
  }
  if (
    payload.storageUnavailable === true ||
    payload.error?.storageUnavailable === true ||
    (typeof payload.detail === 'object' && payload.detail?.storageUnavailable === true)
  ) {
    return true;
  }

  // FastAPI commonly places a textual error in `detail`. Restrict this
  // heuristic to 503 so unrelated validation messages are passed through.
  return (
    status === 503 &&
    typeof payload.detail === 'string' &&
    /storage|database|mongodb/i.test(payload.detail)
  );
}

function isEngineOfflinePayload(payload) {
  if (!payload || typeof payload !== 'object') return false;
  return (
    payload.engineOffline === true ||
    payload.error?.engineOffline === true ||
    String(payloadCode(payload) || '').toUpperCase() === 'ENGINE_OFFLINE'
  );
}

function auditFailure(kind) {
  if (kind === 'storage') {
    return {
      status: 503,
      body: {
        success: false,
        error: {
          code: 'STORAGE_UNAVAILABLE',
          message: 'Audit storage is unavailable. Please try again after storage is restored.',
        },
        storageUnavailable: true,
      },
    };
  }

  return {
    status: 503,
    body: {
      success: false,
      error: {
        code: 'ENGINE_OFFLINE',
        message: 'Audit Engine is unavailable. Please try again later.',
      },
      engineOffline: true,
    },
  };
}

/**
 * Map transport and explicit storage failures to safe structured 503 payloads.
 * Ordinary engine HTTP errors are returned unchanged by the proxy.
 */
function classifyAuditEngineFailure(error) {
  const response = error && error.response;
  const status = response && response.status;
  const payload = response ? response.data : error;

  if (
    error?.code === 'STORAGE_UNAVAILABLE' ||
    error?.name === 'StorageUnavailableError' ||
    isStorageUnavailablePayload(payload, status)
  ) {
    return auditFailure('storage');
  }

  if (!response || isEngineOfflinePayload(payload)) return auditFailure('offline');
  return null;
}

function createAuditProxy(options = {}) {
  const engineUrl = String(options.engineUrl || AUDIT_ENGINE_URL).replace(/\/+$/, '');
  const serviceToken = options.serviceToken || ENGINE_SERVICE_TOKEN;
  const httpRequest = options.httpRequest || axios;
  const apiKey = options.apiKey !== undefined ? options.apiKey : process.env.AUDIT_API_KEY;
  const reportTimeoutMs = Number(
    options.reportTimeoutMs !== undefined
      ? options.reportTimeoutMs
      : process.env.AUDIT_ENGINE_REPORT_TIMEOUT_MS || 180000
  );
  const navigationTimeoutMs = Number(
    options.navigationTimeoutMs !== undefined
      ? options.navigationTimeoutMs
      : process.env.AUDIT_ENGINE_GET_TIMEOUT_MS || 15000
  );

  return async function auditEngineProxy(req, res, _next) {
    try {
      const targetUrl = `${engineUrl}/api/audit${req.path}`;
      const ctype = (req.headers['content-type'] || '').toLowerCase();
      const isBinary =
        req.path === '/targets/upload-model' ||
        ctype.includes('application/octet-stream') ||
        ctype.includes('multipart/form-data') ||
        ctype.includes('application/vnd.openxmlformats-officedocument') ||
        ctype.includes('text/yaml') ||
        ctype.includes('application/x-yaml');
      const isBinaryDownload =
        req.method === 'GET' &&
        req.path === '/intake/template' &&
        String(req.query?.format || '').toLowerCase() === 'xlsx';

      // req.user is populated from the current MongoDB user by requireAuth.
      // Construct an allowlisted header set so all client-supplied identity and
      // organization headers are stripped rather than forwarded.
      const actor = canonicalUser(req.user || {});
      const fwdHeaders = {
        'Content-Type': isBinary
          ? req.headers['content-type'] || 'application/octet-stream'
          : 'application/json',
        'x-service-token': serviceToken,
        'x-audit-user': actor ? actor.sub : '',
        'x-audit-role': actor ? actor.role : '',
        'x-audit-organization': actor ? actor.organizationId : '',
      };
      if (isBinary && req.headers['content-length']) {
        fwdHeaders['Content-Length'] = req.headers['content-length'];
      }
      // Forward the platform API key if the engine enforces one too.
      if (apiKey) fwdHeaders['x-api-key'] = apiKey;

      // Server-sent events (live run progress) must stream through untouched;
      // axios buffering would break the event stream. Route detection is
      // deliberately narrow: GET /runs/<id>/events.
      const isEventStream =
        req.method === 'GET' && /^\/runs\/[^/]+\/events\/?$/.test(req.path);
      if (isEventStream) {
        const stream = await httpRequest({
          method: 'GET',
          url: targetUrl,
          params: req.query,
          headers: fwdHeaders,
          responseType: 'stream',
          timeout: 0,
        });
        res.writeHead(stream.status, {
          'Content-Type': stream.headers['content-type'] || 'text/event-stream',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        });
        stream.data.pipe(res);
        req.on('close', () => stream.data.destroy());
        return undefined;
      }

      if (isBinaryDownload) {
        const binResp = await httpRequest({
          method: 'GET',
          url: targetUrl,
          params: req.query,
          headers: fwdHeaders,
          responseType: 'arraybuffer',
          timeout: navigationTimeoutMs,
        });
        if (binResp.headers?.['content-type']) {
          res.setHeader('Content-Type', binResp.headers['content-type']);
        }
        if (binResp.headers?.['content-disposition']) {
          res.setHeader('Content-Disposition', binResp.headers['content-disposition']);
        }
        return res.status(binResp.status).send(Buffer.from(binResp.data));
      }

      const response = await httpRequest({
        method: req.method,
        url: targetUrl,
        data: isBinary ? req : req.method !== 'GET' ? req.body : undefined,
        params: req.query,
        headers: fwdHeaders,
        maxBodyLength: Infinity,
        maxContentLength: Infinity,
        // Navigation reads fail fast; report generation and active operations
        // retain their existing longer timeouts.
        timeout:
          req.method === 'GET'
            ? req.path === '/reports'
              ? reportTimeoutMs
              : navigationTimeoutMs
            : 300000,
      });

      // Also reject legacy/buggy 200 responses that explicitly advertise an
      // outage. They must never be interpreted as successful empty data.
      const responseFailure = classifyAuditEngineFailure({ response });
      if (responseFailure) {
        return res.status(responseFailure.status).json(responseFailure.body);
      }

      return res.status(response.status).json(response.data);
    } catch (error) {
      const failure = classifyAuditEngineFailure(error);
      if (failure) return res.status(failure.status).json(failure.body);

      // Normal engine responses (validation errors, not-found, etc.) retain
      // their original status and response shape.
      if (error.response) {
        return res.status(error.response.status).json(error.response.data);
      }

      // classifyAuditEngineFailure maps every no-response transport error.
      // This fallback is defensive and intentionally contains no internals.
      const offline = auditFailure('offline');
      return res.status(offline.status).json(offline.body);
    }
  };
}

app.use('/api/audit', requireOrganization, createAuditProxy());

// Map a database failure that occurs after route-level readiness checks.
app.use((err, _req, res, next) => {
  if (isMongoUnavailableError(err)) return sendMongoUnavailable(res);
  return next(err);
});

// ════════════════════════════════════════════════════════════
// Error handling
// ════════════════════════════════════════════════════════════

app.use(notFoundHandler);
app.use(globalErrorHandler);

// ════════════════════════════════════════════════════════════
// Start server only after DB connection and one-shot user migration
// ════════════════════════════════════════════════════════════

async function ensureProviderStorage(ProviderModel = LLMProvider) {
  try {
    await ProviderModel.createCollection();
  } catch (error) {
    if (error.code !== 48 && error.codeName !== 'NamespaceExists') throw error;
  }
  await ProviderModel.ensureIndexes();
}

async function start() {
  // Provider ciphertext must never become reachable through a server that was
  // started with a missing, weak, or placeholder credential-vault key.
  checkProviderVaultReadiness();
  const mongoUri = process.env.MONGODB_URI || 'mongodb://localhost:27017/ai-audit-llm';
  await connectDB(mongoUri);
  await ensureProviderStorage();

  // Explicit one-time startup migration/bootstrap. Any failure aborts startup;
  // there is no deferred sync or disconnected authentication fallback.
  const syncResult = await authRoutes.syncUsersToMongoDB();
  console.log(
    `[DB] Legacy user migration complete: ${syncResult.migration.migrated} migrated, ` +
      `${syncResult.migration.skipped} existing/skipped.`
  );

  // Bind all interfaces (0.0.0.0) so both IPv4 and IPv6 localhost connections work.
  const HOST = process.env.HOST || '0.0.0.0';
  const server = app.listen(PORT, HOST, () => {
    console.log(`\n🚀  LLM Service running on http://localhost:${PORT} (bound ${HOST})`);
    console.log(`    Environment : ${process.env.NODE_ENV || 'development'}`);
    console.log('    Auth mode   : MongoDB-backed session login at POST /api/auth/login');
    console.log(`    Health check: http://localhost:${PORT}/api/health\n`);
  });

  // ─── Graceful shutdown ───
  const shutdown = async (signal) => {
    console.log(`\n${signal} received — shutting down gracefully...`);
    server.close(async () => {
      await mongoose.connection.close();
      console.log('MongoDB connection closed. Goodbye.');
      process.exit(0);
    });

    // Force exit if graceful shutdown takes too long.
    setTimeout(() => {
      console.error('Forceful shutdown after timeout');
      process.exit(1);
    }, 10000);
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
  return server;
}

// Importing this module for tests must never connect to MongoDB or bind a port.
if (require.main === module) {
  start().catch((err) => {
    // Only my explicitly sanitized startup errors are printed verbatim. Driver
    // and validation errors can contain connection URIs or document values.
    const safeErrorCodes = new Set([
      'MONGODB_UNAVAILABLE',
      'LEGACY_USERS_INVALID',
      'ADMIN_BOOTSTRAP_CONFLICT',
      'ADMIN_BOOTSTRAP_PASSWORD_REQUIRED',
      'ENCRYPTION_KEY_INVALID',
    ]);
    const message =
      err && safeErrorCodes.has(err.code)
        ? err.message
        : 'Server startup failed during MongoDB initialization.';
    console.error(`[STARTUP] ${message}`);
    process.exit(1);
  });
}

module.exports = app;
module.exports.start = start;
module.exports.ensureProviderStorage = ensureProviderStorage;
module.exports.createAuditProxy = createAuditProxy;
module.exports.classifyAuditEngineFailure = classifyAuditEngineFailure;
module.exports.isStorageUnavailablePayload = isStorageUnavailablePayload;
module.exports.isProviderServiceRoute = isProviderServiceRoute;
module.exports.requireEngineServiceOrganization = requireEngineServiceOrganization;
