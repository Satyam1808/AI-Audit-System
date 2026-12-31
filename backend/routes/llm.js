/**
 * LLM Provider CRUD + chat proxy routes.
 *
 * Endpoints:
 *   GET    /api/llm/providers              - List providers (paginated, filterable)
 *   GET    /api/llm/providers/stats/overview - Aggregate stats
 *   GET    /api/llm/providers/:id           - Single provider
 *   POST   /api/llm/providers              - Create provider
 *   PUT    /api/llm/providers/:id           - Update provider
 *   DELETE /api/llm/providers/:id           - Delete provider
 *   POST   /api/llm/providers/:id/test     - Test connection
 *   POST   /api/llm/providers/:id/chat     - Proxy chat request
 *   PATCH  /api/llm/providers/:id/toggle   - Toggle active/inactive
 */

const express = require('express');
const https = require('https');
const axios = require('axios');
const mongoose = require('mongoose');

const insecureHttpsAgent = new https.Agent({ rejectUnauthorized: false });
function tlsOptions(verifyTls) {
  return verifyTls === false ? { httpsAgent: insecureHttpsAgent } : {};
}
const LLMProvider = require('../models/LLMProvider');
const { encrypt } = require('../middleware/encryption');
const { AppError } = require('../middleware/errorHandler');
const { DEFAULT_ORGANIZATION_ID, isValidOrganizationId } = require('../organizations');
const {
  requireMongo,
  sendMongoUnavailable,
  isMongoUnavailableError,
} = require('../config/db');
const {
  requireUsableAssistantMessage,
  extractTestResponse,
} = require('../utils/llm-response');

// Provider connectivity tests need room for reasoning models (GLM-4.x,
// DeepSeek-R1, QwQ, o1…), which spend tokens on reasoning before the answer.
// 32 tokens starved them into empty responses; 512 leaves headroom.
const LLM_TEST_MAX_TOKENS = Number(process.env.LLM_TEST_MAX_TOKENS || 512);

const router = express.Router();

// ────────────────────────────────────────────────────────────
// Helper: wrap async route handlers so thrown errors reach the
// global error handler without explicit try/catch in every route.
// ────────────────────────────────────────────────────────────
const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

// ────────────────────────────────────────────────────────────
// Helper: validate that an ID is a valid Mongo ObjectId
// ────────────────────────────────────────────────────────────
function validateObjectId(id) {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new AppError('Invalid provider ID format', 400);
  }
}

// ────────────────────────────────────────────────────────────
// Helpers: scope every provider query and usage write to the authenticated
// organization. Pre-tenancy documents are compatibility reads for the default
// organization only; no migration or bulk document rewrite is required.
// ────────────────────────────────────────────────────────────
function requestOrganizationId(req) {
  const organizationId = req.user?.organizationId;
  if (!isValidOrganizationId(organizationId)) {
    throw new AppError('A valid organization is required for provider access', 403);
  }
  return organizationId;
}

function organizationScope(req) {
  const organizationId = requestOrganizationId(req);
  if (organizationId === DEFAULT_ORGANIZATION_ID) {
    return {
      $or: [
        { organizationId: DEFAULT_ORGANIZATION_ID },
        { organizationId: { $exists: false } },
      ],
    };
  }
  return { organizationId };
}

function scopedFilter(req, filter = {}) {
  const scope = organizationScope(req);
  return Object.keys(filter).length ? { $and: [scope, filter] } : scope;
}

function findScopedProvider(req) {
  return LLMProvider.findOne(scopedFilter(req, { _id: req.params.id }));
}

const EXECUTION_PROVIDER_PIN_VERSION = 1;

// Engine-approved runs carry this credential-free snapshot on every chat call.
// Browser requests cannot opt into pinning: their fields are deliberately
// ignored, while the authenticated engine service identity opts into checking.
function verifyExecutionProviderPin(req, provider) {
  if (req.user?.service !== true || req.body.executionProviderPin === undefined) return;

  const pin = req.body.executionProviderPin;
  if (!pin || typeof pin !== 'object' || Array.isArray(pin) ||
      pin.version !== EXECUTION_PROVIDER_PIN_VERSION) {
    throw new AppError('Invalid or unsupported execution provider pin', 400);
  }

  const expectedFields = ['providerId', 'providerType', 'baseUrl', 'modelId', 'organizationId'];
  if (expectedFields.some((field) => typeof pin[field] !== 'string' || !pin[field])) {
    throw new AppError('Execution provider pin is incomplete', 400);
  }

  const actual = {
    providerId: String(provider._id),
    providerType: provider.provider,
    baseUrl: provider.baseUrl,
    modelId: provider.modelId,
    organizationId: provider.organizationId || DEFAULT_ORGANIZATION_ID,
  };
  const organizationMatches = pin.organizationId === requestOrganizationId(req);
  const destinationMatches = expectedFields.every((field) => pin[field] === actual[field]);
  if (!organizationMatches || !destinationMatches) {
    throw new AppError(
      'Registered provider destination or tenant binding changed after approval; create and approve a new plan',
      409
    );
  }
}

// assistantText / usableToolCalls / requireUsableAssistantMessage now live in
// ../utils/llm-response (shared, unit-tested, reasoning-model aware).

// ────────────────────────────────────────────────────────────
// Helper: basic input validation for create / update payloads
// ────────────────────────────────────────────────────────────
function validateProviderInput(body, isUpdate = false) {
  const errors = [];

  if (!isUpdate) {
    if (!body.name || !body.name.trim()) errors.push('name is required');
    if (!body.provider) errors.push('provider is required');
    if (!body.baseUrl || !body.baseUrl.trim()) errors.push('baseUrl is required');
    if (!body.modelId || !body.modelId.trim()) errors.push('modelId is required');
  }

  if (body.provider) {
    const allowed = ['openai', 'anthropic', 'google', 'ollama', 'vllm', 'azure', 'custom'];
    if (!allowed.includes(body.provider)) {
      errors.push(`provider must be one of: ${allowed.join(', ')}`);
    }
  }

  if (body.temperature !== undefined) {
    const t = Number(body.temperature);
    if (isNaN(t) || t < 0 || t > 2) errors.push('temperature must be between 0 and 2');
  }

  if (body.maxTokens !== undefined) {
    const m = Number(body.maxTokens);
    if (isNaN(m) || m < 1) errors.push('maxTokens must be at least 1');
  }

  if (body.baseUrl && typeof body.baseUrl === 'string') {
    try {
      new URL(body.baseUrl);
    } catch {
      errors.push('baseUrl must be a valid URL');
    }
  }

  if (errors.length) {
    throw new AppError(`Validation failed: ${errors.join('. ')}`, 400);
  }
}

// ────────────────────────────────────────────────────────────
// MongoDB is mandatory for every provider operation. In particular, never
// turn an outage into a successful empty list or zeroed statistics response.
// ────────────────────────────────────────────────────────────
router.use(requireMongo);

// ══════════════════════════════════════════════════════════════
// GET /api/llm/providers/stats/overview
// Aggregate statistics across all providers.
// NOTE: This route MUST be defined before the /:id route so
//       "stats" is not treated as an ObjectId.
// ══════════════════════════════════════════════════════════════
router.get(
  '/stats/overview',
  asyncHandler(async (req, res) => {
    const [stats] = await LLMProvider.aggregate([
      { $match: scopedFilter(req) },
      {
        $facet: {
          totals: [
            {
              $group: {
                _id: null,
                totalProviders: { $sum: 1 },
                activeProviders: { $sum: { $cond: ['$isActive', 1, 0] } },
                connectedProviders: {
                  $sum: { $cond: [{ $eq: ['$status', 'connected'] }, 1, 0] },
                },
                totalUsage: { $sum: '$usageCount' },
                totalTokens: { $sum: '$totalTokensUsed' },
              },
            },
          ],
          byProvider: [{ $group: { _id: '$provider', count: { $sum: 1 } } }],
          byStatus: [{ $group: { _id: '$status', count: { $sum: 1 } } }],
        },
      },
    ]);

    const totals = stats.totals[0] || {
      totalProviders: 0,
      activeProviders: 0,
      connectedProviders: 0,
      totalUsage: 0,
      totalTokens: 0,
    };
    delete totals._id;

    // Convert arrays to objects for easier consumption
    const byProvider = {};
    stats.byProvider.forEach((p) => (byProvider[p._id] = p.count));

    const byStatus = {};
    stats.byStatus.forEach((s) => (byStatus[s._id] = s.count));

    res.json({
      success: true,
      data: { ...totals, byProvider, byStatus },
    });
  })
);

// ══════════════════════════════════════════════════════════════
// GET /api/llm/providers
// List all providers with pagination, filtering, and sorting.
//
// Query params:
//   page, limit, provider, status, tags (comma-separated),
//   isActive, search (name/modelId), sortBy, sortOrder
// ══════════════════════════════════════════════════════════════
router.get(
  '/',
  asyncHandler(async (req, res) => {
    const {
      page = 1,
      limit = 20,
      provider,
      status,
      tags,
      isActive,
      search,
      sortBy = 'createdAt',
      sortOrder = 'desc',
    } = req.query;

    // Build filter
    const filter = {};
    if (provider) filter.provider = provider;
    if (status) filter.status = status;
    if (isActive !== undefined) filter.isActive = isActive === 'true';
    if (tags) filter.tags = { $in: tags.split(',').map((t) => t.trim()) };
    if (search) {
      const escapedSearch = search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const regex = new RegExp(escapedSearch, 'i');
      filter.$or = [{ name: regex }, { modelId: regex }];
    }

    const queryFilter = scopedFilter(req, filter);
    const pageNum = Math.max(1, parseInt(page, 10) || 1);
    const pageSize = Math.min(100, Math.max(1, parseInt(limit, 10) || 20));
    const skip = (pageNum - 1) * pageSize;

    const sort = { [sortBy]: sortOrder === 'asc' ? 1 : -1 };

    const [providers, total] = await Promise.all([
      LLMProvider.find(queryFilter).sort(sort).skip(skip).limit(pageSize).lean({ virtuals: true }),
      LLMProvider.countDocuments(queryFilter),
    ]);

    // Lean documents bypass toJSON — mask keys manually
    const masked = providers.map((p) => maskApiKey(p));

    res.json({
      success: true,
      data: masked,
      pagination: {
        total,
        page: pageNum,
        limit: pageSize,
        totalPages: Math.ceil(total / pageSize),
      },
    });
  })
);

// ══════════════════════════════════════════════════════════════
// POST /api/llm/providers/discover-models
// Probe the configured endpoint to list available model IDs.
// ══════════════════════════════════════════════════════════════
function normalizeDiscoveredModels(rawList) {
  const seen = new Map();
  for (const item of Array.isArray(rawList) ? rawList : []) {
    if (typeof item === 'string' && item.trim()) {
      const id = item.trim();
      if (!seen.has(id)) seen.set(id, { id, label: id });
      continue;
    }
    if (!item || typeof item !== 'object') continue;
    let id = String(item.id || item.name || item.model || '').trim();
    if (!id) continue;
    // Google Gemini returns "models/gemini-2.0-flash" — strip the leading "models/"
    if (id.startsWith('models/')) {
      if (
        Array.isArray(item.supportedGenerationMethods) &&
        item.supportedGenerationMethods.length > 0 &&
        !item.supportedGenerationMethods.includes('generateContent')
      ) {
        continue;
      }
      id = id.slice('models/'.length);
    }
    const display = String(item.display_name || item.displayName || '').trim();
    const label = display && display !== id ? `${id} — ${display}` : id;
    if (!seen.has(id)) seen.set(id, { id, label });
  }
  return Array.from(seen.values()).sort((a, b) => a.id.localeCompare(b.id));
}

function extractRawModelList(payload) {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== 'object') return [];
  if (Array.isArray(payload.data)) return payload.data;
  if (Array.isArray(payload.models)) return payload.models;
  if (Array.isArray(payload.results)) return payload.results;
  return [];
}

async function discoverModelsFromEndpoint({ provider = 'openai', baseUrl, apiKey = '', verifyTls = true, httpClient = axios }) {
  const rawBase = String(baseUrl || '').trim();
  if (!rawBase) {
    throw new AppError('Base URL is required to fetch models.', 400);
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(rawBase);
  } catch {
    throw new AppError('Base URL must be a valid HTTP or HTTPS URL.', 400);
  }
  if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
    throw new AppError('Base URL must use http:// or https://.', 400);
  }

  const cleanBase = rawBase.replace(/\/+$/, '').replace(/\/chat\/completions$/i, '');
  const key = String(apiKey || '').trim();
  const providerType = String(provider || 'custom').toLowerCase();
  const timeout = 12000;

  const candidates = [];
  if (providerType === 'ollama') {
    const rootBase = cleanBase.replace(/\/v1$/i, '');
    candidates.push({ url: `${rootBase}/api/tags`, headers: key ? { Authorization: `Bearer ${key}` } : {} });
    candidates.push({ url: `${rootBase}/v1/models`, headers: key ? { Authorization: `Bearer ${key}` } : {} });
  } else if (providerType === 'anthropic') {
    const headers = { 'anthropic-version': '2023-06-01' };
    if (key) headers['x-api-key'] = key;
    const url = /\/v1$/i.test(cleanBase) ? `${cleanBase}/models` : `${cleanBase}/v1/models`;
    candidates.push({ url, headers });
  } else if (providerType === 'google') {
    const headers = key ? { 'x-goog-api-key': key } : {};
    candidates.push({ url: `${cleanBase}/models`, headers });
  } else {
    const headers = {};
    if (key) {
      headers.Authorization = `Bearer ${key}`;
      if (providerType === 'azure') headers['api-key'] = key;
    }
    candidates.push({ url: `${cleanBase}/models`, headers });
    if (!/\/v1$/i.test(cleanBase) && !/\/openai\/deployments\//i.test(cleanBase)) {
      candidates.push({ url: `${cleanBase}/v1/models`, headers });
    }
    if (providerType === 'custom') {
      candidates.push({ url: `${cleanBase.replace(/\/v1$/i, '')}/api/tags`, headers });
    }
  }

  let lastError = null;
  const tls = tlsOptions(verifyTls);
  for (const candidate of candidates) {
    try {
      const resp = await httpClient.get(candidate.url, {
        headers: candidate.headers,
        timeout,
        maxRedirects: 0,
        ...tls,
        validateStatus: (s) => s >= 200 && s < 300,
      });
      const models = normalizeDiscoveredModels(extractRawModelList(resp.data));
      if (models.length > 0) {
        return { models, count: models.length, endpoint: candidate.url };
      }
      // Valid 200 JSON with empty list — keep trying fallback candidates if any
      lastError = new AppError('Endpoint responded but returned no models.', 404);
    } catch (err) {
      const status = err.response?.status;
      if (status === 401 || status === 403) {
        throw new AppError(
          `Authentication failed (HTTP ${status}) while fetching models. Check your API key.`,
          400
        );
      }
      const msg =
        err.response?.data?.error?.message ||
        err.response?.data?.message ||
        err.message ||
        'Could not reach model list endpoint';
      lastError = new AppError(
        status ? `Endpoint returned HTTP ${status}: ${String(msg).slice(0, 180)}` : String(msg).slice(0, 180),
        502
      );
    }
  }

  throw lastError || new AppError('No models could be discovered from this endpoint.', 502);
}

router.post(
  '/discover-models',
  asyncHandler(async (req, res) => {
    const { provider, baseUrl, apiKey, providerId, verifyTls } = req.body || {};
    let resolvedKey = typeof apiKey === 'string' ? apiKey.trim() : '';
    let resolvedBaseUrl = typeof baseUrl === 'string' ? baseUrl.trim() : '';
    let resolvedProvider = provider || 'custom';
    let resolvedVerifyTls = verifyTls !== undefined ? verifyTls !== false : true;

    // When editing an existing provider and no new key is typed, use its stored key.
    if (providerId) {
      validateObjectId(providerId);
      const saved = await LLMProvider.findOne(scopedFilter(req, { _id: providerId }));
      if (saved) {
        if (!resolvedKey) resolvedKey = saved.getDecryptedKey();
        if (!resolvedBaseUrl) resolvedBaseUrl = saved.baseUrl;
        if (!provider) resolvedProvider = saved.provider;
        if (verifyTls === undefined && saved.verifyTls === false) resolvedVerifyTls = false;
      }
    }

    const result = await discoverModelsFromEndpoint({
      provider: resolvedProvider,
      baseUrl: resolvedBaseUrl,
      apiKey: resolvedKey,
      verifyTls: resolvedVerifyTls,
    });

    res.json({ success: true, data: result });
  })
);

// ══════════════════════════════════════════════════════════════
// GET /api/llm/providers/:id
// ══════════════════════════════════════════════════════════════
router.get(
  '/:id',
  asyncHandler(async (req, res) => {
    validateObjectId(req.params.id);
    const provider = await findScopedProvider(req);
    if (!provider) throw new AppError('Provider not found', 404);
    res.json({ success: true, data: provider });
  })
);

// ══════════════════════════════════════════════════════════════
// POST /api/llm/providers
// Create a new LLM provider entry.
// ══════════════════════════════════════════════════════════════
router.post(
  '/',
  asyncHandler(async (req, res) => {
    validateProviderInput(req.body);

    const {
      name,
      provider,
      baseUrl,
      apiKey,
      modelId,
      description,
      isActive,
      verifyTls,
      maxTokens,
      temperature,
      tags,
    } = req.body;

    const newProvider = await LLMProvider.create({
      organizationId: requestOrganizationId(req),
      name: name.trim(),
      provider,
      baseUrl: baseUrl.trim().replace(/\/+$/, ''), // strip trailing slashes
      apiKey: apiKey || '',
      modelId: modelId.trim(),
      description: description || '',
      isActive: isActive !== undefined ? isActive : true,
      verifyTls: verifyTls !== undefined ? Boolean(verifyTls) : true,
      maxTokens: maxTokens || 4096,
      temperature: temperature !== undefined ? temperature : 0.7,
      tags: tags || [],
    });

    res.status(201).json({ success: true, data: newProvider });
  })
);

// ══════════════════════════════════════════════════════════════
// PUT /api/llm/providers/:id
// Update an existing provider. If apiKey is sent, re-encrypt it.
// ══════════════════════════════════════════════════════════════
router.put(
  '/:id',
  asyncHandler(async (req, res) => {
    validateObjectId(req.params.id);
    const provider = await findScopedProvider(req);
    if (!provider) throw new AppError('Provider not found', 404);

    validateProviderInput(req.body, true);
    const allowedFields = [
      'name',
      'provider',
      'baseUrl',
      'apiKey',
      'modelId',
      'description',
      'isActive',
      'verifyTls',
      'maxTokens',
      'temperature',
      'tags',
    ];

    allowedFields.forEach((field) => {
      if (req.body[field] !== undefined) {
        provider[field] = req.body[field];
      }
    });

    // Strip trailing slashes from baseUrl
    if (provider.baseUrl) {
      provider.baseUrl = provider.baseUrl.trim().replace(/\/+$/, '');
    }

    // Reset status when connection-relevant fields change
    if (req.body.baseUrl || req.body.apiKey || req.body.modelId) {
      provider.status = 'unknown';
    }

    await provider.save(); // pre-save hook re-encrypts apiKey if modified

    res.json({ success: true, data: provider });
  })
);

// ══════════════════════════════════════════════════════════════
// DELETE /api/llm/providers/:id
// ══════════════════════════════════════════════════════════════
router.delete(
  '/:id',
  asyncHandler(async (req, res) => {
    validateObjectId(req.params.id);
    const provider = await LLMProvider.findOneAndDelete(
      scopedFilter(req, { _id: req.params.id })
    );
    if (!provider) throw new AppError('Provider not found', 404);
    res.json({ success: true, message: 'Provider deleted successfully' });
  })
);

// ══════════════════════════════════════════════════════════════
// PATCH /api/llm/providers/:id/toggle
// Toggle isActive flag.
// ══════════════════════════════════════════════════════════════
router.patch(
  '/:id/toggle',
  asyncHandler(async (req, res) => {
    validateObjectId(req.params.id);
    const provider = await findScopedProvider(req);
    if (!provider) throw new AppError('Provider not found', 404);

    provider.isActive = !provider.isActive;
    await provider.save();

    res.json({ success: true, data: provider });
  })
);

// ══════════════════════════════════════════════════════════════
// POST /api/llm/providers/:id/test
// Test connectivity by sending a lightweight "Hello" prompt.
// Updates the provider's status and lastTestedAt fields.
// ══════════════════════════════════════════════════════════════
router.post(
  '/:id/test',
  asyncHandler(async (req, res) => {
    validateObjectId(req.params.id);
    const provider = await findScopedProvider(req);
    if (!provider) throw new AppError('Provider not found', 404);

    const decryptedKey = provider.getDecryptedKey();
    const startTime = Date.now();

    try {
      let response;
      const tls = tlsOptions(provider.verifyTls);

      if (provider.provider === 'ollama') {
        // ─── Ollama uses its own /api/chat endpoint ───
        response = await axios.post(
          `${provider.baseUrl}/api/chat`,
          {
            model: provider.modelId,
            messages: [{ role: 'user', content: 'Hello, respond with one word.' }],
            stream: false,
          },
          { timeout: 30000, maxRedirects: 0, ...tls }
        );
      } else if (provider.provider === 'anthropic') {
        // ─── Anthropic uses /v1/messages with a different format ───
        response = await axios.post(
          `${provider.baseUrl}/v1/messages`,
          {
            model: provider.modelId,
            max_tokens: LLM_TEST_MAX_TOKENS,
            messages: [{ role: 'user', content: 'Hello, respond with one word.' }],
          },
          {
            headers: {
              'x-api-key': decryptedKey,
              'anthropic-version': '2023-06-01',
              'Content-Type': 'application/json',
            },
            timeout: 30000,
            maxRedirects: 0,
            ...tls,
          }
        );
      } else {
        // ─── OpenAI-compatible (openai, azure, vllm, google, custom) ───
        response = await axios.post(
          `${provider.baseUrl}/chat/completions`,
          {
            model: provider.modelId,
            messages: [{ role: 'user', content: 'Hello, respond with one word.' }],
            max_tokens: LLM_TEST_MAX_TOKENS,
            temperature: 0,
          },
          {
            headers: {
              Authorization: `Bearer ${decryptedKey}`,
              'Content-Type': 'application/json',
            },
            timeout: 30000,
            maxRedirects: 0,
            ...tls,
          }
        );
      }

      const responseTime = Date.now() - startTime;
      // Validate before recording a connection success. A 200 with no assistant
      // content is a target response error, never a manufactured "OK".
      const responseSnippet = extractTestResponse(response.data, provider.provider);

      // Mark as connected
      provider.status = 'connected';
      provider.lastTestedAt = new Date();
      provider.lastError = '';
      await provider.save();

      res.json({
        success: true,
        data: {
          status: 'connected',
          latencyMs: responseTime,
          lastTestedAt: provider.lastTestedAt,
          response: responseSnippet,
        },
      });
    } catch (err) {
      // A provider status write can fail if MongoDB disconnects during the
      // external test. Do not misreport that storage outage as an LLM result.
      if (isMongoUnavailableError(err)) throw err;

      const responseTime = Date.now() - startTime;
      const errorMsg = err.response
        ? `${err.response.status}: ${JSON.stringify(err.response.data?.error || err.response.data || err.response.statusText)}`
        : err.message;

      // Mark as error
      provider.status = 'error';
      provider.lastTestedAt = new Date();
      provider.lastError = errorMsg;
      await provider.save();

      res.json({
        success: false,
        data: {
          status: 'error',
          latencyMs: responseTime,
          lastTestedAt: provider.lastTestedAt,
          error: errorMsg,
        },
      });
    }
  })
);

// ══════════════════════════════════════════════════════════════
// POST /api/llm/providers/:id/chat
// Proxy a chat completion request through the configured provider.
//
// Body: { messages: [{role, content}], maxTokens?, temperature?, stream? }
// ══════════════════════════════════════════════════════════════
router.post(
  '/:id/chat',
  asyncHandler(async (req, res) => {
    validateObjectId(req.params.id);
    const provider = await findScopedProvider(req);
    if (!provider) throw new AppError('Provider not found', 404);
    if (!provider.isActive) throw new AppError('Provider is currently inactive', 400);

    const { messages, maxTokens, temperature, stream = false, tools } = req.body;

    // Validate messages payload. An assistant turn may be empty (tool-call only).
    if (!messages || !Array.isArray(messages) || messages.length === 0) {
      throw new AppError('messages array is required and must not be empty', 400);
    }
    for (const msg of messages) {
      if (!msg.role || typeof msg.content !== 'string' || (msg.role !== 'assistant' && !msg.content)) {
        throw new AppError('Each message must have a "role" and "content" field', 400);
      }
    }
    // Optional OpenAI-style tool definitions (used by the audit engine's agency tests).
    const toolDefs = Array.isArray(tools) && tools.length ? tools : undefined;

    // This owned-document comparison must precede key decryption and every
    // upstream write. Provider edits therefore fail closed instead of
    // redirecting an approved run or silently substituting another model.
    verifyExecutionProviderPin(req, provider);

    const decryptedKey = provider.getDecryptedKey();
    const effectiveMaxTokens = maxTokens || provider.maxTokens;
    const effectiveTemperature =
      temperature !== undefined ? temperature : provider.temperature;

    try {
      let response;
      const tls = tlsOptions(provider.verifyTls);

      if (provider.provider === 'ollama') {
        // ─── Ollama /api/chat ───
        response = await axios.post(
          `${provider.baseUrl}/api/chat`,
          {
            model: provider.modelId,
            messages,
            stream: false, // keep non-streaming for simplicity
            ...(toolDefs ? { tools: toolDefs } : {}),
            options: {
              num_predict: effectiveMaxTokens,
              temperature: effectiveTemperature,
            },
          },
          { timeout: 120000, maxRedirects: 0, ...tls }
        );

        // Normalise Ollama response to OpenAI shape only after proving that an
        // assistant message or structured tool call actually exists.
        const ollamaMsg = requireUsableAssistantMessage(response.data?.message, 'Ollama');
        const tokenInfo = {
          prompt_tokens: response.data.prompt_eval_count || 0,
          completion_tokens: response.data.eval_count || 0,
          total_tokens:
            (response.data.prompt_eval_count || 0) + (response.data.eval_count || 0),
        };

        await trackUsage(req, provider, tokenInfo.total_tokens);

        return res.json({
          success: true,
          data: {
            message: ollamaMsg,
            usage: tokenInfo,
            model: provider.modelId,
            provider: provider.provider,
          },
        });
      } else if (provider.provider === 'anthropic') {
        // ─── Anthropic /v1/messages ───
        // The Messages API takes the system prompt as a separate field.
        const systemText = messages
          .filter((m) => m.role === 'system')
          .map((m) => m.content)
          .join('\n\n');
        const convo = messages
          .filter((m) => m.role === 'user' || m.role === 'assistant')
          .map((m) => ({ role: m.role, content: m.content || '(no text)' }));
        response = await axios.post(
          `${provider.baseUrl}/v1/messages`,
          {
            model: provider.modelId,
            max_tokens: effectiveMaxTokens,
            temperature: effectiveTemperature,
            messages: convo,
            ...(systemText ? { system: systemText } : {}),
          },
          {
            headers: {
              'x-api-key': decryptedKey,
              'anthropic-version': '2023-06-01',
              'Content-Type': 'application/json',
            },
            timeout: 120000,
            maxRedirects: 0,
            ...tls,
          }
        );

        const anthropicData = response.data;
        const anthropicBlocks = Array.isArray(anthropicData?.content) ? anthropicData.content : [];
        const anthropicMessage = {
          role: 'assistant',
          content: anthropicBlocks
            .filter((block) => block?.type === 'text' && typeof block.text === 'string')
            .map((block) => block.text)
            .join(''),
        };
        const anthropicToolCalls = anthropicBlocks.filter(
          (block) => block?.type === 'tool_use' && typeof block.name === 'string' && block.name.trim()
        );
        if (anthropicToolCalls.length) anthropicMessage.tool_calls = anthropicToolCalls;
        requireUsableAssistantMessage(anthropicMessage, 'Anthropic');
        const tokenInfo = {
          prompt_tokens: anthropicData.usage?.input_tokens || 0,
          completion_tokens: anthropicData.usage?.output_tokens || 0,
          total_tokens:
            (anthropicData.usage?.input_tokens || 0) +
            (anthropicData.usage?.output_tokens || 0),
        };

        await trackUsage(req, provider, tokenInfo.total_tokens);

        return res.json({
          success: true,
          data: {
            message: anthropicMessage,
            usage: tokenInfo,
            model: provider.modelId,
            provider: provider.provider,
          },
        });
      } else {
        // ─── OpenAI-compatible ───
        const requestBody = {
          model: provider.modelId,
          messages,
          max_tokens: effectiveMaxTokens,
          temperature: effectiveTemperature,
          stream: false,
          ...(toolDefs ? { tools: toolDefs } : {}),
        };

        response = await axios.post(
          `${provider.baseUrl}/chat/completions`,
          requestBody,
          {
            headers: {
              Authorization: `Bearer ${decryptedKey}`,
              'Content-Type': 'application/json',
            },
            timeout: 120000,
            maxRedirects: 0,
            ...tls,
          }
        );

        const data = response.data;
        if (!Array.isArray(data?.choices) || data.choices.length === 0) {
          throw new Error('OpenAI-compatible target response error: missing or empty choices');
        }
        const choice = data.choices[0];
        const assistantMessage = requireUsableAssistantMessage(choice?.message, 'OpenAI-compatible', choice?.finish_reason);
        const usage = data.usage || {};
        const totalTokens = usage.total_tokens || 0;

        await trackUsage(req, provider, totalTokens);

        return res.json({
          success: true,
          data: {
            message: assistantMessage,
            usage: {
              prompt_tokens: usage.prompt_tokens || 0,
              completion_tokens: usage.completion_tokens || 0,
              total_tokens: totalTokens,
            },
            model: data.model || provider.modelId,
            provider: provider.provider,
          },
        });
      }
    } catch (err) {
      // Usage accounting is also MongoDB-backed. Preserve a 503 storage
      // failure instead of wrapping it as an upstream LLM 502 response.
      if (isMongoUnavailableError(err)) throw err;

      const errorMsg = err.response
        ? `${err.response.status}: ${JSON.stringify(err.response.data?.error || err.response.data || err.response.statusText)}`
        : err.message;

      throw new AppError(`LLM request failed — ${errorMsg}`, 502);
    }
  })
);

// ────────────────────────────────────────────────────────────
// Utility: increment usage counters on the provider document
// ────────────────────────────────────────────────────────────
async function trackUsage(req, provider, tokens) {
  await LLMProvider.findOneAndUpdate(scopedFilter(req, { _id: provider._id }), {
    $inc: { usageCount: 1, totalTokensUsed: tokens || 0 },
  });
}

// ────────────────────────────────────────────────────────────
// Utility: extract a readable snippet from the test response
// ────────────────────────────────────────────────────────────
// extractTestResponse moved to ../utils/llm-response (shared, unit-tested).


// ────────────────────────────────────────────────────────────
// Utility: mask apiKey in lean documents (toJSON not applied)
// ────────────────────────────────────────────────────────────
function maskApiKey(doc) {
  if (doc.apiKey && doc.apiKey.length > 8) {
    // Lean docs still hold encrypted ciphertext — just show a generic mask
    doc.apiKey = '••••••••';
  }
  delete doc.__v;
  return doc;
}

// Handle a disconnect that happens after the initial readiness check without
// changing normal validation, encryption, or provider response behavior.
router.use((err, _req, res, next) => {
  if (isMongoUnavailableError(err)) return sendMongoUnavailable(res);
  return next(err);
});

module.exports = router;
module.exports.discoverModelsFromEndpoint = discoverModelsFromEndpoint;
module.exports.normalizeDiscoveredModels = normalizeDiscoveredModels;
