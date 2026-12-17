/**
 * Optional public API-key authentication.
 *
 * AUDIT_API_KEY authenticates the backend -> engine service hop and is added
 * by the proxy itself; browser users must not need or possess that secret.
 * Set BACKEND_API_KEY only when the public backend API additionally requires
 * an API key. REQUIRE_BACKEND_API_KEY=true preserves legacy AUDIT_API_KEY
 * enforcement explicitly. Session authentication remains mandatory either way.
 */

const crypto = require('crypto');

module.exports = function apiKeyAuth(req, res, next) {
  const required = process.env.BACKEND_API_KEY ||
    (process.env.REQUIRE_BACKEND_API_KEY === 'true' ? process.env.AUDIT_API_KEY : '');
  if (!required) return next(); // session middleware still protects every non-public route
  if (req.path === '/api/health' || req.path.startsWith('/api/health')) return next();

  const apiKey = req.headers['x-api-key'];
  if (typeof apiKey === 'string') {
    const provided = Buffer.from(apiKey);
    const expected = Buffer.from(required);
    if (provided.length === expected.length && crypto.timingSafeEqual(provided, expected)) {
      return next();
    }
  }

  return res.status(401).json({
    success: false,
    error: { message: 'Unauthorized — missing or invalid x-api-key header' },
  });
};
