/** Platform-role middleware for provider routes and the audit gateway. */

const { ROLES, isValidOrganizationId } = require('../organizations');

function forbidden(res, code = 'FORBIDDEN', message = 'Your role does not allow this operation.') {
  return res.status(403).json({
    success: false,
    error: { code, message },
  });
}

function validHumanActor(user) {
  return Boolean(
    user &&
      !user.service &&
      typeof user.sub === 'string' &&
      user.sub &&
      ROLES.includes(user.role) &&
      isValidOrganizationId(user.organizationId)
  );
}

/** Audit proxy calls always need a DB-resolved human identity and tenant. */
function requireOrganization(req, res, next) {
  if (!validHumanActor(req.user)) {
    return forbidden(
      res,
      'AUDIT_ACTOR_REQUIRED',
      'A current user with a valid role and organization is required.'
    );
  }
  return next();
}

function requireRoles(...roles) {
  const allowed = new Set(roles.flat());
  return function roleGuard(req, res, next) {
    if (!validHumanActor(req.user)) {
      return forbidden(res, 'AUDIT_ACTOR_REQUIRED', 'A current user and organization are required.');
    }
    if (!allowed.has(req.user.role)) return forbidden(res);
    return next();
  };
}

function requestPath(req) {
  return String(req.originalUrl || req.url || req.path || '').split('?', 1)[0];
}

function isProviderChat(req) {
  return (
    req.method === 'POST' &&
    /^(?:\/api\/llm\/providers)?\/[^/]+\/chat\/?$/.test(requestPath(req))
  );
}

/**
 * Provider reads are available to every platform role. Mutations, connection
 * tests and chat execution are operator/admin only. The audit-engine service
 * identity is accepted solely for provider GET and provider chat; the server
 * authenticates that identity before this middleware runs.
 */
function providerAccess(req, res, next) {
  const user = req.user || {};
  const isRead = req.method === 'GET' || req.method === 'HEAD';
  const chat = isProviderChat(req);

  if (user.service === true) {
    if (isRead || chat) return next();
    return forbidden(res, 'SERVICE_ROUTE_FORBIDDEN', 'The engine service identity cannot use this route.');
  }

  if (!validHumanActor(user)) {
    return forbidden(res, 'PROVIDER_ACTOR_REQUIRED', 'A current user and organization are required.');
  }
  if (isRead) return next();
  if (user.role === 'admin' || user.role === 'operator') return next();
  return forbidden(
    res,
    chat ? 'PROVIDER_CHAT_FORBIDDEN' : 'PROVIDER_MUTATION_FORBIDDEN',
    chat
      ? 'Only admin and operator users can execute provider chat.'
      : 'Auditor and viewer roles have read-only provider access.'
  );
}

module.exports = {
  requireOrganization,
  requireAuditActor: requireOrganization,
  requireRoles,
  providerAccess,
  isProviderChat,
  validHumanActor,
};
