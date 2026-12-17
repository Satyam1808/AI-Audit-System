/**
 * Shared organization and platform-role policy.
 *
 * The deterministic `default` organization is the compatibility home for users
 * and engine documents created before organization-scoped access control. It is
 * never selected from a request header or token claim.
 */

const DEFAULT_ORGANIZATION_ID = 'default';
const ROLES = Object.freeze(['admin', 'operator', 'auditor', 'viewer']);
const ORGANIZATION_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function normalizeRole(value, fallback = 'viewer') {
  const role = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (ROLES.includes(role)) return role;
  return ROLES.includes(fallback) ? fallback : 'viewer';
}

function isValidOrganizationId(value) {
  return typeof value === 'string' && ORGANIZATION_ID_PATTERN.test(value);
}

function normalizeOrganizationId(value, fallback = null) {
  const organizationId = typeof value === 'string' ? value.trim() : '';
  if (isValidOrganizationId(organizationId)) return organizationId;
  return isValidOrganizationId(fallback) ? fallback : null;
}

function isActiveUser(user) {
  return Boolean(user) && user.isActive !== false && user.active !== false && !user.disabledAt;
}

/**
 * Convert a current MongoDB user into the only identity exposed to routes.
 * Missing role/organization fields are legacy data and receive deterministic
 * compatibility values. Explicitly malformed values fail closed instead.
 */
function canonicalUser(user) {
  if (!isActiveUser(user)) return null;

  const sub =
    typeof user.username === 'string'
      ? user.username.trim()
      : typeof user.sub === 'string'
        ? user.sub.trim()
        : '';
  if (!sub) return null;

  const role = normalizeRole(
    user.role === undefined || user.role === null || user.role === '' ? 'operator' : user.role
  );
  const rawOrganization = user.organizationId;
  const organizationId =
    rawOrganization === undefined || rawOrganization === null || rawOrganization === ''
      ? DEFAULT_ORGANIZATION_ID
      : normalizeOrganizationId(rawOrganization);
  if (!organizationId) return null;

  return { sub, role, organizationId };
}

module.exports = {
  DEFAULT_ORGANIZATION_ID,
  ROLES,
  ORGANIZATION_ID_PATTERN,
  normalizeRole,
  normalizeOrganizationId,
  isValidOrganizationId,
  isActiveUser,
  canonicalUser,
};
