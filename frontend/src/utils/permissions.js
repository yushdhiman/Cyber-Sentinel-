/**
 * Frontend RBAC helper mirroring backend/src/constants/roles.js.
 * Used for UI navigation visibility only; backend enforces all permissions.
 */

export const ROLES = {
  ADMIN: 'ADMIN',
  SOC_ANALYST: 'SOC_ANALYST',
  SECURITY_ENGINEER: 'SECURITY_ENGINEER',
  ENDPOINT_OPERATOR: 'ENDPOINT_OPERATOR',
  VIEWER: 'VIEWER',
};

const ROLE_PERMISSIONS = {
  [ROLES.ADMIN]: ['*'],
  [ROLES.SOC_ANALYST]: [
    'incidents:read', 'incidents:write', 'incidents:status', 'incidents:note', 'incidents:close',
    'detections:read', 'detections:write', 'telemetry:read', 'devices:read',
    'threats:read', 'malware:read', 'malware:analyze', 'rules:read',
    'audit:read', 'response:approve', 'ai:chat',
  ],
  [ROLES.SECURITY_ENGINEER]: [
    'rules:read', 'rules:write', 'rules:delete', 'threats:read', 'threats:write',
    'malware:read', 'malware:analyze', 'detections:read', 'detections:write',
    'incidents:read', 'telemetry:read', 'devices:read', 'audit:read', 'ai:chat',
  ],
  [ROLES.ENDPOINT_OPERATOR]: [
    'devices:read', 'devices:write', 'devices:delete', 'devices:isolate',
    'response:execute', 'telemetry:read', 'telemetry:write',
    'incidents:read', 'incidents:note', 'malware:read', 'malware:analyze',
    'audit:read', 'ai:chat',
  ],
  [ROLES.VIEWER]: [
    'incidents:read', 'detections:read', 'threats:read',
    'devices:read', 'telemetry:read', 'audit:read',
  ],
};

export function normalizeRole(role) {
  if (!role || typeof role !== 'string') return ROLES.VIEWER;
  const upper = role.trim().toUpperCase();
  if (upper === 'ADMIN' || upper === 'ADMINISTRATOR') return ROLES.ADMIN;
  if (upper === 'SOC_ANALYST' || upper === 'SENIOR_ANALYST' || upper === 'ANALYST' || upper === 'OPERATOR') return ROLES.SOC_ANALYST;
  if (upper === 'SECURITY_ENGINEER' || upper === 'SECENG' || upper === 'ENGINEER') return ROLES.SECURITY_ENGINEER;
  if (upper === 'ENDPOINT_OPERATOR' || upper === 'ENDPOINT_ADMIN' || upper === 'DEVICE_ADMIN') return ROLES.ENDPOINT_OPERATOR;
  if (upper === 'VIEWER' || upper === 'READONLY' || upper === 'AUDITOR') return ROLES.VIEWER;
  return ROLES.VIEWER;
}

export function hasPermission(user, required) {
  if (!required) return true;
  if (!user) return false;
  const role = normalizeRole(user.role);
  const perms = ROLE_PERMISSIONS[role] || [];
  if (perms.includes('*')) return true;
  if (Array.isArray(required)) {
    return required.some((p) => perms.includes(p));
  }
  return perms.includes(required);
}
