/**
 * RBAC Policy — Permission Registry and Role Definitions
 *
 * Naming rule (frozen): resource:action
 * All permissions follow this format without exception.
 * Examples: 'profile:read', 'users:read', 'post:delete', 'rate-limit:override'
 *
 * To add a new permission:
 *   1. Add the string to PERMISSION_REGISTRY
 *   2. Grant it to relevant role(s) in ROLES
 *   3. Use it in a route via checkPermission('resource:action')
 *
 * Dead permission detection: grep codebase for checkPermission calls
 * and cross-reference with PERMISSION_REGISTRY. No startup audit yet.
 */

// ─── Permission Registry ──────────────────────────────────────────────────────
// Single source of truth. Every valid permission string lives here.
const PERMISSION_REGISTRY = new Set([
    'profile:read',
    'users:read'
]);

// ─── Role Map ─────────────────────────────────────────────────────────────────
// Explicit grants only. Absence = denied.
const ROLES = {
    user: ['profile:read'],
    admin: ['profile:read', 'users:read']
};

// ─── Integrity Check (runs at module load) ───────────────────────────────────
// Ensures every permission granted to a role exists in the registry.
// Catches drift between ROLES and PERMISSION_REGISTRY at startup, not runtime.
for (const [role, permissions] of Object.entries(ROLES)) {
    for (const permission of permissions) {
        if (!PERMISSION_REGISTRY.has(permission)) {
            throw new Error(
                `RBAC integrity error: role "${role}" grants unknown permission "${permission}". ` +
                `Add it to PERMISSION_REGISTRY first.`
            );
        }
    }
}

// ─── API ──────────────────────────────────────────────────────────────────────

/**
 * Returns true if the given role has the given permission.
 * Unknown roles always return false.
 */
function hasPermission(role, permission) {
    return (ROLES[role] || []).includes(permission);
}

/**
 * Returns true if permission is registered in the permission registry.
 * Used by checkPermission middleware to catch developer typos early.
 */
function isValidPermission(permission) {
    return PERMISSION_REGISTRY.has(permission);
}

/**
 * Returns true if role is a known, defined role.
 * Unknown roles in tokens indicate tampering or corruption.
 */
function isKnownRole(role) {
    return Object.prototype.hasOwnProperty.call(ROLES, role);
}

module.exports = { hasPermission, isValidPermission, isKnownRole };
