const { hasPermission, isValidPermission, isKnownRole } = require('../policies/rbac.policy');
const { logSecurityEvent } = require('../logs/logger');

/**
 * Permission Check Middleware Factory
 *
 * Usage:
 *   router.get('/route', verifyToken, checkPermission('resource:action'), handler);
 *
 * MUST be placed after verifyToken in the middleware chain.
 * verifyToken guarantees req.user exists before this runs.
 *
 * Enforcement contract (strict order):
 *   1. Validate permission string at middleware creation time
 *   2. Assert req.user exists (developer error if missing)
 *   3. Assert role is present in token (missing role = unknown)
 *   4. Assert role is recognized (unknown role = tamper/corruption)
 *   5. Assert role has permission (unauthorized = 403)
 *   6. Allow (next)
 */
const checkPermission = (permission) => {
    // ── Step 1: Validate permission string at middleware creation time ──────────
    // Catches typos in route definitions immediately, not on first request.
    if (!isValidPermission(permission)) {
        throw new Error(
            `checkPermission: "${permission}" is not a registered permission. ` +
            `Add it to PERMISSION_REGISTRY in rbac.policy.js first.`
        );
    }

    return (req, res, next) => {
        // ── Step 2: Assert req.user exists ───────────────────────────────────────
        // If missing, verifyToken was skipped — middleware chain is broken.
        // This is a developer error, not a user error.
        if (!req.user) {
            return res.status(500).json({
                error: 'Internal server error: authorization middleware misconfigured'
            });
        }

        const { userId, role } = req.user;

        // ── Step 3 + 4: Check for missing or unknown role ─────────────────────────
        // Missing role in token or unrecognized role = treat as unknown.
        // Unknown role indicates a corrupted or tampered token.
        if (!role || !isKnownRole(role)) {
            logSecurityEvent('AUTHZ_UNKNOWN_ROLE', {
                actor: {
                    userId: userId || null,
                    role: role || null
                },
                context: {
                    ip: req.ip,
                    path: req.path,
                    method: req.method
                },
                reason: `Unknown or missing role in token: "${role || 'undefined'}"`
            });

            return res.status(403).json({ error: 'Access denied' });
        }

        // ── Step 5: Check permission ──────────────────────────────────────────────
        if (!hasPermission(role, permission)) {
            logSecurityEvent('AUTHZ_PERMISSION_DENIED', {
                actor: {
                    userId: userId || null,
                    role
                },
                context: {
                    ip: req.ip,
                    path: req.path,
                    method: req.method
                },
                reason: `Permission denied: ${permission}`
            });

            // 403 not 401 — authentication passed, authorization failed
            return res.status(403).json({ error: 'Access denied' });
        }

        // ── Step 6: Allow ─────────────────────────────────────────────────────────
        next();
    };
};

module.exports = checkPermission;
