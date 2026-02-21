const store = require('../ratelimit/rateLimitStore');
const { logSecurityEvent } = require('../logs/logger');

/**
 * Rate Limit Middleware Factory
 *
 * Strategies:
 *   'ip'     — keyed on request IP. For unauthenticated routes.
 *   'userId' — keyed on req.user.userId. For authenticated routes.
 *              MUST follow verifyToken in middleware chain.
 *   'dual'   — two simultaneous counters: IP + identifier (username/email).
 *              For login. Both always checked. Neither short-circuits the other.
 *
 * Options:
 *   strategy:         'ip' | 'userId' | 'dual'
 *   windowMs:         Window duration in milliseconds
 *   limit:            Max requests (used for 'ip' and 'userId')
 *   ipLimit:          IP counter limit (used for 'dual')
 *   identifierLimit:  Identifier counter limit (used for 'dual')
 *
 * On limit exceeded:
 *   - Responds 429 with Retry-After header (seconds, ceiled)
 *   - Logs RATE_LIMIT_EXCEEDED with strategy, key, limit, and window in reason
 */

const MAX_IDENTIFIER_LENGTH = 100; // prevent memory stress via huge identifier strings

/**
 * Extract and normalise login identifier from request body.
 * Runs BEFORE validation — treats body as untrusted.
 * Returns lowercase trimmed string, or null if not a safe string.
 */
function extractIdentifier(req) {
    const { username, email } = req.body || {};

    if (typeof username === 'string') {
        const t = username.trim().toLowerCase();
        if (t.length > 0 && t.length <= MAX_IDENTIFIER_LENGTH) return t;
    }
    if (typeof email === 'string') {
        const t = email.trim().toLowerCase();
        if (t.length > 0 && t.length <= MAX_IDENTIFIER_LENGTH) return t;
    }
    // Fallback: attacker sent no safe identifier — IP-only enforced
    return null;
}

/**
 * Reject with 429 and log the event.
 */
function reject(res, req, retryAfterMs, { strategy, key, limit, windowMs }) {
    const retryAfterSec = Math.ceil(retryAfterMs / 1000);

    logSecurityEvent('RATE_LIMIT_EXCEEDED', {
        actor: {
            userId: req.user?.userId || null,
            identifier: key
        },
        context: {
            ip: req.ip,
            path: req.path,
            method: req.method
        },
        strategy,
        key,
        reason: `Rate limit exceeded: ${strategy} limit ${limit} per ${windowMs}ms`
    });

    res.set('Retry-After', String(retryAfterSec));
    return res.status(429).json({ error: 'Too many requests. Try again later.' });
}

const rateLimit = (options) => {
    const { strategy, windowMs } = options;

    return (req, res, next) => {

        // ── Strategy: userId ──────────────────────────────────────────────────────
        if (strategy === 'userId') {
            // verifyToken MUST precede this middleware
            if (!req.user || !req.user.userId) {
                return res.status(500).json({
                    error: 'Internal server error: rateLimit(userId) requires verifyToken to run first'
                });
            }
            const { limit } = options;
            const key = `uid:${req.user.userId}`;
            const result = store.check(key, limit, windowMs);

            if (!result.allowed) {
                return reject(res, req, result.retryAfter, { strategy, key, limit, windowMs });
            }
            return next();
        }

        // ── Strategy: ip ──────────────────────────────────────────────────────────
        if (strategy === 'ip') {
            const { limit } = options;
            const key = `ip:${req.ip}`;
            const result = store.check(key, limit, windowMs);

            if (!result.allowed) {
                return reject(res, req, result.retryAfter, { strategy, key, limit, windowMs });
            }
            return next();
        }

        // ── Strategy: dual ────────────────────────────────────────────────────────
        if (strategy === 'dual') {
            const { ipLimit, identifierLimit } = options;
            const ipKey = `ip:${req.ip}`;
            const identifier = extractIdentifier(req);
            const idKey = identifier ? `id:${identifier}` : null;

            // Check both counters — always, no short-circuit
            // store.check() only records (pushes timestamp) when allowed
            // Rejected requests are NOT pushed — prevents attacker from extending own lockout
            const ipResult = store.check(ipKey, ipLimit, windowMs);
            const idResult = idKey ? store.check(idKey, identifierLimit, windowMs) : null;

            const ipDenied = !ipResult.allowed;
            const idDenied = idResult ? !idResult.allowed : false;

            if (ipDenied || idDenied) {
                // Return the max retryAfter — client must wait for both to clear
                const retryAfter = Math.max(
                    ipDenied ? ipResult.retryAfter : 0,
                    idDenied ? idResult.retryAfter : 0
                );

                // Log the counter that triggered rejection (prefer identifier if both exceeded)
                const violatingKey = idDenied ? idKey : ipKey;
                const violatingLimit = idDenied ? identifierLimit : ipLimit;

                return reject(res, req, retryAfter, {
                    strategy,
                    key: violatingKey,
                    limit: violatingLimit,
                    windowMs
                });
            }

            return next();
        }

        // Unknown strategy — developer error
        return res.status(500).json({ error: `Internal server error: unknown rate limit strategy "${strategy}"` });
    };
};

module.exports = rateLimit;
