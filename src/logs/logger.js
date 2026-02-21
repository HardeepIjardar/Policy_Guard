const pino = require('pino');

/**
 * Security Event Logger
 *
 * Singleton pino instance -- created once, reused on every log call.
 * Writes NDJSON to stdout. Platform (Railway, Render, GCP, etc.) captures
 * and aggregates stdout. Do not write to local disk in containers.
 *
 * Frozen event taxonomy:
 *
 * Authentication (AUTH_):
 * - AUTH_LOGIN_FAILED
 * - AUTH_DUPLICATE_REGISTRATION
 * - AUTH_TOKEN_MISSING
 * - AUTH_TOKEN_INVALID
 * - AUTH_TOKEN_EXPIRED
 *
 * Authorization (AUTHZ_):
 * - AUTHZ_PERMISSION_DENIED
 * - AUTHZ_UNKNOWN_ROLE
 *
 * Rate Limiting (RATE_LIMIT_):
 * - RATE_LIMIT_EXCEEDED
 */

const pinoLogger = pino({
    level: process.env.LOG_LEVEL || 'info'
});

/**
 * Log a security event
 *
 * @param {string} event - Event type from frozen taxonomy
 * @param {object} payload - Event details
 * @param {object} payload.actor - Who initiated the action
 * @param {string|null} payload.actor.userId - User ID if authenticated, null otherwise
 * @param {string} payload.actor.identifier - Username, email, or other identifier
 * @param {object} payload.context - Where the action occurred
 * @param {string} payload.context.ip - IP address
 * @param {string} payload.context.path - Request path
 * @param {string} payload.context.method - HTTP method
 * @param {string} payload.reason - Why the event occurred
 * @param {object} payload.extra - Any additional structured fields (e.g. strategy, key)
 */
function logSecurityEvent(event, payload) {
    const { actor, context, reason, ...extra } = payload;

    // Pino merges the first object into the log entry, event string becomes 'msg'
    pinoLogger.info({
        event,
        actor: actor || {},
        context: context || {},
        reason: reason || 'No reason provided',
        // Spread any additional structured fields (e.g. strategy, key for RATE_LIMIT_EXCEEDED)
        ...extra
    }, event); // event as msg for quick grep in raw logs
}

module.exports = {
    logSecurityEvent
};
