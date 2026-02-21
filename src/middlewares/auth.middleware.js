const jwt = require('jsonwebtoken');
const { logSecurityEvent } = require('../logs/logger');

// Middleware to verify JWT token
exports.verifyToken = (req, res, next) => {
    // Get token from Authorization header
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer <token>

    // No token provided - hard reject
    if (!token) {
        logSecurityEvent('AUTH_TOKEN_MISSING', {
            actor: {
                userId: null,
                identifier: 'anonymous'
            },
            context: {
                ip: req.ip,
                path: req.path,
                method: req.method
            },
            reason: 'No authorization token provided'
        });

        return res.status(401).json({ error: 'No token provided' });
    }

    try {
        // Verify token
        const decoded = jwt.verify(token, process.env.JWT_SECRET);

        // Attach user info to request
        req.user = decoded;

        next();
    } catch (error) {
        // Token invalid or expired - hard reject
        if (error.name === 'TokenExpiredError') {
            // Decode without verifying signature -- safe on expired tokens
            // Extracts userId for forensic traceability without granting access
            const decoded = jwt.decode(token);
            const expiredUserId = decoded?.userId || null;

            logSecurityEvent('AUTH_TOKEN_EXPIRED', {
                actor: {
                    userId: expiredUserId,
                    identifier: expiredUserId || 'unknown'
                },
                context: {
                    ip: req.ip,
                    path: req.path,
                    method: req.method
                },
                reason: 'Token expired'
            });

            return res.status(401).json({ error: 'Token expired' });
        }

        // Invalid/malformed token - do not log raw JWT errors
        logSecurityEvent('AUTH_TOKEN_INVALID', {
            actor: {
                userId: null,
                identifier: 'invalid-token'
            },
            context: {
                ip: req.ip,
                path: req.path,
                method: req.method
            },
            reason: 'Malformed or forged token'
        });

        return res.status(401).json({ error: 'Invalid token' });
    }
};
