const express = require('express');
const cors = require('cors');
const helmet = require('helmet');

const app = express();

// Trust first proxy (Nginx, Cloudflare, Railway, Render, etc.)
// MUST be set before any middleware reads req.ip — rate limiting depends on this
app.set('trust proxy', 1);

// Security headers -- baseline hygiene for any public HTTP service
app.use(helmet());

// CORS -- origin restricted, with explicit fallback logic
// Behaviour:
//   CORS_ORIGIN unset   → reject all cross-origin (safe default)
//   CORS_ORIGIN=*       → allow all origins (documented public API)
//   CORS_ORIGIN=<url>   → allow only that exact origin
// Server-to-server requests (no Origin header) are always allowed.
const corsOrigin = process.env.CORS_ORIGIN;

app.use(cors({
  origin: (origin, callback) => {
    // No Origin header = server-to-server or same-origin -- always allow
    if (!origin) return callback(null, true);

    // Explicit wildcard
    if (corsOrigin === '*') return callback(null, true);

    // Specific allowed origin
    if (corsOrigin && origin === corsOrigin) return callback(null, true);

    // All others rejected
    return callback(new Error('Not allowed by CORS'));
  }
}));

app.use(express.json());

// Routes
const healthRoutes = require('./routes/health.routes');
const authRoutes = require('./routes/auth.routes');
const protectedRoutes = require('./routes/protected.routes');
const adminRoutes = require('./routes/admin.routes');

app.use('/health', healthRoutes);
app.use('/auth', authRoutes);
app.use('/protected', protectedRoutes);
app.use('/admin', adminRoutes);

// Global error handler
// Never expose err.message to client -- internal details stay server-side
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({
    error: 'Internal server error'
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'Route not found' });
});

module.exports = app;
