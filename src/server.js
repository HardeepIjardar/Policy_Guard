// Load env vars and validate BEFORE importing anything that consumes them
require('dotenv').config();
const validateEnv = require('./config/validateEnv');
validateEnv();

// Safe to import env-consuming modules now
const app = require('./app');
const connectDB = require('./config/db');
const mongoose = require('mongoose');

const PORT = process.env.PORT || 3000;

// Capture server reference at module scope -- needed by shutdown handler
let server;

// Guard against double execution if both SIGTERM and SIGINT fire
let isShuttingDown = false;

function shutdown(signal) {
    if (isShuttingDown) return;
    isShuttingDown = true;

    console.log(`${signal} received. Shutting down gracefully...`);

    server.close(() => {
        console.log('HTTP server closed. Draining MongoDB connection...');
        mongoose.disconnect().then(() => {
            console.log('MongoDB disconnected. Exiting.');
            process.exit(0);
        }).catch(() => {
            process.exit(1);
        });
    });

    // Safety net: force exit if graceful shutdown stalls
    setTimeout(() => {
        console.error('Graceful shutdown timed out. Forcing exit.');
        process.exit(1);
    }, 10_000).unref(); // unref so timeout doesn't prevent normal exit
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

connectDB().then(() => {
    server = app.listen(PORT, () => {
        console.log(`PolicyGuard server running on port ${PORT}`);
        console.log(`Health check: http://localhost:${PORT}/health`);
    });
});
