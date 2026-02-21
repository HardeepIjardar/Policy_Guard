/**
 * Environment Variable Validation
 *
 * Must be called at the very start of server.js, after dotenv.config()
 * and BEFORE importing any module that reads process.env.
 *
 * If any required variable is missing, the process crashes immediately
 * with a clear diagnostic message. Silent runtime failure is not acceptable.
 */

const REQUIRED_ENV_VARS = [
    'JWT_SECRET',
    'JWT_EXPIRATION',
    'MONGODB_URI'
];

function validateEnv() {
    const missing = REQUIRED_ENV_VARS.filter(key => !process.env[key]);

    if (missing.length > 0) {
        console.error('FATAL: Missing required environment variables:');
        missing.forEach(key => console.error(`  - ${key}`));
        console.error('Application cannot start. Set all required variables and restart.');
        process.exit(1);
    }
}

module.exports = validateEnv;
