const { z } = require('zod');

/**
 * Registration Schema
 * 
 * Validates user registration input:
 * - username: alphanumeric + underscores, 3-30 chars
 * - email: valid email format
 * - password: 8-100 chars
 * 
 * Unknown fields are stripped automatically by validation middleware
 */
const registerSchema = z.object({
    username: z.string()
        .min(3, 'Username must be at least 3 characters')
        .max(30, 'Username must not exceed 30 characters')
        .regex(/^[a-zA-Z0-9_]+$/, 'Username can only contain letters, numbers, and underscores'),

    email: z.string()
        .email('Invalid email format'),

    password: z.string()
        .min(8, 'Password must be at least 8 characters')
        .max(100, 'Password must not exceed 100 characters')
}).strict(); // Reject any additional fields

module.exports = registerSchema;
