const { z } = require('zod');

/**
 * Login Schema
 * 
 * Validates user login input:
 * - username OR email (at least one required)
 * - password (required)
 * 
 * Unknown fields are stripped automatically by validation middleware
 */
const loginSchema = z.object({
    username: z.string().optional(),
    email: z.string().email('Invalid email format').optional(),
    password: z.string().min(1, 'Password is required')
})
    .strict() // Reject any additional fields
    .refine(
        (data) => data.username || data.email,
        {
            message: 'Either username or email must be provided',
            path: ['username'] // Show error on username field
        }
    );

module.exports = loginSchema;
