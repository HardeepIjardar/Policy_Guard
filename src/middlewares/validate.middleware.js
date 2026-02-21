/**
 * Generic Validation Middleware Factory
 * 
 * Creates Express middleware that validates req.body against a Zod schema.
 * 
 * Behavior:
 * - Hard rejects invalid requests with 400
 * - Returns detailed validation errors
 * - Strips unknown fields automatically (.strict() in schemas)
 * - Passes validated data through on success
 * 
 * TODO: Validation failures are NOT currently logged.
 * Rationale: Individual validation errors are client-side input mistakes, not security events.
 * Future consideration: Repeated validation failures from same IP/user MAY indicate abuse.
 * If rate limiting observes patterns, add logging here with event VALIDATION_FAILED_REPEATED.
 * 
 * Usage:
 *   const validate = require('./middlewares/validate.middleware');
 *   const registerSchema = require('./validators/registerSchema.validator');
 *   
 *   router.post('/register', validate(registerSchema), controller.register);
 */
const validate = (schema) => {
    return (req, res, next) => {
        try {
            // Validate and parse request body
            const validatedData = schema.parse(req.body);

            // Replace req.body with validated data (strips unknown fields)
            req.body = validatedData;

            next();
        } catch (error) {
            // Zod validation error
            if (error.name === 'ZodError') {
                return res.status(400).json({
                    error: 'Validation failed',
                    details: error.errors.map(err => ({
                        field: err.path.join('.'),
                        message: err.message
                    }))
                });
            }

            // Unexpected error - pass to error handler
            next(error);
        }
    };
};

module.exports = validate;
