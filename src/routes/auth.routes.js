const express = require('express');
const router = express.Router();
const authController = require('../controllers/auth.controller');
const validate = require('../middlewares/validate.middleware');
const rateLimit = require('../middlewares/rateLimit.middleware');
const registerSchema = require('../validators/registerSchema.validator');
const loginSchema = require('../validators/loginSchema.validator');

// POST /auth/login — dual counter: IP + identifier
// rateLimit runs FIRST — before validation and controller
router.post('/login',
    rateLimit({ strategy: 'dual', ipLimit: 10, identifierLimit: 5, windowMs: 15 * 60 * 1000 }),
    validate(loginSchema),
    authController.login
);

// POST /auth/register — IP counter only (no identity yet)
// rateLimit runs FIRST
router.post('/register',
    rateLimit({ strategy: 'ip', limit: 5, windowMs: 60 * 60 * 1000 }),
    validate(registerSchema),
    authController.register
);

module.exports = router;

