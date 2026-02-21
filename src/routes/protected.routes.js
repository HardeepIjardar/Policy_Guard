const express = require('express');
const router = express.Router();
const { verifyToken } = require('../middlewares/auth.middleware');
const checkPermission = require('../middlewares/checkPermission.middleware');
const rateLimit = require('../middlewares/rateLimit.middleware');

// GET /protected/profile
// Chain: verifyToken → rateLimit(userId) → checkPermission → handler
router.get('/profile',
    verifyToken,
    rateLimit({ strategy: 'userId', limit: 100, windowMs: 60 * 1000 }),
    checkPermission('profile:read'),
    (req, res) => {
        res.status(200).json({
            message: 'Access granted',
            user: {
                userId: req.user.userId,
                role: req.user.role
            }
        });
    }
);

module.exports = router;


