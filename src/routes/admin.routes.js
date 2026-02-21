const express = require('express');
const router = express.Router();
const { verifyToken } = require('../middlewares/auth.middleware');
const checkPermission = require('../middlewares/checkPermission.middleware');
const rateLimit = require('../middlewares/rateLimit.middleware');
const adminController = require('../controllers/admin.controller');

// GET /admin/users
// Chain: verifyToken → rateLimit(userId) → checkPermission → handler
router.get('/users',
    verifyToken,
    rateLimit({ strategy: 'userId', limit: 30, windowMs: 60 * 1000 }),
    checkPermission('users:read'),
    adminController.listUsers
);

module.exports = router;
