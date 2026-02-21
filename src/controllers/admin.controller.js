const User = require('../models/User');

/**
 * Admin Controller
 *
 * Handles admin-only actions.
 * Authorization is enforced by checkPermission middleware before reaching here.
 * No permission checks in this file.
 */

// GET /admin/users - List all users
exports.listUsers = async (req, res) => {
    try {
        // Exclude password explicitly with exclusion projection
        // Never rely on inclusion lists alone for security-sensitive models
        const users = await User.find({}, '-password');

        res.status(200).json({
            count: users.length,
            users
        });
    } catch (error) {
        console.error('Admin listUsers error:', error);
        res.status(500).json({ error: 'Server error fetching users' });
    }
};
