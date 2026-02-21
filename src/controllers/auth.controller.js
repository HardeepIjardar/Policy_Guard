const User = require('../models/User');
const jwt = require('jsonwebtoken');
const { logSecurityEvent } = require('../logs/logger');

// Register new user
exports.register = async (req, res) => {
    try {
        // Input already validated by Zod middleware
        const { username, email, password } = req.body;

        // Check if user already exists
        const existingUser = await User.findOne({
            $or: [{ username }, { email }]
        });

        if (existingUser) {
            // Log duplicate registration attempt
            logSecurityEvent('AUTH_DUPLICATE_REGISTRATION', {
                actor: {
                    userId: null,
                    identifier: username || email
                },
                context: {
                    ip: req.ip,
                    path: req.path
                },
                reason: 'Username or email already exists'
            });

            return res.status(400).json({
                error: 'Username or email already exists'
            });
        }

        // Create new user (password will be hashed by pre-save hook)
        const user = new User({ username, email, password });
        await user.save();

        res.status(201).json({
            message: 'User registered successfully',
            user: {
                username: user.username,
                email: user.email,
                role: user.role
            }
        });
    } catch (error) {
        // Mongo duplicate key error -- race condition on parallel registration
        // Both requests passed findOne, one lost the unique index race
        if (error.code === 11000) {
            return res.status(400).json({ error: 'Username or email already exists' });
        }
        console.error('Registration error:', error);
        res.status(500).json({ error: 'Server error during registration' });
    }
};

// Login user
exports.login = async (req, res) => {
    try {
        // Input already validated by Zod middleware
        const { username, email, password } = req.body;

        // Find user by username or email
        const user = await User.findOne({
            $or: [{ username }, { email }]
        });

        // Return same error for both cases (don't leak which failed)
        if (!user) {
            // Log failed login - user not found
            logSecurityEvent('AUTH_LOGIN_FAILED', {
                actor: {
                    userId: null,
                    identifier: username || email
                },
                context: {
                    ip: req.ip,
                    path: req.path
                },
                reason: 'Invalid credentials'
            });

            return res.status(401).json({ error: 'Invalid credentials' });
        }

        // Verify password
        const isPasswordValid = await user.comparePassword(password);
        if (!isPasswordValid) {
            // Log failed login - invalid password
            // userId intentionally null: logging confirmed userId on failures
            // enables userId enumeration if audit logs are ever exposed
            logSecurityEvent('AUTH_LOGIN_FAILED', {
                actor: {
                    userId: null,
                    identifier: username || email
                },
                context: {
                    ip: req.ip,
                    path: req.path
                },
                reason: 'Invalid credentials'
            });

            return res.status(401).json({ error: 'Invalid credentials' });
        }

        // Generate JWT token
        // Payload contains only userId and role (username removed for efficiency)
        // Explicit toString() -- never rely on implicit ObjectId serialization
        const token = jwt.sign(
            {
                userId: user._id.toString(),
                role: user.role
            },
            process.env.JWT_SECRET,
            { expiresIn: process.env.JWT_EXPIRATION }
        );

        res.status(200).json({
            message: 'Login successful',
            token,
            user: {
                username: user.username,
                email: user.email,
                role: user.role
            }
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Server error during login' });
    }
};
