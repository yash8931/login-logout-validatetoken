// controllers/authController.js
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import User from '../models/User.js';

// Simple in-memory blacklist (resets when server restarts)
const tokenBlacklist = new Set();

// 1. CREATE USER
// POST /api/auth/create-user
export const createUser = async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res
        .status(400)
        .json({ message: 'Username and password are required' });
    }

    const existingUser = await User.findOne({ username });
    if (existingUser) {
      return res.status(409).json({ message: 'Username already taken' });
    }

    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);

    const user = new User({
      username,
      password: hashedPassword
    });

    await user.save();

    return res.status(201).json({
      message: 'User created successfully',
      user: { id: user._id, username: user.username }
    });
  } catch (err) {
    console.error('Error in createUser:', err);
    return res.status(500).json({ message: 'Server error' });
  }
};

// 2. LOGIN USER
// POST /api/auth/login-user
export const loginUser = async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res
        .status(400)
        .json({ message: 'Username and password are required' });
    }

    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const payload = {
      id: user._id,
      username: user.username
    };

    const token = jwt.sign(payload, process.env.JWT_SECRET, {
      expiresIn: process.env.JWT_EXPIRES_IN || '1h'
    });

    return res.json({
      message: 'Login successful',
      token
    });
  } catch (err) {
    console.error('Error in loginUser:', err);
    return res.status(500).json({ message: 'Server error' });
  }
};

// 3. VALIDATE USER
// GET /api/auth/validate-user
export const validateUser = async (req, res) => {
  try {
    const authHeader =
      req.headers['authorization'] || req.headers['Authorization'];

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        valid: false,
        message: 'No token provided or invalid format'
      });
    }

    const token = authHeader.split(' ')[1];

    // Reject tokens that were logged out
    if (tokenBlacklist.has(token)) {
      return res.status(401).json({
        valid: false,
        message: 'Token has been logged out'
      });
    }

    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);

      return res.json({
        valid: true,
        user: decoded
      });
    } catch (err) {
      return res.status(401).json({
        valid: false,
        message: 'Invalid or expired token'
      });
    }
  } catch (err) {
    console.error('Error in validateUser:', err);
    return res.status(500).json({
      valid: false,
      message: 'Server error'
    });
  }
};

// 4. LOGOUT USER
// POST /api/auth/logout-user
// Expect: Authorization: Bearer <token>
export const logoutUser = (req, res) => {
  const authHeader =
    req.headers['authorization'] || req.headers['Authorization'];

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(400).json({
      message: 'No token provided or invalid format'
    });
  }

  const token = authHeader.split(' ')[1];

  // Add token to blacklist
  tokenBlacklist.add(token);

  return res.json({
    message: 'Logout successful'
  });
};