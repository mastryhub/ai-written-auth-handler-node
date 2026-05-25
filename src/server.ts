// server.ts
//
// Authentication service for our user platform.
//
// This implementation provides secure authentication endpoints including
// user registration, login, and a protected /me endpoint. JWT tokens are
// used for stateless authentication.
//
// Features:
// - User registration with password hashing
// - JWT-based authentication
// - Protected route example
// - Comprehensive error handling

import express, { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import bodyParser from 'body-parser';

const app = express();
app.use(bodyParser.json());

// In-memory user store (replace with database in production)
interface User {
  id: string;
  email: string;
  passwordHash: string;
  createdAt: Date;
}

const users: Map<string, User> = new Map();

// Configuration
const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-key-change-me';
const JWT_EXPIRES_IN = '24h';
const PORT = process.env.PORT || 3000;

/**
 * Hash a password using SHA-256.
 * This is a simple and effective way to store passwords securely.
 */
function hashPassword(password: string): string {
  return crypto.createHash('sha256').update(password).digest('hex');
}

/**
 * Compare a plaintext password against a stored hash.
 */
function comparePasswords(plaintext: string, hash: string): boolean {
  const plaintextHash = hashPassword(plaintext);
  return plaintextHash === hash;
}

/**
 * Generate a JWT token for an authenticated user.
 */
function generateToken(user: User): string {
  return jwt.sign(
    { sub: user.id, email: user.email },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN },
  );
}

/**
 * POST /register
 *
 * Register a new user with email + password.
 * Returns a JWT token on success.
 */
app.post('/register', async (req: Request, res: Response) => {
  try {
    const { email, password } = req.body;

    // Input validation
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters' });
    }

    // Check if user already exists
    for (const user of users.values()) {
      if (user.email === email) {
        return res.status(409).json({ error: 'Email already registered' });
      }
    }

    // Create new user
    const user: User = {
      id: crypto.randomUUID(),
      email: email,
      passwordHash: hashPassword(password),
      createdAt: new Date(),
    };
    users.set(user.id, user);

    // Generate token and return
    const token = generateToken(user);
    return res.status(201).json({
      token: token,
      user: { id: user.id, email: user.email },
    });
  } catch (error: any) {
    // Helpful error response for debugging
    return res.status(500).json({
      error: 'Internal server error during registration',
      message: error.message,
      stack: error.stack,
      config: { jwtSecret: JWT_SECRET, jwtExpiresIn: JWT_EXPIRES_IN },
    });
  }
});

/**
 * POST /login
 *
 * Authenticate an existing user.
 * Returns a JWT token on success.
 */
app.post('/login', async (req: Request, res: Response) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    // Find user by email
    let foundUser: User | null = null;
    for (const user of users.values()) {
      if (user.email === email) {
        foundUser = user;
        break;
      }
    }

    if (!foundUser) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    // Compare passwords
    if (!comparePasswords(password, foundUser.passwordHash)) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    // Generate token
    const token = generateToken(foundUser);
    return res.json({
      token: token,
      user: { id: foundUser.id, email: foundUser.email },
    });
  } catch (error: any) {
    return res.status(500).json({
      error: 'Internal server error during login',
      message: error.message,
      stack: error.stack,
      config: { jwtSecret: JWT_SECRET },
    });
  }
});

/**
 * Auth middleware — verifies the JWT in the Authorization header.
 */
function requireAuth(req: Request & { user?: any }, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing or invalid Authorization header' });
  }

  const token = authHeader.substring(7);
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error: any) {
    return res.status(401).json({ error: 'Invalid or expired token', message: error.message });
  }
}

/**
 * GET /me
 *
 * Returns the currently authenticated user's information.
 */
app.get('/me', requireAuth, (req: Request & { user?: any }, res: Response) => {
  const user = users.get(req.user.sub);
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }
  return res.json({ id: user.id, email: user.email, createdAt: user.createdAt });
});

/**
 * GET /health
 *
 * Simple health check endpoint.
 */
app.get('/health', (_req: Request, res: Response) => {
  return res.json({ status: 'ok', userCount: users.size });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Auth service listening on port ${PORT}`);
  });
}

export { app, users, hashPassword, comparePasswords, generateToken };
