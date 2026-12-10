import express from 'express';
import { z } from 'zod';
import {
  clearSessionCookie,
  createAuthMiddleware,
  getClientIp,
  setSessionCookie,
} from '../middleware/auth.js';
import { loginUser, logoutSession, signupUser } from '../services/authService.js';

const signupSchema = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters').max(100),
  email: z.string().trim().email('Valid email is required').max(254),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters')
    .max(128, 'Password must be at most 128 characters'),
});

const loginSchema = z.object({
  email: z.string().trim().email('Valid email is required').max(254),
  password: z.string().min(1, 'Password is required').max(128),
});

export function createAuthRouter(db) {
  const router = express.Router();
  const requireAuth = createAuthMiddleware(db);

  router.post('/signup', async (req, res, next) => {
    try {
      const parsed = signupSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid input' });
      }

      const result = await signupUser(db, {
        ...parsed.data,
        ipAddress: getClientIp(req),
        userAgent: req.get('user-agent') || null,
      });

      setSessionCookie(res, result.sessionToken, result.expiresAt);
      return res.status(201).json({ user: result.user });
    } catch (err) {
      if (err.status) {
        return res.status(err.status).json({ error: err.message });
      }
      return next(err);
    }
  });

  router.post('/login', async (req, res, next) => {
    try {
      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid input' });
      }

      const result = await loginUser(db, {
        ...parsed.data,
        ipAddress: getClientIp(req),
        userAgent: req.get('user-agent') || null,
      });

      setSessionCookie(res, result.sessionToken, result.expiresAt);
      return res.status(200).json({ user: result.user });
    } catch (err) {
      if (err.status) {
        return res.status(err.status).json({ error: err.message });
      }
      return next(err);
    }
  });

  router.post('/logout', requireAuth, async (req, res, next) => {
    try {
      await logoutSession(db, {
        sessionId: req.sessionId,
        user: req.user,
        ipAddress: getClientIp(req),
      });
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/me', requireAuth, (req, res) => {
    return res.status(200).json({ user: req.user });
  });

  return router;
}
