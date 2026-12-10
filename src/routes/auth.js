import crypto from 'node:crypto';
import express from 'express';
import { z } from 'zod';
import { config } from '../config.js';
import { appendAuditLog } from '../security/audit.js';
import {
  generateSessionToken,
  hashPassword,
  hashToken,
  verifyPassword,
} from '../security/password.js';
import {
  clearSessionCookie,
  getClientIp,
  setSessionCookie,
} from '../middleware/auth.js';

const signupSchema = z.object({
  name: z.string().trim().min(1, 'Name is required').max(100),
  email: z.string().trim().email('Valid email required').max(254),
  password: z.string().min(8, 'Password must be at least 8 characters').max(128),
});

const loginSchema = z.object({
  email: z.string().trim().email('Valid email required').max(254),
  password: z.string().min(1, 'Password is required').max(128),
});

// Precomputed dummy scrypt hash to keep timing uniform when user email does not exist
const DUMMY_PASSWORD_HASH =
  'scrypt$00000000000000000000000000000000$' + '0'.repeat(128);

export function createAuthRouter(db, requireAuth) {
  const router = express.Router();

  router.post('/signup', async (req, res, next) => {
    try {
      const parsed = signupSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({
          error: parsed.error.issues[0]?.message || 'Invalid signup input',
        });
      }

      const name = parsed.data.name;
      const email = parsed.data.email.toLowerCase();
      const passwordHash = await hashPassword(parsed.data.password);
      const ipAddress = getClientIp(req);
      const userAgent = String(req.headers['user-agent'] || '').slice(0, 255);

      const { rows: existing } = await db.query(
        'SELECT id FROM users WHERE email = $1',
        [email]
      );
      if (existing.length > 0) {
        return res.status(409).json({ error: 'An account with this email already exists' });
      }

      const userId = crypto.randomUUID();
      const sessionId = crypto.randomUUID();
      const rawToken = generateSessionToken();
      const tokenHash = hashToken(rawToken);
      const now = new Date();
      const nowIso = now.toISOString();
      const expiresAtIso = new Date(
        now.getTime() + config.sessionTtlHours * 3600 * 1000
      ).toISOString();

      await db.withTransaction(async (tx) => {
        // Role is ALWAYS hardcoded to 'user' on signup; never accept client-supplied role.
        await tx.query(
          `INSERT INTO users (id, email, name, role, password_hash, created_at)
           VALUES ($1, $2, $3, 'user', $4, $5)`,
          [userId, email, name, passwordHash, nowIso]
        );

        await tx.query(
          `INSERT INTO sessions (id, token_hash, user_id, expires_at, revoked_at, ip_address, user_agent, created_at)
           VALUES ($1, $2, $3, $4, NULL, $5, $6, $7)`,
          [sessionId, tokenHash, userId, expiresAtIso, ipAddress, userAgent, nowIso]
        );

        await appendAuditLog(
          tx,
          {
            actorId: userId,
            actorEmail: email,
            action: 'signup',
            details: { name },
            ipAddress,
            createdAt: nowIso,
          },
          { inTransaction: true }
        );
      });

      setSessionCookie(res, req, rawToken, expiresAtIso);
      return res.status(201).json({
        user: { id: userId, email, name, role: 'user' },
      });
    } catch (err) {
      if (err?.code === '23505' || String(err?.message).includes('UNIQUE')) {
        return res.status(409).json({ error: 'An account with this email already exists' });
      }
      return next(err);
    }
  });

  router.post('/login', async (req, res, next) => {
    try {
      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({
          error: parsed.error.issues[0]?.message || 'Invalid login input',
        });
      }

      const email = parsed.data.email.toLowerCase();
      const ipAddress = getClientIp(req);
      const userAgent = String(req.headers['user-agent'] || '').slice(0, 255);

      const { rows } = await db.query(
        'SELECT id, email, name, role, password_hash FROM users WHERE email = $1',
        [email]
      );

      const user = rows[0] || null;
      const valid = user
        ? await verifyPassword(parsed.data.password, user.password_hash)
        : await verifyPassword(parsed.data.password, DUMMY_PASSWORD_HASH).then(() => false);

      if (!user || !valid) {
        await appendAuditLog(db, {
          actorId: user?.id ?? null,
          actorEmail: email,
          action: 'login_failed',
          details: { reason: 'invalid_credentials' },
          ipAddress,
        });
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      const sessionId = crypto.randomUUID();
      const rawToken = generateSessionToken();
      const tokenHash = hashToken(rawToken);
      const now = new Date();
      const nowIso = now.toISOString();
      const expiresAtIso = new Date(
        now.getTime() + config.sessionTtlHours * 3600 * 1000
      ).toISOString();

      await db.withTransaction(async (tx) => {
        await tx.query(
          `INSERT INTO sessions (id, token_hash, user_id, expires_at, revoked_at, ip_address, user_agent, created_at)
           VALUES ($1, $2, $3, $4, NULL, $5, $6, $7)`,
          [sessionId, tokenHash, user.id, expiresAtIso, ipAddress, userAgent, nowIso]
        );

        await appendAuditLog(
          tx,
          {
            actorId: user.id,
            actorEmail: user.email,
            action: 'login',
            details: { sessionId },
            ipAddress,
            createdAt: nowIso,
          },
          { inTransaction: true }
        );
      });

      setSessionCookie(res, req, rawToken, expiresAtIso);
      return res.status(200).json({
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          role: user.role,
        },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/logout', requireAuth, async (req, res, next) => {
    try {
      const nowIso = new Date().toISOString();
      const ipAddress = getClientIp(req);

      await db.withTransaction(async (tx) => {
        await tx.query(
          'UPDATE sessions SET revoked_at = $1 WHERE id = $2',
          [nowIso, req.sessionId]
        );

        await appendAuditLog(
          tx,
          {
            actorId: req.user.id,
            actorEmail: req.user.email,
            action: 'logout',
            details: { sessionId: req.sessionId },
            ipAddress,
            createdAt: nowIso,
          },
          { inTransaction: true }
        );
      });

      clearSessionCookie(res, req);
      return res.status(200).json({ ok: true });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/me', requireAuth, (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    return res.status(200).json({ user: req.user });
  });

  return router;
}
