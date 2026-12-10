import crypto from 'node:crypto';
import { config } from '../config.js';
import { generateOpaqueToken, hashPassword, sha256Hex, verifyPassword } from '../security/crypto.js';
import { appendAuditLog } from './auditService.js';

export function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

export async function signupUser(db, { name, email, password, ipAddress, userAgent }) {
  const normalizedEmail = normalizeEmail(email);
  const cleanName = String(name || '').trim();

  const existing = await db.query('SELECT id FROM users WHERE email = $1', [normalizedEmail]);
  if (existing.rows.length > 0) {
    const err = new Error('An account with this email already exists.');
    err.status = 409;
    throw err;
  }

  const userId = crypto.randomUUID();
  const passwordHash = await hashPassword(password);
  const nowIso = new Date().toISOString();
  const rawToken = generateOpaqueToken(32);
  const tokenHash = sha256Hex(rawToken);
  const sessionId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + config.sessionTtlHours * 3600 * 1000).toISOString();

  await db.withTransaction(async (tx) => {
    // Role is hardcoded to 'user' — never accepted from client input.
    await tx.query(
      `INSERT INTO users (id, email, name, role, password_hash, created_at)
       VALUES ($1, $2, $3, 'user', $4, $5)`,
      [userId, normalizedEmail, cleanName, passwordHash, nowIso]
    );

    await tx.query(
      `INSERT INTO sessions (id, token_hash, user_id, expires_at, ip_address, user_agent, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [sessionId, tokenHash, userId, expiresAt, ipAddress || null, userAgent || null, nowIso]
    );

    await appendAuditLog(
      tx,
      {
        actorId: userId,
        actorEmail: normalizedEmail,
        action: 'signup',
        details: { role: 'user' },
        ipAddress,
      },
      { inTransaction: true }
    );
  });

  return {
    user: { id: userId, email: normalizedEmail, name: cleanName, role: 'user', createdAt: nowIso },
    sessionToken: rawToken,
    expiresAt,
  };
}

export async function loginUser(db, { email, password, ipAddress, userAgent }) {
  const normalizedEmail = normalizeEmail(email);
  const { rows } = await db.query(
    'SELECT id, email, name, role, password_hash, created_at FROM users WHERE email = $1',
    [normalizedEmail]
  );

  const user = rows[0];
  const valid = user ? await verifyPassword(password, user.password_hash) : false;

  if (!user || !valid) {
    await appendAuditLog(db, {
      actorId: user ? user.id : null,
      actorEmail: normalizedEmail || 'unknown',
      action: 'login_failed',
      details: { reason: 'invalid_credentials' },
      ipAddress,
    });
    const err = new Error('Invalid email or password.');
    err.status = 401;
    throw err;
  }

  const nowIso = new Date().toISOString();
  const rawToken = generateOpaqueToken(32);
  const tokenHash = sha256Hex(rawToken);
  const sessionId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + config.sessionTtlHours * 3600 * 1000).toISOString();

  await db.withTransaction(async (tx) => {
    await tx.query(
      `INSERT INTO sessions (id, token_hash, user_id, expires_at, ip_address, user_agent, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [sessionId, tokenHash, user.id, expiresAt, ipAddress || null, userAgent || null, nowIso]
    );

    await appendAuditLog(
      tx,
      {
        actorId: user.id,
        actorEmail: user.email,
        action: 'login',
        details: { role: user.role },
        ipAddress,
      },
      { inTransaction: true }
    );
  });

  return {
    user: {
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      createdAt: user.created_at,
    },
    sessionToken: rawToken,
    expiresAt,
  };
}

export async function logoutSession(db, { sessionId, user, ipAddress }) {
  if (!sessionId) return;
  const nowIso = new Date().toISOString();
  await db.withTransaction(async (tx) => {
    await tx.query('UPDATE sessions SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL', [
      nowIso,
      sessionId,
    ]);
    if (user) {
      await appendAuditLog(
        tx,
        {
          actorId: user.id,
          actorEmail: user.email,
          action: 'logout',
          details: {},
          ipAddress,
        },
        { inTransaction: true }
      );
    }
  });
}

export async function resolveSession(db, rawToken) {
  if (!rawToken || typeof rawToken !== 'string') return null;
  const tokenHash = sha256Hex(rawToken);
  const nowIso = new Date().toISOString();

  const { rows } = await db.query(
    `SELECT s.id AS session_id, s.expires_at,
            u.id AS user_id, u.email, u.name, u.role, u.created_at
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1
       AND s.revoked_at IS NULL
       AND s.expires_at > $2`,
    [tokenHash, nowIso]
  );

  if (rows.length === 0) return null;
  const row = rows[0];
  return {
    sessionId: row.session_id,
    user: {
      id: row.user_id,
      email: row.email,
      name: row.name,
      role: row.role,
      createdAt: row.created_at,
    },
  };
}
