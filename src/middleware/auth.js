import { config } from '../config.js';
import { hashToken } from '../security/password.js';

export function parseCookies(cookieHeader) {
  const cookies = Object.create(null);
  if (!cookieHeader || typeof cookieHeader !== 'string') {
    return cookies;
  }
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      cookies[key] = decodeURIComponent(val);
    } catch {
      cookies[key] = val;
    }
  }
  return cookies;
}

export function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim().slice(0, 64);
  }
  return (req.socket?.remoteAddress || req.ip || 'unknown').slice(0, 64);
}

export function setSessionCookie(res, req, rawToken, expiresAtIso) {
  const isHttps = config.isProd || req.secure || req.headers['x-forwarded-proto'] === 'https';
  const maxAgeSec = Math.max(0, Math.floor((Date.parse(expiresAtIso) - Date.now()) / 1000));
  const parts = [
    `${config.sessionCookieName}=${encodeURIComponent(rawToken)}`,
    'HttpOnly',
    'Path=/',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`,
  ];
  if (isHttps) {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(res, req) {
  const isHttps = config.isProd || req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [
    `${config.sessionCookieName}=`,
    'HttpOnly',
    'Path=/',
    'SameSite=Lax',
    'Max-Age=0',
  ];
  if (isHttps) {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function createAuthMiddleware(db) {
  return async function requireAuth(req, res, next) {
    try {
      const cookies = parseCookies(req.headers.cookie);
      const rawToken = cookies[config.sessionCookieName];
      if (!rawToken) {
        return res.status(401).json({ error: 'Authentication required' });
      }

      const tokenHash = hashToken(rawToken);
      const nowIso = new Date().toISOString();

      const { rows } = await db.query(
        `SELECT s.id AS session_id, s.expires_at, s.revoked_at,
                u.id AS user_id, u.email, u.name, u.role
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1`,
        [tokenHash]
      );

      if (rows.length === 0) {
        clearSessionCookie(res, req);
        return res.status(401).json({ error: 'Invalid or expired session' });
      }

      const row = rows[0];
      if (row.revoked_at !== null || row.expires_at <= nowIso) {
        clearSessionCookie(res, req);
        return res.status(401).json({ error: 'Session expired or revoked' });
      }

      req.user = {
        id: row.user_id,
        email: row.email,
        name: row.name,
        role: row.role,
      };
      req.sessionId = row.session_id;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}
