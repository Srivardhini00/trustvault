import { config } from '../config.js';
import { resolveSession } from '../services/authService.js';

export function parseCookies(cookieHeader) {
  const cookies = Object.create(null);
  if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;

  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

export function getClientIp(req) {
  return req.ip || req.socket?.remoteAddress || null;
}

export function setSessionCookie(res, token, expiresAt) {
  res.cookie(config.sessionCookieName, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.isProd,
    path: '/',
    expires: new Date(expiresAt),
  });
}

export function clearSessionCookie(res) {
  res.clearCookie(config.sessionCookieName, {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.isProd,
    path: '/',
  });
}

export function createAuthMiddleware(db) {
  return async function requireAuth(req, res, next) {
    try {
      const cookies = parseCookies(req.headers.cookie);
      const token = cookies[config.sessionCookieName];
      const resolved = await resolveSession(db, token);
      if (!resolved) {
        return res.status(401).json({ error: 'Authentication required' });
      }
      req.user = resolved.user;
      req.sessionId = resolved.sessionId;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}
