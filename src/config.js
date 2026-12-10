import 'dotenv/config';

const parsePositiveInt = (val, fallback) => {
  const n = Number.parseInt(val ?? '', 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
};

export const config = {
  port: parsePositiveInt(process.env.PORT, 3000),
  nodeEnv: process.env.NODE_ENV || 'development',
  isProd: process.env.NODE_ENV === 'production',
  databaseUrl: (process.env.DATABASE_URL || '').trim(),
  sqlitePath: (process.env.SQLITE_PATH || './trustvault.db').trim(),
  sessionTtlHours: parsePositiveInt(process.env.SESSION_TTL_HOURS, 24),
  maxFileSizeBytes: parsePositiveInt(process.env.MAX_FILE_SIZE_MB, 10) * 1024 * 1024,
  auditHmacSecret: (process.env.AUDIT_HMAC_SECRET || '').trim(),
  sessionCookieName: 'tv_session',
};
