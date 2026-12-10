import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import helmet from 'helmet';
import { config } from './config.js';
import { createAuditRouter } from './routes/audit.js';
import { createAuthRouter } from './routes/auth.js';
import { createDocumentsRouter } from './routes/documents.js';
import { createDocumentSharesRouter, createShareTokenRouter } from './routes/shares.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.resolve(__dirname, '..', 'public');

export function createApp(db) {
  const app = express();

  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:', 'blob:'],
          frameSrc: ["'self'"],
          objectSrc: ["'self'"],
          baseUri: ["'self'"],
          frameAncestors: ["'self'"],
        },
      },
      crossOriginEmbedderPolicy: false,
    })
  );

  app.use(express.json({ limit: '64kb' }));

  app.get('/api/health', async (_req, res) => {
    try {
      await db.query('SELECT 1');
      return res.status(200).json({ ok: true, dialect: db.dialect });
    } catch {
      return res.status(503).json({ ok: false });
    }
  });

  app.use('/api/auth', createAuthRouter(db));
  app.use('/api/documents', createDocumentsRouter(db));
  app.use('/api/documents/:id/shares', createDocumentSharesRouter(db));
  app.use('/api/shares', createShareTokenRouter(db));
  app.use('/api/audit', createAuditRouter(db));

  // Unknown API routes return JSON 404
  app.use('/api', (_req, res) => {
    return res.status(404).json({ error: 'API route not found' });
  });

  app.use(express.static(publicDir));

  // SPA routes for direct document / share deep links
  app.get(['/', '/documents/:id', '/share/:token', '/audit'], (_req, res) => {
    return res.sendFile(path.join(publicDir, 'index.html'));
  });

  app.use((err, _req, res, _next) => {
    if (!config.isProd) {
      console.error(err);
    }
    const status = Number.isInteger(err?.status) ? err.status : 500;
    const message = status < 500 ? err.message : 'Internal server error';
    return res.status(status).json({ error: message });
  });

  return app;
}
