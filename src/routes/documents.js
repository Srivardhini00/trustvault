import express from 'express';
import multer from 'multer';
import { config } from '../config.js';
import { createAuthMiddleware, getClientIp } from '../middleware/auth.js';
import { appendAuditLog } from '../services/auditService.js';
import {
  createDocument,
  deleteDocument,
  getDocumentWithAccess,
  getViewContentType,
  isPreviewableMime,
  listUserDocuments,
  readDocumentBlob,
} from '../services/documentService.js';
import { listDocumentShares } from '../services/shareService.js';

function applyNoCacheSecurityHeaders(res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

export async function handleDocumentView(db, req, res, access) {
  const ipAddress = getClientIp(req);
  if (!access.canView) {
    await appendAuditLog(db, {
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'access_denied',
      documentId: access.doc.id,
      documentTitle: access.doc.title,
      documentOwnerId: access.doc.ownerId,
      details: { operation: 'view', reason: 'not_authorized' },
      ipAddress,
    });
    return res.status(403).json({ error: 'Access denied' });
  }

  if (!isPreviewableMime(access.doc.mimeType, access.doc.originalFilename)) {
    return res.status(415).json({
      error: 'Inline preview is only supported for PDF, image, and plain-text documents. Download permission is required for binary files.',
    });
  }

  const blob = await readDocumentBlob(db, access.doc.id);
  if (!blob) {
    return res.status(404).json({ error: 'Document content unavailable' });
  }

  await appendAuditLog(db, {
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'view',
    documentId: access.doc.id,
    documentTitle: access.doc.title,
    documentOwnerId: access.doc.ownerId,
    details: { permission: access.effectivePermission },
    ipAddress,
  });

  applyNoCacheSecurityHeaders(res);
  res.setHeader('Content-Type', getViewContentType(access.doc.mimeType));
  res.setHeader('Content-Disposition', `inline; filename="${access.doc.originalFilename}"`);
  res.setHeader('X-Download-Options', 'noopen');
  if (access.doc.mimeType !== 'application/pdf') {
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  } else {
    res.setHeader('Content-Security-Policy', "default-src 'none'; object-src 'self'");
  }
  return res.status(200).send(blob);
}

export async function handleDocumentDownload(db, req, res, access) {
  const ipAddress = getClientIp(req);
  if (!access.canDownload) {
    await appendAuditLog(db, {
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'access_denied',
      documentId: access.doc.id,
      documentTitle: access.doc.title,
      documentOwnerId: access.doc.ownerId,
      details: {
        operation: 'download',
        reason: access.canView ? 'view_only_permission' : 'not_authorized',
      },
      ipAddress,
    });
    return res.status(403).json({
      error: access.canView
        ? 'Forbidden: you only have view permission for this document'
        : 'Access denied',
    });
  }

  const blob = await readDocumentBlob(db, access.doc.id);
  if (!blob) {
    return res.status(404).json({ error: 'Document content unavailable' });
  }

  await appendAuditLog(db, {
    actorId: req.user.id,
    actorEmail: req.user.email,
    action: 'download',
    documentId: access.doc.id,
    documentTitle: access.doc.title,
    documentOwnerId: access.doc.ownerId,
    details: { permission: access.effectivePermission },
    ipAddress,
  });

  applyNoCacheSecurityHeaders(res);
  res.setHeader('Content-Type', access.doc.mimeType || 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${access.doc.originalFilename}"`);
  return res.status(200).send(blob);
}

export function createDocumentsRouter(db) {
  const router = express.Router();
  const requireAuth = createAuthMiddleware(db);

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: config.maxFileSizeBytes,
      files: 1,
    },
  });

  router.use(requireAuth);

  router.get('/', async (req, res, next) => {
    try {
      const data = await listUserDocuments(db, req.user.id);
      return res.status(200).json(data);
    } catch (err) {
      return next(err);
    }
  });

  router.post('/', (req, res, next) => {
    upload.single('file')(req, res, async (uploadErr) => {
      if (uploadErr) {
        if (uploadErr.code === 'LIMIT_FILE_SIZE') {
          return res.status(413).json({
            error: `File exceeds maximum allowed size of ${Math.round(config.maxFileSizeBytes / (1024 * 1024))} MB`,
          });
        }
        return res.status(400).json({ error: uploadErr.message || 'Upload failed' });
      }

      if (!req.file) {
        return res.status(400).json({ error: 'A file is required' });
      }

      try {
        const doc = await createDocument(db, {
          owner: req.user,
          title: req.body?.title,
          file: req.file,
          ipAddress: getClientIp(req),
        });
        return res.status(201).json({ document: doc });
      } catch (err) {
        return next(err);
      }
    });
  });

  router.get('/:id', async (req, res, next) => {
    try {
      const access = await getDocumentWithAccess(db, req.params.id, req.user);
      if (!access.exists) {
        return res.status(404).json({ error: 'Document not found' });
      }
      if (!access.canView && !access.canManage) {
        await appendAuditLog(db, {
          actorId: req.user.id,
          actorEmail: req.user.email,
          action: 'access_denied',
          documentId: access.doc.id,
          documentTitle: access.doc.title,
          documentOwnerId: access.doc.ownerId,
          details: { operation: 'metadata', reason: 'not_authorized' },
          ipAddress: getClientIp(req),
        });
        return res.status(403).json({ error: 'Access denied' });
      }

      // Admin who is not owner and not shared gets management/audit capability, not private content unless shared
      if (!access.canView && access.isAdmin) {
        const shares = await listDocumentShares(db, access.doc.id);
        return res.status(200).json({
          document: {
            id: access.doc.id,
            title: access.doc.title,
            ownerEmail: access.doc.ownerEmail,
            createdAt: access.doc.createdAt,
            permission: 'admin',
            canView: false,
            canDownload: false,
            canManage: true,
          },
          shares,
        });
      }

      const shares = access.canManage ? await listDocumentShares(db, access.doc.id) : undefined;
      applyNoCacheSecurityHeaders(res);
      return res.status(200).json({
        document: {
          ...access.doc,
          permission: access.effectivePermission,
          canView: access.canView,
          canDownload: access.canDownload,
          canManage: access.canManage,
          previewable: isPreviewableMime(access.doc.mimeType, access.doc.originalFilename),
        },
        ...(shares ? { shares } : {}),
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/:id/view', async (req, res, next) => {
    try {
      const access = await getDocumentWithAccess(db, req.params.id, req.user);
      if (!access.exists) {
        return res.status(404).json({ error: 'Document not found' });
      }
      return await handleDocumentView(db, req, res, access);
    } catch (err) {
      return next(err);
    }
  });

  router.get('/:id/download', async (req, res, next) => {
    try {
      const access = await getDocumentWithAccess(db, req.params.id, req.user);
      if (!access.exists) {
        return res.status(404).json({ error: 'Document not found' });
      }
      return await handleDocumentDownload(db, req, res, access);
    } catch (err) {
      return next(err);
    }
  });

  router.delete('/:id', async (req, res, next) => {
    try {
      const access = await getDocumentWithAccess(db, req.params.id, req.user);
      if (!access.exists) {
        return res.status(404).json({ error: 'Document not found' });
      }
      if (!access.canManage) {
        await appendAuditLog(db, {
          actorId: req.user.id,
          actorEmail: req.user.email,
          action: 'access_denied',
          documentId: access.doc.id,
          documentTitle: access.doc.title,
          documentOwnerId: access.doc.ownerId,
          details: { operation: 'delete', reason: 'not_owner' },
          ipAddress: getClientIp(req),
        });
        return res.status(403).json({ error: 'Only the document owner or an admin can delete this document' });
      }

      await deleteDocument(db, {
        doc: access.doc,
        actor: req.user,
        ipAddress: getClientIp(req),
      });
      return res.status(200).json({ ok: true });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
