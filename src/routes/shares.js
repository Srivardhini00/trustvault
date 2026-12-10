import express from 'express';
import { z } from 'zod';
import { createAuthMiddleware, getClientIp } from '../middleware/auth.js';
import { appendAuditLog } from '../services/auditService.js';
import { getDocumentWithAccess, isPreviewableMime } from '../services/documentService.js';
import {
  grantOrUpdateShare,
  listDocumentShares,
  resolveShareByToken,
  revokeShare,
} from '../services/shareService.js';
import { handleDocumentDownload, handleDocumentView } from './documents.js';

const shareInputSchema = z.object({
  email: z.string().trim().email('Valid recipient email is required').max(254),
  permission: z.enum(['view', 'download'], {
    errorMap: () => ({ message: "Permission must be 'view' or 'download'" }),
  }),
});

export function createDocumentSharesRouter(db) {
  const router = express.Router({ mergeParams: true });
  const requireAuth = createAuthMiddleware(db);

  router.use(requireAuth);

  router.get('/', async (req, res, next) => {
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
          details: { operation: 'list_shares', reason: 'not_owner' },
          ipAddress: getClientIp(req),
        });
        return res.status(403).json({ error: 'Only the document owner or an admin can manage shares' });
      }

      const shares = await listDocumentShares(db, access.doc.id);
      return res.status(200).json({ shares });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/', async (req, res, next) => {
    try {
      const parsed = shareInputSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid share input' });
      }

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
          details: { operation: 'share', reason: 'not_owner' },
          ipAddress: getClientIp(req),
        });
        return res.status(403).json({ error: 'Only the document owner or an admin can share this document' });
      }

      const share = await grantOrUpdateShare(db, {
        doc: access.doc,
        actor: req.user,
        targetEmail: parsed.data.email,
        permission: parsed.data.permission,
        ipAddress: getClientIp(req),
      });

      return res.status(201).json({ share });
    } catch (err) {
      if (err.status) {
        return res.status(err.status).json({ error: err.message });
      }
      return next(err);
    }
  });

  router.delete('/:userId', async (req, res, next) => {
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
          details: { operation: 'revoke', reason: 'not_owner' },
          ipAddress: getClientIp(req),
        });
        return res.status(403).json({ error: 'Only the document owner or an admin can revoke access' });
      }

      const result = await revokeShare(db, {
        doc: access.doc,
        actor: req.user,
        targetUserId: req.params.userId,
        ipAddress: getClientIp(req),
      });

      return res.status(200).json({ ok: true, ...result });
    } catch (err) {
      if (err.status) {
        return res.status(err.status).json({ error: err.message });
      }
      return next(err);
    }
  });

  return router;
}

export function createShareTokenRouter(db) {
  const router = express.Router();
  const requireAuth = createAuthMiddleware(db);

  router.use(requireAuth);

  async function resolveAuthorizedShare(req, res, operation) {
    const share = await resolveShareByToken(db, req.params.token);
    if (!share) {
      await appendAuditLog(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'access_denied',
        details: { operation, reason: 'invalid_or_revoked_share_token' },
        ipAddress: getClientIp(req),
      });
      res.status(403).json({ error: 'Share link is invalid or has been revoked' });
      return null;
    }

    if (share.user_id !== req.user.id) {
      await appendAuditLog(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'access_denied',
        documentId: share.document_id,
        documentTitle: share.document_title,
        documentOwnerId: share.document_owner_id,
        details: { operation, reason: 'share_token_wrong_user' },
        ipAddress: getClientIp(req),
      });
      res.status(403).json({ error: 'Access denied: this share link is not granted to your account' });
      return null;
    }

    const access = await getDocumentWithAccess(db, share.document_id, req.user);
    if (!access.exists || !access.canView) {
      res.status(403).json({ error: 'Access denied' });
      return null;
    }
    return access;
  }

  router.get('/:token', async (req, res, next) => {
    try {
      const access = await resolveAuthorizedShare(req, res, 'share_token_metadata');
      if (!access) return;

      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      return res.status(200).json({
        document: {
          ...access.doc,
          permission: access.effectivePermission,
          canView: access.canView,
          canDownload: access.canDownload,
          canManage: access.canManage,
          previewable: isPreviewableMime(access.doc.mimeType, access.doc.originalFilename),
        },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/:token/view', async (req, res, next) => {
    try {
      const access = await resolveAuthorizedShare(req, res, 'share_token_view');
      if (!access) return;
      return await handleDocumentView(db, req, res, access);
    } catch (err) {
      return next(err);
    }
  });

  router.get('/:token/download', async (req, res, next) => {
    try {
      const access = await resolveAuthorizedShare(req, res, 'share_token_download');
      if (!access) return;
      return await handleDocumentDownload(db, req, res, access);
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
