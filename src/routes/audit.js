import express from 'express';
import { createAuthMiddleware } from '../middleware/auth.js';
import { AUDIT_ACTIONS, verifyAuditChain } from '../services/auditService.js';

function formatAuditRow(row) {
  let details = {};
  try {
    details = JSON.parse(row.details_json || '{}');
  } catch {
    details = {};
  }
  return {
    seq: Number(row.seq),
    id: row.id,
    actorId: row.actor_id,
    actorEmail: row.actor_email,
    action: row.action,
    documentId: row.document_id,
    documentTitle: row.document_title,
    documentOwnerId: row.document_owner_id,
    targetUserId: row.target_user_id,
    targetEmail: row.target_email,
    details,
    ipAddress: row.ip_address,
    createdAt: row.created_at,
    prevHash: row.prev_hash,
    rowHash: row.row_hash,
  };
}

export function createAuditRouter(db) {
  const router = express.Router();
  const requireAuth = createAuthMiddleware(db);

  router.use(requireAuth);

  router.get('/verify', async (req, res, next) => {
    try {
      const result = await verifyAuditChain(db);
      return res.status(result.valid ? 200 : 409).json(result);
    } catch (err) {
      return next(err);
    }
  });

  router.get('/', async (req, res, next) => {
    try {
      const documentId = typeof req.query.documentId === 'string' ? req.query.documentId.trim() : '';
      const action = typeof req.query.action === 'string' ? req.query.action.trim() : '';
      const rawLimit = Number.parseInt(String(req.query.limit || '100'), 10);
      const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(rawLimit, 500) : 100;

      if (action && !AUDIT_ACTIONS.has(action)) {
        return res.status(400).json({ error: 'Invalid audit action filter' });
      }

      const isAdmin = req.user.role === 'admin';

      if (documentId && !isAdmin) {
        const docRes = await db.query('SELECT owner_id FROM documents WHERE id = $1', [documentId]);
        let ownerId = docRes.rows[0]?.owner_id || null;
        if (!ownerId) {
          const auditOwnerRes = await db.query(
            'SELECT document_owner_id FROM audit_logs WHERE document_id = $1 AND document_owner_id IS NOT NULL LIMIT 1',
            [documentId]
          );
          ownerId = auditOwnerRes.rows[0]?.document_owner_id || null;
        }
        if (!ownerId) {
          return res.status(404).json({ error: 'Document not found' });
        }
        if (ownerId !== req.user.id) {
          return res.status(403).json({ error: 'Only the document owner or an admin can read its audit log' });
        }
      }

      const conditions = [];
      const params = [];

      if (!isAdmin) {
        params.push(req.user.id);
        const idx = params.length;
        conditions.push(`(document_owner_id = $${idx} OR (actor_id = $${idx} AND document_id IS NULL))`);
      }

      if (documentId) {
        params.push(documentId);
        conditions.push(`document_id = $${params.length}`);
      }

      if (action) {
        params.push(action);
        conditions.push(`action = $${params.length}`);
      }

      params.push(limit);
      const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';

      const { rows } = await db.query(
        `SELECT seq, id, actor_id, actor_email, action, document_id, document_title,
                document_owner_id, target_user_id, target_email, details_json,
                ip_address, created_at, prev_hash, row_hash
         FROM audit_logs
         ${whereClause}
         ORDER BY seq DESC
         LIMIT $${params.length}`,
        params
      );

      return res.status(200).json({
        entries: rows.map(formatAuditRow),
      });
    } catch (err) {
      return next(err);
    }
  });

  // Explicitly reject any attempt to edit or delete audit trail entries
  const rejectMutation = (_req, res) => {
    return res.status(405).json({
      error: 'Audit trail is append-only and cannot be edited or deleted',
    });
  };

  router.post('/', rejectMutation);
  router.post('/*', rejectMutation);
  router.put('/', rejectMutation);
  router.put('/*', rejectMutation);
  router.patch('/', rejectMutation);
  router.patch('/*', rejectMutation);
  router.delete('/', rejectMutation);
  router.delete('/*', rejectMutation);

  return router;
}
