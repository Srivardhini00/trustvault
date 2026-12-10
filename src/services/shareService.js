import crypto from 'node:crypto';
import { generateOpaqueToken } from '../security/crypto.js';
import { appendAuditLog } from './auditService.js';
import { normalizeEmail } from './authService.js';

export async function listDocumentShares(db, documentId) {
  const { rows } = await db.query(
    `SELECT ds.id, ds.document_id, ds.user_id, ds.permission, ds.share_token,
            ds.created_at, ds.updated_at,
            u.name AS user_name, u.email AS user_email
     FROM document_shares ds
     JOIN users u ON u.id = ds.user_id
     WHERE ds.document_id = $1
     ORDER BY ds.created_at DESC`,
    [documentId]
  );

  return rows.map((r) => ({
    id: r.id,
    documentId: r.document_id,
    userId: r.user_id,
    userName: r.user_name,
    userEmail: r.user_email,
    permission: r.permission,
    shareToken: r.share_token,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  }));
}

export async function grantOrUpdateShare(db, { doc, actor, targetEmail, permission, ipAddress }) {
  const email = normalizeEmail(targetEmail);
  const { rows: userRows } = await db.query(
    'SELECT id, email, name FROM users WHERE email = $1',
    [email]
  );

  if (userRows.length === 0) {
    const err = new Error('No registered user found with that email address.');
    err.status = 404;
    throw err;
  }

  const targetUser = userRows[0];
  if (targetUser.id === doc.ownerId) {
    const err = new Error('The document owner already has full access.');
    err.status = 400;
    throw err;
  }

  const nowIso = new Date().toISOString();
  const shareToken = generateOpaqueToken(24);
  let shareId;

  await db.withTransaction(async (tx) => {
    const { rows: existing } = await tx.query(
      'SELECT id FROM document_shares WHERE document_id = $1 AND user_id = $2',
      [doc.id, targetUser.id]
    );

    if (existing.length > 0) {
      shareId = existing[0].id;
      await tx.query(
        `UPDATE document_shares
         SET permission = $1, share_token = $2, granted_by = $3, updated_at = $4
         WHERE id = $5`,
        [permission, shareToken, actor.id, nowIso, shareId]
      );
    } else {
      shareId = crypto.randomUUID();
      await tx.query(
        `INSERT INTO document_shares (
          id, document_id, user_id, permission, share_token, granted_by, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [shareId, doc.id, targetUser.id, permission, shareToken, actor.id, nowIso, nowIso]
      );
    }

    await appendAuditLog(
      tx,
      {
        actorId: actor.id,
        actorEmail: actor.email,
        action: 'share',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.ownerId,
        targetUserId: targetUser.id,
        targetEmail: targetUser.email,
        details: { permission },
        ipAddress,
      },
      { inTransaction: true }
    );
  });

  return {
    id: shareId,
    documentId: doc.id,
    userId: targetUser.id,
    userName: targetUser.name,
    userEmail: targetUser.email,
    permission,
    shareToken,
    updatedAt: nowIso,
  };
}

export async function revokeShare(db, { doc, actor, targetUserId, ipAddress }) {
  return db.withTransaction(async (tx) => {
    const { rows } = await tx.query(
      `SELECT ds.id, ds.permission, u.email AS target_email
       FROM document_shares ds
       JOIN users u ON u.id = ds.user_id
       WHERE ds.document_id = $1 AND ds.user_id = $2`,
      [doc.id, targetUserId]
    );

    if (rows.length === 0) {
      const err = new Error('Share not found for this user.');
      err.status = 404;
      throw err;
    }

    const existing = rows[0];
    await tx.query('DELETE FROM document_shares WHERE id = $1', [existing.id]);

    await appendAuditLog(
      tx,
      {
        actorId: actor.id,
        actorEmail: actor.email,
        action: 'revoke',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.ownerId,
        targetUserId,
        targetEmail: existing.target_email,
        details: { previousPermission: existing.permission },
        ipAddress,
      },
      { inTransaction: true }
    );

    return { revokedUserId: targetUserId, targetEmail: existing.target_email };
  });
}

export async function resolveShareByToken(db, token) {
  const { rows } = await db.query(
    `SELECT ds.id, ds.document_id, ds.user_id, ds.permission, ds.share_token,
            d.title AS document_title, d.owner_id AS document_owner_id, d.deleted_at
     FROM document_shares ds
     JOIN documents d ON d.id = ds.document_id
     WHERE ds.share_token = $1`,
    [token]
  );

  if (rows.length === 0 || rows[0].deleted_at) {
    return null;
  }
  return rows[0];
}
