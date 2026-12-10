import crypto from 'node:crypto';
import path from 'node:path';
import { sha256Hex } from '../security/crypto.js';
import { appendAuditLog } from './auditService.js';

const INLINE_BINARY_TYPES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
]);

const TEXT_VIEW_TYPES = new Set([
  'text/plain',
  'text/csv',
  'text/markdown',
  'application/json',
]);

const TEXT_EXTENSIONS = new Set(['.txt', '.md', '.csv', '.json', '.log']);

const MIME_BY_EXT = {
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.txt': 'text/plain',
  '.md': 'text/markdown',
  '.csv': 'text/csv',
  '.json': 'application/json',
  '.log': 'text/plain',
};

export function sanitizeFilename(rawName) {
  const base = path.basename(String(rawName || 'document'));
  const cleaned = base.replace(/[\r\n\x00-\x1f"\\]/g, '_').trim();
  return cleaned || 'document';
}

export function resolveSafeMimeType(declaredMime, filename) {
  const ext = path.extname(filename).toLowerCase();
  const normalizedDeclared = String(declaredMime || '').split(';')[0].trim().toLowerCase();

  // Never trust or serve active web script types (HTML/SVG/JS) as executable types.
  if (
    normalizedDeclared === 'text/html' ||
    normalizedDeclared === 'image/svg+xml' ||
    normalizedDeclared === 'application/javascript' ||
    normalizedDeclared === 'text/javascript' ||
    ext === '.html' ||
    ext === '.htm' ||
    ext === '.svg' ||
    ext === '.js'
  ) {
    return 'text/plain';
  }

  if (INLINE_BINARY_TYPES.has(normalizedDeclared) || TEXT_VIEW_TYPES.has(normalizedDeclared)) {
    return normalizedDeclared;
  }

  if (MIME_BY_EXT[ext]) {
    return MIME_BY_EXT[ext];
  }

  return normalizedDeclared || 'application/octet-stream';
}

export function isPreviewableMime(mimeType, filename) {
  if (INLINE_BINARY_TYPES.has(mimeType) || TEXT_VIEW_TYPES.has(mimeType)) {
    return true;
  }
  const ext = path.extname(filename || '').toLowerCase();
  return TEXT_EXTENSIONS.has(ext);
}

export function getViewContentType(mimeType) {
  if (INLINE_BINARY_TYPES.has(mimeType)) {
    return mimeType;
  }
  // Render text/markdown/csv/json/html-sanitized safely as UTF-8 plain text in view endpoint
  return 'text/plain; charset=utf-8';
}

export async function createDocument(db, { owner, title, file, ipAddress }) {
  const safeFilename = sanitizeFilename(file.originalname);
  const cleanTitle = String(title || '').trim() || safeFilename;
  const mimeType = resolveSafeMimeType(file.mimetype, safeFilename);
  const contentBuffer = Buffer.from(file.buffer);
  const sizeBytes = contentBuffer.length;
  const sha256 = sha256Hex(contentBuffer);
  const docId = crypto.randomUUID();
  const nowIso = new Date().toISOString();

  await db.withTransaction(async (tx) => {
    await tx.query(
      `INSERT INTO documents (
        id, owner_id, title, original_filename, mime_type, size_bytes, sha256, created_at, updated_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [docId, owner.id, cleanTitle, safeFilename, mimeType, sizeBytes, sha256, nowIso, nowIso]
    );

    await tx.query(
      'INSERT INTO document_blobs (document_id, content) VALUES ($1, $2)',
      [docId, contentBuffer]
    );

    await appendAuditLog(
      tx,
      {
        actorId: owner.id,
        actorEmail: owner.email,
        action: 'upload',
        documentId: docId,
        documentTitle: cleanTitle,
        documentOwnerId: owner.id,
        details: {
          filename: safeFilename,
          mimeType,
          sizeBytes,
          sha256,
        },
        ipAddress,
      },
      { inTransaction: true }
    );
  });

  return {
    id: docId,
    ownerId: owner.id,
    title: cleanTitle,
    originalFilename: safeFilename,
    mimeType,
    sizeBytes,
    sha256,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
}

export async function listUserDocuments(db, userId) {
  const ownedRes = await db.query(
    `SELECT d.id, d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256,
            d.created_at, d.updated_at,
            (SELECT COUNT(*) FROM document_shares ds WHERE ds.document_id = d.id) AS share_count
     FROM documents d
     WHERE d.owner_id = $1 AND d.deleted_at IS NULL
     ORDER BY d.created_at DESC`,
    [userId]
  );

  const sharedRes = await db.query(
    `SELECT d.id, d.title, d.original_filename, d.mime_type, d.size_bytes, d.sha256,
            d.created_at, d.updated_at,
            u.name AS owner_name, u.email AS owner_email,
            ds.permission, ds.share_token, ds.created_at AS shared_at
     FROM document_shares ds
     JOIN documents d ON d.id = ds.document_id
     JOIN users u ON u.id = d.owner_id
     WHERE ds.user_id = $1 AND d.deleted_at IS NULL
     ORDER BY ds.updated_at DESC`,
    [userId]
  );

  return {
    owned: ownedRes.rows.map((r) => ({
      id: r.id,
      title: r.title,
      originalFilename: r.original_filename,
      mimeType: r.mime_type,
      sizeBytes: Number(r.size_bytes),
      sha256: r.sha256,
      shareCount: Number(r.share_count),
      permission: 'owner',
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    })),
    sharedWithMe: sharedRes.rows.map((r) => ({
      id: r.id,
      title: r.title,
      originalFilename: r.original_filename,
      mimeType: r.mime_type,
      sizeBytes: Number(r.size_bytes),
      sha256: r.sha256,
      ownerName: r.owner_name,
      ownerEmail: r.owner_email,
      permission: r.permission,
      shareToken: r.share_token,
      sharedAt: r.shared_at,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    })),
  };
}

export async function getDocumentWithAccess(db, documentId, user) {
  const { rows } = await db.query(
    `SELECT d.id, d.owner_id, d.title, d.original_filename, d.mime_type, d.size_bytes,
            d.sha256, d.deleted_at, d.created_at, d.updated_at,
            u.name AS owner_name, u.email AS owner_email
     FROM documents d
     JOIN users u ON u.id = d.owner_id
     WHERE d.id = $1`,
    [documentId]
  );

  if (rows.length === 0 || rows[0].deleted_at) {
    return { exists: false };
  }

  const doc = rows[0];
  const isOwner = doc.owner_id === user.id;
  const isAdmin = user.role === 'admin';

  let share = null;
  if (!isOwner) {
    const shareRes = await db.query(
      `SELECT id, permission, share_token, created_at, updated_at
       FROM document_shares
       WHERE document_id = $1 AND user_id = $2`,
      [doc.id, user.id]
    );
    share = shareRes.rows[0] || null;
  }

  const effectivePermission = isOwner ? 'owner' : share ? share.permission : null;

  return {
    exists: true,
    doc: {
      id: doc.id,
      ownerId: doc.owner_id,
      ownerName: doc.owner_name,
      ownerEmail: doc.owner_email,
      title: doc.title,
      originalFilename: doc.original_filename,
      mimeType: doc.mime_type,
      sizeBytes: Number(doc.size_bytes),
      sha256: doc.sha256,
      createdAt: doc.created_at,
      updatedAt: doc.updated_at,
    },
    isOwner,
    isAdmin,
    share,
    effectivePermission,
    canView: isOwner || Boolean(share),
    canDownload: isOwner || share?.permission === 'download',
    canManage: isOwner || isAdmin,
  };
}

export async function readDocumentBlob(db, documentId) {
  const { rows } = await db.query(
    'SELECT content FROM document_blobs WHERE document_id = $1',
    [documentId]
  );
  if (rows.length === 0) return null;
  return Buffer.from(rows[0].content);
}

export async function deleteDocument(db, { doc, actor, ipAddress }) {
  const nowIso = new Date().toISOString();
  await db.withTransaction(async (tx) => {
    await tx.query('DELETE FROM document_shares WHERE document_id = $1', [doc.id]);
    await tx.query('DELETE FROM document_blobs WHERE document_id = $1', [doc.id]);
    await tx.query('UPDATE documents SET deleted_at = $1, updated_at = $1 WHERE id = $2', [
      nowIso,
      doc.id,
    ]);

    await appendAuditLog(
      tx,
      {
        actorId: actor.id,
        actorEmail: actor.email,
        action: 'delete',
        documentId: doc.id,
        documentTitle: doc.title,
        documentOwnerId: doc.ownerId,
        details: { filename: doc.originalFilename },
        ipAddress,
      },
      { inTransaction: true }
    );
  });
}
