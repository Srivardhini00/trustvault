import crypto from 'node:crypto';
import { config } from '../config.js';

export const AUDIT_ACTIONS = new Set([
  'signup',
  'login',
  'login_failed',
  'logout',
  'upload',
  'share',
  'revoke',
  'view',
  'download',
  'delete',
  'access_denied',
]);

export function computeAuditRowHash(entry, hmacSecret = config.auditHmacSecret) {
  const canonical = JSON.stringify([
    String(entry.seq),
    entry.id,
    entry.actorId ?? null,
    entry.actorEmail,
    entry.action,
    entry.documentId ?? null,
    entry.documentTitle ?? null,
    entry.documentOwnerId ?? null,
    entry.targetUserId ?? null,
    entry.targetEmail ?? null,
    entry.detailsJson,
    entry.ipAddress ?? null,
    entry.createdAt,
    entry.prevHash,
  ]);

  if (hmacSecret) {
    return crypto.createHmac('sha256', hmacSecret).update(canonical).digest('hex');
  }
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

/**
 * Append one immutable, hash-chained audit entry inside an existing transaction (or creates one).
 */
export async function appendAuditLog(dbOrTx, event, options = {}) {
  const {
    actorId = null,
    actorEmail,
    action,
    documentId = null,
    documentTitle = null,
    documentOwnerId = null,
    targetUserId = null,
    targetEmail = null,
    details = {},
    ipAddress = null,
    createdAt = new Date().toISOString(),
  } = event;

  if (!AUDIT_ACTIONS.has(action)) {
    throw new Error(`Invalid audit action: ${action}`);
  }
  if (!actorEmail) {
    throw new Error('actorEmail is required for audit log entry');
  }

  const writeInsideTx = async (tx) => {
    if (tx.dialect === 'pg') {
      await tx.exec('LOCK TABLE audit_logs IN EXCLUSIVE MODE');
    }

    const { rows: lastRows } = await tx.query(
      'SELECT seq, row_hash FROM audit_logs ORDER BY seq DESC LIMIT 1'
    );

    const nextSeq = lastRows.length > 0 ? Number(lastRows[0].seq) + 1 : 1;
    const prevHash = lastRows.length > 0 ? lastRows[0].row_hash : 'GENESIS';
    const id = crypto.randomUUID();
    const detailsJson = JSON.stringify(details ?? {});

    const rowHash = computeAuditRowHash(
      {
        seq: nextSeq,
        id,
        actorId,
        actorEmail,
        action,
        documentId,
        documentTitle,
        documentOwnerId,
        targetUserId,
        targetEmail,
        detailsJson,
        ipAddress,
        createdAt,
        prevHash,
      },
      options.hmacSecret
    );

    await tx.query(
      `INSERT INTO audit_logs (
        seq, id, actor_id, actor_email, action,
        document_id, document_title, document_owner_id,
        target_user_id, target_email, details_json,
        ip_address, created_at, prev_hash, row_hash
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
      [
        nextSeq,
        id,
        actorId,
        actorEmail,
        action,
        documentId,
        documentTitle,
        documentOwnerId,
        targetUserId,
        targetEmail,
        detailsJson,
        ipAddress,
        createdAt,
        prevHash,
        rowHash,
      ]
    );

    return { seq: nextSeq, id, prevHash, rowHash, createdAt };
  };

  if (options.inTransaction) {
    return writeInsideTx(dbOrTx);
  }
  return dbOrTx.withTransaction(writeInsideTx);
}

/**
 * Recompute and verify the entire SHA-256 hash chain from sequence 1 to head.
 */
export async function verifyAuditChain(db, options = {}) {
  const { rows } = await db.query(
    `SELECT seq, id, actor_id, actor_email, action,
            document_id, document_title, document_owner_id,
            target_user_id, target_email, details_json,
            ip_address, created_at, prev_hash, row_hash
     FROM audit_logs
     ORDER BY seq ASC`
  );

  let expectedPrevHash = 'GENESIS';
  let expectedSeq = 1;

  for (const row of rows) {
    const seq = Number(row.seq);
    if (seq !== expectedSeq) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seq,
        reason: `Sequence gap detected: expected ${expectedSeq}, found ${seq}`,
      };
    }

    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seq,
        reason: `prev_hash mismatch at seq ${seq}`,
      };
    }

    const expectedHash = computeAuditRowHash(
      {
        seq,
        id: row.id,
        actorId: row.actor_id,
        actorEmail: row.actor_email,
        action: row.action,
        documentId: row.document_id,
        documentTitle: row.document_title,
        documentOwnerId: row.document_owner_id,
        targetUserId: row.target_user_id,
        targetEmail: row.target_email,
        detailsJson: row.details_json,
        ipAddress: row.ip_address,
        createdAt: row.created_at,
        prevHash: row.prev_hash,
      },
      options.hmacSecret
    );

    if (row.row_hash !== expectedHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seq,
        reason: `row_hash mismatch at seq ${seq} (record tampered)`,
      };
    }

    expectedPrevHash = row.row_hash;
    expectedSeq += 1;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    headHash: expectedPrevHash,
  };
}
