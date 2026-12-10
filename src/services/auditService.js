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

export function computeAuditRowHash(entry) {
  const payload = [
    entry.id,
    entry.actor_id ?? '',
    entry.actor_email,
    entry.action,
    entry.document_id ?? '',
    entry.document_title ?? '',
    entry.document_owner_id ?? '',
    entry.target_user_id ?? '',
    entry.target_email ?? '',
    entry.details_json,
    entry.ip_address ?? '',
    entry.created_at,
    entry.prev_hash,
  ].join('|');

  if (config.auditHmacSecret) {
    return crypto.createHmac('sha256', config.auditHmacSecret).update(payload).digest('hex');
  }
  return crypto.createHash('sha256').update(payload).digest('hex');
}

export async function appendAuditLog(dbOrTx, input, options = {}) {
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
  } = input;

  if (!AUDIT_ACTIONS.has(action)) {
    throw new Error(`Invalid audit action: ${action}`);
  }

  const writeInsideTx = async (tx) => {
    if (tx.dialect === 'pg') {
      await tx.exec('LOCK TABLE audit_logs IN EXCLUSIVE MODE');
    }

    const { rows } = await tx.query('SELECT seq, row_hash FROM audit_logs ORDER BY seq DESC LIMIT 1');
    const prevHash = rows.length > 0 ? rows[0].row_hash : 'GENESIS';

    const record = {
      id: crypto.randomUUID(),
      actor_id: actorId,
      actor_email: actorEmail,
      action,
      document_id: documentId,
      document_title: documentTitle,
      document_owner_id: documentOwnerId,
      target_user_id: targetUserId,
      target_email: targetEmail,
      details_json: JSON.stringify(details ?? {}),
      ip_address: ipAddress,
      created_at: new Date().toISOString(),
      prev_hash: prevHash,
    };
    record.row_hash = computeAuditRowHash(record);

    await tx.query(
      `INSERT INTO audit_logs (
        id, actor_id, actor_email, action, document_id, document_title, document_owner_id,
        target_user_id, target_email, details_json, ip_address, created_at, prev_hash, row_hash
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
      [
        record.id,
        record.actor_id,
        record.actor_email,
        record.action,
        record.document_id,
        record.document_title,
        record.document_owner_id,
        record.target_user_id,
        record.target_email,
        record.details_json,
        record.ip_address,
        record.created_at,
        record.prev_hash,
        record.row_hash,
      ]
    );

    return record;
  };

  if (options.inTransaction) {
    return writeInsideTx(dbOrTx);
  }
  return dbOrTx.withTransaction(writeInsideTx);
}

export async function verifyAuditChain(db) {
  const { rows } = await db.query(
    `SELECT seq, id, actor_id, actor_email, action, document_id, document_title,
            document_owner_id, target_user_id, target_email, details_json,
            ip_address, created_at, prev_hash, row_hash
     FROM audit_logs
     ORDER BY seq ASC`
  );

  let expectedPrevHash = 'GENESIS';
  let prevSeq = 0;

  for (const row of rows) {
    const seqNum = Number(row.seq);
    if (!Number.isFinite(seqNum) || seqNum <= prevSeq) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seqNum,
        reason: `Non-monotonic sequence detected at seq ${seqNum}`,
      };
    }

    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seqNum,
        reason: `Chain link mismatch at seq ${seqNum}`,
      };
    }

    const expectedHash = computeAuditRowHash(row);
    if (row.row_hash !== expectedHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: seqNum,
        reason: `Payload hash mismatch at seq ${seqNum}`,
      };
    }

    expectedPrevHash = row.row_hash;
    prevSeq = seqNum;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    headHash: expectedPrevHash,
  };
}
