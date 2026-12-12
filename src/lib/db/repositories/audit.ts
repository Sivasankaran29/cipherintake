import {
  GENESIS_PREV_HASH,
  computeAuditEntryHash,
  computeAuditPayloadHash,
} from '../audit-hash';
import type { DbClient, DbExecutor } from '../client';
import type {
  AuditActorType,
  AuditEventType,
  AuditLog,
  FirmAuditHead,
  HybridSignatureBlock,
} from '../types';
import {
  asInt,
  asIso,
  asJson,
  asNullableJson,
  asNullableString,
  nowIso,
  prefixedUlid,
} from './helpers';

export interface AppendAuditLogInput {
  id?: string;
  workspaceId: string;
  eventType: AuditEventType;
  actorType: AuditActorType;
  actorId: string;
  requestId?: string | null;
  payload?: Record<string, unknown>;
  createdAt?: string;
  entryHash?: string;
  checkpointSignature?: HybridSignatureBlock | null;
}

export interface AuditChainVerificationResult {
  chainValid: boolean;
  verifiedCount: number;
  headSequence: number;
  headHash: string;
  brokenAtSequence?: number;
  expectedHash?: string;
  actualHash?: string;
  reason?: string;
}

function mapAuditHeadRow(row: Record<string, unknown>): FirmAuditHead {
  return {
    workspaceId: String(row.workspace_id),
    lastSequence: asInt(row.last_sequence),
    lastEntryHash: String(row.last_entry_hash),
    updatedAt: asIso(row.updated_at),
  };
}

function mapAuditLogRow(row: Record<string, unknown>): AuditLog {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    sequence: asInt(row.sequence),
    prevHash: String(row.prev_hash),
    entryHash: String(row.entry_hash),
    eventType: String(row.event_type) as AuditEventType,
    actorType: String(row.actor_type) as AuditActorType,
    actorId: String(row.actor_id),
    requestId: asNullableString(row.request_id),
    payload: asJson<Record<string, unknown>>(row.payload_json),
    payloadHash: String(row.payload_hash),
    checkpointSignature: asNullableJson<HybridSignatureBlock>(
      row.checkpoint_signature_json,
    ),
    createdAt: asIso(row.created_at),
  };
}

/**
 * Seeds `firm_audit_heads` at sequence = 0 (`64 x '0'`).
 * The first persisted `audit_logs` entry will be sequence = 1 (`GENESIS`).
 */
export async function initAuditHead(
  db: DbExecutor,
  workspaceId: string,
  updatedAt: string = nowIso(),
): Promise<FirmAuditHead> {
  await db.execute(
    `INSERT INTO firm_audit_heads (
      workspace_id, last_sequence, last_entry_hash, updated_at
    ) VALUES (?, ?, ?, ?)
    ON CONFLICT (workspace_id) DO NOTHING`,
    [workspaceId, 0, GENESIS_PREV_HASH, updatedAt],
  );

  const head = await getAuditHead(db, workspaceId);
  if (!head) {
    throw new Error(`Failed to initialize firm_audit_heads for "${workspaceId}"`);
  }
  return head;
}

export async function getAuditHead(
  db: DbExecutor,
  workspaceId: string,
): Promise<FirmAuditHead | null> {
  const row = await db.queryOne(
    `SELECT workspace_id, last_sequence, last_entry_hash, updated_at
     FROM firm_audit_heads
     WHERE workspace_id = ?`,
    [workspaceId],
  );
  return row ? mapAuditHeadRow(row) : null;
}

/**
 * MUST be invoked inside an active transaction (`BEGIN IMMEDIATE` on SQLite or `BEGIN` on Postgres).
 * Locks `firm_audit_heads` (`FOR UPDATE` on Postgres), increments sequence monotonically,
 * computes canonical payloadHash and entryHash, inserts into `audit_logs`, and updates head.
 */
export async function appendAuditLogInTx(
  tx: DbExecutor,
  input: AppendAuditLogInput,
): Promise<AuditLog> {
  const lockSql =
    tx.driver === 'postgres'
      ? `SELECT workspace_id, last_sequence, last_entry_hash, updated_at
         FROM firm_audit_heads
         WHERE workspace_id = ?
         FOR UPDATE`
      : `SELECT workspace_id, last_sequence, last_entry_hash, updated_at
         FROM firm_audit_heads
         WHERE workspace_id = ?`;

  const headRow = await tx.queryOne(lockSql, [input.workspaceId]);
  if (!headRow) {
    throw new Error(
      `firm_audit_heads row missing for workspace "${input.workspaceId}"`,
    );
  }

  const head = mapAuditHeadRow(headRow);
  const nextSequence = head.lastSequence + 1;
  const prevHash = head.lastEntryHash;
  const createdAt = input.createdAt ?? nowIso();
  const payload = input.payload ?? {};
  const payloadHash = computeAuditPayloadHash(payload);
  const requestId = input.requestId ?? null;

  const entryHash =
    input.entryHash ??
    computeAuditEntryHash({
      prevHash,
      sequence: nextSequence,
      timestampIsoUtc: createdAt,
      eventType: input.eventType,
      actorType: input.actorType,
      actorId: input.actorId,
      requestId,
      payloadHash,
    });

  const id = input.id ?? prefixedUlid('aud');
  const checkpointSig = input.checkpointSignature ?? null;

  await tx.execute(
    `INSERT INTO audit_logs (
      id, workspace_id, sequence, prev_hash, entry_hash, event_type,
      actor_type, actor_id, request_id, payload_json, payload_hash,
      checkpoint_signature_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.workspaceId,
      nextSequence,
      prevHash,
      entryHash,
      input.eventType,
      input.actorType,
      input.actorId,
      requestId,
      JSON.stringify(payload),
      payloadHash,
      checkpointSig ? JSON.stringify(checkpointSig) : null,
      createdAt,
    ],
  );

  await tx.execute(
    `UPDATE firm_audit_heads
     SET last_sequence = ?, last_entry_hash = ?, updated_at = ?
     WHERE workspace_id = ?`,
    [nextSequence, entryHash, createdAt, input.workspaceId],
  );

  return {
    id,
    workspaceId: input.workspaceId,
    sequence: nextSequence,
    prevHash,
    entryHash,
    eventType: input.eventType,
    actorType: input.actorType,
    actorId: input.actorId,
    requestId,
    payload,
    payloadHash,
    checkpointSignature: checkpointSig,
    createdAt,
  };
}

export async function appendAuditLog(
  db: DbClient,
  input: AppendAuditLogInput,
): Promise<AuditLog> {
  return db.transaction((tx) => appendAuditLogInTx(tx, input));
}

export async function listAuditLogs(
  db: DbExecutor,
  params: {
    workspaceId: string;
    eventType?: string;
    requestId?: string;
    limit?: number;
    offset?: number;
    order?: 'ASC' | 'DESC';
  },
): Promise<{ entries: AuditLog[]; total: number }> {
  const conditions = ['workspace_id = ?'];
  const values: unknown[] = [params.workspaceId];

  if (params.eventType) {
    conditions.push('event_type = ?');
    values.push(params.eventType);
  }
  if (params.requestId) {
    conditions.push('request_id = ?');
    values.push(params.requestId);
  }

  const whereClause = conditions.join(' AND ');
  const countRow = await db.queryOne<{ total: number | string }>(
    `SELECT COUNT(*) AS total FROM audit_logs WHERE ${whereClause}`,
    values,
  );
  const total = countRow ? asInt(countRow.total) : 0;

  const limit = Math.min(Math.max(params.limit ?? 100, 1), 1000);
  const offset = Math.max(params.offset ?? 0, 0);
  const order = params.order === 'ASC' ? 'ASC' : 'DESC';

  const rows = await db.query(
    `SELECT id, workspace_id, sequence, prev_hash, entry_hash, event_type,
            actor_type, actor_id, request_id, payload_json, payload_hash,
            checkpoint_signature_json, created_at
     FROM audit_logs
     WHERE ${whereClause}
     ORDER BY sequence ${order}
     LIMIT ? OFFSET ?`,
    [...values, limit, offset],
  );

  return {
    entries: rows.map(mapAuditLogRow),
    total,
  };
}

export async function getAllAuditLogsAsc(
  db: DbExecutor,
  workspaceId: string,
): Promise<AuditLog[]> {
  const rows = await db.query(
    `SELECT id, workspace_id, sequence, prev_hash, entry_hash, event_type,
            actor_type, actor_id, request_id, payload_json, payload_hash,
            checkpoint_signature_json, created_at
     FROM audit_logs
     WHERE workspace_id = ?
     ORDER BY sequence ASC`,
    [workspaceId],
  );
  return rows.map(mapAuditLogRow);
}

export async function attachCheckpointSignature(
  db: DbExecutor,
  workspaceId: string,
  sequence: number,
  signature: HybridSignatureBlock,
): Promise<AuditLog | null> {
  await db.execute(
    `UPDATE audit_logs
     SET checkpoint_signature_json = ?
     WHERE workspace_id = ? AND sequence = ?`,
    [JSON.stringify(signature), workspaceId, sequence],
  );
  const row = await db.queryOne(
    `SELECT id, workspace_id, sequence, prev_hash, entry_hash, event_type,
            actor_type, actor_id, request_id, payload_json, payload_hash,
            checkpoint_signature_json, created_at
     FROM audit_logs
     WHERE workspace_id = ? AND sequence = ?`,
    [workspaceId, sequence],
  );
  return row ? mapAuditLogRow(row) : null;
}

export async function verifyAuditChain(
  db: DbExecutor,
  workspaceId: string,
): Promise<AuditChainVerificationResult> {
  const head = await getAuditHead(db, workspaceId);
  const entries = await getAllAuditLogsAsc(db, workspaceId);

  let expectedSeq = 1;
  let expectedPrevHash = GENESIS_PREV_HASH;
  let verifiedCount = 0;

  for (const row of entries) {
    if (row.sequence !== expectedSeq) {
      return {
        chainValid: false,
        verifiedCount,
        headSequence: head?.lastSequence ?? 0,
        headHash: head?.lastEntryHash ?? GENESIS_PREV_HASH,
        brokenAtSequence: row.sequence,
        expectedHash: expectedPrevHash,
        actualHash: row.prevHash,
        reason: `Expected sequence ${expectedSeq} but found ${row.sequence}`,
      };
    }

    if (row.prevHash !== expectedPrevHash) {
      return {
        chainValid: false,
        verifiedCount,
        headSequence: head?.lastSequence ?? 0,
        headHash: head?.lastEntryHash ?? GENESIS_PREV_HASH,
        brokenAtSequence: row.sequence,
        expectedHash: expectedPrevHash,
        actualHash: row.prevHash,
        reason: 'prevHash link mismatch',
      };
    }

    const recomputedPayloadHash = computeAuditPayloadHash(row.payload);
    if (recomputedPayloadHash !== row.payloadHash) {
      return {
        chainValid: false,
        verifiedCount,
        headSequence: head?.lastSequence ?? 0,
        headHash: head?.lastEntryHash ?? GENESIS_PREV_HASH,
        brokenAtSequence: row.sequence,
        expectedHash: recomputedPayloadHash,
        actualHash: row.payloadHash,
        reason: 'payloadHash mismatch',
      };
    }

    const recomputedEntryHash = computeAuditEntryHash({
      prevHash: row.prevHash,
      sequence: row.sequence,
      timestampIsoUtc: row.createdAt,
      eventType: row.eventType,
      actorType: row.actorType,
      actorId: row.actorId,
      requestId: row.requestId,
      payloadHash: recomputedPayloadHash,
    });

    if (recomputedEntryHash !== row.entryHash) {
      return {
        chainValid: false,
        verifiedCount,
        headSequence: head?.lastSequence ?? 0,
        headHash: head?.lastEntryHash ?? GENESIS_PREV_HASH,
        brokenAtSequence: row.sequence,
        expectedHash: recomputedEntryHash,
        actualHash: row.entryHash,
        reason: 'entryHash mismatch',
      };
    }

    verifiedCount += 1;
    expectedSeq += 1;
    expectedPrevHash = row.entryHash;
  }

  if (head) {
    if (head.lastSequence !== verifiedCount || head.lastEntryHash !== expectedPrevHash) {
      return {
        chainValid: false,
        verifiedCount,
        headSequence: head.lastSequence,
        headHash: head.lastEntryHash,
        brokenAtSequence: verifiedCount + 1,
        expectedHash: expectedPrevHash,
        actualHash: head.lastEntryHash,
        reason: 'firm_audit_heads does not match latest audit_logs entry',
      };
    }
  }

  return {
    chainValid: true,
    verifiedCount,
    headSequence: head?.lastSequence ?? verifiedCount,
    headHash: head?.lastEntryHash ?? expectedPrevHash,
  };
}
