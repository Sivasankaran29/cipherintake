import {
  auditRepo,
  computeAuditEntryHash,
  computeAuditPayloadHash,
  type AppendAuditLogInput,
  type DbClient,
  type DbExecutor,
} from '@/lib/db';
import type { AuditLog } from '@/lib/db/types';
import { signAuditCheckpoint } from './attestation';

export const AUDIT_CHECKPOINT_INTERVAL = 50;

export { computeAuditEntryHash, computeAuditPayloadHash };

/**
 * Appends a hash-chained audit entry inside an active DB transaction,
 * automatically signing an ML-DSA-65 + Ed25519 checkpoint every 50 entries.
 */
export async function recordAuditEventInTx(
  tx: DbExecutor,
  input: AppendAuditLogInput,
): Promise<AuditLog> {
  const entry = await auditRepo.appendAuditLogInTx(tx, input);

  if (entry.sequence % AUDIT_CHECKPOINT_INTERVAL === 0) {
    const checkpointSig = signAuditCheckpoint({
      firmId: entry.workspaceId,
      sequence: entry.sequence,
      entryHash: entry.entryHash,
      timestampIsoUtc: entry.createdAt,
    });
    const updated = await auditRepo.attachCheckpointSignature(
      tx,
      entry.workspaceId,
      entry.sequence,
      checkpointSig,
    );
    if (updated) {
      return updated;
    }
  }

  return entry;
}

/**
 * Appends a hash-chained audit entry in a new serialized transaction.
 */
export async function recordAuditEvent(
  db: DbClient,
  input: AppendAuditLogInput,
): Promise<AuditLog> {
  return db.transaction((tx) => recordAuditEventInTx(tx, input));
}
