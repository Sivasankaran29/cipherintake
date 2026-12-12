import type { DbExecutor } from '../client';
import type { EncryptedItemMetadataEnvelope, Submission } from '../types';
import {
  asInt,
  asIso,
  asNullableIso,
  asNullableJson,
  asNullableString,
  nowIso,
} from './helpers';

export interface CreateSubmissionInput {
  id: string;
  requestId: string;
  itemId: string;
  workspaceId: string;
  version: number;
  firmKeyVersion: number;
  firmKeyFingerprint: string;
  storageObjectKey: string;
  encryptedBytes: number;
  ciphertextSha256: string;
  metadataSha256: string;
  saltedPlaintextCommitment: string;
  encryptedItemMetadata: EncryptedItemMetadataEnvelope;
  receiptId: string;
  submittedAt?: string;
}

function mapSubmissionRow(row: Record<string, unknown>): Submission {
  return {
    id: String(row.id),
    requestId: String(row.request_id),
    itemId: String(row.item_id),
    workspaceId: String(row.workspace_id),
    version: asInt(row.version),
    firmKeyVersion: asInt(row.firm_key_version),
    firmKeyFingerprint: String(row.firm_key_fingerprint),
    storageObjectKey: asNullableString(row.storage_object_key),
    encryptedBytes: asInt(row.encrypted_bytes),
    ciphertextSha256: String(row.ciphertext_sha256),
    metadataSha256: String(row.metadata_sha256),
    saltedPlaintextCommitment: String(row.salted_plaintext_commitment),
    encryptedItemMetadata: asNullableJson<EncryptedItemMetadataEnvelope>(
      row.encrypted_item_metadata_json,
    ),
    receiptId: String(row.receipt_id),
    submittedAt: asIso(row.submitted_at),
    purgedAt: asNullableIso(row.purged_at),
  };
}

const SUBMISSION_COLS = `
  id, request_id, item_id, workspace_id, version, firm_key_version,
  firm_key_fingerprint, storage_object_key, encrypted_bytes, ciphertext_sha256,
  metadata_sha256, salted_plaintext_commitment, encrypted_item_metadata_json,
  receipt_id, submitted_at, purged_at
`;

export async function createSubmission(
  db: DbExecutor,
  input: CreateSubmissionInput,
): Promise<Submission> {
  const submittedAt = input.submittedAt ?? nowIso();

  await db.execute(
    `INSERT INTO submissions (
      id, request_id, item_id, workspace_id, version, firm_key_version,
      firm_key_fingerprint, storage_object_key, encrypted_bytes, ciphertext_sha256,
      metadata_sha256, salted_plaintext_commitment, encrypted_item_metadata_json,
      receipt_id, submitted_at, purged_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      input.id,
      input.requestId,
      input.itemId,
      input.workspaceId,
      input.version,
      input.firmKeyVersion,
      input.firmKeyFingerprint,
      input.storageObjectKey,
      input.encryptedBytes,
      input.ciphertextSha256,
      input.metadataSha256,
      input.saltedPlaintextCommitment,
      JSON.stringify(input.encryptedItemMetadata),
      input.receiptId,
      submittedAt,
      null,
    ],
  );

  const created = await findSubmissionById(db, input.id);
  if (!created) {
    throw new Error(`Failed to fetch newly created submission "${input.id}"`);
  }
  return created;
}

export async function findSubmissionById(
  db: DbExecutor,
  submissionId: string,
): Promise<Submission | null> {
  const row = await db.queryOne(
    `SELECT ${SUBMISSION_COLS} FROM submissions WHERE id = ?`,
    [submissionId],
  );
  return row ? mapSubmissionRow(row) : null;
}

export async function findSubmissionByIdForRequest(
  db: DbExecutor,
  requestId: string,
  submissionId: string,
): Promise<Submission | null> {
  const row = await db.queryOne(
    `SELECT ${SUBMISSION_COLS}
     FROM submissions
     WHERE id = ? AND request_id = ?`,
    [submissionId, requestId],
  );
  return row ? mapSubmissionRow(row) : null;
}

export async function listSubmissionsForRequest(
  db: DbExecutor,
  requestId: string,
): Promise<Submission[]> {
  const rows = await db.query(
    `SELECT ${SUBMISSION_COLS}
     FROM submissions
     WHERE request_id = ?
     ORDER BY submitted_at ASC, version ASC`,
    [requestId],
  );
  return rows.map(mapSubmissionRow);
}

export async function listSubmissionsForItem(
  db: DbExecutor,
  itemId: string,
): Promise<Submission[]> {
  const rows = await db.query(
    `SELECT ${SUBMISSION_COLS}
     FROM submissions
     WHERE item_id = ?
     ORDER BY version DESC`,
    [itemId],
  );
  return rows.map(mapSubmissionRow);
}

export async function countSubmissionsForItem(
  db: DbExecutor,
  itemId: string,
): Promise<number> {
  const row = await db.queryOne<{ total: number | string }>(
    `SELECT COUNT(*) AS total FROM submissions WHERE item_id = ?`,
    [itemId],
  );
  return row ? asInt(row.total) : 0;
}

export async function getNextSubmissionVersionForItem(
  db: DbExecutor,
  itemId: string,
): Promise<number> {
  const row = await db.queryOne<{ max_ver: number | string | null }>(
    `SELECT MAX(version) AS max_ver FROM submissions WHERE item_id = ?`,
    [itemId],
  );
  if (!row || row.max_ver === null || row.max_ver === undefined) {
    return 1;
  }
  return asInt(row.max_ver) + 1;
}

export async function countTotalSubmissionsInWorkspace(
  db: DbExecutor,
  workspaceId: string,
): Promise<number> {
  const row = await db.queryOne<{ total: number | string }>(
    `SELECT COUNT(*) AS total FROM submissions WHERE workspace_id = ?`,
    [workspaceId],
  );
  return row ? asInt(row.total) : 0;
}
