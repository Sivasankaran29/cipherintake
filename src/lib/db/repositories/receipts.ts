import type { DbExecutor } from '../client';
import type {
  HybridSignatureBlock,
  PublicKeyVersion,
  ReceiptPayload,
  ReceiptStage,
  RequestStatus,
  SubmissionReceipt,
} from '../types';
import {
  asInt,
  asIso,
  asJson,
  asNullableIso,
  asNullableJson,
  nowIso,
  prefixedUlid,
} from './helpers';

export interface CreateSubmissionReceiptInput {
  id?: string;
  workspaceId: string;
  requestId: string;
  itemId: string;
  submissionId: string;
  stage?: ReceiptStage;
  receiptPayload: ReceiptPayload;
  intakeAttestation: HybridSignatureBlock;
  firmCountersignature?: HybridSignatureBlock | null;
  auditSequence: number;
  auditEntryHash: string;
  issuedAt?: string;
}

export interface PublicReceiptVerificationRecord {
  receipt: SubmissionReceipt;
  requestStatus: RequestStatus;
  purgedAt: string | null;
  firmPublicKeys: PublicKeyVersion | null;
}

function mapReceiptRow(row: Record<string, unknown>): SubmissionReceipt {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    requestId: String(row.request_id),
    itemId: String(row.item_id),
    submissionId: String(row.submission_id),
    stage: String(row.stage) as ReceiptStage,
    receiptPayload: asJson<ReceiptPayload>(row.receipt_payload_json),
    intakeAttestation: asJson<HybridSignatureBlock>(row.intake_attestation_json),
    firmCountersignature: asNullableJson<HybridSignatureBlock>(
      row.firm_countersignature_json,
    ),
    auditSequence: asInt(row.audit_sequence),
    auditEntryHash: String(row.audit_entry_hash),
    issuedAt: asIso(row.issued_at),
    countersignedAt: asNullableIso(row.countersigned_at),
  };
}

const RECEIPT_COLS = `
  id, workspace_id, request_id, item_id, submission_id, stage,
  receipt_payload_json, intake_attestation_json, firm_countersignature_json,
  audit_sequence, audit_entry_hash, issued_at, countersigned_at
`;

export async function createSubmissionReceipt(
  db: DbExecutor,
  input: CreateSubmissionReceiptInput,
): Promise<SubmissionReceipt> {
  const id = input.id ?? prefixedUlid('rcpt');
  const issuedAt = input.issuedAt ?? nowIso();

  await db.execute(
    `INSERT INTO submission_receipts (
      id, workspace_id, request_id, item_id, submission_id, stage,
      receipt_payload_json, intake_attestation_json, firm_countersignature_json,
      audit_sequence, audit_entry_hash, issued_at, countersigned_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.workspaceId,
      input.requestId,
      input.itemId,
      input.submissionId,
      input.stage ?? 'INTAKE_ATTESTATION',
      JSON.stringify(input.receiptPayload),
      JSON.stringify(input.intakeAttestation),
      input.firmCountersignature
        ? JSON.stringify(input.firmCountersignature)
        : null,
      input.auditSequence,
      input.auditEntryHash,
      issuedAt,
      null,
    ],
  );

  const created = await findReceiptById(db, id);
  if (!created) {
    throw new Error(`Failed to fetch newly created receipt "${id}"`);
  }
  return created;
}

export async function findReceiptById(
  db: DbExecutor,
  receiptId: string,
): Promise<SubmissionReceipt | null> {
  const row = await db.queryOne(
    `SELECT ${RECEIPT_COLS} FROM submission_receipts WHERE id = ?`,
    [receiptId],
  );
  return row ? mapReceiptRow(row) : null;
}

export async function findReceiptForRequest(
  db: DbExecutor,
  requestId: string,
  receiptId: string,
): Promise<SubmissionReceipt | null> {
  const row = await db.queryOne(
    `SELECT ${RECEIPT_COLS}
     FROM submission_receipts
     WHERE id = ? AND request_id = ?`,
    [receiptId, requestId],
  );
  return row ? mapReceiptRow(row) : null;
}

export async function listReceiptsForRequest(
  db: DbExecutor,
  requestId: string,
): Promise<SubmissionReceipt[]> {
  const rows = await db.query(
    `SELECT ${RECEIPT_COLS}
     FROM submission_receipts
     WHERE request_id = ?
     ORDER BY issued_at ASC`,
    [requestId],
  );
  return rows.map(mapReceiptRow);
}

export async function countersignReceipt(
  db: DbExecutor,
  params: {
    workspaceId: string;
    requestId: string;
    receiptId: string;
    firmCountersignature: HybridSignatureBlock;
    countersignedAt?: string;
  },
): Promise<SubmissionReceipt | null> {
  const countersignedAt = params.countersignedAt ?? nowIso();
  const res = await db.execute(
    `UPDATE submission_receipts
     SET stage = 'FIRM_COUNTERSIGNED',
         firm_countersignature_json = ?,
         countersigned_at = ?
     WHERE id = ? AND request_id = ? AND workspace_id = ?`,
    [
      JSON.stringify(params.firmCountersignature),
      countersignedAt,
      params.receiptId,
      params.requestId,
      params.workspaceId,
    ],
  );

  if (res.changes === 0) {
    return null;
  }
  return findReceiptById(db, params.receiptId);
}

export async function findPublicVerificationRecord(
  db: DbExecutor,
  receiptId: string,
): Promise<PublicReceiptVerificationRecord | null> {
  const row = await db.queryOne(
    `SELECT r.id, r.workspace_id, r.request_id, r.item_id, r.submission_id, r.stage,
            r.receipt_payload_json, r.intake_attestation_json, r.firm_countersignature_json,
            r.audit_sequence, r.audit_entry_hash, r.issued_at, r.countersigned_at,
            req.status AS request_status, req.purged_at AS request_purged_at,
            fv.public_key_versions_json AS vault_public_key_versions_json
     FROM submission_receipts r
     INNER JOIN document_requests req ON req.id = r.request_id
     LEFT JOIN firm_vaults fv ON fv.workspace_id = r.workspace_id
     WHERE r.id = ?`,
    [receiptId],
  );

  if (!row) {
    return null;
  }

  const receipt = mapReceiptRow(row);
  const versions = asNullableJson<PublicKeyVersion[]>(
    row.vault_public_key_versions_json,
  );
  const matchingKey =
    versions?.find(
      (v) => v.firmKeyFingerprint === receipt.receiptPayload.firmKeyFingerprint,
    ) ?? null;

  return {
    receipt,
    requestStatus: String(row.request_status) as RequestStatus,
    purgedAt: asNullableIso(row.request_purged_at),
    firmPublicKeys: matchingKey,
  };
}
