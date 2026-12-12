import type { DbClient, DbExecutor } from '../client';
import type {
  AcceptedFormat,
  DocumentRequest,
  EncryptedRequestMetadataEnvelope,
  EncryptedReviewNoteEnvelope,
  ReminderCadence,
  RequestItem,
  RequestItemStatus,
  RequestManifestSignatureEnvelope,
  RequestStatus,
} from '../types';
import {
  asBool,
  asInt,
  asIso,
  asJson,
  asNullableInt,
  asNullableIso,
  asNullableJson,
  asNullableString,
  nowIso,
} from './helpers';

export interface CreateRequestItemInput {
  id: string;
  sortOrder: number;
  required: boolean;
  allowMultipleFiles: boolean;
  acceptedFormats: AcceptedFormat[];
  maxFileSizeMb: number;
  pdfMinPages?: number | null;
  pdfMaxPages?: number | null;
  imageMinWidthPx?: number | null;
  imageMinHeightPx?: number | null;
}

export interface CreateRequestWithItemsInput {
  id: string;
  workspaceId: string;
  createdByUserId: string;
  templateId?: string | null;
  firmKeyVersion: number;
  firmKeyFingerprint: string;
  capabilityTokenHash: string;
  passcodeRequired: boolean;
  passcodeHash?: string | null;
  encryptedRequestMetadata: EncryptedRequestMetadataEnvelope;
  requestManifestSignature: RequestManifestSignatureEnvelope;
  status?: RequestStatus;
  expiresAt: string;
  legalHold?: boolean;
  reminderCadence: ReminderCadence;
  maxReminders?: number;
  nextReminderAt?: string | null;
  items: CreateRequestItemInput[];
  createdAt?: string;
}

export interface SecurePurgeResult {
  request: DocumentRequest;
  purgedStorageKeys: string[];
  purgedSubmissionsCount: number;
}

function mapDocumentRequestRow(row: Record<string, unknown>): DocumentRequest {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    createdByUserId: String(row.created_by_user_id),
    templateId: asNullableString(row.template_id),
    firmKeyVersion: asInt(row.firm_key_version),
    firmKeyFingerprint: String(row.firm_key_fingerprint),
    capabilityTokenHash: asNullableString(row.capability_token_hash),
    passcodeRequired: asBool(row.passcode_required),
    passcodeHash: asNullableString(row.passcode_hash),
    passcodeFailedAttempts: asInt(row.passcode_failed_attempts),
    passcodeLockedUntil: asNullableIso(row.passcode_locked_until),
    encryptedRequestMetadata: asNullableJson<EncryptedRequestMetadataEnvelope>(
      row.encrypted_request_metadata_json,
    ),
    requestManifestSignature: asJson<RequestManifestSignatureEnvelope>(
      row.request_manifest_signature_json,
    ),
    status: String(row.status) as RequestStatus,
    expiresAt: asIso(row.expires_at),
    revokedAt: asNullableIso(row.revoked_at),
    completedAt: asNullableIso(row.completed_at),
    archivedAt: asNullableIso(row.archived_at),
    purgedAt: asNullableIso(row.purged_at),
    legalHold: asBool(row.legal_hold),
    reminderCadence: String(row.reminder_cadence) as ReminderCadence,
    maxReminders: asInt(row.max_reminders),
    remindersSent: asInt(row.reminders_sent),
    nextReminderAt: asNullableIso(row.next_reminder_at),
    createdAt: asIso(row.created_at),
    updatedAt: asIso(row.updated_at),
  };
}

function mapRequestItemRow(row: Record<string, unknown>): RequestItem {
  return {
    id: String(row.id),
    requestId: String(row.request_id),
    workspaceId: String(row.workspace_id),
    sortOrder: asInt(row.sort_order),
    required: asBool(row.required),
    allowMultipleFiles: asBool(row.allow_multiple_files),
    acceptedFormats: asJson<AcceptedFormat[]>(row.accepted_formats_json),
    maxFileSizeMb: asInt(row.max_file_size_mb),
    pdfMinPages: asNullableInt(row.pdf_min_pages),
    pdfMaxPages: asNullableInt(row.pdf_max_pages),
    imageMinWidthPx: asNullableInt(row.image_min_width_px),
    imageMinHeightPx: asNullableInt(row.image_min_height_px),
    status: String(row.status) as RequestItemStatus,
    encryptedReviewNote: asNullableJson<EncryptedReviewNoteEnvelope>(
      row.encrypted_review_note_json,
    ),
    reviewedByUserId: asNullableString(row.reviewed_by_user_id),
    reviewedAt: asNullableIso(row.reviewed_at),
    createdAt: asIso(row.created_at),
    updatedAt: asIso(row.updated_at),
  };
}

const REQUEST_COLS = `
  id, workspace_id, created_by_user_id, template_id, firm_key_version,
  firm_key_fingerprint, capability_token_hash, passcode_required, passcode_hash,
  passcode_failed_attempts, passcode_locked_until, encrypted_request_metadata_json,
  request_manifest_signature_json, status, expires_at, revoked_at, completed_at,
  archived_at, purged_at, legal_hold, reminder_cadence, max_reminders,
  reminders_sent, next_reminder_at, created_at, updated_at
`;

const ITEM_COLS = `
  id, request_id, workspace_id, sort_order, required, allow_multiple_files,
  accepted_formats_json, max_file_size_mb, pdf_min_pages, pdf_max_pages,
  image_min_width_px, image_min_height_px, status, encrypted_review_note_json,
  reviewed_by_user_id, reviewed_at, created_at, updated_at
`;

export async function createRequestWithItems(
  db: DbExecutor,
  input: CreateRequestWithItemsInput,
): Promise<{ request: DocumentRequest; items: RequestItem[] }> {
  const now = input.createdAt ?? nowIso();

  await db.execute(
    `INSERT INTO document_requests (
      id, workspace_id, created_by_user_id, template_id, firm_key_version,
      firm_key_fingerprint, capability_token_hash, passcode_required, passcode_hash,
      passcode_failed_attempts, passcode_locked_until, encrypted_request_metadata_json,
      request_manifest_signature_json, status, expires_at, revoked_at, completed_at,
      archived_at, purged_at, legal_hold, reminder_cadence, max_reminders,
      reminders_sent, next_reminder_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      input.id,
      input.workspaceId,
      input.createdByUserId,
      input.templateId ?? null,
      input.firmKeyVersion,
      input.firmKeyFingerprint,
      input.capabilityTokenHash,
      input.passcodeRequired,
      input.passcodeHash ?? null,
      0,
      null,
      JSON.stringify(input.encryptedRequestMetadata),
      JSON.stringify(input.requestManifestSignature),
      input.status ?? 'ACTIVE',
      input.expiresAt,
      null,
      null,
      null,
      null,
      input.legalHold ?? false,
      input.reminderCadence,
      input.maxReminders ?? 5,
      0,
      input.nextReminderAt ?? null,
      now,
      now,
    ],
  );

  for (const item of input.items) {
    await db.execute(
      `INSERT INTO request_items (
        id, request_id, workspace_id, sort_order, required, allow_multiple_files,
        accepted_formats_json, max_file_size_mb, pdf_min_pages, pdf_max_pages,
        image_min_width_px, image_min_height_px, status, encrypted_review_note_json,
        reviewed_by_user_id, reviewed_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        item.id,
        input.id,
        input.workspaceId,
        item.sortOrder,
        item.required,
        item.allowMultipleFiles,
        JSON.stringify(item.acceptedFormats),
        item.maxFileSizeMb,
        item.pdfMinPages ?? null,
        item.pdfMaxPages ?? null,
        item.imageMinWidthPx ?? null,
        item.imageMinHeightPx ?? null,
        'PENDING_UPLOAD',
        null,
        null,
        null,
        now,
        now,
      ],
    );
  }

  const request = await findRequestById(db, input.id);
  if (!request) {
    throw new Error(`Failed to fetch newly created request "${input.id}"`);
  }
  const items = await listRequestItems(db, input.id);
  return { request, items };
}

export async function findRequestById(
  db: DbExecutor,
  requestId: string,
): Promise<DocumentRequest | null> {
  const row = await db.queryOne(
    `SELECT ${REQUEST_COLS} FROM document_requests WHERE id = ?`,
    [requestId],
  );
  return row ? mapDocumentRequestRow(row) : null;
}

export async function findRequestByIdInWorkspace(
  db: DbExecutor,
  workspaceId: string,
  requestId: string,
): Promise<DocumentRequest | null> {
  const row = await db.queryOne(
    `SELECT ${REQUEST_COLS}
     FROM document_requests
     WHERE id = ? AND workspace_id = ?`,
    [requestId, workspaceId],
  );
  return row ? mapDocumentRequestRow(row) : null;
}

export async function findRequestByCapabilityTokenHash(
  db: DbExecutor,
  capabilityTokenHash: string,
): Promise<DocumentRequest | null> {
  const row = await db.queryOne(
    `SELECT ${REQUEST_COLS}
     FROM document_requests
     WHERE capability_token_hash = ?`,
    [capabilityTokenHash],
  );
  return row ? mapDocumentRequestRow(row) : null;
}

export async function listWorkspaceRequests(
  db: DbExecutor,
  params: {
    workspaceId: string;
    status?: RequestStatus;
    page?: number;
    limit?: number;
  },
): Promise<{ items: DocumentRequest[]; total: number }> {
  const conditions = ['workspace_id = ?'];
  const values: unknown[] = [params.workspaceId];

  if (params.status) {
    conditions.push('status = ?');
    values.push(params.status);
  }

  const whereClause = conditions.join(' AND ');
  const countRow = await db.queryOne<{ total: number | string }>(
    `SELECT COUNT(*) AS total FROM document_requests WHERE ${whereClause}`,
    values,
  );
  const total = countRow ? asInt(countRow.total) : 0;

  const limit = Math.min(Math.max(params.limit ?? 20, 1), 100);
  const page = Math.max(params.page ?? 1, 1);
  const offset = (page - 1) * limit;

  const rows = await db.query(
    `SELECT ${REQUEST_COLS}
     FROM document_requests
     WHERE ${whereClause}
     ORDER BY created_at DESC
     LIMIT ? OFFSET ?`,
    [...values, limit, offset],
  );

  return {
    items: rows.map(mapDocumentRequestRow),
    total,
  };
}

export async function getWorkspaceRequestKpis(
  db: DbExecutor,
  workspaceId: string,
  since30dIso: string = new Date(Date.now() - 30 * 86_400_000).toISOString(),
): Promise<{
  active: number;
  pendingReview: number;
  completed30d: number;
  pqcProtectedPct: number;
}> {
  const activeRow = await db.queryOne<{ total: number | string }>(
    `SELECT COUNT(*) AS total
     FROM document_requests
     WHERE workspace_id = ? AND status IN ('ACTIVE', 'PARTIAL_SUBMISSION', 'REVISION_REQUESTED')`,
    [workspaceId],
  );
  const reviewRow = await db.queryOne<{ total: number | string }>(
    `SELECT COUNT(*) AS total
     FROM document_requests
     WHERE workspace_id = ? AND status = 'IN_REVIEW'`,
    [workspaceId],
  );
  const completedRow = await db.queryOne<{ total: number | string }>(
    `SELECT COUNT(*) AS total
     FROM document_requests
     WHERE workspace_id = ? AND status = 'COMPLETED' AND completed_at >= ?`,
    [workspaceId, since30dIso],
  );

  return {
    active: activeRow ? asInt(activeRow.total) : 0,
    pendingReview: reviewRow ? asInt(reviewRow.total) : 0,
    completed30d: completedRow ? asInt(completedRow.total) : 0,
    pqcProtectedPct: 100,
  };
}

export async function listRequestItems(
  db: DbExecutor,
  requestId: string,
): Promise<RequestItem[]> {
  const rows = await db.query(
    `SELECT ${ITEM_COLS}
     FROM request_items
     WHERE request_id = ?
     ORDER BY sort_order ASC`,
    [requestId],
  );
  return rows.map(mapRequestItemRow);
}

export async function findRequestItemById(
  db: DbExecutor,
  requestId: string,
  itemId: string,
): Promise<RequestItem | null> {
  const row = await db.queryOne(
    `SELECT ${ITEM_COLS}
     FROM request_items
     WHERE id = ? AND request_id = ?`,
    [itemId, requestId],
  );
  return row ? mapRequestItemRow(row) : null;
}

export async function rotateRequestLink(
  db: DbExecutor,
  params: {
    workspaceId: string;
    requestId: string;
    newCapabilityTokenHash: string;
    newEncryptedRequestMetadata: EncryptedRequestMetadataEnvelope;
    newManifestSignature: RequestManifestSignatureEnvelope;
    updatedAt?: string;
  },
): Promise<DocumentRequest | null> {
  const updatedAt = params.updatedAt ?? nowIso();
  const res = await db.execute(
    `UPDATE document_requests
     SET capability_token_hash = ?,
         encrypted_request_metadata_json = ?,
         request_manifest_signature_json = ?,
         passcode_failed_attempts = 0,
         passcode_locked_until = NULL,
         updated_at = ?
     WHERE id = ? AND workspace_id = ? AND status != 'PURGED'`,
    [
      params.newCapabilityTokenHash,
      JSON.stringify(params.newEncryptedRequestMetadata),
      JSON.stringify(params.newManifestSignature),
      updatedAt,
      params.requestId,
      params.workspaceId,
    ],
  );
  if (res.changes === 0) {
    return null;
  }
  return findRequestByIdInWorkspace(db, params.workspaceId, params.requestId);
}

export async function resetPasscodeLock(
  db: DbExecutor,
  params: {
    workspaceId: string;
    requestId: string;
    newPasscodeHash?: string | null;
    updatedAt?: string;
  },
): Promise<DocumentRequest | null> {
  const updatedAt = params.updatedAt ?? nowIso();
  const setPasscode = params.newPasscodeHash !== undefined;

  const sql = setPasscode
    ? `UPDATE document_requests
       SET passcode_failed_attempts = 0,
           passcode_locked_until = NULL,
           passcode_hash = ?,
           passcode_required = ?,
           updated_at = ?
       WHERE id = ? AND workspace_id = ? AND status != 'PURGED'`
    : `UPDATE document_requests
       SET passcode_failed_attempts = 0,
           passcode_locked_until = NULL,
           updated_at = ?
       WHERE id = ? AND workspace_id = ? AND status != 'PURGED'`;

  const args = setPasscode
    ? [
        params.newPasscodeHash ?? null,
        params.newPasscodeHash ? true : false,
        updatedAt,
        params.requestId,
        params.workspaceId,
      ]
    : [updatedAt, params.requestId, params.workspaceId];

  const res = await db.execute(sql, args);
  if (res.changes === 0) {
    return null;
  }
  return findRequestByIdInWorkspace(db, params.workspaceId, params.requestId);
}

export async function incrementPasscodeFailure(
  db: DbExecutor,
  params: {
    requestId: string;
    maxAttempts?: number;
    lockDurationMs?: number;
    now?: Date;
  },
): Promise<{ request: DocumentRequest | null; newlyLocked: boolean }> {
  const maxAttempts = params.maxAttempts ?? 10;
  const lockDurationMs = params.lockDurationMs ?? 15 * 60 * 1000;
  const nowDate = params.now ?? new Date();
  const nowStr = nowDate.toISOString();

  const existing = await findRequestById(db, params.requestId);
  if (!existing) {
    return { request: null, newlyLocked: false };
  }

  const nextAttempts = existing.passcodeFailedAttempts + 1;
  const shouldLock = nextAttempts >= maxAttempts;
  const lockedUntil = shouldLock
    ? new Date(nowDate.getTime() + lockDurationMs).toISOString()
    : existing.passcodeLockedUntil;

  await db.execute(
    `UPDATE document_requests
     SET passcode_failed_attempts = ?,
         passcode_locked_until = ?,
         updated_at = ?
     WHERE id = ?`,
    [nextAttempts, lockedUntil, nowStr, params.requestId],
  );

  const updated = await findRequestById(db, params.requestId);
  return {
    request: updated,
    newlyLocked: shouldLock && existing.passcodeFailedAttempts < maxAttempts,
  };
}

export async function clearPasscodeFailuresOnSuccess(
  db: DbExecutor,
  requestId: string,
  updatedAt: string = nowIso(),
): Promise<void> {
  await db.execute(
    `UPDATE document_requests
     SET passcode_failed_attempts = 0,
         passcode_locked_until = NULL,
         updated_at = ?
     WHERE id = ?`,
    [updatedAt, requestId],
  );
}

export async function revokeRequest(
  db: DbExecutor,
  params: {
    workspaceId: string;
    requestId: string;
    revokedAt?: string;
  },
): Promise<DocumentRequest | null> {
  const revokedAt = params.revokedAt ?? nowIso();
  const res = await db.execute(
    `UPDATE document_requests
     SET status = 'REVOKED',
         revoked_at = ?,
         next_reminder_at = NULL,
         updated_at = ?
     WHERE id = ? AND workspace_id = ? AND status != 'PURGED'`,
    [revokedAt, revokedAt, params.requestId, params.workspaceId],
  );
  if (res.changes === 0) {
    return null;
  }

  await db.execute(
    `UPDATE portal_sessions SET revoked_at = ? WHERE request_id = ? AND revoked_at IS NULL`,
    [revokedAt, params.requestId],
  );

  return findRequestByIdInWorkspace(db, params.workspaceId, params.requestId);
}

export async function updateRequestExpiry(
  db: DbExecutor,
  params: {
    workspaceId: string;
    requestId: string;
    expiresAt: string;
    status?: RequestStatus;
    updatedAt?: string;
  },
): Promise<DocumentRequest | null> {
  const updatedAt = params.updatedAt ?? nowIso();
  const sql = params.status
    ? `UPDATE document_requests
       SET expires_at = ?, status = ?, updated_at = ?
       WHERE id = ? AND workspace_id = ?`
    : `UPDATE document_requests
       SET expires_at = ?, updated_at = ?
       WHERE id = ? AND workspace_id = ?`;

  const args = params.status
    ? [params.expiresAt, params.status, updatedAt, params.requestId, params.workspaceId]
    : [params.expiresAt, updatedAt, params.requestId, params.workspaceId];

  const res = await db.execute(sql, args);
  if (res.changes === 0) {
    return null;
  }
  return findRequestByIdInWorkspace(db, params.workspaceId, params.requestId);
}

export async function updateRequestStatus(
  db: DbExecutor,
  params: {
    workspaceId: string;
    requestId: string;
    status: RequestStatus;
    completedAt?: string | null;
    archivedAt?: string | null;
    nextReminderAt?: string | null;
    updatedAt?: string;
  },
): Promise<DocumentRequest | null> {
  const updatedAt = params.updatedAt ?? nowIso();
  const sets = ['status = ?', 'updated_at = ?'];
  const args: unknown[] = [params.status, updatedAt];

  if (params.completedAt !== undefined) {
    sets.push('completed_at = ?');
    args.push(params.completedAt);
  }
  if (params.archivedAt !== undefined) {
    sets.push('archived_at = ?');
    args.push(params.archivedAt);
  }
  if (params.nextReminderAt !== undefined) {
    sets.push('next_reminder_at = ?');
    args.push(params.nextReminderAt);
  }

  args.push(params.requestId, params.workspaceId);

  const res = await db.execute(
    `UPDATE document_requests SET ${sets.join(', ')} WHERE id = ? AND workspace_id = ?`,
    args,
  );
  if (res.changes === 0) {
    return null;
  }
  return findRequestByIdInWorkspace(db, params.workspaceId, params.requestId);
}

export async function updateRequestItemStatus(
  db: DbExecutor,
  params: {
    requestId: string;
    itemId: string;
    status: RequestItemStatus;
    updatedAt?: string;
  },
): Promise<RequestItem | null> {
  const updatedAt = params.updatedAt ?? nowIso();
  const res = await db.execute(
    `UPDATE request_items
     SET status = ?, updated_at = ?
     WHERE id = ? AND request_id = ?`,
    [params.status, updatedAt, params.itemId, params.requestId],
  );
  if (res.changes === 0) {
    return null;
  }
  return findRequestItemById(db, params.requestId, params.itemId);
}

export async function updateRequestItemReview(
  db: DbExecutor,
  params: {
    workspaceId: string;
    requestId: string;
    itemId: string;
    status: 'APPROVED' | 'REJECTED' | 'REVISION_REQUESTED';
    encryptedReviewNote: EncryptedReviewNoteEnvelope | null;
    reviewedByUserId: string;
    reviewedAt?: string;
  },
): Promise<RequestItem | null> {
  const reviewedAt = params.reviewedAt ?? nowIso();
  const res = await db.execute(
    `UPDATE request_items
     SET status = ?,
         encrypted_review_note_json = ?,
         reviewed_by_user_id = ?,
         reviewed_at = ?,
         updated_at = ?
     WHERE id = ? AND request_id = ? AND workspace_id = ?`,
    [
      params.status,
      params.encryptedReviewNote ? JSON.stringify(params.encryptedReviewNote) : null,
      params.reviewedByUserId,
      reviewedAt,
      reviewedAt,
      params.itemId,
      params.requestId,
      params.workspaceId,
    ],
  );
  if (res.changes === 0) {
    return null;
  }
  return findRequestItemById(db, params.requestId, params.itemId);
}

export async function listDueReminderRequests(
  db: DbExecutor,
  now: string = nowIso(),
): Promise<DocumentRequest[]> {
  const rows = await db.query(
    `SELECT ${REQUEST_COLS}
     FROM document_requests
     WHERE status IN ('ACTIVE', 'PARTIAL_SUBMISSION', 'REVISION_REQUESTED')
       AND reminder_cadence != 'OFF'
       AND reminders_sent < max_reminders
       AND next_reminder_at IS NOT NULL
       AND next_reminder_at <= ?
       AND expires_at > ?
     ORDER BY next_reminder_at ASC`,
    [now, now],
  );
  return rows.map(mapDocumentRequestRow);
}

export async function markReminderSent(
  db: DbExecutor,
  params: {
    requestId: string;
    nextReminderAt: string | null;
    updatedAt?: string;
  },
): Promise<void> {
  const updatedAt = params.updatedAt ?? nowIso();
  await db.execute(
    `UPDATE document_requests
     SET reminders_sent = reminders_sent + 1,
         next_reminder_at = ?,
         updated_at = ?
     WHERE id = ?`,
    [params.nextReminderAt, updatedAt, params.requestId],
  );
}

/**
 * Cryptographic & metadata purge inside an active transaction.
 * Nulls capability_token_hash, passcode_hash, encrypted_request_metadata_json,
 * encrypted_review_note_json, storage_object_key, and encrypted_item_metadata_json,
 * sets status = 'PURGED' and purged_at, while preserving submission_receipts tombstones.
 */
export async function securePurgeRequestInTx(
  tx: DbExecutor,
  params: {
    workspaceId: string;
    requestId: string;
    purgedAt?: string;
  },
): Promise<SecurePurgeResult | null> {
  const existing = await findRequestByIdInWorkspace(
    tx,
    params.workspaceId,
    params.requestId,
  );
  if (!existing) {
    return null;
  }

  const purgedAt = params.purgedAt ?? nowIso();

  const subRows = await tx.query<{ storage_object_key: string | null }>(
    `SELECT storage_object_key
     FROM submissions
     WHERE request_id = ? AND workspace_id = ?`,
    [params.requestId, params.workspaceId],
  );

  const purgedStorageKeys = subRows
    .map((r) => r.storage_object_key)
    .filter((k): k is string => typeof k === 'string' && k.length > 0);

  await tx.execute(
    `UPDATE document_requests
     SET capability_token_hash = NULL,
         passcode_hash = NULL,
         passcode_failed_attempts = 0,
         passcode_locked_until = NULL,
         encrypted_request_metadata_json = NULL,
         status = 'PURGED',
         purged_at = ?,
         next_reminder_at = NULL,
         updated_at = ?
     WHERE id = ? AND workspace_id = ?`,
    [purgedAt, purgedAt, params.requestId, params.workspaceId],
  );

  await tx.execute(
    `UPDATE request_items
     SET status = 'PURGED',
         encrypted_review_note_json = NULL,
         updated_at = ?
     WHERE request_id = ? AND workspace_id = ?`,
    [purgedAt, params.requestId, params.workspaceId],
  );

  const subUpdate = await tx.execute(
    `UPDATE submissions
     SET storage_object_key = NULL,
         encrypted_item_metadata_json = NULL,
         purged_at = ?
     WHERE request_id = ? AND workspace_id = ?`,
    [purgedAt, params.requestId, params.workspaceId],
  );

  await tx.execute(
    `UPDATE portal_sessions
     SET revoked_at = ?
     WHERE request_id = ? AND revoked_at IS NULL`,
    [purgedAt, params.requestId],
  );

  const updated = await findRequestByIdInWorkspace(
    tx,
    params.workspaceId,
    params.requestId,
  );
  if (!updated) {
    throw new Error(`Failed to reload purged request "${params.requestId}"`);
  }

  return {
    request: updated,
    purgedStorageKeys,
    purgedSubmissionsCount: subUpdate.changes,
  };
}

export async function securePurgeRequest(
  db: DbClient,
  params: {
    workspaceId: string;
    requestId: string;
    purgedAt?: string;
  },
): Promise<SecurePurgeResult | null> {
  return db.transaction((tx) => securePurgeRequestInTx(tx, params));
}
