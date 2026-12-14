import type { NextRequest } from 'next/server';
import {
  ENVELOPE_VERSIONS,
  ITEM_ID_REGEX,
  SUBMISSION_ID_REGEX,
  canonicalizeJsonBytes,
  parseFileEnvelopeHeader,
  sha256Hex as cryptoSha256Hex,
  type ReceiptPayload,
  type SignedReceiptEnvelope,
} from '@/lib/crypto';
import {
  billingRepo,
  getDb,
  prefixedUlid,
  receiptsRepo,
  requestsRepo,
  submissionsRepo,
} from '@/lib/db';
import type { EncryptedItemMetadataEnvelope, RequestStatus } from '@/lib/db/types';
import {
  HEX_64_REGEX,
  buildBlobObjectKey,
  checkRateLimit,
  encryptedSubmissionMetadataSchema,
  getClientIp,
  getStorageAdapter,
  jsonError,
  jsonOk,
  recordAuditEventInTx,
  sanitizeSubmissionForPortal,
  sha256HexServer,
  signReceiptStage1,
  verifyPortalCookie,
} from '@/lib/server';
import { resolvePortalRequest } from '@/lib/server/portal-helpers';

export const dynamic = 'force-dynamic';

const MAX_FILES_PER_MULTI_ITEM = 5;
const ENVELOPE_OVERHEAD_BYTES = 131_072; // 128 KiB header/chunk overhead allowance

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ token: string }> },
) {
  const { token } = await context.params;
  const db = await getDb();
  const ip = getClientIp(req);

  const rl = await checkRateLimit(db, {
    key: `portal_submit:${ip}`,
    maxAttempts: 20,
    windowSec: 60,
    lockoutSec: 60,
  });
  if (!rl.allowed) {
    return jsonError(
      429,
      'RATE_LIMIT_EXCEEDED',
      'Too many submission uploads. Please wait a moment.',
      { retryAfterSec: rl.retryAfterSec },
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const resolved = await resolvePortalRequest(db, token);
  if (!resolved.ok) {
    return resolved.response;
  }

  const { request, workspace, allowUploads } = resolved;
  if (!allowUploads) {
    return jsonError(
      409,
      'REQUEST_CLOSED',
      `Uploads are disabled because this request is ${request.status}.`,
    );
  }

  if (request.passcodeRequired) {
    const cookieValid = await verifyPortalCookie(db, req, request.id);
    if (!cookieValid) {
      return jsonError(
        401,
        'PORTAL_LOCKED',
        'Valid portal passcode session is required before uploading.',
      );
    }
  }

  let form: FormData;
  try {
    form = await req.formData();
  } catch {
    return jsonError(
      400,
      'INVALID_MULTIPART',
      'Request body must be valid multipart/form-data.',
    );
  }

  const submissionId = form.get('submissionId');
  const itemId = form.get('itemId');
  const encryptedBlob = form.get('encryptedBlob');
  const metadataJson = form.get('metadataJson');
  const ciphertextSha256 = form.get('ciphertextSha256');
  const metadataSha256 = form.get('metadataSha256');
  const saltedPlaintextCommitment = form.get('saltedPlaintextCommitment');

  if (
    typeof submissionId !== 'string' ||
    !SUBMISSION_ID_REGEX.test(submissionId) ||
    typeof itemId !== 'string' ||
    !ITEM_ID_REGEX.test(itemId) ||
    typeof metadataJson !== 'string' ||
    typeof ciphertextSha256 !== 'string' ||
    !HEX_64_REGEX.test(ciphertextSha256) ||
    typeof metadataSha256 !== 'string' ||
    !HEX_64_REGEX.test(metadataSha256) ||
    typeof saltedPlaintextCommitment !== 'string' ||
    !HEX_64_REGEX.test(saltedPlaintextCommitment) ||
    !(encryptedBlob instanceof Blob)
  ) {
    return jsonError(
      400,
      'VALIDATION_ERROR',
      'Missing or malformed submission multipart fields.',
    );
  }

  const item = await requestsRepo.findRequestItemById(db, request.id, itemId);
  if (!item) {
    return jsonError(404, 'ITEM_NOT_FOUND', 'Requested checklist item not found.');
  }

  if (item.status === 'APPROVED' || item.status === 'PURGED') {
    return jsonError(
      409,
      'ITEM_ALREADY_APPROVED',
      `Cannot upload to item in ${item.status} status.`,
    );
  }

  const existingCount = await submissionsRepo.countSubmissionsForItem(db, itemId);
  if (item.allowMultipleFiles) {
    if (existingCount >= MAX_FILES_PER_MULTI_ITEM) {
      return jsonError(
        409,
        'MAX_FILES_REACHED',
        `Maximum of ${MAX_FILES_PER_MULTI_ITEM} files allowed for this item.`,
      );
    }
  } else if (item.status === 'SUBMITTED' || item.status === 'UNDER_PREVIEW') {
    return jsonError(
      409,
      'MAX_FILES_REACHED',
      'This single-file item already has an active submission awaiting review.',
    );
  }

  const dupSubmission = await submissionsRepo.findSubmissionById(db, submissionId);
  if (dupSubmission) {
    return jsonError(
      409,
      'DUPLICATE_SUBMISSION_ID',
      'submissionId already exists.',
    );
  }

  const maxAllowedBytes = item.maxFileSizeMb * 1024 * 1024 + ENVELOPE_OVERHEAD_BYTES;
  if (encryptedBlob.size > maxAllowedBytes) {
    return jsonError(
      400,
      'FILE_TOO_LARGE',
      `Encrypted blob exceeds maximum allowed size for this item (${item.maxFileSizeMb} MB).`,
    );
  }

  const quota = await billingRepo.getWorkspaceQuota(db, workspace.id);
  if (quota.usedBytes + encryptedBlob.size > quota.limitBytes) {
    return jsonError(
      402,
      'STORAGE_QUOTA_EXCEEDED',
      'This firm has run out of storage space, so your file could not be uploaded. Please let them know. Nothing was lost on your side.',
    );
  }

  const blobBytes = new Uint8Array(await encryptedBlob.arrayBuffer());
  if (blobBytes.byteLength > maxAllowedBytes) {
    return jsonError(
      400,
      'FILE_TOO_LARGE',
      `Encrypted blob exceeds maximum allowed size for this item (${item.maxFileSizeMb} MB).`,
    );
  }

  let parsedEnvelopeHeader: ReturnType<typeof parseFileEnvelopeHeader>;
  try {
    parsedEnvelopeHeader = parseFileEnvelopeHeader(blobBytes);
  } catch (err) {
    return jsonError(
      400,
      'INVALID_ENVELOPE_HEADER',
      err instanceof Error ? err.message : 'Invalid .cipherintake.enc binary header.',
    );
  }

  if (
    parsedEnvelopeHeader.header.requestId !== request.id ||
    parsedEnvelopeHeader.header.itemId !== itemId ||
    parsedEnvelopeHeader.header.submissionId !== submissionId ||
    parsedEnvelopeHeader.header.firmKeyFingerprint !== request.firmKeyFingerprint
  ) {
    return jsonError(
      400,
      'ENVELOPE_CONTEXT_MISMATCH',
      '.cipherintake.enc header IDs or firmKeyFingerprint do not match this submission.',
    );
  }

  const computedCiphertextSha256 = sha256HexServer(blobBytes);
  if (computedCiphertextSha256 !== ciphertextSha256) {
    return jsonError(
      400,
      'CIPHERTEXT_HASH_MISMATCH',
      'Uploaded ciphertext SHA-256 does not match ciphertextSha256.',
    );
  }

  let rawMetaObj: unknown;
  try {
    rawMetaObj = JSON.parse(metadataJson);
  } catch {
    return jsonError(400, 'INVALID_METADATA_JSON', 'metadataJson must be valid JSON.');
  }

  const metaValidation = encryptedSubmissionMetadataSchema.safeParse(rawMetaObj);
  if (!metaValidation.success) {
    return jsonError(
      400,
      'INVALID_SUBMISSION_METADATA',
      'SUBMISSION_META envelope failed validation.',
      metaValidation.error.issues,
    );
  }

  const parsedMeta = metaValidation.data;
  if (
    parsedMeta.requestId !== request.id ||
    parsedMeta.itemId !== itemId ||
    parsedMeta.submissionId !== submissionId ||
    parsedMeta.firmKeyFingerprint !== request.firmKeyFingerprint
  ) {
    return jsonError(
      400,
      'METADATA_CONTEXT_MISMATCH',
      'SUBMISSION_META context does not match request, item, submission, or firm key.',
    );
  }

  const rawMetaSha = sha256HexServer(Buffer.from(metadataJson, 'utf8'));
  const canonicalMetaSha = cryptoSha256Hex(canonicalizeJsonBytes(rawMetaObj));
  if (rawMetaSha !== metadataSha256 && canonicalMetaSha !== metadataSha256) {
    return jsonError(
      400,
      'METADATA_HASH_MISMATCH',
      'metadataSha256 does not match metadataJson.',
    );
  }

  const storageObjectKey = buildBlobObjectKey(workspace.id, submissionId);
  const storage = getStorageAdapter();
  await storage.putEncryptedBlob(storageObjectKey, blobBytes);

  try {
    const submittedAt = new Date().toISOString();
    const receiptId = prefixedUlid('rcpt');

    const txResult = await db.transaction(async (tx) => {
      const version = await submissionsRepo.getNextSubmissionVersionForItem(tx, itemId);

      const auditEntry = await recordAuditEventInTx(tx, {
        workspaceId: workspace.id,
        eventType: 'SUBMISSION_UPLOADED',
        actorType: 'CLIENT',
        actorId: 'client_portal',
        requestId: request.id,
        payload: {
          requestId: request.id,
          itemId,
          submissionId,
          receiptId,
          version,
          encryptedBytes: blobBytes.byteLength,
          ciphertextSha256,
          metadataSha256,
          saltedPlaintextCommitment,
        },
        createdAt: submittedAt,
      });

      const receiptPayload: ReceiptPayload = {
        receiptId,
        issuedAt: submittedAt,
        firmId: workspace.id,
        firmKeyFingerprint: request.firmKeyFingerprint,
        requestId: request.id,
        items: [
          {
            itemId,
            submissionId,
            submittedAt,
            ciphertextSha256,
            metadataSha256,
            saltedPlaintextCommitment,
            encryptedBytes: blobBytes.byteLength,
          },
        ],
        serverAnchor: {
          auditSequence: auditEntry.sequence,
          auditEntryHash: auditEntry.entryHash,
        },
      };

      const intakeAttestation = signReceiptStage1(receiptPayload);

      const submission = await submissionsRepo.createSubmission(tx, {
        id: submissionId,
        requestId: request.id,
        itemId,
        workspaceId: workspace.id,
        version,
        firmKeyVersion: request.firmKeyVersion,
        firmKeyFingerprint: request.firmKeyFingerprint,
        storageObjectKey,
        encryptedBytes: blobBytes.byteLength,
        ciphertextSha256,
        metadataSha256,
        saltedPlaintextCommitment,
        encryptedItemMetadata: parsedMeta as EncryptedItemMetadataEnvelope,
        receiptId,
        submittedAt,
      });

      const receiptRow = await receiptsRepo.createSubmissionReceipt(tx, {
        id: receiptId,
        workspaceId: workspace.id,
        requestId: request.id,
        itemId,
        submissionId,
        stage: 'INTAKE_ATTESTATION',
        receiptPayload,
        intakeAttestation:
          intakeAttestation as unknown as Parameters<
            typeof receiptsRepo.createSubmissionReceipt
          >[1]['intakeAttestation'],
        auditSequence: auditEntry.sequence,
        auditEntryHash: auditEntry.entryHash,
        issuedAt: submittedAt,
      });

      await requestsRepo.updateRequestItemStatus(tx, {
        requestId: request.id,
        itemId,
        status: 'SUBMITTED',
        updatedAt: submittedAt,
      });

      const allItems = await requestsRepo.listRequestItems(tx, request.id);
      const allRequiredSatisfied = allItems
        .filter((it) => it.required)
        .every(
          (it) =>
            it.status === 'SUBMITTED' ||
            it.status === 'UNDER_PREVIEW' ||
            it.status === 'APPROVED',
        );

      const nextRequestStatus: RequestStatus = allRequiredSatisfied
        ? 'IN_REVIEW'
        : 'PARTIAL_SUBMISSION';

      await requestsRepo.updateRequestStatus(tx, {
        workspaceId: workspace.id,
        requestId: request.id,
        status: nextRequestStatus,
        updatedAt: submittedAt,
      });

      return { submission, receiptRow, nextRequestStatus };
    });

    const signedReceipt: SignedReceiptEnvelope = {
      version: ENVELOPE_VERSIONS.RECEIPT,
      receiptId: txResult.receiptRow.id,
      stage: txResult.receiptRow.stage,
      payload: txResult.receiptRow.receiptPayload,
      intakeAttestation:
        txResult.receiptRow
          .intakeAttestation as unknown as SignedReceiptEnvelope['intakeAttestation'],
    };

    return jsonOk(
      {
        submission: sanitizeSubmissionForPortal(txResult.submission),
        itemStatus: 'SUBMITTED' as const,
        requestStatus: txResult.nextRequestStatus,
        receipt: signedReceipt,
      },
      201,
    );
  } catch (err) {
    await storage.deleteEncryptedBlob(storageObjectKey, false).catch(() => {});
    throw err;
  }
}
