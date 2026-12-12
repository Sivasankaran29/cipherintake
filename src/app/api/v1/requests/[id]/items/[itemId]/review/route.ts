import type { NextRequest } from 'next/server';
import {
  base64ToBytes,
  buildFirmCountersigPreimage,
  verifyHybridSignature,
} from '@/lib/crypto';
import { receiptsRepo, requestsRepo, vaultsRepo } from '@/lib/db';
import type {
  HybridSignatureBlock,
  RequestStatus,
  SubmissionReceipt,
} from '@/lib/db/types';
import {
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  reviewItemSchema,
  sanitizeRequestForFirm,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string; itemId: string }> },
) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { id, itemId } = await context.params;
  const parsed = await parseJsonBody(req, reviewItemSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { db, user, workspace } = auth;
  const { decision, encryptedReviewNote, countersignedReceipts } = parsed.data;

  const request = await requestsRepo.findRequestByIdInWorkspace(db, workspace.id, id);
  if (!request) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }
  if (
    request.status === 'PURGED' ||
    request.status === 'REVOKED' ||
    request.status === 'ARCHIVED'
  ) {
    return jsonError(
      409,
      'REQUEST_TERMINAL_STATUS',
      `Cannot review items when request is ${request.status}.`,
    );
  }

  const item = await requestsRepo.findRequestItemById(db, id, itemId);
  if (!item) {
    return jsonError(404, 'ITEM_NOT_FOUND', 'Request item not found.');
  }

  if (
    (decision === 'REJECTED' || decision === 'REVISION_REQUESTED') &&
    !encryptedReviewNote
  ) {
    return jsonError(
      400,
      'MISSING_ENCRYPTED_REVIEW_NOTE',
      'encryptedReviewNote is required when rejecting or requesting a revision.',
    );
  }

  if (encryptedReviewNote) {
    if (
      (encryptedReviewNote.requestId && encryptedReviewNote.requestId !== id) ||
      (encryptedReviewNote.itemId && encryptedReviewNote.itemId !== itemId)
    ) {
      return jsonError(
        400,
        'REVIEW_NOTE_CONTEXT_MISMATCH',
        'encryptedReviewNote requestId or itemId does not match.',
      );
    }
  }

  const verifiedCountersigs: Array<{
    receiptId: string;
    firmCountersignature: HybridSignatureBlock;
    reviewedAt: string;
  }> = [];

  if (countersignedReceipts && countersignedReceipts.length > 0) {
    const firmVault = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
    if (!firmVault) {
      return jsonError(
        409,
        'VAULT_NOT_INITIALIZED',
        'Workspace vault is not initialized.',
      );
    }

    for (const entry of countersignedReceipts) {
      const receipt = await receiptsRepo.findReceiptForRequest(
        db,
        id,
        entry.receiptId,
      );
      if (!receipt || receipt.itemId !== itemId) {
        return jsonError(
          404,
          'RECEIPT_NOT_FOUND',
          `Receipt "${entry.receiptId}" not found for item "${itemId}".`,
        );
      }

      const keyVer = firmVault.publicKeyVersions.find(
        (v) => v.firmKeyFingerprint === receipt.receiptPayload.firmKeyFingerprint,
      );
      if (!keyVer) {
        return jsonError(
          400,
          'FIRM_KEY_NOT_FOUND',
          'Matching Firm public key version not found for receipt.',
        );
      }

      const fc = entry.firmCountersignature;
      if (
        fc.firmKeyFingerprint !== receipt.receiptPayload.firmKeyFingerprint ||
        fc.publicKeys.mldsa65PkB64 !== keyVer.mldsa65PkB64 ||
        fc.publicKeys.ed25519PkB64 !== keyVer.ed25519PkB64
      ) {
        return jsonError(
          400,
          'COUNTERSIGNATURE_KEY_MISMATCH',
          'Countersignature public keys do not match the receipt firmKeyFingerprint.',
        );
      }

      const preimage = buildFirmCountersigPreimage({
        payload: receipt.receiptPayload,
        reviewedAt: fc.reviewedAt,
        decision: fc.decision,
      });

      const validSig = verifyHybridSignature(
        preimage,
        base64ToBytes(fc.signatures.mlDsa65B64),
        base64ToBytes(fc.signatures.ed25519B64),
        base64ToBytes(keyVer.mldsa65PkB64),
        base64ToBytes(keyVer.ed25519PkB64),
      );

      if (!validSig) {
        return jsonError(
          400,
          'INVALID_COUNTERSIGNATURE',
          `Hybrid countersignature verification failed for receipt "${entry.receiptId}".`,
        );
      }

      verifiedCountersigs.push({
        receiptId: entry.receiptId,
        firmCountersignature: fc as unknown as HybridSignatureBlock,
        reviewedAt: fc.reviewedAt,
      });
    }
  }

  const nowIso = new Date().toISOString();
  const auditEventType =
    decision === 'APPROVED'
      ? 'ITEM_APPROVED'
      : decision === 'REJECTED'
        ? 'ITEM_REJECTED'
        : 'ITEM_REVISION_REQUESTED';

  const result = await db.transaction(async (tx) => {
    const updatedItem = await requestsRepo.updateRequestItemReview(tx, {
      workspaceId: workspace.id,
      requestId: id,
      itemId,
      status: decision,
      encryptedReviewNote: encryptedReviewNote ?? null,
      reviewedByUserId: user.id,
      reviewedAt: nowIso,
    });
    if (!updatedItem) {
      throw new Error(`Failed to update review for item "${itemId}"`);
    }

    const updatedReceipts: SubmissionReceipt[] = [];
    for (const cs of verifiedCountersigs) {
      const updatedRec = await receiptsRepo.countersignReceipt(tx, {
        workspaceId: workspace.id,
        requestId: id,
        receiptId: cs.receiptId,
        firmCountersignature: cs.firmCountersignature,
        countersignedAt: cs.reviewedAt,
      });
      if (updatedRec) {
        updatedReceipts.push(updatedRec);
      }
    }

    const allItems = await requestsRepo.listRequestItems(tx, id);
    let nextStatus: RequestStatus = request.status;
    if (
      allItems.some(
        (it) => it.status === 'REJECTED' || it.status === 'REVISION_REQUESTED',
      )
    ) {
      nextStatus = 'REVISION_REQUESTED';
    } else if (
      allItems.some(
        (it) =>
          it.status === 'SUBMITTED' ||
          it.status === 'UNDER_PREVIEW' ||
          it.status === 'APPROVED',
      )
    ) {
      nextStatus = 'IN_REVIEW';
    }

    const updatedRequest =
      (await requestsRepo.updateRequestStatus(tx, {
        workspaceId: workspace.id,
        requestId: id,
        status: nextStatus,
        updatedAt: nowIso,
      })) ?? request;

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: auditEventType,
      actorType: user.role,
      actorId: user.id,
      requestId: id,
      payload: {
        requestId: id,
        itemId,
        decision,
        countersignedReceiptIds: updatedReceipts.map((r) => r.id),
      },
      createdAt: nowIso,
    });

    return { updatedItem, updatedRequest, updatedReceipts };
  });

  return jsonOk({
    item: result.updatedItem,
    request: sanitizeRequestForFirm(result.updatedRequest),
    updatedReceipts: result.updatedReceipts,
  });
}
