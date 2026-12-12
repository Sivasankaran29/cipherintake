import type { NextRequest } from 'next/server';
import { requestsRepo } from '@/lib/db';
import {
  getStorageAdapter,
  jsonError,
  jsonOk,
  parseJsonBody,
  purgeRequestSchema,
  recordAuditEventInTx,
  requireAuth,
  sanitizeRequestForFirm,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const auth = await requireAuth(req, { roles: ['OWNER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await parseJsonBody(req, purgeRequestSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  if (parsed.data.confirmationPhrase !== 'PURGE REQUEST') {
    return jsonError(
      400,
      'INVALID_CONFIRMATION_PHRASE',
      'Confirmation phrase must exactly match "PURGE REQUEST".',
    );
  }

  const { id } = await context.params;
  const { db, user, workspace } = auth;

  const existing = await requestsRepo.findRequestByIdInWorkspace(db, workspace.id, id);
  if (!existing) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }
  if (existing.legalHold || workspace.legalHoldOverride) {
    return jsonError(
      409,
      'LEGAL_HOLD_ACTIVE',
      'Cryptographic purge is blocked because a legal hold is active.',
    );
  }
  if (existing.status === 'PURGED') {
    return jsonError(
      409,
      'ALREADY_PURGED',
      'This document request has already been cryptographically purged.',
    );
  }

  const nowIso = new Date().toISOString();
  const purgeResult = await db.transaction(async (tx) => {
    const res = await requestsRepo.securePurgeRequestInTx(tx, {
      workspaceId: workspace.id,
      requestId: id,
      purgedAt: nowIso,
    });
    if (!res) {
      return null;
    }

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'PURGE_EXECUTED',
      actorType: 'OWNER',
      actorId: user.id,
      requestId: id,
      payload: {
        requestId: id,
        purgedSubmissionsCount: res.purgedSubmissionsCount,
      },
      createdAt: nowIso,
    });

    return res;
  });

  if (!purgeResult) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }

  const storage = getStorageAdapter();
  for (const objectKey of purgeResult.purgedStorageKeys) {
    await storage.deleteEncryptedBlob(objectKey, true);
  }

  return jsonOk({
    request: sanitizeRequestForFirm(purgeResult.request),
    purgedSubmissionsCount: purgeResult.purgedSubmissionsCount,
  });
}
