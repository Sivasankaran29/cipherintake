import type { NextRequest } from 'next/server';
import { requestsRepo, submissionsRepo } from '@/lib/db';
import type { RequestStatus } from '@/lib/db/types';
import {
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  sanitizeRequestForFirm,
  updateExpirySchema,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

const TERMINAL_EXPIRY_STATUSES = new Set<RequestStatus>([
  'COMPLETED',
  'ARCHIVED',
  'PURGED',
  'REVOKED',
]);

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { id } = await context.params;
  const { db, user, workspace } = auth;

  const existing = await requestsRepo.findRequestByIdInWorkspace(db, workspace.id, id);
  if (!existing) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }
  if (TERMINAL_EXPIRY_STATUSES.has(existing.status)) {
    return jsonError(
      409,
      'REQUEST_TERMINAL_STATUS',
      `Cannot update expiry for request in ${existing.status} status.`,
    );
  }

  const parsed = await parseJsonBody(req, updateExpirySchema, 422);
  if (!parsed.ok) {
    return parsed.response;
  }

  const now = new Date();
  const expiresMs = Date.parse(parsed.data.expiresAt);
  const maxExpiryMs = now.getTime() + 180 * 86_400_000;
  if (Number.isNaN(expiresMs) || expiresMs <= now.getTime() || expiresMs > maxExpiryMs) {
    return jsonError(
      422,
      'INVALID_EXPIRY_DATE',
      'expiresAt must be a valid future ISO timestamp within 180 days.',
    );
  }

  let nextStatus: RequestStatus | undefined;
  if (existing.status === 'EXPIRED') {
    const subs = await submissionsRepo.listSubmissionsForRequest(db, id);
    nextStatus = subs.length > 0 ? 'PARTIAL_SUBMISSION' : 'ACTIVE';
  }

  const nowIso = now.toISOString();
  const updated = await db.transaction(async (tx) => {
    const next = await requestsRepo.updateRequestExpiry(tx, {
      workspaceId: workspace.id,
      requestId: id,
      expiresAt: parsed.data.expiresAt,
      status: nextStatus,
      updatedAt: nowIso,
    });
    if (!next) {
      return null;
    }

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'REQUEST_EXPIRY_UPDATED',
      actorType: user.role,
      actorId: user.id,
      requestId: id,
      payload: {
        requestId: id,
        expiresAt: parsed.data.expiresAt,
      },
      createdAt: nowIso,
    });

    return next;
  });

  if (!updated) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }

  return jsonOk({ request: sanitizeRequestForFirm(updated) });
}
