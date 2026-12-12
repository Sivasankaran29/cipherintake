import type { NextRequest } from 'next/server';
import { requestsRepo } from '@/lib/db';
import {
  jsonError,
  jsonOk,
  recordAuditEventInTx,
  requireAuth,
  sanitizeRequestForFirm,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(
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
  if (
    existing.status === 'PURGED' ||
    existing.status === 'REVOKED' ||
    existing.status === 'ARCHIVED' ||
    existing.status === 'EXPIRED'
  ) {
    return jsonError(
      409,
      'INVALID_STATUS_TRANSITION',
      `Cannot complete request in ${existing.status} status.`,
    );
  }

  const items = await requestsRepo.listRequestItems(db, id);
  const unapprovedRequired = items.filter(
    (item) => item.required && item.status !== 'APPROVED',
  );
  if (unapprovedRequired.length > 0) {
    return jsonError(
      409,
      'REQUIRED_ITEMS_UNAPPROVED',
      'All required items must be approved before completing the request.',
      {
        unapprovedItemIds: unapprovedRequired.map((i) => i.id),
      },
    );
  }

  const nowIso = new Date().toISOString();
  const updated = await db.transaction(async (tx) => {
    const next = await requestsRepo.updateRequestStatus(tx, {
      workspaceId: workspace.id,
      requestId: id,
      status: 'COMPLETED',
      completedAt: nowIso,
      nextReminderAt: null,
      updatedAt: nowIso,
    });
    if (!next) {
      return null;
    }

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'REQUEST_COMPLETED',
      actorType: user.role,
      actorId: user.id,
      requestId: id,
      payload: { requestId: id },
      createdAt: nowIso,
    });

    return next;
  });

  if (!updated) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }

  return jsonOk({ request: sanitizeRequestForFirm(updated) });
}
