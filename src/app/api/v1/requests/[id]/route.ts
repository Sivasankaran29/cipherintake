import type { NextRequest } from 'next/server';
import {
  auditRepo,
  receiptsRepo,
  remindersRepo,
  requestsRepo,
  submissionsRepo,
} from '@/lib/db';
import {
  jsonError,
  jsonOk,
  requireAuth,
  sanitizeRequestForFirm,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { id } = await context.params;
  const { db, workspace } = auth;

  const request = await requestsRepo.findRequestByIdInWorkspace(db, workspace.id, id);
  if (!request) {
    return jsonError(404, 'REQUEST_NOT_FOUND', 'Document request not found.');
  }

  const [items, submissions, receipts, reminderLogs, auditResult] = await Promise.all([
    requestsRepo.listRequestItems(db, id),
    submissionsRepo.listSubmissionsForRequest(db, id),
    receiptsRepo.listReceiptsForRequest(db, id),
    remindersRepo.listReminderLogsForRequest(db, id),
    auditRepo.listAuditLogs(db, {
      workspaceId: workspace.id,
      requestId: id,
      limit: 200,
      order: 'ASC',
    }),
  ]);

  return jsonOk({
    request: sanitizeRequestForFirm(request),
    items,
    submissions,
    receipts,
    reminderLogs,
    auditLogs: auditResult.entries,
  });
}
