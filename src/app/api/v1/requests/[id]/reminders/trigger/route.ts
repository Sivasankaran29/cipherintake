import type { NextRequest } from 'next/server';
import {
  jsonError,
  jsonOk,
  requireAuth,
  triggerManualReminder,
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
  const result = await triggerManualReminder(auth.db, {
    requestId: id,
    workspaceId: auth.workspace.id,
    userId: auth.user.id,
    actorType: auth.user.role,
  });

  if (!result.ok) {
    return jsonError(
      result.status,
      result.code,
      result.message,
      result.retryAfterSec !== undefined
        ? { retryAfterSec: result.retryAfterSec }
        : undefined,
      result.retryAfterSec !== undefined
        ? { 'Retry-After': String(result.retryAfterSec) }
        : undefined,
    );
  }

  return jsonOk({ reminderLog: result.reminderLog }, 201);
}
