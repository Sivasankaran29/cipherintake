import type { NextRequest } from 'next/server';
import { GENESIS_PREV_HASH, auditRepo } from '@/lib/db';
import { jsonOk, requireAuth } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const eventType = req.nextUrl.searchParams.get('eventType')?.trim() || undefined;
  const limitParam = Number.parseInt(req.nextUrl.searchParams.get('limit') ?? '100', 10);
  const offsetParam = Number.parseInt(req.nextUrl.searchParams.get('offset') ?? '0', 10);

  const limit =
    Number.isFinite(limitParam) && limitParam >= 1 && limitParam <= 1000
      ? limitParam
      : 100;
  const offset = Number.isFinite(offsetParam) && offsetParam >= 0 ? offsetParam : 0;

  const [head, list] = await Promise.all([
    auditRepo.getAuditHead(auth.db, auth.workspace.id),
    auditRepo.listAuditLogs(auth.db, {
      workspaceId: auth.workspace.id,
      eventType,
      limit,
      offset,
      order: 'DESC',
    }),
  ]);

  return jsonOk({
    headSequence: head?.lastSequence ?? 0,
    headHash: head?.lastEntryHash ?? GENESIS_PREV_HASH,
    entries: list.entries,
    total: list.total,
  });
}
