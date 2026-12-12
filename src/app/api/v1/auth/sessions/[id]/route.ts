import { sessionsRepo } from '@/lib/db';
import { jsonError, jsonOk, requireAuth } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function DELETE(
  req: Request,
  ctx: { params: Promise<{ id: string }> },
) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) return auth.response;
  const { id } = await ctx.params;
  const ok = await sessionsRepo.revokeSessionById(auth.db, auth.user.id, id);
  if (!ok) return jsonError(404, 'NOT_FOUND', 'Session not found.');
  return jsonOk({ revoked: true, wasCurrent: id === auth.session.id });
}
