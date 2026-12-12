import { sessionsRepo } from '@/lib/db';
import { jsonOk, requireAuth } from '@/lib/server';

export const dynamic = 'force-dynamic';

/** Lists the caller's active sign-ins (never exposes token hashes). */
export async function GET(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) return auth.response;
  const sessions = await sessionsRepo.listActiveSessionsForUser(auth.db, auth.user.id);
  return jsonOk({
    sessions: sessions.map((s) => ({
      id: s.id,
      ipAddress: s.ipAddress,
      userAgent: s.userAgent,
      createdAt: s.createdAt,
      expiresAt: s.expiresAt,
      current: s.id === auth.session.id,
    })),
  });
}

/** Signs out every other device, keeping the current session. */
export async function DELETE(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) return auth.response;
  const all = await sessionsRepo.listActiveSessionsForUser(auth.db, auth.user.id);
  let revoked = 0;
  for (const s of all) {
    if (s.id !== auth.session.id && (await sessionsRepo.revokeSessionById(auth.db, auth.user.id, s.id))) revoked++;
  }
  return jsonOk({ revoked });
}
