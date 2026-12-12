import { sessionsRepo } from '@/lib/db';
import {
  clearSessionCookie,
  jsonOk,
  requireAuth,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const auth = await requireAuth(req);
  if (!auth.ok) {
    return auth.response;
  }

  await sessionsRepo.revokeSessionByTokenHash(auth.db, auth.session.tokenHash);
  const res = jsonOk({ ok: true });
  clearSessionCookie(res, req);
  return res;
}
