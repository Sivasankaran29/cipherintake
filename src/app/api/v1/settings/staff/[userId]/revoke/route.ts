import type { NextRequest } from 'next/server';
import { sessionsRepo, usersRepo, vaultsRepo } from '@/lib/db';
import {
  jsonError,
  jsonOk,
  recordAuditEventInTx,
  requireAuth,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ userId: string }> },
) {
  const auth = await requireAuth(req, { roles: ['OWNER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { userId } = await context.params;
  const { db, user, workspace } = auth;

  if (userId === user.id) {
    return jsonError(400, 'CANNOT_REVOKE_SELF', 'Workspace owner cannot revoke themselves.');
  }

  const targetUser = await usersRepo.findUserById(db, userId);
  if (!targetUser || targetUser.workspaceId !== workspace.id) {
    return jsonError(404, 'STAFF_NOT_FOUND', 'Staff member not found in this workspace.');
  }

  const nowIso = new Date().toISOString();
  const revokedUser = await db.transaction(async (tx) => {
    const updated = await usersRepo.revokeUserAccount(tx, workspace.id, userId, nowIso);
    await vaultsRepo.revokeStaffKeyGrants(tx, workspace.id, userId, nowIso);
    await sessionsRepo.revokeAllUserSessions(tx, userId, nowIso);

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'STAFF_REVOKED',
      actorType: 'OWNER',
      actorId: user.id,
      payload: {
        staffUserId: userId,
      },
      createdAt: nowIso,
    });

    return updated ?? targetUser;
  });

  return jsonOk({
    staffUser: usersRepo.toPublicUser(revokedUser),
    recommendKeyRotation: true,
  });
}
