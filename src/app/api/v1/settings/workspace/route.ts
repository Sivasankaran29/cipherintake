import { invitesRepo, usersRepo, vaultsRepo, workspacesRepo } from '@/lib/db';
import {
  jsonError,
  jsonOk,
  parseJsonBody,
  requireAuth,
  updateWorkspaceSettingsSchema,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { db, workspace } = auth;
  const users = await usersRepo.listWorkspaceUsers(db, workspace.id);
  const staffMembers = await Promise.all(
    users.map(async (member) => {
      if (member.role !== 'STAFF_REVIEWER') {
        return {
          ...member,
          personalKeyFingerprint: null,
          personalPublicKeys: null,
        };
      }
      const pv = await vaultsRepo.findStaffPersonalVaultByUserId(db, member.id);
      return {
        ...member,
        personalKeyFingerprint: pv?.personalKeyFingerprint ?? null,
        personalPublicKeys: pv?.personalPublicKeys ?? null,
      };
    }),
  );

  const pendingInvitesRaw = await invitesRepo.listPendingInvites(db, workspace.id);
  const pendingInvites = pendingInvitesRaw.map(
    ({ inviteTokenHash: _inviteTokenHash, ...safe }) => safe,
  );

  return jsonOk({
    workspace,
    staffMembers,
    pendingInvites,
  });
}

export async function PATCH(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await parseJsonBody(req, updateWorkspaceSettingsSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const updated = await workspacesRepo.updateWorkspaceSettings(
    auth.db,
    auth.workspace.id,
    parsed.data,
  );
  if (!updated) {
    return jsonError(404, 'WORKSPACE_NOT_FOUND', 'Workspace not found.');
  }

  return jsonOk({ workspace: updated });
}
