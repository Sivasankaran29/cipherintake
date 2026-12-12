import type { NextRequest } from 'next/server';
import { getDb, invitesRepo, workspacesRepo } from '@/lib/db';
import { jsonError, jsonOk, sha256HexServer } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(
  _req: NextRequest,
  context: { params: Promise<{ token: string }> },
) {
  const { token } = await context.params;
  if (!token || token.length < 16 || token.length > 256) {
    return jsonError(404, 'INVITE_NOT_FOUND', 'Staff invitation not found.');
  }

  const db = await getDb();
  const invite = await invitesRepo.findInviteByTokenHash(db, sha256HexServer(token));
  if (!invite) {
    return jsonError(404, 'INVITE_NOT_FOUND', 'Staff invitation not found.');
  }

  const nowIso = new Date().toISOString();
  if (invite.revokedAt || invite.acceptedAt || invite.expiresAt <= nowIso) {
    return jsonError(
      410,
      'INVITE_EXPIRED_OR_USED',
      'This staff invitation has expired or was already used.',
    );
  }

  const workspace = await workspacesRepo.findWorkspaceById(db, invite.workspaceId);
  return jsonOk({
    workspaceName: workspace?.name ?? 'Workspace',
    email: invite.email,
    role: invite.role,
    expiresAt: invite.expiresAt,
  });
}
