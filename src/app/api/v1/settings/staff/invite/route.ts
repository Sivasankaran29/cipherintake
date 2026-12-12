import { invitesRepo, usersRepo } from '@/lib/db';
import {
  generateOpaqueToken,
  getAppOrigin,
  inviteStaffSchema,
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  sha256HexServer,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await parseJsonBody(req, inviteStaffSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { db, user, workspace } = auth;
  const { email } = parsed.data;

  const existingUser = await usersRepo.findUserByEmail(db, email);
  if (existingUser) {
    return jsonError(
      409,
      'EMAIL_ALREADY_EXISTS',
      'A user with this email address already exists.',
    );
  }

  const existingInvite = await invitesRepo.findPendingInviteByEmail(
    db,
    workspace.id,
    email,
  );
  const now = new Date();
  const nowIso = now.toISOString();
  if (existingInvite && existingInvite.expiresAt > nowIso) {
    return jsonError(
      409,
      'INVITE_ALREADY_PENDING',
      'An active pending invitation already exists for this email address.',
    );
  }

  const rawInviteToken = generateOpaqueToken(32);
  const inviteTokenHash = sha256HexServer(rawInviteToken);
  const expiresAt = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000).toISOString();

  const invite = await db.transaction(async (tx) => {
    const created = await invitesRepo.createStaffInvite(tx, {
      workspaceId: workspace.id,
      email,
      role: 'STAFF_REVIEWER',
      inviteTokenHash,
      invitedByUserId: user.id,
      expiresAt,
      createdAt: nowIso,
    });

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'STAFF_INVITED',
      actorType: 'OWNER',
      actorId: user.id,
      payload: {
        inviteId: created.id,
        role: 'STAFF_REVIEWER',
        expiresAt,
      },
      createdAt: nowIso,
    });

    return created;
  });

  const { inviteTokenHash: _hash, ...safeInvite } = invite;
  const inviteUrlPreview = `${getAppOrigin(req)}/auth/login?invite=${rawInviteToken}`;

  return jsonOk(
    {
      invite: safeInvite,
      inviteUrlPreview,
    },
    201,
  );
}
