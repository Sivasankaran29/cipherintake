import type { NextRequest } from 'next/server';
import {
  getDb,
  invitesRepo,
  usersRepo,
  workspacesRepo,
} from '@/lib/db';
import {
  acceptInviteSchema,
  assertSameOrigin,
  checkRateLimit,
  createAndAttachSessionCookie,
  getClientIp,
  hashPasswordArgon2id,
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  sha256HexServer,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ token: string }> },
) {
  const csrfError = assertSameOrigin(req);
  if (csrfError) {
    return csrfError;
  }

  const { token } = await context.params;
  if (!token || token.length < 16 || token.length > 256) {
    return jsonError(404, 'INVITE_NOT_FOUND', 'Staff invitation not found.');
  }

  const db = await getDb();
  const ip = getClientIp(req);
  const rl = await checkRateLimit(db, {
    key: `invite_accept:${ip}`,
    maxAttempts: 10,
    windowSec: 3600,
    lockoutSec: 3600,
  });
  if (!rl.allowed) {
    return jsonError(
      429,
      'RATE_LIMIT_EXCEEDED',
      'Too many invite acceptance attempts. Please try again later.',
      { retryAfterSec: rl.retryAfterSec },
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const parsed = await parseJsonBody(req, acceptInviteSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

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

  const existingUser = await usersRepo.findUserByEmail(db, invite.email);
  if (existingUser) {
    return jsonError(
      409,
      'EMAIL_ALREADY_EXISTS',
      'An account with this email address already exists.',
    );
  }

  const workspace = await workspacesRepo.findWorkspaceById(db, invite.workspaceId);
  if (!workspace) {
    return jsonError(404, 'WORKSPACE_NOT_FOUND', 'Workspace not found.');
  }

  const passwordHash = await hashPasswordArgon2id(parsed.data.authPassword);

  const createdUser = await db.transaction(async (tx) => {
    const marked = await invitesRepo.markInviteAccepted(tx, invite.id, nowIso);
    if (!marked) {
      return null;
    }

    const user = await usersRepo.createUser(tx, {
      workspaceId: invite.workspaceId,
      email: invite.email,
      fullName: parsed.data.fullName,
      role: invite.role,
      passwordHash,
      vaultKeyStatus: 'UNINITIALIZED',
      createdAt: nowIso,
    });

    await recordAuditEventInTx(tx, {
      workspaceId: invite.workspaceId,
      eventType: 'STAFF_INVITE_ACCEPTED',
      actorType: 'STAFF_REVIEWER',
      actorId: user.id,
      payload: {
        inviteId: invite.id,
        userId: user.id,
        role: user.role,
      },
      createdAt: nowIso,
    });

    return user;
  });

  if (!createdUser) {
    return jsonError(
      410,
      'INVITE_EXPIRED_OR_USED',
      'This staff invitation has already been accepted or revoked.',
    );
  }

  const res = jsonOk(
    {
      user: usersRepo.toPublicUser(createdUser),
      workspace,
    },
    201,
  );
  await createAndAttachSessionCookie(db, res, {
    userId: createdUser.id,
    workspaceId: workspace.id,
    req,
  });

  return res;
}
