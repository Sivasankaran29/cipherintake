import type { NextRequest } from 'next/server';
import { usersRepo, vaultsRepo } from '@/lib/db';
import {
  grantStaffSchema,
  jsonError,
  jsonOk,
  parseJsonBody,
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
  const parsed = await parseJsonBody(req, grantStaffSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { db, user, workspace } = auth;
  const staffUser = await usersRepo.findUserById(db, userId);
  if (!staffUser || staffUser.workspaceId !== workspace.id) {
    return jsonError(404, 'STAFF_NOT_FOUND', 'Staff member not found in this workspace.');
  }
  if (staffUser.role !== 'STAFF_REVIEWER' || staffUser.status !== 'ACTIVE') {
    return jsonError(
      400,
      'INVALID_STAFF_ACCOUNT',
      'Target user must be an active STAFF_REVIEWER.',
    );
  }

  const personalVault = await vaultsRepo.findStaffPersonalVaultByUserId(db, userId);
  if (!personalVault) {
    return jsonError(
      400,
      'STAFF_PERSONAL_KEYS_MISSING',
      'Staff reviewer has not initialized their personal vault keys yet.',
    );
  }

  const firmVault = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
  if (!firmVault) {
    return jsonError(
      409,
      'VAULT_NOT_INITIALIZED',
      'Workspace vault must be initialized before granting staff access.',
    );
  }

  const { grantEnvelope } = parsed.data;
  if (
    grantEnvelope.firmId !== workspace.id ||
    grantEnvelope.staffUserId !== userId ||
    grantEnvelope.personalKeyFingerprint !== personalVault.personalKeyFingerprint ||
    grantEnvelope.keyRingEpoch !== firmVault.keyRingEpoch ||
    grantEnvelope.revokedAt !== null
  ) {
    return jsonError(
      400,
      'INVALID_GRANT_ENVELOPE',
      'Grant envelope metadata does not match workspace, staff fingerprint, or keyRingEpoch.',
    );
  }

  const nowIso = new Date().toISOString();
  const result = await db.transaction(async (tx) => {
    const grant = await vaultsRepo.createStaffKeyGrant(tx, {
      id: grantEnvelope.grantId,
      workspaceId: workspace.id,
      staffUserId: userId,
      personalKeyFingerprint: personalVault.personalKeyFingerprint,
      keyRingEpoch: grantEnvelope.keyRingEpoch,
      includedKeyVersions: grantEnvelope.includedKeyVersions,
      grantEnvelope,
      grantedByUserId: user.id,
      grantedAt: grantEnvelope.grantedAt,
    });

    const updatedStaff = await usersRepo.updateUserVaultKeyStatus(
      tx,
      userId,
      'ACTIVE_GRANTED',
      nowIso,
    );

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'STAFF_KEY_GRANTED',
      actorType: 'OWNER',
      actorId: user.id,
      payload: {
        staffUserId: userId,
        grantId: grant.id,
        keyRingEpoch: grant.keyRingEpoch,
        includedKeyVersions: grant.includedKeyVersions,
      },
      createdAt: nowIso,
    });

    return { grant, updatedStaff: updatedStaff ?? staffUser };
  });

  return jsonOk({
    staffUser: usersRepo.toPublicUser(result.updatedStaff),
    grant: result.grant,
  });
}
