import {
  base64ToBytes,
  computeFirmKeyFingerprint,
} from '@/lib/crypto';
import { usersRepo, vaultsRepo, workspacesRepo } from '@/lib/db';
import type { PublicKeyVersion } from '@/lib/db/types';
import {
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  rotateWorkspaceKeysSchema,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await parseJsonBody(req, rotateWorkspaceKeysSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { db, user, workspace } = auth;
  const firmVault = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
  if (!firmVault) {
    return jsonError(
      404,
      'VAULT_NOT_INITIALIZED',
      'Workspace vault must be initialized before rotating keys.',
    );
  }

  const {
    keyRingEpoch,
    newKeyVersion,
    newPublicKeyVersion,
    encryptedWorkspaceKeyring,
    updatedStaffGrants,
  } = parsed.data;

  if (keyRingEpoch !== firmVault.keyRingEpoch) {
    return jsonError(
      409,
      'STALE_EPOCH',
      'Workspace keyRingEpoch is stale. Please reload vault state.',
    );
  }

  if (
    newKeyVersion !== firmVault.activeKeyVersion + 1 ||
    newPublicKeyVersion.keyVersion !== newKeyVersion ||
    newPublicKeyVersion.status !== 'ACTIVE'
  ) {
    return jsonError(
      400,
      'INVALID_KEY_VERSION',
      `Expected newKeyVersion ${firmVault.activeKeyVersion + 1} with status ACTIVE.`,
    );
  }

  const computedFp = computeFirmKeyFingerprint({
    mlkem768Pk: base64ToBytes(newPublicKeyVersion.mlkem768PkB64),
    x25519Pk: base64ToBytes(newPublicKeyVersion.x25519PkB64),
    mldsa65Pk: base64ToBytes(newPublicKeyVersion.mldsa65PkB64),
    ed25519Pk: base64ToBytes(newPublicKeyVersion.ed25519PkB64),
  });
  if (computedFp !== newPublicKeyVersion.firmKeyFingerprint) {
    return jsonError(
      400,
      'INVALID_KEY_FINGERPRINT',
      'newPublicKeyVersion.firmKeyFingerprint does not match supplied public keys.',
    );
  }

  const nextKeyRingEpoch = firmVault.keyRingEpoch + 1;
  for (const grant of updatedStaffGrants) {
    if (
      grant.firmId !== workspace.id ||
      grant.keyRingEpoch !== nextKeyRingEpoch ||
      grant.revokedAt !== null
    ) {
      return jsonError(
        400,
        'INVALID_STAFF_GRANT',
        'Updated staff key grant has mismatched firmId or keyRingEpoch.',
      );
    }
    const staffUser = await usersRepo.findUserById(db, grant.staffUserId);
    if (!staffUser || staffUser.workspaceId !== workspace.id || staffUser.status !== 'ACTIVE') {
      return jsonError(
        400,
        'INVALID_STAFF_GRANT',
        `Staff user "${grant.staffUserId}" is not active in this workspace.`,
      );
    }
  }

  const nowIso = new Date().toISOString();
  const updatedPublicVersions: PublicKeyVersion[] = [
    ...firmVault.publicKeyVersions.map((v) =>
      v.status === 'ACTIVE'
        ? { ...v, status: 'HISTORICAL' as const, retiredAt: nowIso }
        : v,
    ),
    newPublicKeyVersion,
  ];

  const rotated = await db.transaction(async (tx) => {
    const nextVault = await vaultsRepo.rotateFirmVaultKeys(tx, {
      workspaceId: workspace.id,
      expectedKeyRingEpoch: keyRingEpoch,
      newKeyVersion,
      newFirmKeyFingerprint: computedFp,
      publicKeyVersions: updatedPublicVersions,
      encryptedWorkspaceKeyring,
      rotatedAt: nowIso,
    });
    if (!nextVault) {
      return null;
    }

    await workspacesRepo.markWorkspaceVaultInitialized(
      tx,
      workspace.id,
      newKeyVersion,
      computedFp,
      nowIso,
    );

    for (const grant of updatedStaffGrants) {
      await vaultsRepo.createStaffKeyGrant(tx, {
        id: grant.grantId,
        workspaceId: workspace.id,
        staffUserId: grant.staffUserId,
        personalKeyFingerprint: grant.personalKeyFingerprint,
        keyRingEpoch: grant.keyRingEpoch,
        includedKeyVersions: grant.includedKeyVersions,
        grantEnvelope: grant,
        grantedByUserId: user.id,
        grantedAt: grant.grantedAt,
      });
      await usersRepo.updateUserVaultKeyStatus(tx, grant.staffUserId, 'ACTIVE_GRANTED', nowIso);
    }

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'VAULT_KEYS_ROTATED',
      actorType: 'OWNER',
      actorId: user.id,
      payload: {
        previousKeyVersion: firmVault.activeKeyVersion,
        newKeyVersion,
        newFirmKeyFingerprint: computedFp,
        keyRingEpoch: nextVault.keyRingEpoch,
        updatedStaffCount: updatedStaffGrants.length,
      },
      createdAt: nowIso,
    });

    return nextVault;
  });

  if (!rotated) {
    return jsonError(
      409,
      'STALE_EPOCH',
      'Workspace keyRingEpoch conflict during rotation.',
    );
  }

  return jsonOk({
    activeKeyVersion: rotated.activeKeyVersion,
    keyRingEpoch: rotated.keyRingEpoch,
    activeFirmKeyFingerprint: rotated.activeFirmKeyFingerprint,
  });
}
