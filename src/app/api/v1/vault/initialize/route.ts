import {
  base64ToBytes,
  computeFirmKeyFingerprint,
} from '@/lib/crypto';
import { usersRepo, vaultsRepo, workspacesRepo } from '@/lib/db';
import {
  initializeOwnerVaultSchema,
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  toOwnerVaultBundle,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await parseJsonBody(req, initializeOwnerVaultSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { db, user, workspace } = auth;
  const existing = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
  if (existing || workspace.vaultStatus === 'INITIALIZED') {
    return jsonError(
      409,
      'VAULT_ALREADY_INITIALIZED',
      'Workspace PQC vault has already been initialized.',
    );
  }

  const pkEntry = parsed.data.publicKeyVersions[0]!;
  if (pkEntry.keyVersion !== 1 || pkEntry.status !== 'ACTIVE') {
    return jsonError(
      400,
      'INVALID_INITIAL_KEY_VERSION',
      'Initial vault key version must be version 1 with status ACTIVE.',
    );
  }

  const computedFp = computeFirmKeyFingerprint({
    mlkem768Pk: base64ToBytes(pkEntry.mlkem768PkB64),
    x25519Pk: base64ToBytes(pkEntry.x25519PkB64),
    mldsa65Pk: base64ToBytes(pkEntry.mldsa65PkB64),
    ed25519Pk: base64ToBytes(pkEntry.ed25519PkB64),
  });

  if (
    computedFp !== pkEntry.firmKeyFingerprint ||
    computedFp !== parsed.data.activeFirmKeyFingerprint
  ) {
    return jsonError(
      400,
      'INVALID_KEY_FINGERPRINT',
      'Active firmKeyFingerprint does not match the supplied hybrid public keys.',
    );
  }

  const nowIso = new Date().toISOString();
  const result = await db.transaction(async (tx) => {
    const vault = await vaultsRepo.createFirmVault(tx, {
      workspaceId: workspace.id,
      ownerUserId: user.id,
      passphraseEpoch: parsed.data.passphraseEpoch ?? 1,
      keyRingEpoch: parsed.data.keyRingEpoch ?? 1,
      activeKeyVersion: 1,
      activeFirmKeyFingerprint: computedFp,
      publicKeyVersions: parsed.data.publicKeyVersions,
      passphraseWrapper: parsed.data.passphraseWrapper,
      recoveryWrapper: parsed.data.recoveryWrapper,
      encryptedWorkspaceKeyring: parsed.data.encryptedWorkspaceKeyring,
      createdAt: nowIso,
    });

    const updatedWorkspace = await workspacesRepo.markWorkspaceVaultInitialized(
      tx,
      workspace.id,
      1,
      computedFp,
      nowIso,
    );

    await usersRepo.updateUserVaultKeyStatus(tx, user.id, 'ACTIVE_GRANTED', nowIso);

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'VAULT_INITIALIZED',
      actorType: 'OWNER',
      actorId: user.id,
      payload: {
        keyVersion: 1,
        firmKeyFingerprint: computedFp,
      },
      createdAt: nowIso,
    });

    return { vault, workspace: updatedWorkspace };
  });

  return jsonOk({
    workspace: result.workspace,
    vaultBundle: toOwnerVaultBundle(result.vault),
  });
}
