import {
  base64ToBytes,
  computeKemKeyFingerprint,
} from '@/lib/crypto';
import { usersRepo, vaultsRepo } from '@/lib/db';
import {
  initializeStaffVaultSchema,
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  toPersonalStaffVaultBundle,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const auth = await requireAuth(req, { roles: ['STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await parseJsonBody(req, initializeStaffVaultSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { db, user, workspace } = auth;
  const existing = await vaultsRepo.findStaffPersonalVaultByUserId(db, user.id);
  if (existing) {
    return jsonError(
      409,
      'STAFF_VAULT_ALREADY_INITIALIZED',
      'Personal staff vault has already been initialized.',
    );
  }

  const computedFp = computeKemKeyFingerprint({
    mlkem768Pk: base64ToBytes(parsed.data.personalPublicKeys.mlkem768PkB64),
    x25519Pk: base64ToBytes(parsed.data.personalPublicKeys.x25519PkB64),
  });

  if (computedFp !== parsed.data.personalKeyFingerprint) {
    return jsonError(
      400,
      'INVALID_KEY_FINGERPRINT',
      'personalKeyFingerprint does not match the supplied ML-KEM-768 + X25519 public keys.',
    );
  }

  const nowIso = new Date().toISOString();
  const created = await db.transaction(async (tx) => {
    const pv = await vaultsRepo.createStaffPersonalVault(tx, {
      workspaceId: workspace.id,
      userId: user.id,
      passphraseEpoch: parsed.data.passphraseEpoch ?? 1,
      personalKeyFingerprint: computedFp,
      personalPublicKeys: parsed.data.personalPublicKeys,
      passphraseWrapper: parsed.data.passphraseWrapper,
      recoveryWrapper: parsed.data.recoveryWrapper,
      personalEncryptedKeys: parsed.data.personalEncryptedKeys,
      createdAt: nowIso,
    });

    await usersRepo.updateUserVaultKeyStatus(tx, user.id, 'PENDING_KEY_GRANT', nowIso);

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType: 'VAULT_STAFF_INITIALIZED',
      actorType: 'STAFF_REVIEWER',
      actorId: user.id,
      payload: {
        personalKeyFingerprint: computedFp,
      },
      createdAt: nowIso,
    });

    return pv;
  });

  return jsonOk({
    personalVault: toPersonalStaffVaultBundle(created),
    vaultKeyStatus: 'PENDING_KEY_GRANT' as const,
  });
}
