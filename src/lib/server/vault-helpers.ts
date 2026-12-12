import { vaultsRepo } from '@/lib/db';
import {
  jsonError,
  jsonOk,
  parseJsonBody,
  recordAuditEventInTx,
  requireAuth,
  updatePassphraseSchema,
} from '@/lib/server';

export async function handleVaultPassphraseUpdate(
  req: Request,
  eventType: 'VAULT_PASSPHRASE_ROTATED' | 'VAULT_RECOVERED_VIA_KEY',
) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const parsed = await parseJsonBody(req, updatePassphraseSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const { db, user, workspace } = auth;
  const { passphraseEpoch, passphraseWrapper, isStaffPersonal } = parsed.data;
  const useStaffVault = user.role === 'STAFF_REVIEWER' || isStaffPersonal === true;

  if (useStaffVault) {
    if (user.role !== 'STAFF_REVIEWER') {
      return jsonError(
        403,
        'FORBIDDEN',
        'Only staff reviewers own personal staff vaults.',
      );
    }

    const existing = await vaultsRepo.findStaffPersonalVaultByUserId(db, user.id);
    if (!existing) {
      return jsonError(
        404,
        'VAULT_NOT_INITIALIZED',
        'Staff personal vault is not initialized.',
      );
    }

    const updated = await db.transaction(async (tx) => {
      const next = await vaultsRepo.updateStaffPersonalVaultPassphrase(tx, {
        userId: user.id,
        expectedPassphraseEpoch: passphraseEpoch,
        passphraseWrapper,
      });
      if (!next) {
        return null;
      }

      await recordAuditEventInTx(tx, {
        workspaceId: workspace.id,
        eventType,
        actorType: 'STAFF_REVIEWER',
        actorId: user.id,
        payload: {
          scope: 'STAFF_PERSONAL_VAULT',
          passphraseEpoch: next.passphraseEpoch,
        },
      });

      return next;
    });

    if (!updated) {
      return jsonError(
        409,
        'STALE_EPOCH',
        'Passphrase epoch conflict. Please reload vault state and try again.',
      );
    }

    return jsonOk({ ok: true, passphraseEpoch: updated.passphraseEpoch });
  }

  const existingFirmVault = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
  if (!existingFirmVault) {
    return jsonError(
      404,
      'VAULT_NOT_INITIALIZED',
      'Workspace vault is not initialized.',
    );
  }

  const updated = await db.transaction(async (tx) => {
    const next = await vaultsRepo.updateFirmVaultPassphrase(tx, {
      workspaceId: workspace.id,
      expectedPassphraseEpoch: passphraseEpoch,
      passphraseWrapper,
    });
    if (!next) {
      return null;
    }

    await recordAuditEventInTx(tx, {
      workspaceId: workspace.id,
      eventType,
      actorType: 'OWNER',
      actorId: user.id,
      payload: {
        scope: 'FIRM_VAULT',
        passphraseEpoch: next.passphraseEpoch,
      },
    });

    return next;
  });

  if (!updated) {
    return jsonError(
      409,
      'STALE_EPOCH',
      'Passphrase epoch conflict. Please reload vault state and try again.',
    );
  }

  return jsonOk({ ok: true, passphraseEpoch: updated.passphraseEpoch });
}
