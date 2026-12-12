import { vaultsRepo } from '@/lib/db';
import {
  jsonOk,
  requireAuth,
  toOwnerVaultBundle,
  toPersonalStaffVaultBundle,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const auth = await requireAuth(req);
  if (!auth.ok) {
    return auth.response;
  }

  const { db, user, workspace } = auth;
  const firmVault = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
  const personalVaultRow =
    user.role === 'STAFF_REVIEWER'
      ? await vaultsRepo.findStaffPersonalVaultByUserId(db, user.id)
      : null;
  const activeGrantRow =
    user.role === 'STAFF_REVIEWER'
      ? await vaultsRepo.findActiveStaffKeyGrant(db, workspace.id, user.id)
      : null;

  return jsonOk({
    user,
    workspace,
    vaultBundle:
      firmVault && user.role === 'OWNER' ? toOwnerVaultBundle(firmVault) : null,
    personalVault: personalVaultRow
      ? toPersonalStaffVaultBundle(personalVaultRow)
      : null,
    staffGrant: activeGrantRow ? activeGrantRow.grantEnvelope : null,
    firmPublicKeys: firmVault?.publicKeyVersions ?? [],
  });
}
