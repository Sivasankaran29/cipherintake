import { vaultsRepo } from '@/lib/db';
import {
  jsonError,
  jsonOk,
  requireAuth,
  toOwnerVaultBundle,
  toPersonalStaffVaultBundle,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { db, user, workspace } = auth;
  const firmVault = await vaultsRepo.findFirmVaultByWorkspaceId(db, workspace.id);
  if (!firmVault) {
    return jsonError(404, 'VAULT_NOT_INITIALIZED', 'Workspace PQC vault is not initialized.');
  }

  if (user.role === 'OWNER') {
    const ownerBundle = toOwnerVaultBundle(firmVault);
    return jsonOk({
      role: 'OWNER',
      publicKeyVersions: ownerBundle.publicKeyVersions,
      ownerBundle,
    });
  }

  const staffVault = await vaultsRepo.findStaffPersonalVaultByUserId(db, user.id);
  if (!staffVault) {
    return jsonError(404, 'STAFF_VAULT_NOT_INITIALIZED', 'Staff PQC vault is not initialized.');
  }

  const staffBundle = toPersonalStaffVaultBundle(staffVault);
  return jsonOk({
    role: 'STAFF_REVIEWER',
    publicKeyVersions: firmVault.publicKeyVersions,
    staffBundle,
  });
}
