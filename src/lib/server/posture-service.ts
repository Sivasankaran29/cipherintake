import { auditRepo, rateLimitsRepo, usersRepo, vaultsRepo, type DbExecutor } from '@/lib/db';
import { computePosture, type PostureReport } from './posture';

export async function evaluateWorkspacePosture(
  db: DbExecutor,
  workspaceId: string,
): Promise<PostureReport> {
  const [users, vault, chain, revokedWithGrant, lockouts] = await Promise.all([
    usersRepo.listWorkspaceUsers(db, workspaceId),
    vaultsRepo.findFirmVaultByWorkspaceId(db, workspaceId),
    auditRepo.verifyAuditChain(db, workspaceId),
    db.queryOne<{ total: number | string }>(
      `SELECT COUNT(DISTINCT g.staff_user_id) AS total
       FROM staff_key_grants g JOIN users u ON u.id = g.staff_user_id
       WHERE g.workspace_id = ? AND g.revoked_at IS NULL AND u.status = 'REVOKED'`,
      [workspaceId],
    ),
    rateLimitsRepo.countActiveRateLimitLockoutsSince(
      db,
      new Date(Date.now() - 24 * 3600 * 1000).toISOString(),
    ),
  ]);
  const staff = users.filter((u) => u.role === 'STAFF_REVIEWER' && u.status === 'ACTIVE');
  return computePosture({
    auditChainValid: chain.chainValid,
    activeStaff: staff.length,
    staffPendingKeyGrant: staff.filter((u) => u.vaultKeyStatus === 'PENDING_KEY_GRANT').length,
    revokedStaffWithActiveGrant: Number(revokedWithGrant?.total ?? 0),
    recentLockouts24h: lockouts,
    vaultInitialized: Boolean(vault),
  });
}
