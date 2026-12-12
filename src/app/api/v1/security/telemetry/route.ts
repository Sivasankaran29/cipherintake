import { rateLimitsRepo, submissionsRepo } from '@/lib/db';
import {
  getAttestationPublicKeys,
  jsonOk,
  requireAuth,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { db, workspace } = auth;
  const since24h = new Date(Date.now() - 86_400_000).toISOString();

  const [totalSubmissions, lockoutRow, rateLimitEvents24h] = await Promise.all([
    submissionsRepo.countTotalSubmissionsInWorkspace(db, workspace.id),
    db.queryOne<{ total: number | string }>(
      `SELECT COUNT(*) AS total
       FROM audit_logs
       WHERE workspace_id = ? AND event_type = 'PORTAL_PASSCODE_LOCKOUT' AND created_at >= ?`,
      [workspace.id, since24h],
    ),
    rateLimitsRepo.countActiveRateLimitLockoutsSince(db, since24h),
  ]);

  const lockoutEvents24h = lockoutRow ? Number(lockoutRow.total) : 0;
  const witness = getAttestationPublicKeys();

  return jsonOk({
    ciphersuite: 'ML-KEM-768+X25519 / ML-DSA-65+Ed25519 / AES-256-GCM',
    activeKeyFingerprint: workspace.activeFirmKeyFingerprint,
    witnessKeyFingerprint: witness.signerKeyFingerprint,
    totalSubmissions,
    hndlProtectedPct: 100,
    lockoutEvents24h,
    rateLimitEvents24h,
  });
}
