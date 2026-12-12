import { auditRepo } from '@/lib/db';
import { jsonOk, requireAuth } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const result = await auditRepo.verifyAuditChain(auth.db, auth.workspace.id);

  return jsonOk({
    chainValid: result.chainValid,
    verifiedCount: result.verifiedCount,
    ...(result.brokenAtSequence !== undefined
      ? { brokenAtSequence: result.brokenAtSequence }
      : {}),
    ...(result.expectedHash !== undefined
      ? { expectedHash: result.expectedHash }
      : {}),
    ...(result.actualHash !== undefined ? { actualHash: result.actualHash } : {}),
  });
}
