import { billingRepo } from '@/lib/db';
import { jsonOk, requireAuth, buildUpiLink, getBillingConfig } from '@/lib/server';
import { getPlans } from '@/lib/billing';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) return auth.response;
  const { db, workspace, user } = auth;

  const quota = await billingRepo.getWorkspaceQuota(db, workspace.id);
  const payments = await billingRepo.listPayments(db, workspace.id);
  const cfg = getBillingConfig();
  const upiLink = cfg.upiId
    ? buildUpiLink(cfg.upiId, cfg.payeeName, cfg.proPriceInr, `CipherIntake Pro ${workspace.slug}`)
    : null;

  return jsonOk({
    quota,
    plans: getPlans(),
    payments,
    canManage: user.role === 'OWNER',
    payment: { upiId: cfg.upiId, gpayNumber: cfg.gpayNumber, payeeName: cfg.payeeName, amountInr: cfg.proPriceInr, upiLink },
  });
}
