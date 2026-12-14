import { z } from 'zod';
import { billingRepo } from '@/lib/db';
import { getBillingConfig, jsonError, jsonOk, parseJsonBody, requireAuth } from '@/lib/server';

export const dynamic = 'force-dynamic';

const schema = z.object({
  reference: z
    .string()
    .trim()
    .min(8, 'Enter the 12-digit UPI transaction ID (UTR) from GPay.')
    .max(40)
    .regex(/^[A-Za-z0-9]+$/, 'Only letters and numbers.'),
});

export async function POST(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER'] });
  if (!auth.ok) return auth.response;
  const parsed = await parseJsonBody(req, schema, 400);
  if (!parsed.ok) return parsed.response;

  const { db, workspace } = auth;
  if ((await billingRepo.countPendingPayments(db, workspace.id)) >= 3) {
    return jsonError(409, 'TOO_MANY_PENDING', 'You already have payments awaiting confirmation.');
  }
  const cfg = getBillingConfig();
  const payment = await billingRepo.createPayment(db, {
    workspaceId: workspace.id,
    amountInr: cfg.proPriceInr,
    payerReference: parsed.data.reference.toUpperCase(),
  });
  return jsonOk({ payment }, 201);
}
