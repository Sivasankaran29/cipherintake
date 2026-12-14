import { z } from 'zod';
import { billingRepo, getDb } from '@/lib/db';
import { isBillingAdmin, jsonError, jsonOk } from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(req: Request) {
  if (!isBillingAdmin(req)) return jsonError(401, 'UNAUTHORIZED', 'Invalid or missing admin secret.');
  const db = await getDb();
  return jsonOk({ pending: await billingRepo.listPendingPaymentsAll(db) });
}

const schema = z.object({ paymentId: z.string().min(5), action: z.enum(['APPROVE', 'REJECT']) });

export async function POST(req: Request) {
  if (!isBillingAdmin(req)) return jsonError(401, 'UNAUTHORIZED', 'Invalid or missing admin secret.');
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return jsonError(400, 'VALIDATION_ERROR', 'paymentId and action required.');
  const db = await getDb();
  const result = await billingRepo.reviewPayment(db, parsed.data.paymentId, parsed.data.action);
  if (!result) return jsonError(404, 'NOT_FOUND', 'Pending payment not found.');
  return jsonOk({ payment: result });
}
