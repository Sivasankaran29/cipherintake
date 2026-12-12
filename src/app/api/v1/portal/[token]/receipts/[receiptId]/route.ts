import type { NextRequest } from 'next/server';
import { getDb, receiptsRepo } from '@/lib/db';
import {
  jsonError,
  jsonOk,
  toSignedReceiptEnvelope,
  verifyPortalCookie,
} from '@/lib/server';
import { resolvePortalRequest } from '@/lib/server/portal-helpers';

export const dynamic = 'force-dynamic';

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ token: string; receiptId: string }> },
) {
  const { token, receiptId } = await context.params;
  const db = await getDb();
  const resolved = await resolvePortalRequest(db, token);
  if (!resolved.ok) {
    return resolved.response;
  }

  const { request } = resolved;
  if (request.passcodeRequired) {
    const cookieValid = await verifyPortalCookie(db, req, request.id);
    if (!cookieValid) {
      return jsonError(
        401,
        'PORTAL_LOCKED',
        'Valid portal passcode session is required.',
      );
    }
  }

  const receipt = await receiptsRepo.findReceiptForRequest(db, request.id, receiptId);
  if (!receipt) {
    return jsonError(404, 'RECEIPT_NOT_FOUND', 'Receipt not found for this request.');
  }

  return jsonOk({
    receipt: toSignedReceiptEnvelope(receipt),
  });
}
