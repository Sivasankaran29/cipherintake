import type { NextRequest } from 'next/server';
import { getDb, receiptsRepo } from '@/lib/db';
import {
  checkRateLimit,
  getClientIp,
  jsonError,
  jsonOk,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ receiptId: string }> },
) {
  const { receiptId } = await context.params;
  const db = await getDb();
  const ip = getClientIp(req);

  const rl = await checkRateLimit(db, {
    key: `verify:${ip}`,
    maxAttempts: 60,
    windowSec: 60,
    lockoutSec: 60,
  });
  if (!rl.allowed) {
    return jsonError(
      429,
      'RATE_LIMIT_EXCEEDED',
      'Too many verification requests. Please slow down.',
      { retryAfterSec: rl.retryAfterSec },
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const record = await receiptsRepo.findPublicVerificationRecord(db, receiptId);
  if (!record) {
    return jsonError(404, 'RECEIPT_NOT_FOUND', 'Receipt ID not found.');
  }

  return jsonOk({
    exists: true,
    receiptId: record.receipt.id,
    stage: record.receipt.stage,
    issuedAt: record.receipt.issuedAt,
    countersignedAt: record.receipt.countersignedAt,
    auditSequence: record.receipt.auditSequence,
    auditEntryHash: record.receipt.auditEntryHash,
    requestStatus: record.requestStatus,
    purgedAt: record.purgedAt,
    receiptPayload: record.receipt.receiptPayload,
    intakeAttestation: record.receipt.intakeAttestation,
    firmCountersignature: record.receipt.firmCountersignature,
    firmPublicKeys: record.firmPublicKeys,
  });
}
