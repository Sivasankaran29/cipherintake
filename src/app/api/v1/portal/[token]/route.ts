import type { NextRequest } from 'next/server';
import { getDb } from '@/lib/db';
import {
  checkRateLimit,
  getClientIp,
  jsonError,
  jsonOk,
  verifyPortalCookie,
} from '@/lib/server';
import {
  buildPortalUnlockedData,
  resolvePortalRequest,
} from '@/lib/server/portal-helpers';

export const dynamic = 'force-dynamic';

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ token: string }> },
) {
  const { token } = await context.params;
  const db = await getDb();
  const ip = getClientIp(req);

  const rl = await checkRateLimit(db, {
    key: `portal_get:${ip}`,
    maxAttempts: 30,
    windowSec: 60,
    lockoutSec: 60,
  });
  if (!rl.allowed) {
    return jsonError(
      429,
      'RATE_LIMIT_EXCEEDED',
      'Too many portal requests. Please slow down.',
      { retryAfterSec: rl.retryAfterSec },
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const resolved = await resolvePortalRequest(db, token);
  if (!resolved.ok) {
    return resolved.response;
  }

  const { request, workspace, allowUploads } = resolved;
  if (request.passcodeRequired) {
    const cookieValid = await verifyPortalCookie(db, req, request.id);
    if (!cookieValid) {
      return jsonOk({
        passcodeRequired: true,
        unlocked: false,
        firmName: workspace.name,
        requestId: request.id,
        status: request.status,
        expiresAt: request.expiresAt,
        allowUploads,
      });
    }
  }

  const payload = await buildPortalUnlockedData(db, request, workspace, allowUploads);
  return jsonOk(payload);
}
