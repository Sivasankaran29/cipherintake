import type { NextRequest } from 'next/server';
import { getDb, requestsRepo } from '@/lib/db';
import {
  checkRateLimit,
  createAndAttachPortalCookie,
  getClientIp,
  jsonError,
  jsonOk,
  parseJsonBody,
  portalUnlockSchema,
  recordAuditEvent,
  resetRateLimitBucket,
  sanitizeRequestForFirm,
  verifyPasswordArgon2id,
} from '@/lib/server';
import {
  buildPortalUnlockedData,
  resolvePortalRequest,
} from '@/lib/server/portal-helpers';

export const dynamic = 'force-dynamic';

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ token: string }> },
) {
  const { token } = await context.params;
  const db = await getDb();
  const resolved = await resolvePortalRequest(db, token);
  if (!resolved.ok) {
    return resolved.response;
  }

  const { request, workspace, allowUploads } = resolved;
  const nowIso = new Date().toISOString();

  if (
    request.passcodeLockedUntil &&
    request.passcodeLockedUntil > nowIso &&
    request.passcodeFailedAttempts >= 10
  ) {
    return jsonError(
      423,
      'PORTAL_PASSCODE_LOCKED',
      'Portal passcode entry is temporarily locked due to too many failed attempts. Please contact the requesting firm.',
      { lockedUntil: request.passcodeLockedUntil },
    );
  }

  const ip = getClientIp(req);
  const rateKey = `portal_unlock:${request.id}:${ip}`;
  const rl = await checkRateLimit(db, {
    key: rateKey,
    maxAttempts: 5,
    windowSec: 15 * 60,
    lockoutSec: 15 * 60,
  });
  if (!rl.allowed) {
    return jsonError(
      429,
      'RATE_LIMIT_EXCEEDED',
      'Too many passcode attempts. Please wait before trying again.',
      { retryAfterSec: rl.retryAfterSec, lockedUntil: rl.lockedUntil },
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const parsed = await parseJsonBody(req, portalUnlockSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  if (request.passcodeRequired && request.passcodeHash) {
    const valid = await verifyPasswordArgon2id(
      parsed.data.passcode,
      request.passcodeHash,
    );
    if (!valid) {
      const failResult = await requestsRepo.incrementPasscodeFailure(db, {
        requestId: request.id,
        maxAttempts: 10,
        lockDurationMs: 15 * 60 * 1000,
      });

      if (failResult.newlyLocked && failResult.request) {
        await recordAuditEvent(db, {
          workspaceId: workspace.id,
          eventType: 'PORTAL_PASSCODE_LOCKOUT',
          actorType: 'CLIENT',
          actorId: 'client_portal',
          requestId: request.id,
          payload: {
            requestId: request.id,
            failedAttempts: failResult.request.passcodeFailedAttempts,
            lockedUntil: failResult.request.passcodeLockedUntil,
          },
        });
        return jsonError(
          423,
          'PORTAL_PASSCODE_LOCKED',
          'Portal passcode locked after 10 consecutive failed attempts. Please contact the firm.',
          {
            lockedUntil: failResult.request.passcodeLockedUntil,
            remainingAttempts: 0,
          },
        );
      }

      const failedCount = failResult.request?.passcodeFailedAttempts ?? 1;
      const remainingAttempts = Math.max(0, 10 - failedCount);
      if (failedCount >= 10) {
        return jsonError(
          423,
          'PORTAL_PASSCODE_LOCKED',
          'Portal passcode is locked. Please contact the firm.',
          {
            lockedUntil: failResult.request?.passcodeLockedUntil ?? null,
            remainingAttempts: 0,
          },
        );
      }

      return jsonError(401, 'INVALID_PASSCODE', 'Invalid portal passcode.', {
        remainingAttempts,
      });
    }
  }

  await resetRateLimitBucket(db, rateKey);
  await requestsRepo.clearPasscodeFailuresOnSuccess(db, request.id);

  const unlockedData = await buildPortalUnlockedData(
    db,
    request,
    workspace,
    allowUploads,
  );

  const res = jsonOk({
    ...unlockedData,
    request: sanitizeRequestForFirm(request),
  });

  if (request.passcodeRequired) {
    await createAndAttachPortalCookie(db, res, { requestId: request.id, req });
  }

  return res;
}
