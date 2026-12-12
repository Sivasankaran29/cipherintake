import { prefixedUlid } from '@/lib/db';
import {
  bruteForceProbeSchema,
  checkRateLimit,
  jsonError,
  jsonOk,
  parseJsonBody,
  requireAuth,
  resetRateLimitBucket,
} from '@/lib/server';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const auth = await requireAuth(req, { roles: ['OWNER', 'STAFF_REVIEWER'] });
  if (!auth.ok) {
    return auth.response;
  }

  const { db, user, workspace } = auth;
  const endpointRl = await checkRateLimit(db, {
    key: `security_lab_ep:${workspace.id}:${user.id}`,
    maxAttempts: 20,
    windowSec: 60,
    lockoutSec: 60,
  });
  if (!endpointRl.allowed) {
    return jsonError(
      429,
      'RATE_LIMIT_EXCEEDED',
      'Too many defense lab probes. Please wait a minute.',
      { retryAfterSec: endpointRl.retryAfterSec },
      { 'Retry-After': String(endpointRl.retryAfterSec) },
    );
  }

  const parsed = await parseJsonBody(req, bruteForceProbeSchema, 400);
  if (!parsed.ok) {
    return parsed.response;
  }

  const syntheticKey = `synthetic_probe:${workspace.id}:${prefixedUlid('aud')}`;
  const sequenceResults: Array<{
    attempt: number;
    httpStatus: number;
    message: string;
    lockedUntil?: string;
  }> = [];

  try {
    for (let attempt = 1; attempt <= parsed.data.attempts; attempt++) {
      const check = await checkRateLimit(db, {
        key: syntheticKey,
        maxAttempts: 5,
        windowSec: 900,
        lockoutSec: 900,
      });

      if (!check.allowed) {
        sequenceResults.push({
          attempt,
          httpStatus: 429,
          message: `Blocked by Argon2id/Rate-Limit defense (Retry-After: ${check.retryAfterSec}s).`,
          ...(check.lockedUntil ? { lockedUntil: check.lockedUntil } : {}),
        });
      } else {
        sequenceResults.push({
          attempt,
          httpStatus: 401,
          message: `Simulated bad passcode rejected (${check.remaining} window attempts remaining before lockout).`,
        });
      }
    }
  } finally {
    await resetRateLimitBucket(db, syntheticKey);
  }

  return jsonOk({ sequenceResults });
}
