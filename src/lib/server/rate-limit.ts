import { rateLimitsRepo, type DbClient } from '@/lib/db';

export interface RateLimitCheckResult {
  allowed: boolean;
  attempts: number;
  remaining: number;
  resetAt: string;
  lockedUntil: string | null;
  retryAfterSec: number;
}

/**
 * Persistent DB-backed fixed/sliding-window rate limiter using `rate_limit_buckets`.
 */
export async function checkRateLimit(
  db: DbClient,
  options: {
    key: string;
    maxAttempts: number;
    windowSec: number;
    lockoutSec?: number;
    increment?: boolean;
    now?: Date;
  },
): Promise<RateLimitCheckResult> {
  const nowDate = options.now ?? new Date();
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const increment = options.increment ?? true;

  return db.transaction(async (tx) => {
    const existing = await rateLimitsRepo.getRateLimitBucket(tx, options.key);

    if (existing?.lockedUntil && existing.lockedUntil > nowIso) {
      const lockMs = new Date(existing.lockedUntil).getTime();
      const retryAfterSec = Math.max(1, Math.ceil((lockMs - nowMs) / 1000));
      return {
        allowed: false,
        attempts: existing.attempts,
        remaining: 0,
        resetAt: existing.windowResetAt,
        lockedUntil: existing.lockedUntil,
        retryAfterSec,
      };
    }

    const windowExpired =
      !existing ||
      existing.windowResetAt <= nowIso ||
      (existing.lockedUntil !== null && existing.lockedUntil <= nowIso);

    if (windowExpired) {
      const nextAttempts = increment ? 1 : 0;
      const windowResetAt = new Date(nowMs + options.windowSec * 1000).toISOString();
      await rateLimitsRepo.upsertRateLimitBucket(tx, {
        key: options.key,
        attempts: nextAttempts,
        windowResetAt,
        lockedUntil: null,
        updatedAt: nowIso,
      });

      return {
        allowed: true,
        attempts: nextAttempts,
        remaining: Math.max(0, options.maxAttempts - nextAttempts),
        resetAt: windowResetAt,
        lockedUntil: null,
        retryAfterSec: 0,
      };
    }

    if (existing.attempts >= options.maxAttempts) {
      const lockoutSec = options.lockoutSec ?? options.windowSec;
      const lockedUntil =
        existing.lockedUntil ?? new Date(nowMs + lockoutSec * 1000).toISOString();
      const nextAttempts = increment ? existing.attempts + 1 : existing.attempts;

      await rateLimitsRepo.upsertRateLimitBucket(tx, {
        key: options.key,
        attempts: nextAttempts,
        windowResetAt: existing.windowResetAt,
        lockedUntil,
        updatedAt: nowIso,
      });

      const lockMs = new Date(lockedUntil).getTime();
      return {
        allowed: false,
        attempts: nextAttempts,
        remaining: 0,
        resetAt: existing.windowResetAt,
        lockedUntil,
        retryAfterSec: Math.max(1, Math.ceil((lockMs - nowMs) / 1000)),
      };
    }

    const nextAttempts = increment ? existing.attempts + 1 : existing.attempts;
    await rateLimitsRepo.upsertRateLimitBucket(tx, {
      key: options.key,
      attempts: nextAttempts,
      windowResetAt: existing.windowResetAt,
      lockedUntil: null,
      updatedAt: nowIso,
    });

    return {
      allowed: true,
      attempts: nextAttempts,
      remaining: Math.max(0, options.maxAttempts - nextAttempts),
      resetAt: existing.windowResetAt,
      lockedUntil: null,
      retryAfterSec: 0,
    };
  });
}

/**
 * Clears a rate-limit bucket (e.g., upon successful authentication or portal unlock).
 */
export async function resetRateLimitBucket(db: DbClient, key: string): Promise<void> {
  await rateLimitsRepo.deleteRateLimitBucket(db, key);
}
