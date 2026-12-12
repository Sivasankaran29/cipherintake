import type { DbExecutor } from '../client';
import type { RateLimitBucket } from '../types';
import { asInt, asIso, asNullableIso, nowIso } from './helpers';

function mapRateLimitRow(row: Record<string, unknown>): RateLimitBucket {
  return {
    key: String(row.key),
    attempts: asInt(row.attempts),
    windowResetAt: asIso(row.window_reset_at),
    lockedUntil: asNullableIso(row.locked_until),
    updatedAt: asIso(row.updated_at),
  };
}

export async function getRateLimitBucket(
  db: DbExecutor,
  key: string,
): Promise<RateLimitBucket | null> {
  const row = await db.queryOne(
    `SELECT key, attempts, window_reset_at, locked_until, updated_at
     FROM rate_limit_buckets
     WHERE key = ?`,
    [key],
  );
  return row ? mapRateLimitRow(row) : null;
}

export async function upsertRateLimitBucket(
  db: DbExecutor,
  input: {
    key: string;
    attempts: number;
    windowResetAt: string;
    lockedUntil?: string | null;
    updatedAt?: string;
  },
): Promise<RateLimitBucket> {
  const updatedAt = input.updatedAt ?? nowIso();
  const lockedUntil = input.lockedUntil ?? null;

  await db.execute(
    `INSERT INTO rate_limit_buckets (
      key, attempts, window_reset_at, locked_until, updated_at
    ) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT (key) DO UPDATE SET
      attempts = excluded.attempts,
      window_reset_at = excluded.window_reset_at,
      locked_until = excluded.locked_until,
      updated_at = excluded.updated_at`,
    [input.key, input.attempts, input.windowResetAt, lockedUntil, updatedAt],
  );

  return {
    key: input.key,
    attempts: input.attempts,
    windowResetAt: input.windowResetAt,
    lockedUntil,
    updatedAt,
  };
}

export async function deleteRateLimitBucket(
  db: DbExecutor,
  key: string,
): Promise<boolean> {
  const res = await db.execute(
    `DELETE FROM rate_limit_buckets WHERE key = ?`,
    [key],
  );
  return res.changes > 0;
}

export async function countActiveRateLimitLockoutsSince(
  db: DbExecutor,
  sinceIso: string,
): Promise<number> {
  const row = await db.queryOne<{ total: number | string }>(
    `SELECT COUNT(*) AS total
     FROM rate_limit_buckets
     WHERE locked_until IS NOT NULL AND updated_at >= ?`,
    [sinceIso],
  );
  return row ? asInt(row.total) : 0;
}
