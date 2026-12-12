import type { DbExecutor } from '../client';
import type { PortalSession, Session } from '../types';
import { asIso, asNullableIso, asNullableString, nowIso, prefixedUlid } from './helpers';

export interface CreateSessionInput {
  id?: string;
  userId: string;
  workspaceId: string;
  tokenHash: string;
  ipAddress?: string | null;
  userAgent?: string | null;
  expiresAt: string;
  createdAt?: string;
}

export interface CreatePortalSessionInput {
  id?: string;
  requestId: string;
  tokenHash: string;
  ipHash: string;
  expiresAt: string;
  createdAt?: string;
}

function mapSessionRow(row: Record<string, unknown>): Session {
  return {
    id: String(row.id),
    userId: String(row.user_id),
    workspaceId: String(row.workspace_id),
    tokenHash: String(row.token_hash),
    ipAddress: asNullableString(row.ip_address),
    userAgent: asNullableString(row.user_agent),
    expiresAt: asIso(row.expires_at),
    revokedAt: asNullableIso(row.revoked_at),
    createdAt: asIso(row.created_at),
  };
}

function mapPortalSessionRow(row: Record<string, unknown>): PortalSession {
  return {
    id: String(row.id),
    requestId: String(row.request_id),
    tokenHash: String(row.token_hash),
    ipHash: String(row.ip_hash),
    expiresAt: asIso(row.expires_at),
    revokedAt: asNullableIso(row.revoked_at),
    createdAt: asIso(row.created_at),
  };
}

export async function createSession(
  db: DbExecutor,
  input: CreateSessionInput,
): Promise<Session> {
  const id = input.id ?? prefixedUlid('ses');
  const createdAt = input.createdAt ?? nowIso();

  await db.execute(
    `INSERT INTO sessions (
      id, user_id, workspace_id, token_hash, ip_address, user_agent,
      expires_at, revoked_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.userId,
      input.workspaceId,
      input.tokenHash,
      input.ipAddress ?? null,
      input.userAgent ?? null,
      input.expiresAt,
      null,
      createdAt,
    ],
  );

  return {
    id,
    userId: input.userId,
    workspaceId: input.workspaceId,
    tokenHash: input.tokenHash,
    ipAddress: input.ipAddress ?? null,
    userAgent: input.userAgent ?? null,
    expiresAt: input.expiresAt,
    revokedAt: null,
    createdAt,
  };
}

export async function findActiveSessionByTokenHash(
  db: DbExecutor,
  tokenHash: string,
  now: string = nowIso(),
): Promise<Session | null> {
  const row = await db.queryOne(
    `SELECT id, user_id, workspace_id, token_hash, ip_address, user_agent,
            expires_at, revoked_at, created_at
     FROM sessions
     WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?`,
    [tokenHash, now],
  );
  return row ? mapSessionRow(row) : null;
}

export async function revokeSessionByTokenHash(
  db: DbExecutor,
  tokenHash: string,
  revokedAt: string = nowIso(),
): Promise<boolean> {
  const res = await db.execute(
    `UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`,
    [revokedAt, tokenHash],
  );
  return res.changes > 0;
}

export async function revokeAllUserSessions(
  db: DbExecutor,
  userId: string,
  revokedAt: string = nowIso(),
): Promise<number> {
  const res = await db.execute(
    `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
    [revokedAt, userId],
  );
  return res.changes;
}

export async function createPortalSession(
  db: DbExecutor,
  input: CreatePortalSessionInput,
): Promise<PortalSession> {
  const id = input.id ?? prefixedUlid('pses');
  const createdAt = input.createdAt ?? nowIso();

  await db.execute(
    `INSERT INTO portal_sessions (
      id, request_id, token_hash, ip_hash, expires_at, revoked_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.requestId,
      input.tokenHash,
      input.ipHash,
      input.expiresAt,
      null,
      createdAt,
    ],
  );

  return {
    id,
    requestId: input.requestId,
    tokenHash: input.tokenHash,
    ipHash: input.ipHash,
    expiresAt: input.expiresAt,
    revokedAt: null,
    createdAt,
  };
}

export async function findActivePortalSession(
  db: DbExecutor,
  requestId: string,
  tokenHash: string,
  now: string = nowIso(),
): Promise<PortalSession | null> {
  const row = await db.queryOne(
    `SELECT id, request_id, token_hash, ip_hash, expires_at, revoked_at, created_at
     FROM portal_sessions
     WHERE request_id = ? AND token_hash = ? AND revoked_at IS NULL AND expires_at > ?`,
    [requestId, tokenHash, now],
  );
  return row ? mapPortalSessionRow(row) : null;
}

export async function revokePortalSessionsForRequest(
  db: DbExecutor,
  requestId: string,
  revokedAt: string = nowIso(),
): Promise<number> {
  const res = await db.execute(
    `UPDATE portal_sessions SET revoked_at = ? WHERE request_id = ? AND revoked_at IS NULL`,
    [revokedAt, requestId],
  );
  return res.changes;
}

export async function listActiveSessionsForUser(
  db: DbExecutor,
  userId: string,
  now: string = nowIso(),
): Promise<Session[]> {
  const rows = await db.query(
    `SELECT id, user_id, workspace_id, token_hash, ip_address, user_agent,
            expires_at, revoked_at, created_at
     FROM sessions
     WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
     ORDER BY created_at DESC`,
    [userId, now],
  );
  return rows.map(mapSessionRow);
}

/** Revokes one of the user's own sessions; scoped by user so ids can't be used across accounts. */
export async function revokeSessionById(
  db: DbExecutor,
  userId: string,
  sessionId: string,
  revokedAt: string = nowIso(),
): Promise<boolean> {
  const res = await db.execute(
    `UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`,
    [revokedAt, sessionId, userId],
  );
  return res.changes > 0;
}
