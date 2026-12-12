import type { DbExecutor } from '../client';
import type { StaffInvite, UserRole } from '../types';
import { asIso, asNullableIso, nowIso, prefixedUlid } from './helpers';

export interface CreateStaffInviteInput {
  id?: string;
  workspaceId: string;
  email: string;
  role?: UserRole;
  inviteTokenHash: string;
  invitedByUserId: string;
  expiresAt: string;
  createdAt?: string;
}

function mapInviteRow(row: Record<string, unknown>): StaffInvite {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    email: String(row.email),
    role: String(row.role) as UserRole,
    inviteTokenHash: String(row.invite_token_hash),
    invitedByUserId: String(row.invited_by_user_id),
    expiresAt: asIso(row.expires_at),
    acceptedAt: asNullableIso(row.accepted_at),
    revokedAt: asNullableIso(row.revoked_at),
    createdAt: asIso(row.created_at),
  };
}

const INVITE_COLS = `
  id, workspace_id, email, role, invite_token_hash, invited_by_user_id,
  expires_at, accepted_at, revoked_at, created_at
`;

export async function createStaffInvite(
  db: DbExecutor,
  input: CreateStaffInviteInput,
): Promise<StaffInvite> {
  const id = input.id ?? prefixedUlid('inv');
  const createdAt = input.createdAt ?? nowIso();
  const normalizedEmail = input.email.trim().toLowerCase();

  await db.execute(
    `INSERT INTO staff_invites (
      id, workspace_id, email, role, invite_token_hash, invited_by_user_id,
      expires_at, accepted_at, revoked_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.workspaceId,
      normalizedEmail,
      input.role ?? 'STAFF_REVIEWER',
      input.inviteTokenHash,
      input.invitedByUserId,
      input.expiresAt,
      null,
      null,
      createdAt,
    ],
  );

  return {
    id,
    workspaceId: input.workspaceId,
    email: normalizedEmail,
    role: input.role ?? 'STAFF_REVIEWER',
    inviteTokenHash: input.inviteTokenHash,
    invitedByUserId: input.invitedByUserId,
    expiresAt: input.expiresAt,
    acceptedAt: null,
    revokedAt: null,
    createdAt,
  };
}

export async function findInviteByTokenHash(
  db: DbExecutor,
  inviteTokenHash: string,
): Promise<StaffInvite | null> {
  const row = await db.queryOne(
    `SELECT ${INVITE_COLS} FROM staff_invites WHERE invite_token_hash = ?`,
    [inviteTokenHash],
  );
  return row ? mapInviteRow(row) : null;
}

export async function findPendingInviteByEmail(
  db: DbExecutor,
  workspaceId: string,
  email: string,
): Promise<StaffInvite | null> {
  const row = await db.queryOne(
    `SELECT ${INVITE_COLS}
     FROM staff_invites
     WHERE workspace_id = ? AND email = ? AND accepted_at IS NULL AND revoked_at IS NULL`,
    [workspaceId, email.trim().toLowerCase()],
  );
  return row ? mapInviteRow(row) : null;
}

export async function listPendingInvites(
  db: DbExecutor,
  workspaceId: string,
): Promise<StaffInvite[]> {
  const rows = await db.query(
    `SELECT ${INVITE_COLS}
     FROM staff_invites
     WHERE workspace_id = ? AND accepted_at IS NULL AND revoked_at IS NULL
     ORDER BY created_at DESC`,
    [workspaceId],
  );
  return rows.map(mapInviteRow);
}

export async function markInviteAccepted(
  db: DbExecutor,
  inviteId: string,
  acceptedAt: string = nowIso(),
): Promise<boolean> {
  const res = await db.execute(
    `UPDATE staff_invites
     SET accepted_at = ?
     WHERE id = ? AND accepted_at IS NULL AND revoked_at IS NULL`,
    [acceptedAt, inviteId],
  );
  return res.changes > 0;
}

export async function revokeStaffInvite(
  db: DbExecutor,
  workspaceId: string,
  inviteId: string,
  revokedAt: string = nowIso(),
): Promise<boolean> {
  const res = await db.execute(
    `UPDATE staff_invites
     SET revoked_at = ?
     WHERE id = ? AND workspace_id = ? AND accepted_at IS NULL AND revoked_at IS NULL`,
    [revokedAt, inviteId, workspaceId],
  );
  return res.changes > 0;
}
