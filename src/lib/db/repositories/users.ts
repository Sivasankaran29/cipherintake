import type { DbExecutor } from '../client';
import type {
  PublicUser,
  User,
  UserRole,
  UserStatus,
  VaultKeyStatus,
} from '../types';
import { asIso, nowIso, prefixedUlid } from './helpers';

export interface CreateUserInput {
  id?: string;
  workspaceId: string;
  email: string;
  fullName: string;
  role: UserRole;
  passwordHash: string;
  status?: UserStatus;
  vaultKeyStatus?: VaultKeyStatus;
  createdAt?: string;
}

function mapUserRow(row: Record<string, unknown>): User {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    email: String(row.email),
    fullName: String(row.full_name),
    role: String(row.role) as UserRole,
    passwordHash: String(row.password_hash),
    status: String(row.status) as UserStatus,
    vaultKeyStatus: String(row.vault_key_status) as VaultKeyStatus,
    createdAt: asIso(row.created_at),
    updatedAt: asIso(row.updated_at),
  };
}

export function toPublicUser(user: User): PublicUser {
  const { passwordHash: _passwordHash, ...rest } = user;
  return rest;
}

const USER_COLS = `
  id, workspace_id, email, full_name, role, password_hash,
  status, vault_key_status, created_at, updated_at
`;

export async function createUser(
  db: DbExecutor,
  input: CreateUserInput,
): Promise<User> {
  const id = input.id ?? prefixedUlid('usr');
  const now = input.createdAt ?? nowIso();
  const normalizedEmail = input.email.trim().toLowerCase();

  await db.execute(
    `INSERT INTO users (
      id, workspace_id, email, full_name, role, password_hash,
      status, vault_key_status, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.workspaceId,
      normalizedEmail,
      input.fullName.trim(),
      input.role,
      input.passwordHash,
      input.status ?? 'ACTIVE',
      input.vaultKeyStatus ?? 'UNINITIALIZED',
      now,
      now,
    ],
  );

  const created = await findUserById(db, id);
  if (!created) {
    throw new Error(`Failed to fetch newly created user "${id}"`);
  }
  return created;
}

export async function findUserById(
  db: DbExecutor,
  userId: string,
): Promise<User | null> {
  const row = await db.queryOne(
    `SELECT ${USER_COLS} FROM users WHERE id = ?`,
    [userId],
  );
  return row ? mapUserRow(row) : null;
}

export async function findUserByEmail(
  db: DbExecutor,
  email: string,
): Promise<User | null> {
  const normalized = email.trim().toLowerCase();
  const row = await db.queryOne(
    `SELECT ${USER_COLS} FROM users WHERE email = ?`,
    [normalized],
  );
  return row ? mapUserRow(row) : null;
}

export async function listWorkspaceUsers(
  db: DbExecutor,
  workspaceId: string,
): Promise<PublicUser[]> {
  const rows = await db.query(
    `SELECT ${USER_COLS}
     FROM users
     WHERE workspace_id = ?
     ORDER BY created_at ASC`,
    [workspaceId],
  );
  return rows.map((row) => toPublicUser(mapUserRow(row)));
}

export async function updateUserVaultKeyStatus(
  db: DbExecutor,
  userId: string,
  vaultKeyStatus: VaultKeyStatus,
  updatedAt: string = nowIso(),
): Promise<User | null> {
  await db.execute(
    `UPDATE users SET vault_key_status = ?, updated_at = ? WHERE id = ?`,
    [vaultKeyStatus, updatedAt, userId],
  );
  return findUserById(db, userId);
}

export async function revokeUserAccount(
  db: DbExecutor,
  workspaceId: string,
  userId: string,
  updatedAt: string = nowIso(),
): Promise<User | null> {
  await db.execute(
    `UPDATE users
     SET status = 'REVOKED', vault_key_status = 'REVOKED', updated_at = ?
     WHERE id = ? AND workspace_id = ?`,
    [updatedAt, userId, workspaceId],
  );
  return findUserById(db, userId);
}
