import type { DbExecutor } from '../client';
import type {
  AutoLockMinutes,
  AutoPurgeDays,
  ReminderCadence,
  VaultStatus,
  Workspace,
} from '../types';
import {
  asBool,
  asInt,
  asIso,
  asNullableInt,
  asNullableString,
  nowIso,
  prefixedUlid,
} from './helpers';

export interface CreateWorkspaceInput {
  id?: string;
  name: string;
  slug: string;
  complianceContactEmail?: string | null;
  defaultTimezone?: string;
  autoLockMinutes?: AutoLockMinutes;
  defaultPasscodeRequired?: boolean;
  defaultLinkExpiryDays?: number;
  defaultReminderCadence?: ReminderCadence;
  autoArchiveDays?: number;
  autoPurgeDays?: AutoPurgeDays | null;
  legalHoldOverride?: boolean;
  createdAt?: string;
}

export interface UpdateWorkspaceSettingsInput {
  name?: string;
  complianceContactEmail?: string | null;
  defaultTimezone?: string;
  autoLockMinutes?: AutoLockMinutes;
  defaultPasscodeRequired?: boolean;
  defaultLinkExpiryDays?: number;
  defaultReminderCadence?: ReminderCadence;
  autoArchiveDays?: number;
  autoPurgeDays?: AutoPurgeDays | null;
  legalHoldOverride?: boolean;
}

function mapWorkspaceRow(row: Record<string, unknown>): Workspace {
  return {
    id: String(row.id),
    name: String(row.name),
    slug: String(row.slug),
    complianceContactEmail: asNullableString(row.compliance_contact_email),
    defaultTimezone: String(row.default_timezone),
    vaultStatus: String(row.vault_status) as VaultStatus,
    activeKeyVersion: asInt(row.active_key_version),
    activeFirmKeyFingerprint: asNullableString(row.active_firm_key_fingerprint),
    autoLockMinutes: asInt(row.auto_lock_minutes) as AutoLockMinutes,
    defaultPasscodeRequired: asBool(row.default_passcode_required),
    defaultLinkExpiryDays: asInt(row.default_link_expiry_days),
    defaultReminderCadence: String(row.default_reminder_cadence) as ReminderCadence,
    autoArchiveDays: asInt(row.auto_archive_days),
    autoPurgeDays: asNullableInt(row.auto_purge_days) as AutoPurgeDays | null,
    legalHoldOverride: asBool(row.legal_hold_override),
    createdAt: asIso(row.created_at),
    updatedAt: asIso(row.updated_at),
  };
}

const WORKSPACE_COLS = `
  id, name, slug, compliance_contact_email, default_timezone, vault_status,
  active_key_version, active_firm_key_fingerprint, auto_lock_minutes,
  default_passcode_required, default_link_expiry_days, default_reminder_cadence,
  auto_archive_days, auto_purge_days, legal_hold_override, created_at, updated_at
`;

export async function createWorkspace(
  db: DbExecutor,
  input: CreateWorkspaceInput,
): Promise<Workspace> {
  const id = input.id ?? prefixedUlid('firm');
  const now = input.createdAt ?? nowIso();

  await db.execute(
    `INSERT INTO workspaces (
      id, name, slug, compliance_contact_email, default_timezone, vault_status,
      active_key_version, active_firm_key_fingerprint, auto_lock_minutes,
      default_passcode_required, default_link_expiry_days, default_reminder_cadence,
      auto_archive_days, auto_purge_days, legal_hold_override, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.name,
      input.slug,
      input.complianceContactEmail ?? null,
      input.defaultTimezone ?? 'UTC',
      'UNINITIALIZED',
      0,
      null,
      input.autoLockMinutes ?? 15,
      input.defaultPasscodeRequired ?? true,
      input.defaultLinkExpiryDays ?? 14,
      input.defaultReminderCadence ?? 'STANDARD_2D',
      input.autoArchiveDays ?? 30,
      input.autoPurgeDays ?? null,
      input.legalHoldOverride ?? false,
      now,
      now,
    ],
  );

  const created = await findWorkspaceById(db, id);
  if (!created) {
    throw new Error(`Failed to fetch newly created workspace "${id}"`);
  }
  return created;
}

export async function findWorkspaceById(
  db: DbExecutor,
  workspaceId: string,
): Promise<Workspace | null> {
  const row = await db.queryOne(
    `SELECT ${WORKSPACE_COLS} FROM workspaces WHERE id = ?`,
    [workspaceId],
  );
  return row ? mapWorkspaceRow(row) : null;
}

export async function findWorkspaceBySlug(
  db: DbExecutor,
  slug: string,
): Promise<Workspace | null> {
  const row = await db.queryOne(
    `SELECT ${WORKSPACE_COLS} FROM workspaces WHERE slug = ?`,
    [slug],
  );
  return row ? mapWorkspaceRow(row) : null;
}

export async function updateWorkspaceSettings(
  db: DbExecutor,
  workspaceId: string,
  input: UpdateWorkspaceSettingsInput,
): Promise<Workspace | null> {
  const sets: string[] = [];
  const params: unknown[] = [];

  if (input.name !== undefined) {
    sets.push('name = ?');
    params.push(input.name);
  }
  if (input.complianceContactEmail !== undefined) {
    sets.push('compliance_contact_email = ?');
    params.push(input.complianceContactEmail);
  }
  if (input.defaultTimezone !== undefined) {
    sets.push('default_timezone = ?');
    params.push(input.defaultTimezone);
  }
  if (input.autoLockMinutes !== undefined) {
    sets.push('auto_lock_minutes = ?');
    params.push(input.autoLockMinutes);
  }
  if (input.defaultPasscodeRequired !== undefined) {
    sets.push('default_passcode_required = ?');
    params.push(input.defaultPasscodeRequired);
  }
  if (input.defaultLinkExpiryDays !== undefined) {
    sets.push('default_link_expiry_days = ?');
    params.push(input.defaultLinkExpiryDays);
  }
  if (input.defaultReminderCadence !== undefined) {
    sets.push('default_reminder_cadence = ?');
    params.push(input.defaultReminderCadence);
  }
  if (input.autoArchiveDays !== undefined) {
    sets.push('auto_archive_days = ?');
    params.push(input.autoArchiveDays);
  }
  if (input.autoPurgeDays !== undefined) {
    sets.push('auto_purge_days = ?');
    params.push(input.autoPurgeDays);
  }
  if (input.legalHoldOverride !== undefined) {
    sets.push('legal_hold_override = ?');
    params.push(input.legalHoldOverride);
  }

  if (sets.length === 0) {
    return findWorkspaceById(db, workspaceId);
  }

  sets.push('updated_at = ?');
  params.push(nowIso());
  params.push(workspaceId);

  await db.execute(
    `UPDATE workspaces SET ${sets.join(', ')} WHERE id = ?`,
    params,
  );
  return findWorkspaceById(db, workspaceId);
}

export async function markWorkspaceVaultInitialized(
  db: DbExecutor,
  workspaceId: string,
  activeKeyVersion: number,
  activeFirmKeyFingerprint: string,
  updatedAt: string = nowIso(),
): Promise<Workspace | null> {
  await db.execute(
    `UPDATE workspaces
     SET vault_status = 'INITIALIZED',
         active_key_version = ?,
         active_firm_key_fingerprint = ?,
         updated_at = ?
     WHERE id = ?`,
    [activeKeyVersion, activeFirmKeyFingerprint, updatedAt, workspaceId],
  );
  return findWorkspaceById(db, workspaceId);
}
