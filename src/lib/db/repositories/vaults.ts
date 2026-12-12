import type { DbExecutor } from '../client';
import type {
  EncryptedSymmetricBlob,
  FirmVault,
  PassphraseWrapper,
  PersonalPublicKeys,
  PublicKeyVersion,
  RecoveryWrapper,
  StaffKeyGrant,
  StaffKeyGrantEnvelope,
  StaffPersonalVault,
} from '../types';
import {
  asInt,
  asIso,
  asJson,
  asNullableIso,
  nowIso,
  prefixedUlid,
} from './helpers';

export interface CreateFirmVaultInput {
  id?: string;
  workspaceId: string;
  ownerUserId: string;
  passphraseEpoch?: number;
  keyRingEpoch?: number;
  activeKeyVersion?: number;
  activeFirmKeyFingerprint: string;
  publicKeyVersions: PublicKeyVersion[];
  passphraseWrapper: PassphraseWrapper;
  recoveryWrapper: RecoveryWrapper;
  encryptedWorkspaceKeyring: EncryptedSymmetricBlob;
  createdAt?: string;
}

export interface CreateStaffPersonalVaultInput {
  id?: string;
  workspaceId: string;
  userId: string;
  passphraseEpoch?: number;
  personalKeyFingerprint: string;
  personalPublicKeys: PersonalPublicKeys;
  passphraseWrapper: PassphraseWrapper;
  recoveryWrapper: RecoveryWrapper;
  personalEncryptedKeys: EncryptedSymmetricBlob;
  createdAt?: string;
}

export interface CreateStaffKeyGrantInput {
  id?: string;
  workspaceId: string;
  staffUserId: string;
  personalKeyFingerprint: string;
  keyRingEpoch: number;
  includedKeyVersions: number[];
  grantEnvelope: StaffKeyGrantEnvelope;
  grantedByUserId: string;
  grantedAt?: string;
}

function mapFirmVaultRow(row: Record<string, unknown>): FirmVault {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    ownerUserId: String(row.owner_user_id),
    passphraseEpoch: asInt(row.passphrase_epoch),
    keyRingEpoch: asInt(row.key_ring_epoch),
    activeKeyVersion: asInt(row.active_key_version),
    activeFirmKeyFingerprint: String(row.active_firm_key_fingerprint),
    publicKeyVersions: asJson<PublicKeyVersion[]>(row.public_key_versions_json),
    passphraseWrapper: asJson<PassphraseWrapper>(row.passphrase_wrapper_json),
    recoveryWrapper: asJson<RecoveryWrapper>(row.recovery_wrapper_json),
    encryptedWorkspaceKeyring: asJson<EncryptedSymmetricBlob>(
      row.encrypted_workspace_keyring_json,
    ),
    createdAt: asIso(row.created_at),
    rotatedAt: asIso(row.rotated_at),
  };
}

function mapStaffPersonalVaultRow(row: Record<string, unknown>): StaffPersonalVault {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    userId: String(row.user_id),
    passphraseEpoch: asInt(row.passphrase_epoch),
    personalKeyFingerprint: String(row.personal_key_fingerprint),
    personalPublicKeys: asJson<PersonalPublicKeys>(row.personal_public_keys_json),
    passphraseWrapper: asJson<PassphraseWrapper>(row.passphrase_wrapper_json),
    recoveryWrapper: asJson<RecoveryWrapper>(row.recovery_wrapper_json),
    personalEncryptedKeys: asJson<EncryptedSymmetricBlob>(
      row.personal_encrypted_keys_json,
    ),
    createdAt: asIso(row.created_at),
    updatedAt: asIso(row.updated_at),
  };
}

function mapStaffKeyGrantRow(row: Record<string, unknown>): StaffKeyGrant {
  return {
    id: String(row.id),
    workspaceId: String(row.workspace_id),
    staffUserId: String(row.staff_user_id),
    personalKeyFingerprint: String(row.personal_key_fingerprint),
    keyRingEpoch: asInt(row.key_ring_epoch),
    includedKeyVersions: asJson<number[]>(row.included_key_versions_json),
    grantEnvelope: asJson<StaffKeyGrantEnvelope>(row.grant_envelope_json),
    grantedByUserId: String(row.granted_by_user_id),
    grantedAt: asIso(row.granted_at),
    revokedAt: asNullableIso(row.revoked_at),
  };
}

const FIRM_VAULT_COLS = `
  id, workspace_id, owner_user_id, passphrase_epoch, key_ring_epoch,
  active_key_version, active_firm_key_fingerprint, public_key_versions_json,
  passphrase_wrapper_json, recovery_wrapper_json, encrypted_workspace_keyring_json,
  created_at, rotated_at
`;

const STAFF_VAULT_COLS = `
  id, workspace_id, user_id, passphrase_epoch, personal_key_fingerprint,
  personal_public_keys_json, passphrase_wrapper_json, recovery_wrapper_json,
  personal_encrypted_keys_json, created_at, updated_at
`;

const STAFF_GRANT_COLS = `
  id, workspace_id, staff_user_id, personal_key_fingerprint, key_ring_epoch,
  included_key_versions_json, grant_envelope_json, granted_by_user_id,
  granted_at, revoked_at
`;

export async function createFirmVault(
  db: DbExecutor,
  input: CreateFirmVaultInput,
): Promise<FirmVault> {
  const id = input.id ?? prefixedUlid('vlt');
  const now = input.createdAt ?? nowIso();

  await db.execute(
    `INSERT INTO firm_vaults (
      id, workspace_id, owner_user_id, passphrase_epoch, key_ring_epoch,
      active_key_version, active_firm_key_fingerprint, public_key_versions_json,
      passphrase_wrapper_json, recovery_wrapper_json, encrypted_workspace_keyring_json,
      created_at, rotated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.workspaceId,
      input.ownerUserId,
      input.passphraseEpoch ?? 1,
      input.keyRingEpoch ?? 1,
      input.activeKeyVersion ?? 1,
      input.activeFirmKeyFingerprint,
      JSON.stringify(input.publicKeyVersions),
      JSON.stringify(input.passphraseWrapper),
      JSON.stringify(input.recoveryWrapper),
      JSON.stringify(input.encryptedWorkspaceKeyring),
      now,
      now,
    ],
  );

  const created = await findFirmVaultByWorkspaceId(db, input.workspaceId);
  if (!created) {
    throw new Error(`Failed to fetch firm_vaults for "${input.workspaceId}"`);
  }
  return created;
}

export async function findFirmVaultByWorkspaceId(
  db: DbExecutor,
  workspaceId: string,
): Promise<FirmVault | null> {
  const row = await db.queryOne(
    `SELECT ${FIRM_VAULT_COLS} FROM firm_vaults WHERE workspace_id = ?`,
    [workspaceId],
  );
  return row ? mapFirmVaultRow(row) : null;
}

export async function findPublicKeyVersionByFingerprint(
  db: DbExecutor,
  firmKeyFingerprint: string,
): Promise<(PublicKeyVersion & { workspaceId: string }) | null> {
  const activeRow = await db.queryOne(
    `SELECT workspace_id, public_key_versions_json
     FROM firm_vaults
     WHERE active_firm_key_fingerprint = ?`,
    [firmKeyFingerprint],
  );

  if (activeRow) {
    const versions = asJson<PublicKeyVersion[]>(activeRow.public_key_versions_json);
    const match = versions.find(
      (v) => v.firmKeyFingerprint === firmKeyFingerprint,
    );
    if (match) {
      return { ...match, workspaceId: String(activeRow.workspace_id) };
    }
  }

  // Fallback across historical key versions
  const allRows = await db.query(
    `SELECT workspace_id, public_key_versions_json FROM firm_vaults`,
  );
  for (const row of allRows) {
    const versions = asJson<PublicKeyVersion[]>(row.public_key_versions_json);
    const match = versions.find(
      (v) => v.firmKeyFingerprint === firmKeyFingerprint,
    );
    if (match) {
      return { ...match, workspaceId: String(row.workspace_id) };
    }
  }

  return null;
}

export async function updateFirmVaultPassphrase(
  db: DbExecutor,
  params: {
    workspaceId: string;
    expectedPassphraseEpoch: number;
    passphraseWrapper: PassphraseWrapper;
    rotatedAt?: string;
  },
): Promise<FirmVault | null> {
  const rotatedAt = params.rotatedAt ?? nowIso();
  const res = await db.execute(
    `UPDATE firm_vaults
     SET passphrase_epoch = passphrase_epoch + 1,
         passphrase_wrapper_json = ?,
         rotated_at = ?
     WHERE workspace_id = ? AND passphrase_epoch = ?`,
    [
      JSON.stringify(params.passphraseWrapper),
      rotatedAt,
      params.workspaceId,
      params.expectedPassphraseEpoch,
    ],
  );

  if (res.changes === 0) {
    return null;
  }
  return findFirmVaultByWorkspaceId(db, params.workspaceId);
}

export async function rotateFirmVaultKeys(
  db: DbExecutor,
  params: {
    workspaceId: string;
    expectedKeyRingEpoch: number;
    newKeyVersion: number;
    newFirmKeyFingerprint: string;
    publicKeyVersions: PublicKeyVersion[];
    encryptedWorkspaceKeyring: EncryptedSymmetricBlob;
    rotatedAt?: string;
  },
): Promise<FirmVault | null> {
  const rotatedAt = params.rotatedAt ?? nowIso();
  const res = await db.execute(
    `UPDATE firm_vaults
     SET key_ring_epoch = key_ring_epoch + 1,
         active_key_version = ?,
         active_firm_key_fingerprint = ?,
         public_key_versions_json = ?,
         encrypted_workspace_keyring_json = ?,
         rotated_at = ?
     WHERE workspace_id = ? AND key_ring_epoch = ?`,
    [
      params.newKeyVersion,
      params.newFirmKeyFingerprint,
      JSON.stringify(params.publicKeyVersions),
      JSON.stringify(params.encryptedWorkspaceKeyring),
      rotatedAt,
      params.workspaceId,
      params.expectedKeyRingEpoch,
    ],
  );

  if (res.changes === 0) {
    return null;
  }
  return findFirmVaultByWorkspaceId(db, params.workspaceId);
}

export async function createStaffPersonalVault(
  db: DbExecutor,
  input: CreateStaffPersonalVaultInput,
): Promise<StaffPersonalVault> {
  const id = input.id ?? prefixedUlid('svlt');
  const now = input.createdAt ?? nowIso();

  await db.execute(
    `INSERT INTO staff_personal_vaults (
      id, workspace_id, user_id, passphrase_epoch, personal_key_fingerprint,
      personal_public_keys_json, passphrase_wrapper_json, recovery_wrapper_json,
      personal_encrypted_keys_json, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.workspaceId,
      input.userId,
      input.passphraseEpoch ?? 1,
      input.personalKeyFingerprint,
      JSON.stringify(input.personalPublicKeys),
      JSON.stringify(input.passphraseWrapper),
      JSON.stringify(input.recoveryWrapper),
      JSON.stringify(input.personalEncryptedKeys),
      now,
      now,
    ],
  );

  const created = await findStaffPersonalVaultByUserId(db, input.userId);
  if (!created) {
    throw new Error(`Failed to fetch staff_personal_vaults for "${input.userId}"`);
  }
  return created;
}

export async function findStaffPersonalVaultByUserId(
  db: DbExecutor,
  userId: string,
): Promise<StaffPersonalVault | null> {
  const row = await db.queryOne(
    `SELECT ${STAFF_VAULT_COLS} FROM staff_personal_vaults WHERE user_id = ?`,
    [userId],
  );
  return row ? mapStaffPersonalVaultRow(row) : null;
}

export async function updateStaffPersonalVaultPassphrase(
  db: DbExecutor,
  params: {
    userId: string;
    expectedPassphraseEpoch: number;
    passphraseWrapper: PassphraseWrapper;
    updatedAt?: string;
  },
): Promise<StaffPersonalVault | null> {
  const updatedAt = params.updatedAt ?? nowIso();
  const res = await db.execute(
    `UPDATE staff_personal_vaults
     SET passphrase_epoch = passphrase_epoch + 1,
         passphrase_wrapper_json = ?,
         updated_at = ?
     WHERE user_id = ? AND passphrase_epoch = ?`,
    [
      JSON.stringify(params.passphraseWrapper),
      updatedAt,
      params.userId,
      params.expectedPassphraseEpoch,
    ],
  );

  if (res.changes === 0) {
    return null;
  }
  return findStaffPersonalVaultByUserId(db, params.userId);
}

export async function createStaffKeyGrant(
  db: DbExecutor,
  input: CreateStaffKeyGrantInput,
): Promise<StaffKeyGrant> {
  const id = input.id ?? prefixedUlid('grt');
  const grantedAt = input.grantedAt ?? nowIso();

  // Supersede any existing active grant for this staff member
  await db.execute(
    `UPDATE staff_key_grants
     SET revoked_at = ?
     WHERE workspace_id = ? AND staff_user_id = ? AND revoked_at IS NULL`,
    [grantedAt, input.workspaceId, input.staffUserId],
  );

  await db.execute(
    `INSERT INTO staff_key_grants (
      id, workspace_id, staff_user_id, personal_key_fingerprint, key_ring_epoch,
      included_key_versions_json, grant_envelope_json, granted_by_user_id,
      granted_at, revoked_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      input.workspaceId,
      input.staffUserId,
      input.personalKeyFingerprint,
      input.keyRingEpoch,
      JSON.stringify(input.includedKeyVersions),
      JSON.stringify(input.grantEnvelope),
      input.grantedByUserId,
      grantedAt,
      null,
    ],
  );

  return {
    id,
    workspaceId: input.workspaceId,
    staffUserId: input.staffUserId,
    personalKeyFingerprint: input.personalKeyFingerprint,
    keyRingEpoch: input.keyRingEpoch,
    includedKeyVersions: input.includedKeyVersions,
    grantEnvelope: input.grantEnvelope,
    grantedByUserId: input.grantedByUserId,
    grantedAt,
    revokedAt: null,
  };
}

export async function findActiveStaffKeyGrant(
  db: DbExecutor,
  workspaceId: string,
  staffUserId: string,
): Promise<StaffKeyGrant | null> {
  const row = await db.queryOne(
    `SELECT ${STAFF_GRANT_COLS}
     FROM staff_key_grants
     WHERE workspace_id = ? AND staff_user_id = ? AND revoked_at IS NULL
     ORDER BY granted_at DESC
     LIMIT 1`,
    [workspaceId, staffUserId],
  );
  return row ? mapStaffKeyGrantRow(row) : null;
}

export async function revokeStaffKeyGrants(
  db: DbExecutor,
  workspaceId: string,
  staffUserId: string,
  revokedAt: string = nowIso(),
): Promise<number> {
  const res = await db.execute(
    `UPDATE staff_key_grants
     SET revoked_at = ?
     WHERE workspace_id = ? AND staff_user_id = ? AND revoked_at IS NULL`,
    [revokedAt, workspaceId, staffUserId],
  );
  return res.changes;
}
