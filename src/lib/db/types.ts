/**
 * Canonical TypeScript domain enums, JSON envelope interfaces, and database DTOs
 * for CipherIntake (SQLite + PostgreSQL parity).
 */

export const USER_ROLES = ['OWNER', 'STAFF_REVIEWER'] as const;
export type UserRole = (typeof USER_ROLES)[number];

export const USER_STATUSES = ['ACTIVE', 'REVOKED'] as const;
export type UserStatus = (typeof USER_STATUSES)[number];

export const VAULT_STATUSES = ['UNINITIALIZED', 'INITIALIZED'] as const;
export type VaultStatus = (typeof VAULT_STATUSES)[number];

export const VAULT_KEY_STATUSES = [
  'UNINITIALIZED',
  'PENDING_KEY_GRANT',
  'ACTIVE_GRANTED',
  'REVOKED',
] as const;
export type VaultKeyStatus = (typeof VAULT_KEY_STATUSES)[number];

export const TEMPLATE_CATEGORIES = [
  'TAX',
  'KYC_AML',
  'LEGAL',
  'MEDICAL',
  'CUSTOM',
] as const;
export type TemplateCategory = (typeof TEMPLATE_CATEGORIES)[number];

export const ACCEPTED_FORMATS = [
  'PDF',
  'PNG',
  'JPEG',
  'WEBP',
  'DOCX',
  'XLSX',
  'CSV',
  'TXT',
] as const;
export type AcceptedFormat = (typeof ACCEPTED_FORMATS)[number];

export const REQUEST_STATUSES = [
  'DRAFT',
  'ACTIVE',
  'PARTIAL_SUBMISSION',
  'IN_REVIEW',
  'REVISION_REQUESTED',
  'COMPLETED',
  'EXPIRED',
  'REVOKED',
  'ARCHIVED',
  'PURGED',
] as const;
export type RequestStatus = (typeof REQUEST_STATUSES)[number];

export const REQUEST_ITEM_STATUSES = [
  'PENDING_UPLOAD',
  'SUBMITTED',
  'UNDER_PREVIEW',
  'APPROVED',
  'REJECTED',
  'REVISION_REQUESTED',
  'PURGED',
] as const;
export type RequestItemStatus = (typeof REQUEST_ITEM_STATUSES)[number];

export const REMINDER_CADENCES = [
  'OFF',
  'GENTLE_3D',
  'STANDARD_2D',
  'URGENT_24H',
  'EXPIRY_MINUS_24H',
] as const;
export type ReminderCadence = (typeof REMINDER_CADENCES)[number];

export const REMINDER_CHANNELS = ['EMAIL_SIMULATION', 'WEBHOOK'] as const;
export type ReminderChannel = (typeof REMINDER_CHANNELS)[number];

export const REMINDER_TRIGGER_TYPES = ['SCHEDULED', 'MANUAL'] as const;
export type ReminderTriggerType = (typeof REMINDER_TRIGGER_TYPES)[number];

export const REMINDER_DELIVERY_STATUSES = [
  'SIMULATED',
  'DELIVERED',
  'FAILED',
] as const;
export type ReminderDeliveryStatus = (typeof REMINDER_DELIVERY_STATUSES)[number];

export const RECEIPT_STAGES = [
  'INTAKE_ATTESTATION',
  'FIRM_COUNTERSIGNED',
] as const;
export type ReceiptStage = (typeof RECEIPT_STAGES)[number];

export const AUDIT_ACTOR_TYPES = [
  'OWNER',
  'STAFF_REVIEWER',
  'CLIENT',
  'SYSTEM',
] as const;
export type AuditActorType = (typeof AUDIT_ACTOR_TYPES)[number];

export type AutoLockMinutes = 5 | 15 | 30 | 60;
export type AutoPurgeDays = 90 | 180 | 365 | 2555;

export type AuditEventType =
  | 'GENESIS'
  | 'VAULT_INITIALIZED'
  | 'VAULT_STAFF_INITIALIZED'
  | 'VAULT_PASSPHRASE_ROTATED'
  | 'VAULT_RECOVERED_VIA_KEY'
  | 'VAULT_KEYS_ROTATED'
  | 'STAFF_INVITED'
  | 'STAFF_INVITE_ACCEPTED'
  | 'STAFF_KEY_GRANTED'
  | 'STAFF_REVOKED'
  | 'TEMPLATE_CREATED'
  | 'TEMPLATE_CLONED'
  | 'TEMPLATE_UPDATED'
  | 'TEMPLATE_ARCHIVED'
  | 'REQUEST_CREATED'
  | 'REQUEST_LINK_ROTATED'
  | 'REQUEST_PASSCODE_LOCK_RESET'
  | 'REQUEST_REVOKED'
  | 'REQUEST_EXPIRY_UPDATED'
  | 'REQUEST_COMPLETED'
  | 'REQUEST_ARCHIVED'
  | 'SUBMISSION_UPLOADED'
  | 'ITEM_APPROVED'
  | 'ITEM_REJECTED'
  | 'ITEM_REVISION_REQUESTED'
  | 'PORTAL_PASSCODE_LOCKOUT'
  | 'REMINDER_DISPATCHED'
  | 'PURGE_EXECUTED'
  | (string & {});

// ---------------------------------------------------------------------------
// JSON Envelope & Rule Shapes
// ---------------------------------------------------------------------------

export interface PublicKeyVersion {
  keyVersion: number;
  status: 'ACTIVE' | 'HISTORICAL' | 'REVOKED';
  firmKeyFingerprint: string;
  kemAlg: 'ML-KEM-768+X25519';
  sigAlg: 'ML-DSA-65+Ed25519';
  mlkem768PkB64: string;
  x25519PkB64: string;
  mldsa65PkB64: string;
  ed25519PkB64: string;
  createdAt: string;
  retiredAt: string | null;
}

export interface PassphraseWrapper {
  kdfAlg: 'PBKDF2-HMAC-SHA-256';
  iterations: number;
  saltB64: string;
  wrapAlg: 'AES-256-GCM';
  ivB64: string;
  wrappedVmkCtB64: string;
}

export interface RecoveryWrapper {
  kdfAlg: 'HKDF-SHA-256-BIP39-256';
  saltB64: string;
  wrapAlg: 'AES-256-GCM';
  ivB64: string;
  wrappedVmkCtB64: string;
}

export interface EncryptedSymmetricBlob {
  encAlg: 'AES-256-GCM';
  ivB64: string;
  ciphertextB64: string;
}

export interface PersonalPublicKeys {
  kemAlg: 'ML-KEM-768+X25519';
  mlkem768PkB64: string;
  x25519PkB64: string;
}

export interface StaffKeyGrantEnvelope {
  version: 'cipherintake-staff-grant-v1';
  grantId: string;
  firmId: string;
  staffUserId: string;
  personalKeyFingerprint: string;
  keyRingEpoch: number;
  includedKeyVersions: number[];
  kemAlg: string;
  aeadAlg: 'AES-256-GCM';
  mlkemCiphertextB64: string;
  x25519EphemeralPkB64: string;
  wrappedGrantDekIvB64: string;
  wrappedGrantDekCtB64: string;
  keyringIvB64: string;
  keyringCtB64: string;
  grantedByUserId: string;
  grantedAt: string;
  revokedAt: string | null;
}

export interface TemplateItemRule {
  sortOrder: number;
  label: string;
  instructions: string;
  required: boolean;
  allowMultipleFiles: boolean;
  acceptedFormats: AcceptedFormat[];
  maxFileSizeMb: number;
  pdfMinPages: number | null;
  pdfMaxPages: number | null;
  imageMinWidthPx: number | null;
  imageMinHeightPx: number | null;
}

export interface EncryptedRequestMetadataEnvelope {
  version: 'cipherintake-reqmeta-v1';
  scope: 'REQUEST_META';
  requestId: string;
  firmKeyFingerprint: string;
  kemAlg: string;
  aeadAlg: 'AES-256-GCM';
  firmWrappedRmk: {
    mlkemCiphertextB64: string;
    x25519EphemeralPkB64: string;
    ivB64: string;
    ciphertextB64: string;
  };
  payloadIvB64: string;
  payloadCtB64: string;
}

export interface RequestManifestSignatureEnvelope {
  version: 'cipherintake-manifest-v1';
  payload: {
    version: 'cipherintake-manifest-v1';
    requestId: string;
    firmId: string;
    firmKeyVersion: number;
    firmKeyFingerprint: string;
    capabilityTokenHash: string;
    expiresAt: string;
    itemRulesHash: string;
  };
  alg: 'ML-DSA-65+Ed25519';
  signatures: {
    mlDsa65B64: string;
    ed25519B64: string;
  };
}

export interface EncryptedReviewNoteEnvelope {
  version?: string;
  alg?: 'AES-256-GCM';
  ivB64: string;
  ciphertextB64: string;
  submissionId?: string;
}

export interface EncryptedItemMetadataEnvelope {
  version: 'cipherintake-meta-v1';
  scope: 'SUBMISSION_META';
  requestId: string;
  itemId: string;
  submissionId: string;
  firmKeyFingerprint: string;
  kemAlg: string;
  aeadAlg: 'AES-256-GCM';
  mlkemCiphertextB64: string;
  x25519EphemeralPkB64: string;
  wrappedDekIvB64: string;
  wrappedDekCtB64: string;
  payloadIvB64: string;
  payloadCtB64: string;
}

export interface ReceiptItemEntry {
  itemId: string;
  submissionId: string;
  submittedAt: string;
  ciphertextSha256: string;
  metadataSha256: string;
  saltedPlaintextCommitment: string;
  encryptedBytes: number;
}

export interface ReceiptPayload {
  receiptId: string;
  issuedAt: string;
  firmId: string;
  firmKeyFingerprint: string;
  requestId: string;
  items: ReceiptItemEntry[];
  serverAnchor: {
    auditSequence: number;
    auditEntryHash: string;
  };
}

export interface HybridSignatureBlock {
  signerRole: string;
  signerKeyFingerprint?: string;
  firmKeyFingerprint?: string;
  reviewedAt?: string;
  decision?: 'APPROVED';
  alg: 'ML-DSA-65+Ed25519';
  publicKeys: {
    mldsa65PkB64: string;
    ed25519PkB64: string;
  };
  signatures: {
    mlDsa65B64: string;
    ed25519B64: string;
  };
}

export interface ReminderPayloadPreview {
  firmName: string;
  requestId: string;
  expiresAt: string;
  pendingCount: number;
  cadence: ReminderCadence;
}

// ---------------------------------------------------------------------------
// Database Table DTOs (camelCase projections of the 17 tables)
// ---------------------------------------------------------------------------

export interface Workspace {
  id: string;
  name: string;
  slug: string;
  complianceContactEmail: string | null;
  defaultTimezone: string;
  vaultStatus: VaultStatus;
  activeKeyVersion: number;
  activeFirmKeyFingerprint: string | null;
  autoLockMinutes: AutoLockMinutes;
  defaultPasscodeRequired: boolean;
  defaultLinkExpiryDays: number;
  defaultReminderCadence: ReminderCadence;
  autoArchiveDays: number;
  autoPurgeDays: AutoPurgeDays | null;
  legalHoldOverride: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface User {
  id: string;
  workspaceId: string;
  email: string;
  fullName: string;
  role: UserRole;
  passwordHash: string;
  status: UserStatus;
  vaultKeyStatus: VaultKeyStatus;
  createdAt: string;
  updatedAt: string;
}

export type PublicUser = Omit<User, 'passwordHash'>;

export interface Session {
  id: string;
  userId: string;
  workspaceId: string;
  tokenHash: string;
  ipAddress: string | null;
  userAgent: string | null;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
}

export interface StaffInvite {
  id: string;
  workspaceId: string;
  email: string;
  role: UserRole;
  inviteTokenHash: string;
  invitedByUserId: string;
  expiresAt: string;
  acceptedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface FirmVault {
  id: string;
  workspaceId: string;
  ownerUserId: string;
  passphraseEpoch: number;
  keyRingEpoch: number;
  activeKeyVersion: number;
  activeFirmKeyFingerprint: string;
  publicKeyVersions: PublicKeyVersion[];
  passphraseWrapper: PassphraseWrapper;
  recoveryWrapper: RecoveryWrapper;
  encryptedWorkspaceKeyring: EncryptedSymmetricBlob;
  createdAt: string;
  rotatedAt: string;
}

export interface StaffPersonalVault {
  id: string;
  workspaceId: string;
  userId: string;
  passphraseEpoch: number;
  personalKeyFingerprint: string;
  personalPublicKeys: PersonalPublicKeys;
  passphraseWrapper: PassphraseWrapper;
  recoveryWrapper: RecoveryWrapper;
  personalEncryptedKeys: EncryptedSymmetricBlob;
  createdAt: string;
  updatedAt: string;
}

export interface StaffKeyGrant {
  id: string;
  workspaceId: string;
  staffUserId: string;
  personalKeyFingerprint: string;
  keyRingEpoch: number;
  includedKeyVersions: number[];
  grantEnvelope: StaffKeyGrantEnvelope;
  grantedByUserId: string;
  grantedAt: string;
  revokedAt: string | null;
}

export interface ChecklistTemplate {
  id: string;
  workspaceId: string | null;
  isSystem: boolean;
  name: string;
  category: TemplateCategory;
  description: string;
  items: TemplateItemRule[];
  isArchived: boolean;
  createdByUserId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DocumentRequest {
  id: string;
  workspaceId: string;
  createdByUserId: string;
  templateId: string | null;
  firmKeyVersion: number;
  firmKeyFingerprint: string;
  capabilityTokenHash: string | null;
  passcodeRequired: boolean;
  passcodeHash: string | null;
  passcodeFailedAttempts: number;
  passcodeLockedUntil: string | null;
  encryptedRequestMetadata: EncryptedRequestMetadataEnvelope | null;
  requestManifestSignature: RequestManifestSignatureEnvelope;
  status: RequestStatus;
  expiresAt: string;
  revokedAt: string | null;
  completedAt: string | null;
  archivedAt: string | null;
  purgedAt: string | null;
  legalHold: boolean;
  reminderCadence: ReminderCadence;
  maxReminders: number;
  remindersSent: number;
  nextReminderAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface RequestItem {
  id: string;
  requestId: string;
  workspaceId: string;
  sortOrder: number;
  required: boolean;
  allowMultipleFiles: boolean;
  acceptedFormats: AcceptedFormat[];
  maxFileSizeMb: number;
  pdfMinPages: number | null;
  pdfMaxPages: number | null;
  imageMinWidthPx: number | null;
  imageMinHeightPx: number | null;
  status: RequestItemStatus;
  encryptedReviewNote: EncryptedReviewNoteEnvelope | null;
  reviewedByUserId: string | null;
  reviewedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface Submission {
  id: string;
  requestId: string;
  itemId: string;
  workspaceId: string;
  version: number;
  firmKeyVersion: number;
  firmKeyFingerprint: string;
  storageObjectKey: string | null;
  encryptedBytes: number;
  ciphertextSha256: string;
  metadataSha256: string;
  saltedPlaintextCommitment: string;
  encryptedItemMetadata: EncryptedItemMetadataEnvelope | null;
  receiptId: string;
  submittedAt: string;
  purgedAt: string | null;
}

export interface SubmissionReceipt {
  id: string;
  workspaceId: string;
  requestId: string;
  itemId: string;
  submissionId: string;
  stage: ReceiptStage;
  receiptPayload: ReceiptPayload;
  intakeAttestation: HybridSignatureBlock;
  firmCountersignature: HybridSignatureBlock | null;
  auditSequence: number;
  auditEntryHash: string;
  issuedAt: string;
  countersignedAt: string | null;
}

export interface ReminderLog {
  id: string;
  workspaceId: string;
  requestId: string;
  channel: ReminderChannel;
  triggerType: ReminderTriggerType;
  deliveryStatus: ReminderDeliveryStatus;
  payloadPreview: ReminderPayloadPreview;
  dispatchedAt: string;
}

export interface FirmAuditHead {
  workspaceId: string;
  lastSequence: number;
  lastEntryHash: string;
  updatedAt: string;
}

export interface AuditLog {
  id: string;
  workspaceId: string;
  sequence: number;
  prevHash: string;
  entryHash: string;
  eventType: AuditEventType;
  actorType: AuditActorType;
  actorId: string;
  requestId: string | null;
  payload: Record<string, unknown>;
  payloadHash: string;
  checkpointSignature: HybridSignatureBlock | null;
  createdAt: string;
}

export interface PortalSession {
  id: string;
  requestId: string;
  tokenHash: string;
  ipHash: string;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
}

export interface RateLimitBucket {
  key: string;
  attempts: number;
  windowResetAt: string;
  lockedUntil: string | null;
  updatedAt: string;
}
