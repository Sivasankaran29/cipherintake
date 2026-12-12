import { z } from 'zod';
import {
  AEAD_ALG,
  CRYPTO_SIZES,
  ENVELOPE_VERSIONS,
  HYBRID_KEM_ALG,
  HYBRID_SIG_ALG,
  ITEM_ID_REGEX,
  PREFIXED_ID_REGEX,
  REQUEST_ID_REGEX,
  SUBMISSION_ID_REGEX,
  VAULT_KEM_ALG,
} from '@/lib/crypto';
import {
  ACCEPTED_FORMATS,
  REMINDER_CADENCES,
  TEMPLATE_CATEGORIES,
  type TemplateItemRule,
} from '@/lib/db/types';

export const HEX_64_REGEX = /^[0-9a-f]{64}$/;

export const hex64Schema = z
  .string()
  .regex(HEX_64_REGEX, 'Expected 64-character lowercase hexadecimal SHA-256 digest.');

export const requestIdSchema = z
  .string()
  .regex(REQUEST_ID_REGEX, 'Invalid requestId format (expected req_<26-char ULID>).');

export const itemIdSchema = z
  .string()
  .regex(ITEM_ID_REGEX, 'Invalid itemId format (expected itm_<26-char ULID>).');

export const submissionIdSchema = z
  .string()
  .regex(
    SUBMISSION_ID_REGEX,
    'Invalid submissionId format (expected sub_<26-char ULID>).',
  );

export const prefixedIdSchema = z
  .string()
  .regex(PREFIXED_ID_REGEX, 'Invalid prefixed ULID identifier.');

export const acceptedFormatSchema = z.enum(ACCEPTED_FORMATS);
export const templateCategorySchema = z.enum(TEMPLATE_CATEGORIES);
export const reminderCadenceSchema = z.enum(REMINDER_CADENCES);

/**
 * Validates that a string is valid standard Base64 whose decoded byte length
 * matches `expectedBytes` exactly.
 */
export function base64ExactBytesSchema(expectedBytes: number, fieldName: string) {
  return z
    .string()
    .min(1, `${fieldName} is required.`)
    .refine(
      (val) => {
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(val) || val.length % 4 !== 0) {
          return false;
        }
        return Buffer.from(val, 'base64').byteLength === expectedBytes;
      },
      {
        message: `${fieldName} must be valid Base64 encoding exactly ${expectedBytes} bytes.`,
      },
    );
}

/**
 * Validates non-empty standard Base64 within a byte length range.
 */
export function base64MinBytesSchema(minBytes: number, fieldName: string, maxBytes = 1024 * 1024) {
  return z
    .string()
    .min(1, `${fieldName} is required.`)
    .refine(
      (val) => {
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(val) || val.length % 4 !== 0) {
          return false;
        }
        const len = Buffer.from(val, 'base64').byteLength;
        return len >= minBytes && len <= maxBytes;
      },
      {
        message: `${fieldName} must be valid Base64 between ${minBytes} and ${maxBytes} bytes.`,
      },
    );
}

export const passphraseWrapperSchema = z.object({
  kdfAlg: z.literal('PBKDF2-HMAC-SHA-256'),
  iterations: z.number().int().min(600_000).max(5_000_000),
  saltB64: base64ExactBytesSchema(CRYPTO_SIZES.SALT_LEN, 'passphraseWrapper.saltB64'),
  wrapAlg: z.literal(AEAD_ALG),
  ivB64: base64ExactBytesSchema(CRYPTO_SIZES.AES_GCM_IV, 'passphraseWrapper.ivB64'),
  wrappedVmkCtB64: base64ExactBytesSchema(
    CRYPTO_SIZES.AES256_KEY + CRYPTO_SIZES.AES_GCM_TAG,
    'passphraseWrapper.wrappedVmkCtB64',
  ),
});

export const recoveryWrapperSchema = z.object({
  kdfAlg: z.literal('HKDF-SHA-256-BIP39-256'),
  saltB64: base64ExactBytesSchema(CRYPTO_SIZES.SALT_LEN, 'recoveryWrapper.saltB64'),
  wrapAlg: z.literal(AEAD_ALG),
  ivB64: base64ExactBytesSchema(CRYPTO_SIZES.AES_GCM_IV, 'recoveryWrapper.ivB64'),
  wrappedVmkCtB64: base64ExactBytesSchema(
    CRYPTO_SIZES.AES256_KEY + CRYPTO_SIZES.AES_GCM_TAG,
    'recoveryWrapper.wrappedVmkCtB64',
  ),
});

export const encryptedSymmetricBlobSchema = z.object({
  encAlg: z.literal(AEAD_ALG),
  ivB64: base64ExactBytesSchema(CRYPTO_SIZES.AES_GCM_IV, 'ivB64'),
  ciphertextB64: base64MinBytesSchema(CRYPTO_SIZES.AES_GCM_TAG, 'ciphertextB64'),
});

export const publicKeyVersionSchema = z.object({
  keyVersion: z.number().int().min(1),
  status: z.enum(['ACTIVE', 'HISTORICAL']),
  firmKeyFingerprint: hex64Schema,
  kemAlg: z.literal(VAULT_KEM_ALG),
  sigAlg: z.literal(HYBRID_SIG_ALG),
  mlkem768PkB64: base64ExactBytesSchema(CRYPTO_SIZES.MLKEM768_PK, 'mlkem768PkB64'),
  x25519PkB64: base64ExactBytesSchema(CRYPTO_SIZES.X25519_PK, 'x25519PkB64'),
  mldsa65PkB64: base64ExactBytesSchema(CRYPTO_SIZES.MLDSA65_PK, 'mldsa65PkB64'),
  ed25519PkB64: base64ExactBytesSchema(CRYPTO_SIZES.ED25519_PK, 'ed25519PkB64'),
  createdAt: z.string().min(10),
  retiredAt: z.string().nullable(),
});

// ---------------------------------------------------------------------------
// Auth & Settings Schemas
// ---------------------------------------------------------------------------

export const registerSchema = z.object({
  firmName: z.string().trim().min(2).max(100),
  fullName: z.string().trim().min(2).max(80),
  email: z.string().trim().email().max(254).transform((v) => v.toLowerCase()),
  authPassword: z.string().min(10).max(256),
});

export const loginSchema = z.object({
  email: z.string().trim().email().max(254).transform((v) => v.toLowerCase()),
  authPassword: z.string().min(1).max(256),
});

export const acceptInviteSchema = z.object({
  fullName: z.string().trim().min(2).max(80),
  authPassword: z.string().min(10).max(256),
});

export const inviteStaffSchema = z.object({
  email: z.string().trim().email().max(254).transform((v) => v.toLowerCase()),
});

export const updateWorkspaceSettingsSchema = z.object({
  name: z.string().trim().min(2).max(100).optional(),
  complianceContactEmail: z
    .string()
    .trim()
    .email()
    .max(254)
    .transform((v) => v.toLowerCase())
    .nullable()
    .optional(),
  defaultTimezone: z.string().trim().min(1).max(64).optional(),
  autoLockMinutes: z.union([z.literal(5), z.literal(15), z.literal(30), z.literal(60)]).optional(),
  defaultPasscodeRequired: z.boolean().optional(),
  defaultLinkExpiryDays: z.number().int().min(1).max(90).optional(),
  defaultReminderCadence: reminderCadenceSchema.optional(),
  autoArchiveDays: z.number().int().min(7).max(365).optional(),
  autoPurgeDays: z
    .union([z.literal(90), z.literal(180), z.literal(365), z.literal(2555)])
    .nullable()
    .optional(),
  legalHoldOverride: z.boolean().optional(),
});

// ---------------------------------------------------------------------------
// Vault & Staff Grant Schemas
// ---------------------------------------------------------------------------

export const initializeOwnerVaultSchema = z.object({
  version: z.literal(ENVELOPE_VERSIONS.VAULT_BUNDLE).optional(),
  firmId: prefixedIdSchema.optional(),
  userId: prefixedIdSchema.optional(),
  passphraseEpoch: z.number().int().min(1).optional(),
  keyRingEpoch: z.number().int().min(1).optional(),
  activeKeyVersion: z.number().int().min(1).optional(),
  activeFirmKeyFingerprint: hex64Schema,
  publicKeyVersions: z.array(publicKeyVersionSchema).min(1).max(1),
  passphraseWrapper: passphraseWrapperSchema,
  recoveryWrapper: recoveryWrapperSchema,
  encryptedWorkspaceKeyring: encryptedSymmetricBlobSchema,
});

export const initializeStaffVaultSchema = z.object({
  version: z.literal(ENVELOPE_VERSIONS.STAFF_VAULT_BUNDLE).optional(),
  firmId: prefixedIdSchema.optional(),
  staffUserId: prefixedIdSchema.optional(),
  passphraseEpoch: z.number().int().min(1).optional(),
  personalKeyFingerprint: hex64Schema,
  personalPublicKeys: z.object({
    kemAlg: z.literal(VAULT_KEM_ALG),
    mlkem768PkB64: base64ExactBytesSchema(
      CRYPTO_SIZES.MLKEM768_PK,
      'personalPublicKeys.mlkem768PkB64',
    ),
    x25519PkB64: base64ExactBytesSchema(
      CRYPTO_SIZES.X25519_PK,
      'personalPublicKeys.x25519PkB64',
    ),
  }),
  passphraseWrapper: passphraseWrapperSchema,
  recoveryWrapper: recoveryWrapperSchema,
  personalEncryptedKeys: encryptedSymmetricBlobSchema,
});

export const updatePassphraseSchema = z.object({
  passphraseEpoch: z.number().int().min(1),
  passphraseWrapper: passphraseWrapperSchema,
  isStaffPersonal: z.boolean().optional(),
});

export const staffKeyGrantEnvelopeSchema = z.object({
  version: z.literal(ENVELOPE_VERSIONS.STAFF_GRANT),
  grantId: prefixedIdSchema,
  firmId: prefixedIdSchema,
  staffUserId: prefixedIdSchema,
  personalKeyFingerprint: hex64Schema,
  keyRingEpoch: z.number().int().min(1),
  includedKeyVersions: z.array(z.number().int().min(1)).min(1),
  kemAlg: z.literal(HYBRID_KEM_ALG),
  aeadAlg: z.literal(AEAD_ALG),
  mlkemCiphertextB64: base64ExactBytesSchema(
    CRYPTO_SIZES.MLKEM768_CT,
    'mlkemCiphertextB64',
  ),
  x25519EphemeralPkB64: base64ExactBytesSchema(
    CRYPTO_SIZES.X25519_PK,
    'x25519EphemeralPkB64',
  ),
  wrappedGrantDekIvB64: base64ExactBytesSchema(
    CRYPTO_SIZES.AES_GCM_IV,
    'wrappedGrantDekIvB64',
  ),
  wrappedGrantDekCtB64: base64ExactBytesSchema(
    CRYPTO_SIZES.AES256_KEY + CRYPTO_SIZES.AES_GCM_TAG,
    'wrappedGrantDekCtB64',
  ),
  keyringIvB64: base64ExactBytesSchema(CRYPTO_SIZES.AES_GCM_IV, 'keyringIvB64'),
  keyringCtB64: base64MinBytesSchema(CRYPTO_SIZES.AES_GCM_TAG, 'keyringCtB64'),
  grantedByUserId: prefixedIdSchema,
  grantedAt: z.string().min(10),
  revokedAt: z.string().nullable(),
});

export const grantStaffSchema = z.object({
  grantEnvelope: staffKeyGrantEnvelopeSchema,
});

export const rotateWorkspaceKeysSchema = z.object({
  keyRingEpoch: z.number().int().min(1),
  newKeyVersion: z.number().int().min(2),
  newPublicKeyVersion: publicKeyVersionSchema,
  encryptedWorkspaceKeyring: encryptedSymmetricBlobSchema,
  updatedStaffGrants: z.array(staffKeyGrantEnvelopeSchema),
});

// ---------------------------------------------------------------------------
// Templates Schemas
// ---------------------------------------------------------------------------

export const templateItemRuleSchema = z.object({
  sortOrder: z.number().int().min(0).max(29),
  label: z.string().trim().min(1).max(120),
  instructions: z.string().trim().max(1000).default(''),
  required: z.boolean(),
  allowMultipleFiles: z.boolean(),
  acceptedFormats: z.array(acceptedFormatSchema).min(1).max(ACCEPTED_FORMATS.length),
  maxFileSizeMb: z.number().int().min(1).max(100),
  pdfMinPages: z.number().int().min(1).max(10000).nullable(),
  pdfMaxPages: z.number().int().min(1).max(10000).nullable(),
  imageMinWidthPx: z.number().int().min(1).max(50000).nullable(),
  imageMinHeightPx: z.number().int().min(1).max(50000).nullable(),
});

export function validateTemplateRuleBounds(items: readonly TemplateItemRule[]): string | null {
  const orders = new Set<number>();
  for (const item of items) {
    if (orders.has(item.sortOrder)) {
      return `Duplicate sortOrder: ${item.sortOrder}`;
    }
    orders.add(item.sortOrder);
    if (
      item.pdfMinPages !== null &&
      item.pdfMaxPages !== null &&
      item.pdfMinPages > item.pdfMaxPages
    ) {
      return `Item "${item.label}": pdfMinPages (${item.pdfMinPages}) cannot exceed pdfMaxPages (${item.pdfMaxPages}).`;
    }
  }
  return null;
}

export const createOrUpdateTemplateSchema = z.object({
  name: z.string().trim().min(3).max(100),
  category: templateCategorySchema,
  description: z.string().trim().max(400).default(''),
  items: z.array(templateItemRuleSchema).min(1).max(30),
});

export const cloneTemplateSchema = z.object({
  name: z.string().trim().min(3).max(100).optional(),
});

export const archiveTemplateSchema = z.object({
  archived: z.boolean(),
});

// ---------------------------------------------------------------------------
// Document Requests, Reviews & Portal Schemas
// ---------------------------------------------------------------------------

export const encryptedRequestMetadataSchema = z.object({
  version: z.literal(ENVELOPE_VERSIONS.REQUEST_META),
  scope: z.literal('REQUEST_META'),
  requestId: requestIdSchema,
  firmKeyFingerprint: hex64Schema,
  kemAlg: z.literal(HYBRID_KEM_ALG),
  aeadAlg: z.literal(AEAD_ALG),
  firmWrappedRmk: z.object({
    mlkemCiphertextB64: base64ExactBytesSchema(
      CRYPTO_SIZES.MLKEM768_CT,
      'firmWrappedRmk.mlkemCiphertextB64',
    ),
    x25519EphemeralPkB64: base64ExactBytesSchema(
      CRYPTO_SIZES.X25519_PK,
      'firmWrappedRmk.x25519EphemeralPkB64',
    ),
    ivB64: base64ExactBytesSchema(CRYPTO_SIZES.AES_GCM_IV, 'firmWrappedRmk.ivB64'),
    ciphertextB64: base64ExactBytesSchema(
      CRYPTO_SIZES.AES256_KEY + CRYPTO_SIZES.AES_GCM_TAG,
      'firmWrappedRmk.ciphertextB64',
    ),
  }),
  payloadIvB64: base64ExactBytesSchema(CRYPTO_SIZES.AES_GCM_IV, 'payloadIvB64'),
  payloadCtB64: base64MinBytesSchema(CRYPTO_SIZES.AES_GCM_TAG, 'payloadCtB64'),
});

export const requestManifestSignatureSchema = z.object({
  version: z.literal(ENVELOPE_VERSIONS.MANIFEST),
  firmKeyVersion: z.number().int().min(1).optional(),
  firmKeyFingerprint: hex64Schema.optional(),
  alg: z.literal(HYBRID_SIG_ALG),
  payload: z.object({
    version: z.literal(ENVELOPE_VERSIONS.MANIFEST),
    requestId: requestIdSchema,
    firmId: prefixedIdSchema,
    firmKeyVersion: z.number().int().min(1),
    firmKeyFingerprint: hex64Schema,
    capabilityTokenHash: hex64Schema,
    expiresAt: z.string().min(10),
    itemRulesHash: hex64Schema,
  }),
  signatures: z.object({
    mlDsa65B64: base64ExactBytesSchema(
      CRYPTO_SIZES.MLDSA65_SIG,
      'signatures.mlDsa65B64',
    ),
    ed25519B64: base64ExactBytesSchema(
      CRYPTO_SIZES.ED25519_SIG,
      'signatures.ed25519B64',
    ),
  }),
});

export const createRequestItemSchema = z.object({
  itemId: itemIdSchema,
  sortOrder: z.number().int().min(0).max(29),
  required: z.boolean(),
  allowMultipleFiles: z.boolean(),
  acceptedFormats: z.array(acceptedFormatSchema).min(1).max(ACCEPTED_FORMATS.length),
  maxFileSizeMb: z.number().int().min(1).max(100),
  pdfMinPages: z.number().int().min(1).max(10000).nullable().optional(),
  pdfMaxPages: z.number().int().min(1).max(10000).nullable().optional(),
  imageMinWidthPx: z.number().int().min(1).max(50000).nullable().optional(),
  imageMinHeightPx: z.number().int().min(1).max(50000).nullable().optional(),
});

export const createRequestSchema = z.object({
  requestId: requestIdSchema,
  templateId: z.string().min(1).max(128).nullable().optional(),
  firmKeyVersion: z.number().int().min(1),
  firmKeyFingerprint: hex64Schema,
  capabilityTokenHash: hex64Schema,
  passcodeRequired: z.boolean(),
  passcode: z.string().min(4).max(128).optional(),
  encryptedRequestMetadata: encryptedRequestMetadataSchema,
  requestManifestSignature: requestManifestSignatureSchema,
  expiresAt: z.string().min(10),
  reminderCadence: reminderCadenceSchema.default('STANDARD_2D'),
  maxReminders: z.number().int().min(0).max(20).optional(),
  items: z.array(createRequestItemSchema).min(1).max(30),
});

export const rotateRequestLinkSchema = z.object({
  newCapabilityTokenHash: hex64Schema,
  newEncryptedRequestMetadata: encryptedRequestMetadataSchema,
  newManifestSignature: requestManifestSignatureSchema,
});

export const resetPasscodeLockSchema = z.object({
  newPasscode: z.string().min(4).max(128).optional(),
});

export const updateExpirySchema = z.object({
  expiresAt: z.string().min(10),
});

export const encryptedReviewNoteSchema = z.object({
  version: z.literal('cipherintake-feedback-v1').optional(),
  requestId: requestIdSchema.optional(),
  itemId: itemIdSchema.optional(),
  submissionId: submissionIdSchema.optional(),
  aeadAlg: z.literal(AEAD_ALG).optional(),
  ivB64: base64ExactBytesSchema(CRYPTO_SIZES.AES_GCM_IV, 'encryptedReviewNote.ivB64'),
  ciphertextB64: base64MinBytesSchema(
    CRYPTO_SIZES.AES_GCM_TAG,
    'encryptedReviewNote.ciphertextB64',
    65536,
  ),
});

export const firmCountersignatureSchema = z.object({
  signerRole: z.literal('FIRM_VAULT_SIGNER_V1'),
  firmKeyFingerprint: hex64Schema,
  reviewedAt: z.string().min(10),
  decision: z.enum(['APPROVED', 'REJECTED', 'REVISION_REQUESTED']),
  alg: z.literal(HYBRID_SIG_ALG),
  publicKeys: z.object({
    mldsa65PkB64: base64ExactBytesSchema(
      CRYPTO_SIZES.MLDSA65_PK,
      'firmCountersignature.publicKeys.mldsa65PkB64',
    ),
    ed25519PkB64: base64ExactBytesSchema(
      CRYPTO_SIZES.ED25519_PK,
      'firmCountersignature.publicKeys.ed25519PkB64',
    ),
  }),
  signatures: z.object({
    mlDsa65B64: base64ExactBytesSchema(
      CRYPTO_SIZES.MLDSA65_SIG,
      'firmCountersignature.signatures.mlDsa65B64',
    ),
    ed25519B64: base64ExactBytesSchema(
      CRYPTO_SIZES.ED25519_SIG,
      'firmCountersignature.signatures.ed25519B64',
    ),
  }),
});

export const reviewItemSchema = z.object({
  decision: z.enum(['APPROVED', 'REJECTED', 'REVISION_REQUESTED']),
  encryptedReviewNote: encryptedReviewNoteSchema.optional(),
  countersignedReceipts: z
    .array(
      z.object({
        receiptId: prefixedIdSchema,
        firmCountersignature: firmCountersignatureSchema,
      }),
    )
    .optional(),
});

export const purgeRequestSchema = z.object({
  confirmationPhrase: z.string(),
});

export const portalUnlockSchema = z.object({
  passcode: z.string().min(1).max(128),
});

export const encryptedSubmissionMetadataSchema = z.object({
  version: z.literal(ENVELOPE_VERSIONS.SUBMISSION_META),
  scope: z.literal('SUBMISSION_META'),
  requestId: requestIdSchema,
  itemId: itemIdSchema,
  submissionId: submissionIdSchema,
  firmKeyFingerprint: hex64Schema,
  kemAlg: z.literal(HYBRID_KEM_ALG),
  aeadAlg: z.literal(AEAD_ALG),
  mlkemCiphertextB64: base64ExactBytesSchema(
    CRYPTO_SIZES.MLKEM768_CT,
    'mlkemCiphertextB64',
  ),
  x25519EphemeralPkB64: base64ExactBytesSchema(
    CRYPTO_SIZES.X25519_PK,
    'x25519EphemeralPkB64',
  ),
  wrappedDekIvB64: base64ExactBytesSchema(CRYPTO_SIZES.AES_GCM_IV, 'wrappedDekIvB64'),
  wrappedDekCtB64: base64ExactBytesSchema(
    CRYPTO_SIZES.AES256_KEY + CRYPTO_SIZES.AES_GCM_TAG,
    'wrappedDekCtB64',
  ),
  payloadIvB64: base64ExactBytesSchema(CRYPTO_SIZES.AES_GCM_IV, 'payloadIvB64'),
  payloadCtB64: base64MinBytesSchema(CRYPTO_SIZES.AES_GCM_TAG, 'payloadCtB64', 1024 * 1024),
});

export const bruteForceProbeSchema = z.object({
  attempts: z.number().int().min(1).max(12).default(6),
});
