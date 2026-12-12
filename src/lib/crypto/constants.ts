import { ulid } from "ulid";

/**
 * Binary magic header for `.cipherintake.enc` files: `"CIENC01\x00"` (8 bytes).
 */
export const FILE_ENVELOPE_MAGIC = new Uint8Array([
  0x43, 0x49, 0x45, 0x4e, 0x43, 0x30, 0x31, 0x00,
]);

export const FILE_ENVELOPE_MAGIC_STR = "CIENC01\x00";
export const FILE_ENVELOPE_VERSION = 1;
export const FILE_ENVELOPE_FLAG_CHUNKED_AEAD = 1;

/** Chunk size defaults & hard limits for `.cipherintake.enc`. */
export const DEFAULT_FILE_CHUNK_SIZE = 4 * 1024 * 1024; // 4 MiB
export const MIN_FILE_CHUNK_SIZE = 64 * 1024; // 64 KiB
export const MAX_FILE_CHUNK_SIZE = 16 * 1024 * 1024; // 16 MiB
export const MAX_FILE_HEADER_BYTES = 64 * 1024; // 64 KiB

/** Algorithm identifiers. */
export const HYBRID_KEM_ALG = "CipherIntake-v1-HybridKEM-MLKEM768-X25519" as const;
export const HYBRID_SIG_ALG = "ML-DSA-65+Ed25519" as const;
export const VAULT_KEM_ALG = "ML-KEM-768+X25519" as const;
export const AEAD_ALG = "AES-256-GCM" as const;

/** Exact NIST FIPS 203 / 204 & RFC 7748 / 8032 / SP 800-38D byte lengths. */
export const CRYPTO_SIZES = {
  MLKEM768_PK: 1184,
  MLKEM768_SK: 2400,
  MLKEM768_CT: 1088,
  MLKEM768_SS: 32,

  X25519_PK: 32,
  X25519_SK: 32,
  X25519_SS: 32,

  MLDSA65_PK: 1952,
  MLDSA65_SK: 4032,
  MLDSA65_SIG: 3309,

  ED25519_PK: 32,
  ED25519_SK: 32,
  ED25519_SIG: 64,

  AES256_KEY: 32,
  AES_GCM_IV: 12,
  AES_GCM_TAG: 16,
  SHA256_LEN: 32,
  SALT_LEN: 16,
  CAPABILITY_TOKEN_BYTES: 32,
  RECOVERY_ENTROPY_BYTES: 32,
  METADATA_PADDING_BLOCK: 256,
} as const;

/** KDF defaults. */
export const PBKDF2_ITERATIONS = 600_000;
export const MIN_VAULT_PASSPHRASE_LENGTH = 12;

/** Domain separation strings (exact byte sequences per PQC_SECURITY_SPEC.md). */
export const DOMAIN_PREFIX = {
  KEY_FINGERPRINT: "CipherIntake-v1-KeyFP\x00",
  HYBRID_KEM_INFO: "CipherIntake-v1-HybridKEM-MLKEM768-X25519",
  MLDSA_CONTEXT: "CipherIntake-v1",
  RECEIPT_SIG: "CipherIntake-v1-ReceiptSig\x00",
  FIRM_COUNTERSIG: "CipherIntake-v1-FirmCountersig\x00",
  AUDIT_CHECKPOINT: "CipherIntake-v1-AuditCheckpoint\x00",
  REQUEST_MANIFEST: "CipherIntake-v1-RequestManifest\x00",
  AUDIT_ENTRY: "CipherIntake-v1-AuditEntry\x00",
  PLAINTEXT_COMMIT: "CipherIntake-v1-PlaintextCommit\x00",
  FEEDBACK_KEY: "CipherIntake-v1-FeedbackKey\x00",
  FEEDBACK_AAD: "CipherIntake-v1-FeedbackAAD\x00",
  WRAP_VMK_PASS: "CipherIntake-v1-WrapVMK-Pass\x00",
  WRAP_VMK_REC: "CipherIntake-v1-WrapVMK-Rec\x00",
  RECOVERY_KEK: "CipherIntake-v1-RecoveryKEK",
  VAULT_KEYS: "CipherIntake-v1-VaultKeys\x00",
  WORKSPACE_KEYRING: "CipherIntake-v1-WorkspaceKeyring\x00",
  PERSONAL_STAFF_KEYS: "CipherIntake-v1-PersonalStaffKeys\x00",
  STAFF_GRANT_DEK: "CipherIntake-v1-StaffGrantDEK\x00",
  STAFF_KEYRING: "CipherIntake-v1-StaffKeyring\x00",
  FILE_DEK: "CipherIntake-v1-FileDEK\x00",
  META_DEK: "CipherIntake-v1-MetaDEK\x00",
  META_PAYLOAD: "CipherIntake-v1-MetaPayload\x00",
  FIRM_WRAP_RMK: "CipherIntake-v1-FirmWrapRMK\x00",
  REQ_META_PAYLOAD: "CipherIntake-v1-ReqMetaPayload\x00",
} as const;

/** Envelope & schema version strings. */
export const ENVELOPE_VERSIONS = {
  VAULT_BUNDLE: "cipherintake-vault-v1",
  WORKSPACE_KEYRING: "cipherintake-keyring-v1",
  STAFF_VAULT_BUNDLE: "cipherintake-staff-vault-v1",
  STAFF_GRANT: "cipherintake-staff-grant-v1",
  REQUEST_META: "cipherintake-reqmeta-v1",
  SUBMISSION_META: "cipherintake-meta-v1",
  RECEIPT: "cipherintake-receipt-v1",
  MANIFEST: "cipherintake-manifest-v1",
} as const;

/** Genesis zero hash (64 hex zeros) for audit log chain. */
export const AUDIT_GENESIS_PREV_HASH =
  "0000000000000000000000000000000000000000000000000000000000000000";

/** Canonical accepted file format enum matching MASTER_PLAN.md & PRODUCT_UX_SPEC.md. */
export const ACCEPTED_FORMATS = [
  "PDF",
  "PNG",
  "JPEG",
  "WEBP",
  "DOCX",
  "XLSX",
  "CSV",
  "TXT",
] as const;

export type AcceptedFormat = (typeof ACCEPTED_FORMATS)[number];

/** Prefixed ULID validation regexes (Crockford Base32 26 chars). */
export const ULID_BODY_REGEX = "[0-9A-HJKMNP-TV-Z]{26}";
export const REQUEST_ID_REGEX = new RegExp(`^req_${ULID_BODY_REGEX}$`);
export const ITEM_ID_REGEX = new RegExp(`^itm_${ULID_BODY_REGEX}$`);
export const SUBMISSION_ID_REGEX = new RegExp(`^sub_${ULID_BODY_REGEX}$`);
export const PREFIXED_ID_REGEX = /^[a-z]{2,5}_[0-9A-HJKMNP-TV-Z]{26}$/;

export type UlidPrefix =
  | "req"
  | "itm"
  | "sub"
  | "firm"
  | "usr"
  | "ses"
  | "inv"
  | "vlt"
  | "svlt"
  | "grt"
  | "tpl"
  | "rcpt"
  | "rem"
  | "aud"
  | "pses";

/**
 * CSPRNG-backed PRNG adapter for `ulid()` using `globalThis.crypto.getRandomValues`.
 */
function csprngFloat(): number {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
    throw new Error("Secure CSPRNG (globalThis.crypto.getRandomValues) is unavailable.");
  }
  const buf = new Uint32Array(1);
  cryptoObj.getRandomValues(buf);
  return (buf[0] ?? 0) / 0x1_0000_0000;
}

/**
 * Generates a prefixed CSPRNG-backed ULID (e.g., `req_01J...`, `itm_01J...`, `sub_01J...`).
 */
export function generatePrefixedUlid(prefix: UlidPrefix): string {
  return `${prefix}_${ulid(Date.now(), csprngFloat)}`;
}

/**
 * Validates that an ID has the expected `<prefix>_<26-char Crockford ULID>` format.
 */
export function isValidPrefixedUlid(id: string, prefix?: UlidPrefix): boolean {
  if (prefix) {
    return new RegExp(`^${prefix}_${ULID_BODY_REGEX}$`).test(id);
  }
  return PREFIXED_ID_REGEX.test(id);
}
