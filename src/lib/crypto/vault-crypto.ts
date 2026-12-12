import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  entropyToMnemonic,
  mnemonicToEntropy,
  validateMnemonic,
} from "@scure/bip39";
import { wordlist as englishWordlist } from "@scure/bip39/wordlists/english.js";
import { aes256GcmDecrypt, aes256GcmEncrypt } from "./aead";
import {
  AEAD_ALG,
  CRYPTO_SIZES,
  DOMAIN_PREFIX,
  ENVELOPE_VERSIONS,
  HYBRID_KEM_ALG,
  HYBRID_SIG_ALG,
  MIN_VAULT_PASSPHRASE_LENGTH,
  PBKDF2_ITERATIONS,
  VAULT_KEM_ALG,
  generatePrefixedUlid,
} from "./constants";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  concatBytes,
  randomCsprngBytes,
  toArrayBuffer,
  uint32BE,
  utf8ToBytes,
  zeroize,
} from "./encoding";
import {
  generateHybridKemKeypair,
  hybridDecapsulate,
  hybridEncapsulate,
} from "./hybrid-kem";
import {
  computeFirmKeyFingerprint,
  computeKemKeyFingerprint,
  generateHybridSigKeypair,
} from "./hybrid-sig";

export interface PassphraseWrapper {
  kdfAlg: "PBKDF2-HMAC-SHA-256";
  iterations: number;
  saltB64: string;
  wrapAlg: typeof AEAD_ALG;
  ivB64: string;
  wrappedVmkCtB64: string;
}

export interface RecoveryWrapper {
  kdfAlg: "HKDF-SHA-256-BIP39-256";
  saltB64: string;
  wrapAlg: typeof AEAD_ALG;
  ivB64: string;
  wrappedVmkCtB64: string;
}

export interface WorkspacePublicKeyVersion {
  keyVersion: number;
  status: "ACTIVE" | "HISTORICAL";
  firmKeyFingerprint: string;
  kemAlg: typeof VAULT_KEM_ALG;
  sigAlg: typeof HYBRID_SIG_ALG;
  mlkem768PkB64: string;
  x25519PkB64: string;
  mldsa65PkB64: string;
  ed25519PkB64: string;
  createdAt: string;
  retiredAt: string | null;
}

export interface WorkspaceKeyringEntry {
  keyVersion: number;
  firmKeyFingerprint: string;
  skMlkem768B64: string;
  skX25519B64: string;
  skMldsa65B64: string;
  skEd25519B64: string;
}

export interface WorkspaceKeyring {
  version: typeof ENVELOPE_VERSIONS.WORKSPACE_KEYRING;
  firmId: string;
  keyRingEpoch: number;
  entries: WorkspaceKeyringEntry[];
}

export interface OwnerVaultKeyBundle {
  version: typeof ENVELOPE_VERSIONS.VAULT_BUNDLE;
  firmId: string;
  userId: string;
  passphraseEpoch: number;
  keyRingEpoch: number;
  activeKeyVersion: number;
  activeFirmKeyFingerprint: string;
  publicKeyVersions: WorkspacePublicKeyVersion[];
  passphraseWrapper: PassphraseWrapper;
  recoveryWrapper: RecoveryWrapper;
  encryptedWorkspaceKeyring: {
    encAlg: typeof AEAD_ALG;
    ivB64: string;
    ciphertextB64: string;
  };
  createdAt: string;
  rotatedAt: string;
}

export interface PersonalStaffVaultBundle {
  version: typeof ENVELOPE_VERSIONS.STAFF_VAULT_BUNDLE;
  firmId: string;
  staffUserId: string;
  passphraseEpoch: number;
  personalKeyFingerprint: string;
  personalPublicKeys: {
    kemAlg: typeof VAULT_KEM_ALG;
    mlkem768PkB64: string;
    x25519PkB64: string;
  };
  passphraseWrapper: PassphraseWrapper;
  recoveryWrapper: RecoveryWrapper;
  personalEncryptedKeys: {
    encAlg: typeof AEAD_ALG;
    ivB64: string;
    ciphertextB64: string;
  };
}

export interface StaffPersonalKemKeys {
  mlkem768Pk: Uint8Array<ArrayBuffer>;
  mlkem768Sk: Uint8Array<ArrayBuffer>;
  x25519Pk: Uint8Array<ArrayBuffer>;
  x25519Sk: Uint8Array<ArrayBuffer>;
}

export interface StaffKeyGrantEnvelope {
  version: typeof ENVELOPE_VERSIONS.STAFF_GRANT;
  grantId: string;
  firmId: string;
  staffUserId: string;
  personalKeyFingerprint: string;
  keyRingEpoch: number;
  includedKeyVersions: number[];
  kemAlg: typeof HYBRID_KEM_ALG;
  aeadAlg: typeof AEAD_ALG;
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

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable.");
  }
  return subtle;
}

function validatePassphrasePolicy(passphrase: string): void {
  if (passphrase.length < MIN_VAULT_PASSPHRASE_LENGTH) {
    throw new Error(
      `Vault passphrase must be at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters.`,
    );
  }
}

async function derivePassphraseKek(
  passphrase: string,
  salt: Uint8Array,
  iterations: number = PBKDF2_ITERATIONS,
): Promise<Uint8Array<ArrayBuffer>> {
  const subtle = getSubtleCrypto();
  const passBytes = utf8ToBytes(passphrase);
  try {
    const baseKey = await subtle.importKey(
      "raw",
      toArrayBuffer(passBytes),
      "PBKDF2",
      false,
      ["deriveBits"],
    );
    const derived = await subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: toArrayBuffer(salt),
        iterations,
      },
      baseKey,
      256,
    );
    return new Uint8Array(derived);
  } finally {
    zeroize(passBytes);
  }
}

function normalizeMnemonic(mnemonic: string): string {
  return mnemonic.trim().toLowerCase().replace(/\s+/g, " ");
}

function deriveRecoveryKek(
  mnemonic: string,
  salt: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const normalized = normalizeMnemonic(mnemonic);
  if (!validateMnemonic(normalized, englishWordlist)) {
    throw new Error("Invalid 24-word BIP-39 recovery mnemonic or checksum mismatch.");
  }
  const entropy = mnemonicToEntropy(normalized, englishWordlist);
  if (entropy.byteLength !== CRYPTO_SIZES.RECOVERY_ENTROPY_BYTES) {
    zeroize(entropy);
    throw new Error("Recovery mnemonic must encode 256 bits of entropy (24 words).");
  }
  try {
    const okm = hkdf(
      sha256,
      entropy,
      salt,
      utf8ToBytes(DOMAIN_PREFIX.RECOVERY_KEK),
      CRYPTO_SIZES.AES256_KEY,
    );
    const out = new Uint8Array(new ArrayBuffer(okm.byteLength));
    out.set(okm);
    return out;
  } finally {
    zeroize(entropy);
  }
}

function buildWrapVmkPassAad(
  firmId: string,
  userId: string,
  passphraseEpoch: number,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.WRAP_VMK_PASS),
    utf8ToBytes(firmId),
    new Uint8Array([0]),
    utf8ToBytes(userId),
    uint32BE(passphraseEpoch),
  );
}

function buildWrapVmkRecAad(firmId: string, userId: string): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.WRAP_VMK_REC),
    utf8ToBytes(firmId),
    new Uint8Array([0]),
    utf8ToBytes(userId),
    uint32BE(1),
  );
}

function buildWorkspaceKeyringAad(
  firmId: string,
  userId: string,
  keyRingEpoch: number,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.WORKSPACE_KEYRING),
    utf8ToBytes(firmId),
    new Uint8Array([0]),
    utf8ToBytes(userId),
    uint32BE(keyRingEpoch),
  );
}

function buildPersonalStaffKeysAad(
  firmId: string,
  staffUserId: string,
  personalKeyFingerprint: string,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.PERSONAL_STAFF_KEYS),
    utf8ToBytes(firmId),
    new Uint8Array([0]),
    utf8ToBytes(staffUserId),
    new Uint8Array([0]),
    utf8ToBytes(personalKeyFingerprint),
  );
}

function buildStaffGrantDekAad(
  firmId: string,
  staffUserId: string,
  keyRingEpoch: number,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.STAFF_GRANT_DEK),
    utf8ToBytes(firmId),
    new Uint8Array([0]),
    utf8ToBytes(staffUserId),
    uint32BE(keyRingEpoch),
  );
}

function buildStaffKeyringAad(
  firmId: string,
  staffUserId: string,
  keyRingEpoch: number,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.STAFF_KEYRING),
    utf8ToBytes(firmId),
    new Uint8Array([0]),
    utf8ToBytes(staffUserId),
    uint32BE(keyRingEpoch),
  );
}

async function createPassphraseWrapper(
  vmk: Uint8Array,
  passphrase: string,
  firmId: string,
  userId: string,
  passphraseEpoch: number,
): Promise<PassphraseWrapper> {
  validatePassphrasePolicy(passphrase);
  const salt = randomCsprngBytes(CRYPTO_SIZES.SALT_LEN);
  const kekPass = await derivePassphraseKek(passphrase, salt, PBKDF2_ITERATIONS);
  try {
    const wrapped = await aes256GcmEncrypt(
      kekPass,
      vmk,
      buildWrapVmkPassAad(firmId, userId, passphraseEpoch),
    );
    return {
      kdfAlg: "PBKDF2-HMAC-SHA-256",
      iterations: PBKDF2_ITERATIONS,
      saltB64: bytesToBase64(salt),
      wrapAlg: AEAD_ALG,
      ivB64: bytesToBase64(wrapped.iv),
      wrappedVmkCtB64: bytesToBase64(wrapped.ciphertext),
    };
  } finally {
    zeroize(kekPass);
  }
}

async function createRecoveryWrapper(
  vmk: Uint8Array,
  firmId: string,
  userId: string,
): Promise<{ wrapper: RecoveryWrapper; mnemonic: string }> {
  const entropy = randomCsprngBytes(CRYPTO_SIZES.RECOVERY_ENTROPY_BYTES);
  const mnemonic = entropyToMnemonic(entropy, englishWordlist);
  const salt = randomCsprngBytes(CRYPTO_SIZES.SALT_LEN);
  let kekRec: Uint8Array<ArrayBuffer> | undefined;

  try {
    kekRec = deriveRecoveryKek(mnemonic, salt);
    const wrapped = await aes256GcmEncrypt(
      kekRec,
      vmk,
      buildWrapVmkRecAad(firmId, userId),
    );
    return {
      wrapper: {
        kdfAlg: "HKDF-SHA-256-BIP39-256",
        saltB64: bytesToBase64(salt),
        wrapAlg: AEAD_ALG,
        ivB64: bytesToBase64(wrapped.iv),
        wrappedVmkCtB64: bytesToBase64(wrapped.ciphertext),
      },
      mnemonic,
    };
  } finally {
    zeroize(entropy, kekRec);
  }
}

async function unwrapVmkWithPassphrase(
  wrapper: PassphraseWrapper,
  passphrase: string,
  firmId: string,
  userId: string,
  passphraseEpoch: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const salt = base64ToBytes(wrapper.saltB64);
  const kekPass = await derivePassphraseKek(passphrase, salt, wrapper.iterations);
  try {
    return await aes256GcmDecrypt(
      kekPass,
      base64ToBytes(wrapper.ivB64),
      base64ToBytes(wrapper.wrappedVmkCtB64),
      buildWrapVmkPassAad(firmId, userId, passphraseEpoch),
    );
  } finally {
    zeroize(kekPass);
  }
}

async function unwrapVmkWithRecovery(
  wrapper: RecoveryWrapper,
  mnemonic: string,
  firmId: string,
  userId: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const salt = base64ToBytes(wrapper.saltB64);
  const kekRec = deriveRecoveryKek(mnemonic, salt);
  try {
    return await aes256GcmDecrypt(
      kekRec,
      base64ToBytes(wrapper.ivB64),
      base64ToBytes(wrapper.wrappedVmkCtB64),
      buildWrapVmkRecAad(firmId, userId),
    );
  } finally {
    zeroize(kekRec);
  }
}

/**
 * Generates an Owner Workspace Vault with ML-KEM-768+X25519, ML-DSA-65+Ed25519,
 * two-tier VMK wrapping (PBKDF2 passphrase + 24-word BIP-39 recovery key), and keyring v1.
 */
export async function createOwnerVaultBundle(params: {
  firmId: string;
  userId: string;
  passphrase: string;
  nowIso?: string;
}): Promise<{
  bundle: OwnerVaultKeyBundle;
  recoveryMnemonic: string;
  vmk: Uint8Array<ArrayBuffer>;
  keyring: WorkspaceKeyring;
}> {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const kem = generateHybridKemKeypair();
  const sig = generateHybridSigKeypair();

  const firmKeyFingerprint = computeFirmKeyFingerprint({
    mlkem768Pk: kem.mlkem768.publicKey,
    x25519Pk: kem.x25519.publicKey,
    mldsa65Pk: sig.mldsa65.publicKey,
    ed25519Pk: sig.ed25519.publicKey,
  });

  const vmk = randomCsprngBytes(CRYPTO_SIZES.AES256_KEY);
  const passphraseEpoch = 1;
  const keyRingEpoch = 1;

  const keyring: WorkspaceKeyring = {
    version: ENVELOPE_VERSIONS.WORKSPACE_KEYRING,
    firmId: params.firmId,
    keyRingEpoch,
    entries: [
      {
        keyVersion: 1,
        firmKeyFingerprint,
        skMlkem768B64: bytesToBase64(kem.mlkem768.secretKey),
        skX25519B64: bytesToBase64(kem.x25519.secretKey),
        skMldsa65B64: bytesToBase64(sig.mldsa65.secretKey),
        skEd25519B64: bytesToBase64(sig.ed25519.secretKey),
      },
    ],
  };

  const keyringPlain = utf8ToBytes(JSON.stringify(keyring));
  try {
    const passphraseWrapper = await createPassphraseWrapper(
      vmk,
      params.passphrase,
      params.firmId,
      params.userId,
      passphraseEpoch,
    );
    const { wrapper: recoveryWrapper, mnemonic: recoveryMnemonic } =
      await createRecoveryWrapper(vmk, params.firmId, params.userId);

    const encKeyring = await aes256GcmEncrypt(
      vmk,
      keyringPlain,
      buildWorkspaceKeyringAad(params.firmId, params.userId, keyRingEpoch),
    );

    const bundle: OwnerVaultKeyBundle = {
      version: ENVELOPE_VERSIONS.VAULT_BUNDLE,
      firmId: params.firmId,
      userId: params.userId,
      passphraseEpoch,
      keyRingEpoch,
      activeKeyVersion: 1,
      activeFirmKeyFingerprint: firmKeyFingerprint,
      publicKeyVersions: [
        {
          keyVersion: 1,
          status: "ACTIVE",
          firmKeyFingerprint,
          kemAlg: VAULT_KEM_ALG,
          sigAlg: HYBRID_SIG_ALG,
          mlkem768PkB64: bytesToBase64(kem.mlkem768.publicKey),
          x25519PkB64: bytesToBase64(kem.x25519.publicKey),
          mldsa65PkB64: bytesToBase64(sig.mldsa65.publicKey),
          ed25519PkB64: bytesToBase64(sig.ed25519.publicKey),
          createdAt: nowIso,
          retiredAt: null,
        },
      ],
      passphraseWrapper,
      recoveryWrapper,
      encryptedWorkspaceKeyring: {
        encAlg: AEAD_ALG,
        ivB64: bytesToBase64(encKeyring.iv),
        ciphertextB64: bytesToBase64(encKeyring.ciphertext),
      },
      createdAt: nowIso,
      rotatedAt: nowIso,
    };

    return { bundle, recoveryMnemonic, vmk, keyring };
  } finally {
    zeroize(
      keyringPlain,
      kem.mlkem768.secretKey,
      kem.x25519.secretKey,
      sig.mldsa65.secretKey,
      sig.ed25519.secretKey,
    );
  }
}

async function decryptOwnerKeyring(
  bundle: OwnerVaultKeyBundle,
  vmk: Uint8Array,
): Promise<WorkspaceKeyring> {
  const plain = await aes256GcmDecrypt(
    vmk,
    base64ToBytes(bundle.encryptedWorkspaceKeyring.ivB64),
    base64ToBytes(bundle.encryptedWorkspaceKeyring.ciphertextB64),
    buildWorkspaceKeyringAad(bundle.firmId, bundle.userId, bundle.keyRingEpoch),
  );
  try {
    const parsed = JSON.parse(bytesToUtf8(plain)) as WorkspaceKeyring;
    if (
      parsed.version !== ENVELOPE_VERSIONS.WORKSPACE_KEYRING ||
      parsed.firmId !== bundle.firmId
    ) {
      throw new Error("Decrypted WorkspaceKeyring version or firmId mismatch.");
    }
    return parsed;
  } finally {
    zeroize(plain);
  }
}

export async function unlockOwnerVaultWithPassphrase(params: {
  bundle: OwnerVaultKeyBundle;
  passphrase: string;
}): Promise<{ vmk: Uint8Array<ArrayBuffer>; keyring: WorkspaceKeyring }> {
  const vmk = await unwrapVmkWithPassphrase(
    params.bundle.passphraseWrapper,
    params.passphrase,
    params.bundle.firmId,
    params.bundle.userId,
    params.bundle.passphraseEpoch,
  );
  const keyring = await decryptOwnerKeyring(params.bundle, vmk);
  return { vmk, keyring };
}

export async function unlockOwnerVaultWithRecoveryMnemonic(params: {
  bundle: OwnerVaultKeyBundle;
  mnemonic: string;
}): Promise<{ vmk: Uint8Array<ArrayBuffer>; keyring: WorkspaceKeyring }> {
  const vmk = await unwrapVmkWithRecovery(
    params.bundle.recoveryWrapper,
    params.mnemonic,
    params.bundle.firmId,
    params.bundle.userId,
  );
  const keyring = await decryptOwnerKeyring(params.bundle, vmk);
  return { vmk, keyring };
}

/**
 * Rotates the Owner's Vault Master Passphrase by re-wrapping VMK under a new KEK_pass
 * and incrementing passphraseEpoch (leaves recoveryWrapper and WorkspaceKeyring intact).
 */
export async function rotateOwnerVaultPassphrase(params: {
  bundle: OwnerVaultKeyBundle;
  vmk?: Uint8Array;
  currentPassphrase?: string;
  recoveryMnemonic?: string;
  newPassphrase: string;
}): Promise<OwnerVaultKeyBundle> {
  let ownVmk: Uint8Array<ArrayBuffer> | undefined;
  const vmk =
    params.vmk ??
    (params.currentPassphrase !== undefined
      ? (ownVmk = await unwrapVmkWithPassphrase(
          params.bundle.passphraseWrapper,
          params.currentPassphrase,
          params.bundle.firmId,
          params.bundle.userId,
          params.bundle.passphraseEpoch,
        ))
      : params.recoveryMnemonic !== undefined
        ? (ownVmk = await unwrapVmkWithRecovery(
            params.bundle.recoveryWrapper,
            params.recoveryMnemonic,
            params.bundle.firmId,
            params.bundle.userId,
          ))
        : (() => {
            throw new Error("Must provide vmk, currentPassphrase, or recoveryMnemonic.");
          })());

  try {
    const nextEpoch = params.bundle.passphraseEpoch + 1;
    const newPassphraseWrapper = await createPassphraseWrapper(
      vmk,
      params.newPassphrase,
      params.bundle.firmId,
      params.bundle.userId,
      nextEpoch,
    );
    return {
      ...params.bundle,
      passphraseEpoch: nextEpoch,
      passphraseWrapper: newPassphraseWrapper,
    };
  } finally {
    zeroize(ownVmk);
  }
}

/**
 * Rotates Workspace Hybrid Keypairs (vN -> vN+1), preserving historical versions 1..N
 * inside the encrypted WorkspaceKeyring and re-wrapping fresh staffKeyGrants ONLY for active staff.
 */
export async function rotateWorkspaceKeys(params: {
  bundle: OwnerVaultKeyBundle;
  vmk: Uint8Array;
  keyring: WorkspaceKeyring;
  activeStaffRecipients?: Array<{
    staffUserId: string;
    personalKeyFingerprint: string;
    mlkem768PkB64: string;
    x25519PkB64: string;
  }>;
  nowIso?: string;
}): Promise<{
  updatedBundle: OwnerVaultKeyBundle;
  updatedKeyring: WorkspaceKeyring;
  newPublicKeyVersion: WorkspacePublicKeyVersion;
  updatedStaffGrants: StaffKeyGrantEnvelope[];
}> {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const nextKeyVersion = params.bundle.activeKeyVersion + 1;
  const nextKeyRingEpoch = params.bundle.keyRingEpoch + 1;

  const kem = generateHybridKemKeypair();
  const sig = generateHybridSigKeypair();

  const newFp = computeFirmKeyFingerprint({
    mlkem768Pk: kem.mlkem768.publicKey,
    x25519Pk: kem.x25519.publicKey,
    mldsa65Pk: sig.mldsa65.publicKey,
    ed25519Pk: sig.ed25519.publicKey,
  });

  const newPublicKeyVersion: WorkspacePublicKeyVersion = {
    keyVersion: nextKeyVersion,
    status: "ACTIVE",
    firmKeyFingerprint: newFp,
    kemAlg: VAULT_KEM_ALG,
    sigAlg: HYBRID_SIG_ALG,
    mlkem768PkB64: bytesToBase64(kem.mlkem768.publicKey),
    x25519PkB64: bytesToBase64(kem.x25519.publicKey),
    mldsa65PkB64: bytesToBase64(sig.mldsa65.publicKey),
    ed25519PkB64: bytesToBase64(sig.ed25519.publicKey),
    createdAt: nowIso,
    retiredAt: null,
  };

  const updatedKeyring: WorkspaceKeyring = {
    version: ENVELOPE_VERSIONS.WORKSPACE_KEYRING,
    firmId: params.bundle.firmId,
    keyRingEpoch: nextKeyRingEpoch,
    entries: [
      ...params.keyring.entries,
      {
        keyVersion: nextKeyVersion,
        firmKeyFingerprint: newFp,
        skMlkem768B64: bytesToBase64(kem.mlkem768.secretKey),
        skX25519B64: bytesToBase64(kem.x25519.secretKey),
        skMldsa65B64: bytesToBase64(sig.mldsa65.secretKey),
        skEd25519B64: bytesToBase64(sig.ed25519.secretKey),
      },
    ],
  };

  const keyringPlain = utf8ToBytes(JSON.stringify(updatedKeyring));
  try {
    const encKeyring = await aes256GcmEncrypt(
      params.vmk,
      keyringPlain,
      buildWorkspaceKeyringAad(
        params.bundle.firmId,
        params.bundle.userId,
        nextKeyRingEpoch,
      ),
    );

    const updatedPublicVersions: WorkspacePublicKeyVersion[] = [
      ...params.bundle.publicKeyVersions.map((v) =>
        v.status === "ACTIVE"
          ? { ...v, status: "HISTORICAL" as const, retiredAt: nowIso }
          : v,
      ),
      newPublicKeyVersion,
    ];

    const updatedBundle: OwnerVaultKeyBundle = {
      ...params.bundle,
      keyRingEpoch: nextKeyRingEpoch,
      activeKeyVersion: nextKeyVersion,
      activeFirmKeyFingerprint: newFp,
      publicKeyVersions: updatedPublicVersions,
      encryptedWorkspaceKeyring: {
        encAlg: AEAD_ALG,
        ivB64: bytesToBase64(encKeyring.iv),
        ciphertextB64: bytesToBase64(encKeyring.ciphertext),
      },
      rotatedAt: nowIso,
    };

    const updatedStaffGrants: StaffKeyGrantEnvelope[] = [];
    for (const staff of params.activeStaffRecipients ?? []) {
      const grant = await createStaffKeyGrant({
        firmId: params.bundle.firmId,
        staffUserId: staff.staffUserId,
        personalKeyFingerprint: staff.personalKeyFingerprint,
        personalMlkem768Pk: base64ToBytes(staff.mlkem768PkB64),
        personalX25519Pk: base64ToBytes(staff.x25519PkB64),
        keyring: updatedKeyring,
        grantedByUserId: params.bundle.userId,
        grantedAt: nowIso,
      });
      updatedStaffGrants.push(grant);
    }

    return {
      updatedBundle,
      updatedKeyring,
      newPublicKeyVersion,
      updatedStaffGrants,
    };
  } finally {
    zeroize(
      keyringPlain,
      kem.mlkem768.secretKey,
      kem.x25519.secretKey,
      sig.mldsa65.secretKey,
      sig.ed25519.secretKey,
    );
  }
}

/**
 * Creates a Personal Staff Vault (ML-KEM-768 + X25519) protected by staff passphrase + 24-word recovery key.
 */
export async function createPersonalStaffVault(params: {
  firmId: string;
  staffUserId: string;
  passphrase: string;
}): Promise<{
  bundle: PersonalStaffVaultBundle;
  recoveryMnemonic: string;
  vmk: Uint8Array<ArrayBuffer>;
  personalKeys: StaffPersonalKemKeys;
}> {
  const kem = generateHybridKemKeypair();
  const personalKeyFingerprint = computeKemKeyFingerprint({
    mlkem768Pk: kem.mlkem768.publicKey,
    x25519Pk: kem.x25519.publicKey,
  });

  const vmk = randomCsprngBytes(CRYPTO_SIZES.AES256_KEY);
  const passphraseEpoch = 1;
  const packedSecrets = concatBytes(kem.mlkem768.secretKey, kem.x25519.secretKey);

  try {
    const passphraseWrapper = await createPassphraseWrapper(
      vmk,
      params.passphrase,
      params.firmId,
      params.staffUserId,
      passphraseEpoch,
    );
    const { wrapper: recoveryWrapper, mnemonic: recoveryMnemonic } =
      await createRecoveryWrapper(vmk, params.firmId, params.staffUserId);

    const encKeys = await aes256GcmEncrypt(
      vmk,
      packedSecrets,
      buildPersonalStaffKeysAad(
        params.firmId,
        params.staffUserId,
        personalKeyFingerprint,
      ),
    );

    const bundle: PersonalStaffVaultBundle = {
      version: ENVELOPE_VERSIONS.STAFF_VAULT_BUNDLE,
      firmId: params.firmId,
      staffUserId: params.staffUserId,
      passphraseEpoch,
      personalKeyFingerprint,
      personalPublicKeys: {
        kemAlg: VAULT_KEM_ALG,
        mlkem768PkB64: bytesToBase64(kem.mlkem768.publicKey),
        x25519PkB64: bytesToBase64(kem.x25519.publicKey),
      },
      passphraseWrapper,
      recoveryWrapper,
      personalEncryptedKeys: {
        encAlg: AEAD_ALG,
        ivB64: bytesToBase64(encKeys.iv),
        ciphertextB64: bytesToBase64(encKeys.ciphertext),
      },
    };

    return {
      bundle,
      recoveryMnemonic,
      vmk,
      personalKeys: {
        mlkem768Pk: kem.mlkem768.publicKey,
        mlkem768Sk: kem.mlkem768.secretKey,
        x25519Pk: kem.x25519.publicKey,
        x25519Sk: kem.x25519.secretKey,
      },
    };
  } finally {
    zeroize(packedSecrets);
  }
}

async function decryptPersonalStaffKeys(
  bundle: PersonalStaffVaultBundle,
  vmk: Uint8Array,
): Promise<StaffPersonalKemKeys> {
  const packed = await aes256GcmDecrypt(
    vmk,
    base64ToBytes(bundle.personalEncryptedKeys.ivB64),
    base64ToBytes(bundle.personalEncryptedKeys.ciphertextB64),
    buildPersonalStaffKeysAad(
      bundle.firmId,
      bundle.staffUserId,
      bundle.personalKeyFingerprint,
    ),
  );
  try {
    const expectedLen = CRYPTO_SIZES.MLKEM768_SK + CRYPTO_SIZES.X25519_SK;
    if (packed.byteLength !== expectedLen) {
      throw new Error(`Invalid packed personal staff key length: ${packed.byteLength}`);
    }
    const mlkem768Sk = new Uint8Array(new ArrayBuffer(CRYPTO_SIZES.MLKEM768_SK));
    mlkem768Sk.set(packed.subarray(0, CRYPTO_SIZES.MLKEM768_SK));
    const x25519Sk = new Uint8Array(new ArrayBuffer(CRYPTO_SIZES.X25519_SK));
    x25519Sk.set(packed.subarray(CRYPTO_SIZES.MLKEM768_SK));

    return {
      mlkem768Pk: base64ToBytes(bundle.personalPublicKeys.mlkem768PkB64),
      mlkem768Sk,
      x25519Pk: base64ToBytes(bundle.personalPublicKeys.x25519PkB64),
      x25519Sk,
    };
  } finally {
    zeroize(packed);
  }
}

export async function unlockPersonalStaffVault(params: {
  bundle: PersonalStaffVaultBundle;
  passphrase: string;
}): Promise<{ vmk: Uint8Array<ArrayBuffer>; personalKeys: StaffPersonalKemKeys }> {
  const vmk = await unwrapVmkWithPassphrase(
    params.bundle.passphraseWrapper,
    params.passphrase,
    params.bundle.firmId,
    params.bundle.staffUserId,
    params.bundle.passphraseEpoch,
  );
  const personalKeys = await decryptPersonalStaffKeys(params.bundle, vmk);
  return { vmk, personalKeys };
}

export async function recoverPersonalStaffVault(params: {
  bundle: PersonalStaffVaultBundle;
  mnemonic: string;
}): Promise<{ vmk: Uint8Array<ArrayBuffer>; personalKeys: StaffPersonalKemKeys }> {
  const vmk = await unwrapVmkWithRecovery(
    params.bundle.recoveryWrapper,
    params.mnemonic,
    params.bundle.firmId,
    params.bundle.staffUserId,
  );
  const personalKeys = await decryptPersonalStaffKeys(params.bundle, vmk);
  return { vmk, personalKeys };
}

export async function rotatePersonalStaffPassphrase(params: {
  bundle: PersonalStaffVaultBundle;
  vmk?: Uint8Array;
  currentPassphrase?: string;
  recoveryMnemonic?: string;
  newPassphrase: string;
}): Promise<PersonalStaffVaultBundle> {
  let ownVmk: Uint8Array<ArrayBuffer> | undefined;
  const vmk =
    params.vmk ??
    (params.currentPassphrase !== undefined
      ? (ownVmk = await unwrapVmkWithPassphrase(
          params.bundle.passphraseWrapper,
          params.currentPassphrase,
          params.bundle.firmId,
          params.bundle.staffUserId,
          params.bundle.passphraseEpoch,
        ))
      : params.recoveryMnemonic !== undefined
        ? (ownVmk = await unwrapVmkWithRecovery(
            params.bundle.recoveryWrapper,
            params.recoveryMnemonic,
            params.bundle.firmId,
            params.bundle.staffUserId,
          ))
        : (() => {
            throw new Error("Must provide vmk, currentPassphrase, or recoveryMnemonic.");
          })());

  try {
    const nextEpoch = params.bundle.passphraseEpoch + 1;
    const newPassphraseWrapper = await createPassphraseWrapper(
      vmk,
      params.newPassphrase,
      params.bundle.firmId,
      params.bundle.staffUserId,
      nextEpoch,
    );
    return {
      ...params.bundle,
      passphraseEpoch: nextEpoch,
      passphraseWrapper: newPassphraseWrapper,
    };
  } finally {
    zeroize(ownVmk);
  }
}

/**
 * Wraps the Firm's WorkspaceKeyring to an active Staff Reviewer's personal ML-KEM-768+X25519 public key.
 */
export async function createStaffKeyGrant(params: {
  grantId?: string;
  firmId: string;
  staffUserId: string;
  personalKeyFingerprint: string;
  personalMlkem768Pk: Uint8Array;
  personalX25519Pk: Uint8Array;
  keyring: WorkspaceKeyring;
  grantedByUserId: string;
  grantedAt?: string;
}): Promise<StaffKeyGrantEnvelope> {
  const computedFp = computeKemKeyFingerprint({
    mlkem768Pk: params.personalMlkem768Pk,
    x25519Pk: params.personalX25519Pk,
  });
  if (computedFp !== params.personalKeyFingerprint) {
    throw new Error("Staff personalKeyFingerprint mismatch before creating grant.");
  }

  const grantDek = randomCsprngBytes(CRYPTO_SIZES.AES256_KEY);
  const keyringPlain = utf8ToBytes(JSON.stringify(params.keyring));
  let kekGrant: Uint8Array<ArrayBuffer> | undefined;

  try {
    const encKeyring = await aes256GcmEncrypt(
      grantDek,
      keyringPlain,
      buildStaffKeyringAad(
        params.firmId,
        params.staffUserId,
        params.keyring.keyRingEpoch,
      ),
    );

    const kemRes = hybridEncapsulate(
      params.personalMlkem768Pk,
      params.personalX25519Pk,
    );
    kekGrant = kemRes.kekWrap;

    const wrappedDek = await aes256GcmEncrypt(
      kekGrant,
      grantDek,
      buildStaffGrantDekAad(
        params.firmId,
        params.staffUserId,
        params.keyring.keyRingEpoch,
      ),
    );

    return {
      version: ENVELOPE_VERSIONS.STAFF_GRANT,
      grantId: params.grantId ?? generatePrefixedUlid("grt"),
      firmId: params.firmId,
      staffUserId: params.staffUserId,
      personalKeyFingerprint: params.personalKeyFingerprint,
      keyRingEpoch: params.keyring.keyRingEpoch,
      includedKeyVersions: params.keyring.entries.map((e) => e.keyVersion),
      kemAlg: HYBRID_KEM_ALG,
      aeadAlg: AEAD_ALG,
      mlkemCiphertextB64: bytesToBase64(kemRes.ctMlkem),
      x25519EphemeralPkB64: bytesToBase64(kemRes.ephPkX25519),
      wrappedGrantDekIvB64: bytesToBase64(wrappedDek.iv),
      wrappedGrantDekCtB64: bytesToBase64(wrappedDek.ciphertext),
      keyringIvB64: bytesToBase64(encKeyring.iv),
      keyringCtB64: bytesToBase64(encKeyring.ciphertext),
      grantedByUserId: params.grantedByUserId,
      grantedAt: params.grantedAt ?? new Date().toISOString(),
      revokedAt: null,
    };
  } finally {
    zeroize(grantDek, kekGrant, keyringPlain);
  }
}

/**
 * Unwraps a `staffKeyGrant` envelope using the Staff Reviewer's unlocked Personal Staff Keys.
 */
export async function decryptStaffKeyGrant(params: {
  grant: StaffKeyGrantEnvelope;
  staffPersonalKeys: StaffPersonalKemKeys;
  expectedFirmId: string;
  expectedStaffUserId: string;
}): Promise<WorkspaceKeyring> {
  const { grant } = params;
  if (
    grant.version !== ENVELOPE_VERSIONS.STAFF_GRANT ||
    grant.firmId !== params.expectedFirmId ||
    grant.staffUserId !== params.expectedStaffUserId
  ) {
    throw new Error("staffKeyGrant version, firmId, or staffUserId mismatch.");
  }
  if (grant.revokedAt !== null) {
    throw new Error("staffKeyGrant has been revoked.");
  }

  let kekGrant: Uint8Array<ArrayBuffer> | undefined;
  let grantDek: Uint8Array<ArrayBuffer> | undefined;
  let keyringPlain: Uint8Array<ArrayBuffer> | undefined;

  try {
    kekGrant = hybridDecapsulate({
      ctMlkem: base64ToBytes(grant.mlkemCiphertextB64),
      ephPkX25519: base64ToBytes(grant.x25519EphemeralPkB64),
      skMlkem: params.staffPersonalKeys.mlkem768Sk,
      skX25519: params.staffPersonalKeys.x25519Sk,
      pkMlkem: params.staffPersonalKeys.mlkem768Pk,
      pkX25519: params.staffPersonalKeys.x25519Pk,
    });

    grantDek = await aes256GcmDecrypt(
      kekGrant,
      base64ToBytes(grant.wrappedGrantDekIvB64),
      base64ToBytes(grant.wrappedGrantDekCtB64),
      buildStaffGrantDekAad(grant.firmId, grant.staffUserId, grant.keyRingEpoch),
    );

    keyringPlain = await aes256GcmDecrypt(
      grantDek,
      base64ToBytes(grant.keyringIvB64),
      base64ToBytes(grant.keyringCtB64),
      buildStaffKeyringAad(grant.firmId, grant.staffUserId, grant.keyRingEpoch),
    );

    const parsed = JSON.parse(bytesToUtf8(keyringPlain)) as WorkspaceKeyring;
    if (
      parsed.version !== ENVELOPE_VERSIONS.WORKSPACE_KEYRING ||
      parsed.firmId !== grant.firmId ||
      parsed.keyRingEpoch !== grant.keyRingEpoch
    ) {
      throw new Error("Decrypted staff WorkspaceKeyring metadata mismatch.");
    }
    return parsed;
  } finally {
    zeroize(kekGrant, grantDek, keyringPlain);
  }
}
