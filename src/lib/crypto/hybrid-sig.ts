import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256Hex } from "./aead";
import {
  type AcceptedFormat,
  CRYPTO_SIZES,
  DOMAIN_PREFIX,
  ENVELOPE_VERSIONS,
  HYBRID_SIG_ALG,
} from "./constants";
import {
  base64ToBytes,
  bytesToBase64,
  concatBytes,
  utf8ToBytes,
} from "./encoding";
import { canonicalizeJsonBytes } from "./jcs";

export interface HybridSigKeypair {
  mldsa65: {
    publicKey: Uint8Array<ArrayBuffer>;
    secretKey: Uint8Array<ArrayBuffer>;
  };
  ed25519: {
    publicKey: Uint8Array<ArrayBuffer>;
    secretKey: Uint8Array<ArrayBuffer>;
  };
}

export interface HybridSignatureBytes {
  mlDsa65: Uint8Array<ArrayBuffer>;
  ed25519: Uint8Array<ArrayBuffer>;
  mlDsa65B64: string;
  ed25519B64: string;
}

export interface CanonicalManifestItemInput {
  itemId: string;
  sortOrder: number;
  required: boolean;
  allowMultipleFiles: boolean;
  acceptedFormats: AcceptedFormat[] | readonly AcceptedFormat[];
  maxFileSizeMb: number;
  pdfMinPages?: number | null;
  pdfMaxPages?: number | null;
  imageMinWidthPx?: number | null;
  imageMinHeightPx?: number | null;
}

export interface RequestManifestPayload {
  version: typeof ENVELOPE_VERSIONS.MANIFEST;
  requestId: string;
  firmId: string;
  firmKeyVersion: number;
  firmKeyFingerprint: string;
  capabilityTokenHash: string;
  expiresAt: string;
  itemRulesHash: string;
}

export interface RequestManifestSignature {
  version: typeof ENVELOPE_VERSIONS.MANIFEST;
  firmKeyVersion: number;
  firmKeyFingerprint: string;
  alg: typeof HYBRID_SIG_ALG;
  payload: RequestManifestPayload;
  signatures: {
    mlDsa65B64: string;
    ed25519B64: string;
  };
}

/**
 * Generates independent ML-DSA-65 and Ed25519 keypairs using CSPRNG entropy.
 */
export function generateHybridSigKeypair(): HybridSigKeypair {
  const dsaKp = ml_dsa65.keygen();
  const edKp = ed25519.keygen();
  return {
    mldsa65: {
      publicKey: dsaKp.publicKey,
      secretKey: dsaKp.secretKey,
    },
    ed25519: {
      publicKey: edKp.publicKey,
      secretKey: edKp.secretKey,
    },
  };
}

/**
 * Computes the canonical 64-char hex SHA-256 fingerprint for a Firm's 4-key hybrid bundle.
 */
export function computeFirmKeyFingerprint(params: {
  mlkem768Pk: Uint8Array;
  x25519Pk: Uint8Array;
  mldsa65Pk: Uint8Array;
  ed25519Pk: Uint8Array;
}): string {
  if (params.mlkem768Pk.byteLength !== CRYPTO_SIZES.MLKEM768_PK) {
    throw new Error("Invalid ML-KEM-768 public key length for fingerprint.");
  }
  if (params.x25519Pk.byteLength !== CRYPTO_SIZES.X25519_PK) {
    throw new Error("Invalid X25519 public key length for fingerprint.");
  }
  if (params.mldsa65Pk.byteLength !== CRYPTO_SIZES.MLDSA65_PK) {
    throw new Error("Invalid ML-DSA-65 public key length for fingerprint.");
  }
  if (params.ed25519Pk.byteLength !== CRYPTO_SIZES.ED25519_PK) {
    throw new Error("Invalid Ed25519 public key length for fingerprint.");
  }

  return sha256Hex(
    concatBytes(
      utf8ToBytes(DOMAIN_PREFIX.KEY_FINGERPRINT),
      params.mlkem768Pk,
      params.x25519Pk,
      params.mldsa65Pk,
      params.ed25519Pk,
    ),
  );
}

/**
 * Computes a 64-char hex SHA-256 fingerprint for a signing-only hybrid keypair (e.g., Intake Attestation or Staff personal KEM).
 */
export function computeSignerKeyFingerprint(params: {
  mldsa65Pk: Uint8Array;
  ed25519Pk: Uint8Array;
}): string {
  if (params.mldsa65Pk.byteLength !== CRYPTO_SIZES.MLDSA65_PK) {
    throw new Error("Invalid ML-DSA-65 public key length for signer fingerprint.");
  }
  if (params.ed25519Pk.byteLength !== CRYPTO_SIZES.ED25519_PK) {
    throw new Error("Invalid Ed25519 public key length for signer fingerprint.");
  }

  return sha256Hex(
    concatBytes(
      utf8ToBytes(DOMAIN_PREFIX.KEY_FINGERPRINT),
      params.mldsa65Pk,
      params.ed25519Pk,
    ),
  );
}

/**
 * Computes a 64-char hex SHA-256 fingerprint for a personal KEM keypair (Staff personal vault).
 */
export function computeKemKeyFingerprint(params: {
  mlkem768Pk: Uint8Array;
  x25519Pk: Uint8Array;
}): string {
  if (params.mlkem768Pk.byteLength !== CRYPTO_SIZES.MLKEM768_PK) {
    throw new Error("Invalid ML-KEM-768 public key length for personal fingerprint.");
  }
  if (params.x25519Pk.byteLength !== CRYPTO_SIZES.X25519_PK) {
    throw new Error("Invalid X25519 public key length for personal fingerprint.");
  }

  return sha256Hex(
    concatBytes(
      utf8ToBytes(DOMAIN_PREFIX.KEY_FINGERPRINT),
      params.mlkem768Pk,
      params.x25519Pk,
    ),
  );
}

/**
 * Signs a domain-separated byte message using BOTH ML-DSA-65 (FIPS 204) and Ed25519 (RFC 8032).
 */
export function signHybrid(
  domainPrefixedMsg: Uint8Array,
  skMldsa65: Uint8Array,
  skEd25519: Uint8Array,
): HybridSignatureBytes {
  if (skMldsa65.byteLength !== CRYPTO_SIZES.MLDSA65_SK) {
    throw new Error(
      `Invalid ML-DSA-65 secret key length: expected ${CRYPTO_SIZES.MLDSA65_SK}, got ${skMldsa65.byteLength}`,
    );
  }
  if (skEd25519.byteLength !== CRYPTO_SIZES.ED25519_SK) {
    throw new Error(
      `Invalid Ed25519 secret key length: expected ${CRYPTO_SIZES.ED25519_SK}, got ${skEd25519.byteLength}`,
    );
  }

  const ctx = utf8ToBytes(DOMAIN_PREFIX.MLDSA_CONTEXT);
  const mlDsa65Sig = ml_dsa65.sign(domainPrefixedMsg, skMldsa65, { context: ctx });
  const ed25519Sig = ed25519.sign(domainPrefixedMsg, skEd25519);

  return {
    mlDsa65: mlDsa65Sig,
    ed25519: ed25519Sig,
    mlDsa65B64: bytesToBase64(mlDsa65Sig),
    ed25519B64: bytesToBase64(ed25519Sig),
  };
}

/**
 * Mandatory non-short-circuiting dual verification.
 * Failure of EITHER ML-DSA-65 OR Ed25519 invalidates the signature.
 */
export function verifyHybridSignature(
  domainPrefixedMsg: Uint8Array,
  sigMldsa65: Uint8Array,
  sigEd25519: Uint8Array,
  pkMldsa65: Uint8Array,
  pkEd25519: Uint8Array,
): boolean {
  if (
    sigMldsa65.byteLength !== CRYPTO_SIZES.MLDSA65_SIG ||
    sigEd25519.byteLength !== CRYPTO_SIZES.ED25519_SIG ||
    pkMldsa65.byteLength !== CRYPTO_SIZES.MLDSA65_PK ||
    pkEd25519.byteLength !== CRYPTO_SIZES.ED25519_PK
  ) {
    return false;
  }

  const ctx = utf8ToBytes(DOMAIN_PREFIX.MLDSA_CONTEXT);
  let mldsaValid = false;
  let edValid = false;

  try {
    mldsaValid = ml_dsa65.verify(sigMldsa65, domainPrefixedMsg, pkMldsa65, {
      context: ctx,
    });
  } catch {
    mldsaValid = false;
  }

  try {
    edValid = ed25519.verify(sigEd25519, domainPrefixedMsg, pkEd25519, {
      zip215: false,
    });
  } catch {
    edValid = false;
  }

  return mldsaValid === true && edValid === true;
}

/**
 * Computes canonical `itemRulesHash` sorted by `sortOrder ASC` per PQC_SECURITY_SPEC §4.7.
 */
export function computeItemRulesHash(items: readonly CanonicalManifestItemInput[]): string {
  const canonicalItems = [...items]
    .sort((a, b) => a.sortOrder - b.sortOrder)
    .map((item) => ({
      itemId: item.itemId,
      sortOrder: item.sortOrder,
      required: item.required,
      allowMultipleFiles: item.allowMultipleFiles,
      acceptedFormats: [...item.acceptedFormats],
      maxFileSizeMb: item.maxFileSizeMb,
      pdfMinPages: item.pdfMinPages ?? null,
      pdfMaxPages: item.pdfMaxPages ?? null,
      imageMinWidthPx: item.imageMinWidthPx ?? null,
      imageMinHeightPx: item.imageMinHeightPx ?? null,
    }));

  return sha256Hex(canonicalizeJsonBytes(canonicalItems));
}

export function buildRequestManifestPreimage(
  payload: RequestManifestPayload,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.REQUEST_MANIFEST),
    canonicalizeJsonBytes(payload),
  );
}

/**
 * Signs a canonical request manifest using the Firm's active ML-DSA-65 + Ed25519 workspace signing keys.
 */
export function signRequestManifest(params: {
  requestId: string;
  firmId: string;
  firmKeyVersion: number;
  firmKeyFingerprint: string;
  capabilityTokenHash: string;
  expiresAt: string;
  items: readonly CanonicalManifestItemInput[];
  skMldsa65: Uint8Array;
  skEd25519: Uint8Array;
}): RequestManifestSignature {
  const itemRulesHash = computeItemRulesHash(params.items);
  const payload: RequestManifestPayload = {
    version: ENVELOPE_VERSIONS.MANIFEST,
    requestId: params.requestId,
    firmId: params.firmId,
    firmKeyVersion: params.firmKeyVersion,
    firmKeyFingerprint: params.firmKeyFingerprint,
    capabilityTokenHash: params.capabilityTokenHash,
    expiresAt: params.expiresAt,
    itemRulesHash,
  };

  const preimage = buildRequestManifestPreimage(payload);
  const sig = signHybrid(preimage, params.skMldsa65, params.skEd25519);

  return {
    version: ENVELOPE_VERSIONS.MANIFEST,
    firmKeyVersion: params.firmKeyVersion,
    firmKeyFingerprint: params.firmKeyFingerprint,
    alg: HYBRID_SIG_ALG,
    payload,
    signatures: {
      mlDsa65B64: sig.mlDsa65B64,
      ed25519B64: sig.ed25519B64,
    },
  };
}

/**
 * Verifies a request manifest signature AND validates exact field consistency with the submitted request.
 */
export function verifyRequestManifest(params: {
  manifest: RequestManifestSignature;
  expectedRequestId: string;
  expectedFirmId: string;
  expectedFirmKeyVersion: number;
  expectedFirmKeyFingerprint: string;
  expectedCapabilityTokenHash: string;
  expectedExpiresAt: string;
  expectedItems: readonly CanonicalManifestItemInput[];
  pkMldsa65: Uint8Array;
  pkEd25519: Uint8Array;
}): { valid: boolean; reason?: string } {
  const { manifest } = params;
  if (manifest.version !== ENVELOPE_VERSIONS.MANIFEST || manifest.alg !== HYBRID_SIG_ALG) {
    return { valid: false, reason: "Unsupported manifest version or algorithm." };
  }

  const p = manifest.payload;
  if (
    p.version !== ENVELOPE_VERSIONS.MANIFEST ||
    manifest.firmKeyVersion !== params.expectedFirmKeyVersion ||
    p.firmKeyVersion !== params.expectedFirmKeyVersion ||
    manifest.firmKeyFingerprint !== params.expectedFirmKeyFingerprint ||
    p.firmKeyFingerprint !== params.expectedFirmKeyFingerprint ||
    p.requestId !== params.expectedRequestId ||
    p.firmId !== params.expectedFirmId ||
    p.capabilityTokenHash !== params.expectedCapabilityTokenHash ||
    p.expiresAt !== params.expectedExpiresAt
  ) {
    return { valid: false, reason: "Manifest payload fields do not match request parameters." };
  }

  const computedRulesHash = computeItemRulesHash(params.expectedItems);
  if (p.itemRulesHash !== computedRulesHash) {
    return { valid: false, reason: "Manifest itemRulesHash mismatch." };
  }

  try {
    const mlSig = base64ToBytes(manifest.signatures.mlDsa65B64);
    const edSig = base64ToBytes(manifest.signatures.ed25519B64);
    const preimage = buildRequestManifestPreimage(p);
    const ok = verifyHybridSignature(
      preimage,
      mlSig,
      edSig,
      params.pkMldsa65,
      params.pkEd25519,
    );
    return ok ? { valid: true } : { valid: false, reason: "Hybrid dual signature verification failed." };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "Malformed signature encoding.",
    };
  }
}
