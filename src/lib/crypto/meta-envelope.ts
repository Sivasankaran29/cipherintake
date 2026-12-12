import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { aes256GcmDecrypt, aes256GcmEncrypt, sha256Hex } from "./aead";
import {
  type AcceptedFormat,
  AEAD_ALG,
  CRYPTO_SIZES,
  DOMAIN_PREFIX,
  ENVELOPE_VERSIONS,
  HYBRID_KEM_ALG,
} from "./constants";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  concatBytes,
  hexToBytes,
  randomCsprngBytes,
  utf8ToBytes,
  zeroize,
} from "./encoding";
import { hybridDecapsulate, hybridEncapsulate } from "./hybrid-kem";

export interface RequestMetaItemDefinition {
  itemId: string;
  label: string;
  instructions?: string;
  required: boolean;
  allowMultipleFiles: boolean;
  acceptedFormats: AcceptedFormat[];
  maxFileSizeMb: number;
}

export interface RequestMetadataPlaintext {
  requestTitle: string;
  clientDisplayName: string;
  clientEmail?: string;
  internalCaseRef?: string;
  welcomeNote?: string;
  capabilityToken: string;
  itemDefinitions: RequestMetaItemDefinition[];
}

export interface EncryptedRequestMetadataEnvelope {
  version: typeof ENVELOPE_VERSIONS.REQUEST_META;
  scope: "REQUEST_META";
  requestId: string;
  firmKeyFingerprint: string;
  kemAlg: typeof HYBRID_KEM_ALG;
  aeadAlg: typeof AEAD_ALG;
  firmWrappedRmk: {
    mlkemCiphertextB64: string;
    x25519EphemeralPkB64: string;
    ivB64: string;
    ciphertextB64: string;
  };
  payloadIvB64: string;
  payloadCtB64: string;
}

export interface SubmissionMetadataPlaintext {
  originalFilename: string;
  mimeType: string;
  plaintextSizeBytes: number;
  plaintextSha256: string;
  commitmentSaltB64: string;
  pdfPageCount?: number | null;
  imageDimensions?: { width: number; height: number } | null;
  clientNotes?: string | null;
}

export interface EncryptedSubmissionMetadataEnvelope {
  version: typeof ENVELOPE_VERSIONS.SUBMISSION_META;
  scope: "SUBMISSION_META";
  requestId: string;
  itemId: string;
  submissionId: string;
  firmKeyFingerprint: string;
  kemAlg: typeof HYBRID_KEM_ALG;
  aeadAlg: typeof AEAD_ALG;
  mlkemCiphertextB64: string;
  x25519EphemeralPkB64: string;
  wrappedDekIvB64: string;
  wrappedDekCtB64: string;
  payloadIvB64: string;
  payloadCtB64: string;
}

export interface ReviewNotePlaintext {
  rejectionReason: string;
  rejectedAt: string;
  reviewerDisplayLabel?: string;
}

export interface EncryptedReviewNoteEnvelope {
  version: "cipherintake-feedback-v1";
  requestId: string;
  itemId: string;
  submissionId: string;
  aeadAlg: typeof AEAD_ALG;
  ivB64: string;
  ciphertextB64: string;
}

/**
 * Pads serialized UTF-8 JSON with ASCII spaces (0x20) up to the next 256-byte boundary.
 */
function padJsonToBlock(obj: unknown): Uint8Array<ArrayBuffer> {
  const raw = utf8ToBytes(JSON.stringify(obj));
  const block = CRYPTO_SIZES.METADATA_PADDING_BLOCK;
  const paddedLen = Math.max(block, Math.ceil(raw.byteLength / block) * block);
  const out = new Uint8Array(new ArrayBuffer(paddedLen));
  out.fill(0x20);
  out.set(raw, 0);
  return out;
}

function unpadAndParseJson<T>(bytes: Uint8Array): T {
  const str = bytesToUtf8(bytes).trimEnd();
  return JSON.parse(str) as T;
}

function buildFirmWrapRmkAad(
  requestId: string,
  firmKeyFingerprint: string,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.FIRM_WRAP_RMK),
    utf8ToBytes(requestId),
    new Uint8Array([0]),
    utf8ToBytes(firmKeyFingerprint),
  );
}

function buildReqMetaPayloadAad(requestId: string): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.REQ_META_PAYLOAD),
    utf8ToBytes(requestId),
  );
}

function buildSubmissionMetaDekAad(
  requestId: string,
  itemId: string,
  submissionId: string,
  firmKeyFingerprint: string,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.META_DEK),
    utf8ToBytes("SUBMISSION_META"),
    new Uint8Array([0]),
    utf8ToBytes(requestId),
    new Uint8Array([0]),
    utf8ToBytes(itemId),
    new Uint8Array([0]),
    utf8ToBytes(submissionId),
    new Uint8Array([0]),
    utf8ToBytes(firmKeyFingerprint),
  );
}

function buildSubmissionMetaPayloadAad(
  requestId: string,
  itemId: string,
  submissionId: string,
  firmKeyFingerprint: string,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.META_PAYLOAD),
    utf8ToBytes("SUBMISSION_META"),
    new Uint8Array([0]),
    utf8ToBytes(requestId),
    new Uint8Array([0]),
    utf8ToBytes(itemId),
    new Uint8Array([0]),
    utf8ToBytes(submissionId),
    new Uint8Array([0]),
    utf8ToBytes(firmKeyFingerprint),
  );
}

function buildFeedbackAad(
  requestId: string,
  itemId: string,
  submissionId: string,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.FEEDBACK_AAD),
    utf8ToBytes(requestId),
    new Uint8Array([0]),
    utf8ToBytes(itemId),
    new Uint8Array([0]),
    utf8ToBytes(submissionId),
  );
}

/**
 * Encrypts REQUEST_META under a fresh 256-bit RMK, wraps RMK to the Firm's Hybrid KEM key,
 * and returns both the envelope and raw RMK (for `#k=<base64url(RMK)>`).
 */
export async function encryptRequestMetadata(params: {
  requestId: string;
  firmKeyFingerprint: string;
  firmMlkem768Pk: Uint8Array;
  firmX25519Pk: Uint8Array;
  metadata: RequestMetadataPlaintext;
  rmk?: Uint8Array;
}): Promise<{
  envelope: EncryptedRequestMetadataEnvelope;
  rmk: Uint8Array<ArrayBuffer>;
}> {
  const rmk = params.rmk
    ? (() => {
        if (params.rmk.byteLength !== CRYPTO_SIZES.AES256_KEY) {
          throw new Error("Invalid RMK length: expected 32 bytes.");
        }
        const copy = new Uint8Array(new ArrayBuffer(CRYPTO_SIZES.AES256_KEY));
        copy.set(params.rmk);
        return copy;
      })()
    : randomCsprngBytes(CRYPTO_SIZES.AES256_KEY);

  let kekWrap: Uint8Array<ArrayBuffer> | undefined;
  const paddedPlaintext = padJsonToBlock(params.metadata);

  try {
    const payloadEnc = await aes256GcmEncrypt(
      rmk,
      paddedPlaintext,
      buildReqMetaPayloadAad(params.requestId),
    );

    const kemRes = hybridEncapsulate(params.firmMlkem768Pk, params.firmX25519Pk);
    kekWrap = kemRes.kekWrap;

    const wrappedRmk = await aes256GcmEncrypt(
      kekWrap,
      rmk,
      buildFirmWrapRmkAad(params.requestId, params.firmKeyFingerprint),
    );

    return {
      envelope: {
        version: ENVELOPE_VERSIONS.REQUEST_META,
        scope: "REQUEST_META",
        requestId: params.requestId,
        firmKeyFingerprint: params.firmKeyFingerprint,
        kemAlg: HYBRID_KEM_ALG,
        aeadAlg: AEAD_ALG,
        firmWrappedRmk: {
          mlkemCiphertextB64: bytesToBase64(kemRes.ctMlkem),
          x25519EphemeralPkB64: bytesToBase64(kemRes.ephPkX25519),
          ivB64: bytesToBase64(wrappedRmk.iv),
          ciphertextB64: bytesToBase64(wrappedRmk.ciphertext),
        },
        payloadIvB64: bytesToBase64(payloadEnc.iv),
        payloadCtB64: bytesToBase64(payloadEnc.ciphertext),
      },
      rmk,
    };
  } finally {
    zeroize(kekWrap, paddedPlaintext);
  }
}

/**
 * Unwraps RMK using the Firm's Workspace Hybrid KEM key and decrypts REQUEST_META.
 */
export async function decryptRequestMetadataWithFirmKey(params: {
  envelope: EncryptedRequestMetadataEnvelope;
  expectedRequestId: string;
  skMlkem768: Uint8Array;
  skX25519: Uint8Array;
  pkMlkem768?: Uint8Array;
  pkX25519?: Uint8Array;
}): Promise<{
  metadata: RequestMetadataPlaintext;
  rmk: Uint8Array<ArrayBuffer>;
}> {
  const { envelope } = params;
  if (
    envelope.version !== ENVELOPE_VERSIONS.REQUEST_META ||
    envelope.scope !== "REQUEST_META" ||
    envelope.requestId !== params.expectedRequestId
  ) {
    throw new Error("REQUEST_META envelope version/scope/requestId mismatch.");
  }

  let kekWrap: Uint8Array<ArrayBuffer> | undefined;
  try {
    kekWrap = hybridDecapsulate({
      ctMlkem: base64ToBytes(envelope.firmWrappedRmk.mlkemCiphertextB64),
      ephPkX25519: base64ToBytes(envelope.firmWrappedRmk.x25519EphemeralPkB64),
      skMlkem: params.skMlkem768,
      skX25519: params.skX25519,
      pkMlkem: params.pkMlkem768,
      pkX25519: params.pkX25519,
    });

    const rmk = await aes256GcmDecrypt(
      kekWrap,
      base64ToBytes(envelope.firmWrappedRmk.ivB64),
      base64ToBytes(envelope.firmWrappedRmk.ciphertextB64),
      buildFirmWrapRmkAad(envelope.requestId, envelope.firmKeyFingerprint),
    );

    const metadata = await decryptRequestMetadataWithRmk({
      envelope,
      expectedRequestId: params.expectedRequestId,
      rmk,
    });

    return { metadata, rmk };
  } finally {
    zeroize(kekWrap);
  }
}

/**
 * Decrypts REQUEST_META directly with RMK (used by External Client holding `#k=`).
 */
export async function decryptRequestMetadataWithRmk(params: {
  envelope: EncryptedRequestMetadataEnvelope;
  expectedRequestId: string;
  rmk: Uint8Array;
}): Promise<RequestMetadataPlaintext> {
  const { envelope } = params;
  if (
    envelope.version !== ENVELOPE_VERSIONS.REQUEST_META ||
    envelope.scope !== "REQUEST_META" ||
    envelope.requestId !== params.expectedRequestId
  ) {
    throw new Error("REQUEST_META envelope version/scope/requestId mismatch.");
  }
  const plainBytes = await aes256GcmDecrypt(
    params.rmk,
    base64ToBytes(envelope.payloadIvB64),
    base64ToBytes(envelope.payloadCtB64),
    buildReqMetaPayloadAad(envelope.requestId),
  );
  return unpadAndParseJson<RequestMetadataPlaintext>(plainBytes);
}

/**
 * Encrypts SUBMISSION_META directly to the Firm's Hybrid KEM public key.
 */
export async function encryptSubmissionMetadata(params: {
  requestId: string;
  itemId: string;
  submissionId: string;
  firmKeyFingerprint: string;
  firmMlkem768Pk: Uint8Array;
  firmX25519Pk: Uint8Array;
  metadata: SubmissionMetadataPlaintext;
}): Promise<EncryptedSubmissionMetadataEnvelope> {
  const dek = randomCsprngBytes(CRYPTO_SIZES.AES256_KEY);
  const paddedPlaintext = padJsonToBlock(params.metadata);
  let kekWrap: Uint8Array<ArrayBuffer> | undefined;

  try {
    const payloadEnc = await aes256GcmEncrypt(
      dek,
      paddedPlaintext,
      buildSubmissionMetaPayloadAad(
        params.requestId,
        params.itemId,
        params.submissionId,
        params.firmKeyFingerprint,
      ),
    );

    const kemRes = hybridEncapsulate(params.firmMlkem768Pk, params.firmX25519Pk);
    kekWrap = kemRes.kekWrap;

    const wrappedDek = await aes256GcmEncrypt(
      kekWrap,
      dek,
      buildSubmissionMetaDekAad(
        params.requestId,
        params.itemId,
        params.submissionId,
        params.firmKeyFingerprint,
      ),
    );

    return {
      version: ENVELOPE_VERSIONS.SUBMISSION_META,
      scope: "SUBMISSION_META",
      requestId: params.requestId,
      itemId: params.itemId,
      submissionId: params.submissionId,
      firmKeyFingerprint: params.firmKeyFingerprint,
      kemAlg: HYBRID_KEM_ALG,
      aeadAlg: AEAD_ALG,
      mlkemCiphertextB64: bytesToBase64(kemRes.ctMlkem),
      x25519EphemeralPkB64: bytesToBase64(kemRes.ephPkX25519),
      wrappedDekIvB64: bytesToBase64(wrappedDek.iv),
      wrappedDekCtB64: bytesToBase64(wrappedDek.ciphertext),
      payloadIvB64: bytesToBase64(payloadEnc.iv),
      payloadCtB64: bytesToBase64(payloadEnc.ciphertext),
    };
  } finally {
    zeroize(dek, kekWrap, paddedPlaintext);
  }
}

/**
 * Decrypts SUBMISSION_META using the Firm's Workspace Hybrid KEM secret keys.
 */
export async function decryptSubmissionMetadata(params: {
  envelope: EncryptedSubmissionMetadataEnvelope;
  expectedRequestId: string;
  expectedItemId: string;
  expectedSubmissionId: string;
  skMlkem768: Uint8Array;
  skX25519: Uint8Array;
  pkMlkem768?: Uint8Array;
  pkX25519?: Uint8Array;
}): Promise<SubmissionMetadataPlaintext> {
  const { envelope } = params;
  if (
    envelope.version !== ENVELOPE_VERSIONS.SUBMISSION_META ||
    envelope.scope !== "SUBMISSION_META" ||
    envelope.requestId !== params.expectedRequestId ||
    envelope.itemId !== params.expectedItemId ||
    envelope.submissionId !== params.expectedSubmissionId
  ) {
    throw new Error("SUBMISSION_META context mismatch.");
  }

  let kekWrap: Uint8Array<ArrayBuffer> | undefined;
  let dek: Uint8Array<ArrayBuffer> | undefined;

  try {
    kekWrap = hybridDecapsulate({
      ctMlkem: base64ToBytes(envelope.mlkemCiphertextB64),
      ephPkX25519: base64ToBytes(envelope.x25519EphemeralPkB64),
      skMlkem: params.skMlkem768,
      skX25519: params.skX25519,
      pkMlkem: params.pkMlkem768,
      pkX25519: params.pkX25519,
    });

    dek = await aes256GcmDecrypt(
      kekWrap,
      base64ToBytes(envelope.wrappedDekIvB64),
      base64ToBytes(envelope.wrappedDekCtB64),
      buildSubmissionMetaDekAad(
        envelope.requestId,
        envelope.itemId,
        envelope.submissionId,
        envelope.firmKeyFingerprint,
      ),
    );

    const plainBytes = await aes256GcmDecrypt(
      dek,
      base64ToBytes(envelope.payloadIvB64),
      base64ToBytes(envelope.payloadCtB64),
      buildSubmissionMetaPayloadAad(
        envelope.requestId,
        envelope.itemId,
        envelope.submissionId,
        envelope.firmKeyFingerprint,
      ),
    );

    return unpadAndParseJson<SubmissionMetadataPlaintext>(plainBytes);
  } finally {
    zeroize(kekWrap, dek);
  }
}

/**
 * Derives item-scoped feedback key K_feedback directly from RMK via HKDF-SHA-256.
 */
export function deriveFeedbackKey(
  rmk: Uint8Array,
  requestId: string,
  itemId: string,
): Uint8Array<ArrayBuffer> {
  if (rmk.byteLength !== CRYPTO_SIZES.AES256_KEY) {
    throw new Error("Invalid RMK length for feedback key derivation.");
  }
  const salt = utf8ToBytes(requestId);
  const info = concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.FEEDBACK_KEY),
    utf8ToBytes(itemId),
  );
  const out = hkdf(sha256, rmk, salt, info, CRYPTO_SIZES.AES256_KEY);
  const copy = new Uint8Array(new ArrayBuffer(out.byteLength));
  copy.set(out);
  return copy;
}

export async function encryptReviewNote(params: {
  rmk: Uint8Array;
  requestId: string;
  itemId: string;
  submissionId: string;
  note: ReviewNotePlaintext;
}): Promise<EncryptedReviewNoteEnvelope> {
  const kFeedback = deriveFeedbackKey(params.rmk, params.requestId, params.itemId);
  const padded = padJsonToBlock(params.note);
  try {
    const enc = await aes256GcmEncrypt(
      kFeedback,
      padded,
      buildFeedbackAad(params.requestId, params.itemId, params.submissionId),
    );
    return {
      version: "cipherintake-feedback-v1",
      requestId: params.requestId,
      itemId: params.itemId,
      submissionId: params.submissionId,
      aeadAlg: AEAD_ALG,
      ivB64: bytesToBase64(enc.iv),
      ciphertextB64: bytesToBase64(enc.ciphertext),
    };
  } finally {
    zeroize(kFeedback, padded);
  }
}

export async function decryptReviewNote(params: {
  rmk: Uint8Array;
  envelope: EncryptedReviewNoteEnvelope;
  expectedRequestId: string;
  expectedItemId: string;
  expectedSubmissionId?: string;
}): Promise<ReviewNotePlaintext> {
  const { envelope } = params;
  if (
    envelope.version !== "cipherintake-feedback-v1" ||
    envelope.requestId !== params.expectedRequestId ||
    envelope.itemId !== params.expectedItemId ||
    (params.expectedSubmissionId &&
      envelope.submissionId !== params.expectedSubmissionId)
  ) {
    throw new Error("Review note context mismatch.");
  }
  const kFeedback = deriveFeedbackKey(params.rmk, envelope.requestId, envelope.itemId);
  try {
    const plainBytes = await aes256GcmDecrypt(
      kFeedback,
      base64ToBytes(envelope.ivB64),
      base64ToBytes(envelope.ciphertextB64),
      buildFeedbackAad(
        envelope.requestId,
        envelope.itemId,
        envelope.submissionId,
      ),
    );
    return unpadAndParseJson<ReviewNotePlaintext>(plainBytes);
  } finally {
    zeroize(kFeedback);
  }
}

/**
 * Computes `saltedPlaintextCommitment` preventing server-side plaintext SHA-256 dictionary attacks.
 */
export function computeSaltedPlaintextCommitment(
  plaintextSha256Hex: string,
  commitmentSalt: Uint8Array,
): string {
  const shaBytes = hexToBytes(plaintextSha256Hex);
  if (shaBytes.byteLength !== CRYPTO_SIZES.SHA256_LEN) {
    throw new Error("Invalid plaintextSha256 hex length (expected 32 bytes).");
  }
  if (commitmentSalt.byteLength !== CRYPTO_SIZES.AES256_KEY) {
    throw new Error("Invalid commitmentSalt length (expected 32 bytes).");
  }
  return sha256Hex(
    concatBytes(
      utf8ToBytes(DOMAIN_PREFIX.PLAINTEXT_COMMIT),
      commitmentSalt,
      shaBytes,
    ),
  );
}

export function verifySaltedPlaintextCommitment(params: {
  plaintextBytes: Uint8Array;
  commitmentSaltB64: string;
  expectedSaltedCommitment: string;
}): { valid: boolean; computedPlaintextSha256: string } {
  const computedPlaintextSha256 = sha256Hex(params.plaintextBytes);
  const salt = base64ToBytes(params.commitmentSaltB64);
  const computedCommit = computeSaltedPlaintextCommitment(
    computedPlaintextSha256,
    salt,
  );
  return {
    valid: computedCommit === params.expectedSaltedCommitment.toLowerCase(),
    computedPlaintextSha256,
  };
}
