import {
  aes256GcmDecrypt,
  aes256GcmDecryptWithKey,
  aes256GcmEncrypt,
  aes256GcmEncryptWithKey,
  importAes256GcmKey,
  sha256Bytes,
} from "./aead";
import {
  AEAD_ALG,
  CRYPTO_SIZES,
  DEFAULT_FILE_CHUNK_SIZE,
  DOMAIN_PREFIX,
  FILE_ENVELOPE_FLAG_CHUNKED_AEAD,
  FILE_ENVELOPE_MAGIC,
  FILE_ENVELOPE_VERSION,
  HYBRID_KEM_ALG,
  MAX_FILE_CHUNK_SIZE,
  MAX_FILE_HEADER_BYTES,
  MIN_FILE_CHUNK_SIZE,
} from "./constants";
import {
  base64ToBytes,
  bytesEqual,
  bytesToBase64,
  bytesToUtf8,
  concatBytes,
  randomCsprngBytes,
  uint16BE,
  uint32BE,
  utf8ToBytes,
  zeroize,
} from "./encoding";
import { hybridDecapsulate, hybridEncapsulate } from "./hybrid-kem";

export interface FileEnvelopeJsonHeader {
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
  chunkCount: number;
}

export interface ParsedFileEnvelopeHeader {
  version: number;
  flags: number;
  chunkSize: number;
  headerLength: number;
  headerOffsetEnd: number;
  rawJsonHeaderBytes: Uint8Array<ArrayBuffer>;
  headerHash: Uint8Array<ArrayBuffer>;
  header: FileEnvelopeJsonHeader;
}

export interface EncryptFileParams {
  plaintext: Uint8Array;
  requestId: string;
  itemId: string;
  submissionId: string;
  firmKeyFingerprint: string;
  firmMlkem768Pk: Uint8Array;
  firmX25519Pk: Uint8Array;
  chunkSize?: number;
  onProgress?: (completedChunks: number, totalChunks: number) => void;
}

export interface DecryptFileParams {
  envelopeBytes: Uint8Array;
  expectedRequestId: string;
  expectedItemId: string;
  expectedSubmissionId: string;
  expectedFirmKeyFingerprint?: string;
  skMlkem768: Uint8Array;
  skX25519: Uint8Array;
  pkMlkem768?: Uint8Array;
  pkX25519?: Uint8Array;
  onProgress?: (completedChunks: number, totalChunks: number) => void;
}

function buildWrappedDekAad(
  requestId: string,
  itemId: string,
  submissionId: string,
  firmKeyFingerprint: string,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.FILE_DEK),
    utf8ToBytes(requestId),
    new Uint8Array([0]),
    utf8ToBytes(itemId),
    new Uint8Array([0]),
    utf8ToBytes(submissionId),
    new Uint8Array([0]),
    utf8ToBytes(firmKeyFingerprint),
  );
}

function buildChunkAad(params: {
  version: number;
  flags: number;
  chunkSize: number;
  headerHash: Uint8Array;
  requestId: string;
  itemId: string;
  submissionId: string;
  chunkIndex: number;
  isFinalChunk: boolean;
}): Uint8Array<ArrayBuffer> {
  return concatBytes(
    FILE_ENVELOPE_MAGIC,
    uint16BE(params.version),
    uint16BE(params.flags),
    uint32BE(params.chunkSize),
    params.headerHash,
    utf8ToBytes(params.requestId),
    new Uint8Array([0]),
    utf8ToBytes(params.itemId),
    new Uint8Array([0]),
    utf8ToBytes(params.submissionId),
    uint32BE(params.chunkIndex),
    new Uint8Array([params.isFinalChunk ? 1 : 0]),
  );
}

/**
 * Parses and validates the fixed 20-byte prefix + UTF-8 JSON header of a `.cipherintake.enc` blob.
 */
export function parseFileEnvelopeHeader(
  envelopeBytes: Uint8Array,
): ParsedFileEnvelopeHeader {
  if (envelopeBytes.byteLength < 20) {
    throw new Error("Encrypted file envelope too short (< 20 bytes).");
  }

  const magic = envelopeBytes.subarray(0, 8);
  if (!bytesEqual(magic, FILE_ENVELOPE_MAGIC)) {
    throw new Error("Invalid .cipherintake.enc magic bytes.");
  }

  const view = new DataView(
    envelopeBytes.buffer,
    envelopeBytes.byteOffset,
    envelopeBytes.byteLength,
  );
  const version = view.getUint16(8, false);
  const flags = view.getUint16(10, false);
  const chunkSize = view.getUint32(12, false);
  const headerLength = view.getUint32(16, false);

  if (version !== FILE_ENVELOPE_VERSION) {
    throw new Error(`Unsupported .cipherintake.enc version: ${version}`);
  }
  if (flags !== FILE_ENVELOPE_FLAG_CHUNKED_AEAD) {
    throw new Error(`Unsupported .cipherintake.enc flags: ${flags}`);
  }
  if (chunkSize < MIN_FILE_CHUNK_SIZE || chunkSize > MAX_FILE_CHUNK_SIZE) {
    throw new Error(`Invalid .cipherintake.enc chunkSize: ${chunkSize}`);
  }
  if (headerLength < 1 || headerLength > MAX_FILE_HEADER_BYTES) {
    throw new Error(`Invalid .cipherintake.enc headerLength: ${headerLength}`);
  }

  const headerOffsetEnd = 20 + headerLength;
  if (envelopeBytes.byteLength < headerOffsetEnd) {
    throw new Error("Encrypted file envelope truncated inside JSON header.");
  }

  const rawJsonHeaderBytes = new Uint8Array(new ArrayBuffer(headerLength));
  rawJsonHeaderBytes.set(envelopeBytes.subarray(20, headerOffsetEnd));
  const headerHash = sha256Bytes(rawJsonHeaderBytes);

  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToUtf8(rawJsonHeaderBytes));
  } catch {
    throw new Error("Malformed UTF-8 JSON in .cipherintake.enc header.");
  }

  if (!parsed || typeof parsed !== "object") {
    throw new Error("Invalid .cipherintake.enc JSON header object.");
  }

  const h = parsed as Partial<FileEnvelopeJsonHeader>;
  if (
    typeof h.requestId !== "string" ||
    typeof h.itemId !== "string" ||
    typeof h.submissionId !== "string" ||
    typeof h.firmKeyFingerprint !== "string" ||
    h.kemAlg !== HYBRID_KEM_ALG ||
    h.aeadAlg !== AEAD_ALG ||
    typeof h.mlkemCiphertextB64 !== "string" ||
    typeof h.x25519EphemeralPkB64 !== "string" ||
    typeof h.wrappedDekIvB64 !== "string" ||
    typeof h.wrappedDekCtB64 !== "string" ||
    typeof h.chunkCount !== "number" ||
    !Number.isInteger(h.chunkCount) ||
    h.chunkCount < 1
  ) {
    throw new Error("Missing or invalid required fields in .cipherintake.enc JSON header.");
  }

  return {
    version,
    flags,
    chunkSize,
    headerLength,
    headerOffsetEnd,
    rawJsonHeaderBytes,
    headerHash,
    header: h as FileEnvelopeJsonHeader,
  };
}

/**
 * Encrypts a file into `.cipherintake.enc` chunked binary format using Hybrid KEM + AES-256-GCM.
 */
export async function encryptFileEnvelope(
  params: EncryptFileParams,
): Promise<{
  envelopeBytes: Uint8Array<ArrayBuffer>;
  header: FileEnvelopeJsonHeader;
}> {
  const chunkSize = params.chunkSize ?? DEFAULT_FILE_CHUNK_SIZE;
  if (chunkSize < MIN_FILE_CHUNK_SIZE || chunkSize > MAX_FILE_CHUNK_SIZE) {
    throw new Error(`Invalid chunkSize: ${chunkSize}`);
  }

  const totalPlainBytes = params.plaintext.byteLength;
  const chunkCount = Math.max(1, Math.ceil(totalPlainBytes / chunkSize));

  const dek = randomCsprngBytes(CRYPTO_SIZES.AES256_KEY);
  let kekWrap: Uint8Array<ArrayBuffer> | undefined;

  try {
    const kemResult = hybridEncapsulate(params.firmMlkem768Pk, params.firmX25519Pk);
    kekWrap = kemResult.kekWrap;

    const dekWrapAad = buildWrappedDekAad(
      params.requestId,
      params.itemId,
      params.submissionId,
      params.firmKeyFingerprint,
    );
    const wrappedDek = await aes256GcmEncrypt(kekWrap, dek, dekWrapAad);

    const header: FileEnvelopeJsonHeader = {
      requestId: params.requestId,
      itemId: params.itemId,
      submissionId: params.submissionId,
      firmKeyFingerprint: params.firmKeyFingerprint,
      kemAlg: HYBRID_KEM_ALG,
      aeadAlg: AEAD_ALG,
      mlkemCiphertextB64: bytesToBase64(kemResult.ctMlkem),
      x25519EphemeralPkB64: bytesToBase64(kemResult.ephPkX25519),
      wrappedDekIvB64: bytesToBase64(wrappedDek.iv),
      wrappedDekCtB64: bytesToBase64(wrappedDek.ciphertext),
      chunkCount,
    };

    const rawJsonHeaderBytes = utf8ToBytes(JSON.stringify(header));
    if (rawJsonHeaderBytes.byteLength > MAX_FILE_HEADER_BYTES) {
      throw new Error("Encoded JSON header exceeds 64 KiB limit.");
    }
    const headerHash = sha256Bytes(rawJsonHeaderBytes);

    const prefix = concatBytes(
      FILE_ENVELOPE_MAGIC,
      uint16BE(FILE_ENVELOPE_VERSION),
      uint16BE(FILE_ENVELOPE_FLAG_CHUNKED_AEAD),
      uint32BE(chunkSize),
      uint32BE(rawJsonHeaderBytes.byteLength),
      rawJsonHeaderBytes,
    );

    const perChunkOverhead = 4 + CRYPTO_SIZES.AES_GCM_IV + CRYPTO_SIZES.AES_GCM_TAG;
    const totalOutBytes =
      prefix.byteLength + totalPlainBytes + chunkCount * perChunkOverhead;
    const out = new Uint8Array(new ArrayBuffer(totalOutBytes));
    out.set(prefix, 0);
    let outOffset = prefix.byteLength;

    const dekCryptoKey = await importAes256GcmKey(dek, ["encrypt"]);

    for (let i = 0; i < chunkCount; i++) {
      const start = i * chunkSize;
      const end = Math.min(start + chunkSize, totalPlainBytes);
      const plainChunk = params.plaintext.subarray(start, end);
      const isFinalChunk = i === chunkCount - 1;

      const chunkAad = buildChunkAad({
        version: FILE_ENVELOPE_VERSION,
        flags: FILE_ENVELOPE_FLAG_CHUNKED_AEAD,
        chunkSize,
        headerHash,
        requestId: params.requestId,
        itemId: params.itemId,
        submissionId: params.submissionId,
        chunkIndex: i,
        isFinalChunk,
      });

      const { iv, ciphertext } = await aes256GcmEncryptWithKey(
        dekCryptoKey,
        plainChunk,
        chunkAad,
      );

      out.set(uint32BE(i), outOffset);
      outOffset += 4;
      out.set(iv, outOffset);
      outOffset += CRYPTO_SIZES.AES_GCM_IV;
      out.set(ciphertext, outOffset);
      outOffset += ciphertext.byteLength;

      params.onProgress?.(i + 1, chunkCount);
    }

    return { envelopeBytes: out, header };
  } finally {
    zeroize(dek, kekWrap);
  }
}

/**
 * Decrypts and strictly authenticates a `.cipherintake.enc` blob, failing closed on any
 * header tamper, chunk reorder, truncation, trailing bytes, or cross-request transplant.
 */
export async function decryptFileEnvelope(
  params: DecryptFileParams,
): Promise<{
  plaintext: Uint8Array<ArrayBuffer>;
  header: FileEnvelopeJsonHeader;
}> {
  const parsed = parseFileEnvelopeHeader(params.envelopeBytes);
  const { version, flags, chunkSize, headerOffsetEnd, headerHash, header } = parsed;

  if (
    header.requestId !== params.expectedRequestId ||
    header.itemId !== params.expectedItemId ||
    header.submissionId !== params.expectedSubmissionId
  ) {
    throw new Error(
      "Ciphertext context mismatch (possible cross-request/cross-item transplant).",
    );
  }
  if (
    params.expectedFirmKeyFingerprint &&
    header.firmKeyFingerprint !== params.expectedFirmKeyFingerprint
  ) {
    throw new Error("Firm key fingerprint mismatch in .cipherintake.enc header.");
  }

  const ctMlkem = base64ToBytes(header.mlkemCiphertextB64);
  const ephPkX25519 = base64ToBytes(header.x25519EphemeralPkB64);
  const wrappedDekIv = base64ToBytes(header.wrappedDekIvB64);
  const wrappedDekCt = base64ToBytes(header.wrappedDekCtB64);

  let kekWrap: Uint8Array<ArrayBuffer> | undefined;
  let dek: Uint8Array<ArrayBuffer> | undefined;

  try {
    kekWrap = hybridDecapsulate({
      ctMlkem,
      ephPkX25519,
      skMlkem: params.skMlkem768,
      skX25519: params.skX25519,
      pkMlkem: params.pkMlkem768,
      pkX25519: params.pkX25519,
    });

    const dekWrapAad = buildWrappedDekAad(
      header.requestId,
      header.itemId,
      header.submissionId,
      header.firmKeyFingerprint,
    );
    dek = await aes256GcmDecrypt(kekWrap, wrappedDekIv, wrappedDekCt, dekWrapAad);
    if (dek.byteLength !== CRYPTO_SIZES.AES256_KEY) {
      throw new Error("Unwrapped File DEK has invalid length.");
    }

    const dekCryptoKey = await importAes256GcmKey(dek, ["decrypt"]);
    const chunkCount = header.chunkCount;
    const perChunkOverhead = 4 + CRYPTO_SIZES.AES_GCM_IV + CRYPTO_SIZES.AES_GCM_TAG;
    const bodyBytes = params.envelopeBytes.byteLength - headerOffsetEnd;
    if (bodyBytes < chunkCount * perChunkOverhead) {
      throw new Error("Encrypted file envelope truncated before expected chunkCount.");
    }

    const expectedMaxPlaintext = bodyBytes - chunkCount * perChunkOverhead;
    const plaintextChunks: Uint8Array<ArrayBuffer>[] = [];
    let totalPlainBytes = 0;
    let cursor = headerOffsetEnd;
    const dataView = new DataView(
      params.envelopeBytes.buffer,
      params.envelopeBytes.byteOffset,
      params.envelopeBytes.byteLength,
    );

    for (let i = 0; i < chunkCount; i++) {
      if (cursor + perChunkOverhead > params.envelopeBytes.byteLength) {
        throw new Error(`Chunk ${i} truncated.`);
      }
      const chunkIndex = dataView.getUint32(cursor, false);
      if (chunkIndex !== i) {
        throw new Error(
          `Chunk order mismatch: expected index ${i}, found ${chunkIndex}.`,
        );
      }
      cursor += 4;

      const iv = params.envelopeBytes.subarray(cursor, cursor + CRYPTO_SIZES.AES_GCM_IV);
      cursor += CRYPTO_SIZES.AES_GCM_IV;

      const isFinalChunk = i === chunkCount - 1;
      const expectedCtLen = isFinalChunk
        ? params.envelopeBytes.byteLength - cursor
        : chunkSize + CRYPTO_SIZES.AES_GCM_TAG;

      if (expectedCtLen < CRYPTO_SIZES.AES_GCM_TAG) {
        throw new Error(`Chunk ${i} ciphertext shorter than GCM tag.`);
      }
      if (expectedCtLen > chunkSize + CRYPTO_SIZES.AES_GCM_TAG) {
        throw new Error(
          `Chunk ${i} exceeds maximum chunkSize (${expectedCtLen} bytes).`,
        );
      }
      if (cursor + expectedCtLen > params.envelopeBytes.byteLength) {
        throw new Error(`Chunk ${i} truncated before end of ciphertext.`);
      }

      const ctChunk = params.envelopeBytes.subarray(cursor, cursor + expectedCtLen);
      cursor += expectedCtLen;

      const chunkAad = buildChunkAad({
        version,
        flags,
        chunkSize,
        headerHash,
        requestId: header.requestId,
        itemId: header.itemId,
        submissionId: header.submissionId,
        chunkIndex: i,
        isFinalChunk,
      });

      const plainChunk = await aes256GcmDecryptWithKey(dekCryptoKey, iv, ctChunk, chunkAad);
      plaintextChunks.push(plainChunk);
      totalPlainBytes += plainChunk.byteLength;
      params.onProgress?.(i + 1, chunkCount);
    }

    if (cursor !== params.envelopeBytes.byteLength) {
      throw new Error("Trailing unauthenticated bytes detected after final chunk.");
    }

    const plaintext = new Uint8Array(new ArrayBuffer(Math.max(0, totalPlainBytes)));
    if (totalPlainBytes > expectedMaxPlaintext) {
      throw new Error("Decoded plaintext length invariant violated.");
    }
    let writePos = 0;
    for (const chunk of plaintextChunks) {
      plaintext.set(chunk, writePos);
      writePos += chunk.byteLength;
    }

    return { plaintext, header };
  } finally {
    zeroize(kekWrap, dek);
  }
}
