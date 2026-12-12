import { describe, expect, it } from "vitest";
import {
  DEFAULT_FILE_CHUNK_SIZE,
  MIN_FILE_CHUNK_SIZE,
  computeFirmKeyFingerprint,
  decryptFileEnvelope,
  encryptFileEnvelope,
  generateHybridKemKeypair,
  generateHybridSigKeypair,
  generatePrefixedUlid,
  parseFileEnvelopeHeader,
  randomCsprngBytes,
} from "@/lib/crypto";

function createTestFirmContext() {
  const kem = generateHybridKemKeypair();
  const sig = generateHybridSigKeypair();
  const fp = computeFirmKeyFingerprint({
    mlkem768Pk: kem.mlkem768.publicKey,
    x25519Pk: kem.x25519.publicKey,
    mldsa65Pk: sig.mldsa65.publicKey,
    ed25519Pk: sig.ed25519.publicKey,
  });
  return { kem, sig, fp };
}

describe(".cipherintake.enc Chunked Binary File Envelope", () => {
  it("encrypts and decrypts 0-byte, 1-byte, exact chunk boundary, and multi-chunk files", async () => {
    const { kem, fp } = createTestFirmContext();
    const requestId = generatePrefixedUlid("req");
    const itemId = generatePrefixedUlid("itm");

    const testSizes = [
      0,
      1,
      MIN_FILE_CHUNK_SIZE,
      MIN_FILE_CHUNK_SIZE + 1,
      MIN_FILE_CHUNK_SIZE * 2 + 777,
    ];

    for (const size of testSizes) {
      const submissionId = generatePrefixedUlid("sub");
      const plaintext = randomCsprngBytes(size);

      const { envelopeBytes, header } = await encryptFileEnvelope({
        plaintext,
        requestId,
        itemId,
        submissionId,
        firmKeyFingerprint: fp,
        firmMlkem768Pk: kem.mlkem768.publicKey,
        firmX25519Pk: kem.x25519.publicKey,
        chunkSize: MIN_FILE_CHUNK_SIZE,
      });

      const parsedHeader = parseFileEnvelopeHeader(envelopeBytes);
      expect(parsedHeader.header.chunkCount).toBe(header.chunkCount);
      expect(parsedHeader.chunkSize).toBe(MIN_FILE_CHUNK_SIZE);

      const dec = await decryptFileEnvelope({
        envelopeBytes,
        expectedRequestId: requestId,
        expectedItemId: itemId,
        expectedSubmissionId: submissionId,
        expectedFirmKeyFingerprint: fp,
        skMlkem768: kem.mlkem768.secretKey,
        skX25519: kem.x25519.secretKey,
        pkMlkem768: kem.mlkem768.publicKey,
        pkX25519: kem.x25519.publicKey,
      });

      expect(Buffer.from(dec.plaintext).equals(Buffer.from(plaintext))).toBe(true);
    }
  });

  it("handles large-file multi-chunk streaming (12.5 MB across 4 MiB default chunks)", async () => {
    const { kem, fp } = createTestFirmContext();
    const requestId = generatePrefixedUlid("req");
    const itemId = generatePrefixedUlid("itm");
    const submissionId = generatePrefixedUlid("sub");

    // 12.5 MiB spans 4 chunks at DEFAULT_FILE_CHUNK_SIZE (4 MiB)
    const size = DEFAULT_FILE_CHUNK_SIZE * 3 + 524_288;
    const plaintext = new Uint8Array(size);
    for (let i = 0; i < plaintext.length; i += 4096) {
      plaintext[i] = i & 0xff;
    }

    let encProgressCalls = 0;
    const { envelopeBytes, header } = await encryptFileEnvelope({
      plaintext,
      requestId,
      itemId,
      submissionId,
      firmKeyFingerprint: fp,
      firmMlkem768Pk: kem.mlkem768.publicKey,
      firmX25519Pk: kem.x25519.publicKey,
      onProgress: () => {
        encProgressCalls += 1;
      },
    });
    expect(header.chunkCount).toBe(4);
    expect(encProgressCalls).toBe(4);

    let decProgressCalls = 0;
    const dec = await decryptFileEnvelope({
      envelopeBytes,
      expectedRequestId: requestId,
      expectedItemId: itemId,
      expectedSubmissionId: submissionId,
      skMlkem768: kem.mlkem768.secretKey,
      skX25519: kem.x25519.secretKey,
      onProgress: () => {
        decProgressCalls += 1;
      },
    });
    expect(decProgressCalls).toBe(4);
    expect(Buffer.from(dec.plaintext).equals(Buffer.from(plaintext))).toBe(true);
  });

  it("rejects header tampering, ciphertext bit-flips, chunk swapping, truncation, trailing bytes, and cross-request transplant", async () => {
    const { kem, fp } = createTestFirmContext();
    const requestId = generatePrefixedUlid("req");
    const itemId = generatePrefixedUlid("itm");
    const submissionId = generatePrefixedUlid("sub");
    const chunkSize = MIN_FILE_CHUNK_SIZE;
    const plaintext = randomCsprngBytes(chunkSize * 2 + 123);

    const { envelopeBytes } = await encryptFileEnvelope({
      plaintext,
      requestId,
      itemId,
      submissionId,
      firmKeyFingerprint: fp,
      firmMlkem768Pk: kem.mlkem768.publicKey,
      firmX25519Pk: kem.x25519.publicKey,
      chunkSize,
    });

    const parsed = parseFileEnvelopeHeader(envelopeBytes);

    // 1. Flip 1 bit in JSON header (replace a harmless whitespace/character without breaking JSON, e.g. flip chunkCount or key? Flipping a hex char in firmKeyFingerprint keeps valid JSON!)
    const headerStr = new TextDecoder().decode(parsed.rawJsonHeaderBytes);
    const fpIdx = headerStr.indexOf(fp);
    const flippedChar = headerStr[fpIdx] === "a" ? "b" : "a";
    const tamperedHeaderEnvelope = new Uint8Array(envelopeBytes);
    tamperedHeaderEnvelope[20 + fpIdx] = flippedChar.charCodeAt(0);
    await expect(
      decryptFileEnvelope({
        envelopeBytes: tamperedHeaderEnvelope,
        expectedRequestId: requestId,
        expectedItemId: itemId,
        expectedSubmissionId: submissionId,
        skMlkem768: kem.mlkem768.secretKey,
        skX25519: kem.x25519.secretKey,
      }),
    ).rejects.toThrow();

    // 2. Flip 1 bit in chunk 1 ciphertext
    const perChunkFullSize = 4 + 12 + chunkSize + 16;
    const chunk1Offset = parsed.headerOffsetEnd + perChunkFullSize;
    const tamperedChunk = new Uint8Array(envelopeBytes);
    tamperedChunk[chunk1Offset + 20] = (tamperedChunk[chunk1Offset + 20] ?? 0) ^ 0x01;
    await expect(
      decryptFileEnvelope({
        envelopeBytes: tamperedChunk,
        expectedRequestId: requestId,
        expectedItemId: itemId,
        expectedSubmissionId: submissionId,
        skMlkem768: kem.mlkem768.secretKey,
        skX25519: kem.x25519.secretKey,
      }),
    ).rejects.toThrow();

    // 3. Swap chunk 0 and chunk 1
    const swapped = new Uint8Array(envelopeBytes);
    const chunk0Copy = envelopeBytes.slice(
      parsed.headerOffsetEnd,
      parsed.headerOffsetEnd + perChunkFullSize,
    );
    const chunk1Copy = envelopeBytes.slice(
      chunk1Offset,
      chunk1Offset + perChunkFullSize,
    );
    swapped.set(chunk1Copy, parsed.headerOffsetEnd);
    swapped.set(chunk0Copy, chunk1Offset);
    await expect(
      decryptFileEnvelope({
        envelopeBytes: swapped,
        expectedRequestId: requestId,
        expectedItemId: itemId,
        expectedSubmissionId: submissionId,
        skMlkem768: kem.mlkem768.secretKey,
        skX25519: kem.x25519.secretKey,
      }),
    ).rejects.toThrow();

    // 4. Truncate final chunk
    const truncated = envelopeBytes.slice(0, envelopeBytes.byteLength - 50);
    await expect(
      decryptFileEnvelope({
        envelopeBytes: truncated,
        expectedRequestId: requestId,
        expectedItemId: itemId,
        expectedSubmissionId: submissionId,
        skMlkem768: kem.mlkem768.secretKey,
        skX25519: kem.x25519.secretKey,
      }),
    ).rejects.toThrow();

    // 5. Append trailing garbage bytes
    const withGarbage = new Uint8Array(envelopeBytes.byteLength + 8);
    withGarbage.set(envelopeBytes, 0);
    await expect(
      decryptFileEnvelope({
        envelopeBytes: withGarbage,
        expectedRequestId: requestId,
        expectedItemId: itemId,
        expectedSubmissionId: submissionId,
        skMlkem768: kem.mlkem768.secretKey,
        skX25519: kem.x25519.secretKey,
      }),
    ).rejects.toThrow();

    // 6. Cross-request ciphertext transplant
    await expect(
      decryptFileEnvelope({
        envelopeBytes,
        expectedRequestId: generatePrefixedUlid("req"),
        expectedItemId: itemId,
        expectedSubmissionId: submissionId,
        skMlkem768: kem.mlkem768.secretKey,
        skX25519: kem.x25519.secretKey,
      }),
    ).rejects.toThrow();
  });

  it("fails closed on bad magic bytes or oversized headerLength > 65536", () => {
    const badMagic = new Uint8Array(64);
    expect(() => parseFileEnvelopeHeader(badMagic)).toThrow();

    const oversizedHeader = new Uint8Array(64);
    oversizedHeader.set([0x43, 0x49, 0x45, 0x4e, 0x43, 0x30, 0x31, 0x00], 0);
    const view = new DataView(oversizedHeader.buffer);
    view.setUint16(8, 1, false);
    view.setUint16(10, 1, false);
    view.setUint32(12, MIN_FILE_CHUNK_SIZE, false);
    view.setUint32(16, 65537, false);
    expect(() => parseFileEnvelopeHeader(oversizedHeader)).toThrow();
  });
});
