import { describe, expect, it } from "vitest";
import {
  CRYPTO_SIZES,
  DOMAIN_PREFIX,
  ENVELOPE_VERSIONS,
  assembleClientReceipt,
  base64ToBytes,
  bytesToBase64,
  canonicalizeJson,
  computeFirmKeyFingerprint,
  computeItemRulesHash,
  computeSaltedPlaintextCommitment,
  concatBytes,
  generateHybridKemKeypair,
  generateHybridSigKeypair,
  generatePrefixedUlid,
  randomCsprngBytes,
  sha256Hex,
  signFirmCountersignature,
  signHybrid,
  signIntakeAttestation,
  signRequestManifest,
  utf8ToBytes,
  verifyHybridSignature,
  verifyReceiptOffline,
  verifyRequestManifest,
  type CanonicalManifestItemInput,
  type ReceiptPayload,
  type SignedReceiptEnvelope,
} from "@/lib/crypto";

describe("Hybrid Signatures (ML-DSA-65 + Ed25519), Manifest & Receipts", () => {
  it("canonicalizes JSON deterministically per RFC 8785 JCS", () => {
    const a = { z: 1, a: [true, { d: "x", b: -0 }], m: undefined };
    const b = { a: [true, { b: 0, d: "x" }], z: 1 };
    expect(canonicalizeJson(a)).toBe(canonicalizeJson(b));
    expect(canonicalizeJson(a)).toBe('{"a":[true,{"b":0,"d":"x"}],"z":1}');
  });

  it("enforces mandatory dual verification and rejects single-algorithm bit-flips", () => {
    const sigKp = generateHybridSigKeypair();
    expect(sigKp.mldsa65.publicKey.byteLength).toBe(CRYPTO_SIZES.MLDSA65_PK);
    expect(sigKp.mldsa65.secretKey.byteLength).toBe(CRYPTO_SIZES.MLDSA65_SK);
    expect(sigKp.ed25519.publicKey.byteLength).toBe(CRYPTO_SIZES.ED25519_PK);
    expect(sigKp.ed25519.secretKey.byteLength).toBe(CRYPTO_SIZES.ED25519_SK);

    const msg = concatBytes(
      utf8ToBytes(DOMAIN_PREFIX.RECEIPT_SIG),
      utf8ToBytes('{"test":1}'),
    );
    const sig = signHybrid(msg, sigKp.mldsa65.secretKey, sigKp.ed25519.secretKey);
    expect(sig.mlDsa65.byteLength).toBe(CRYPTO_SIZES.MLDSA65_SIG);
    expect(sig.ed25519.byteLength).toBe(CRYPTO_SIZES.ED25519_SIG);

    expect(
      verifyHybridSignature(
        msg,
        sig.mlDsa65,
        sig.ed25519,
        sigKp.mldsa65.publicKey,
        sigKp.ed25519.publicKey,
      ),
    ).toBe(true);

    // Flip 1 bit in ML-DSA-65 signature only
    const badMldsa = new Uint8Array(sig.mlDsa65);
    badMldsa[100] = (badMldsa[100] ?? 0) ^ 0x01;
    expect(
      verifyHybridSignature(
        msg,
        badMldsa,
        sig.ed25519,
        sigKp.mldsa65.publicKey,
        sigKp.ed25519.publicKey,
      ),
    ).toBe(false);

    // Flip 1 bit in Ed25519 signature only
    const badEd = new Uint8Array(sig.ed25519);
    badEd[12] = (badEd[12] ?? 0) ^ 0x04;
    expect(
      verifyHybridSignature(
        msg,
        sig.mlDsa65,
        badEd,
        sigKp.mldsa65.publicKey,
        sigKp.ed25519.publicKey,
      ),
    ).toBe(false);

    // Modify 1 character in payload
    const badMsg = concatBytes(
      utf8ToBytes(DOMAIN_PREFIX.RECEIPT_SIG),
      utf8ToBytes('{"test":2}'),
    );
    expect(
      verifyHybridSignature(
        badMsg,
        sig.mlDsa65,
        sig.ed25519,
        sigKp.mldsa65.publicKey,
        sigKp.ed25519.publicKey,
      ),
    ).toBe(false);

    // Domain separation test
    const wrongDomainMsg = concatBytes(
      utf8ToBytes(DOMAIN_PREFIX.FIRM_COUNTERSIG),
      utf8ToBytes('{"test":1}'),
    );
    expect(
      verifyHybridSignature(
        wrongDomainMsg,
        sig.mlDsa65,
        sig.ed25519,
        sigKp.mldsa65.publicKey,
        sigKp.ed25519.publicKey,
      ),
    ).toBe(false);
  });

  it("signs and verifies requestManifestSignature and rejects mutated item rules", () => {
    const kemKp = generateHybridKemKeypair();
    const sigKp = generateHybridSigKeypair();
    const firmFp = computeFirmKeyFingerprint({
      mlkem768Pk: kemKp.mlkem768.publicKey,
      x25519Pk: kemKp.x25519.publicKey,
      mldsa65Pk: sigKp.mldsa65.publicKey,
      ed25519Pk: sigKp.ed25519.publicKey,
    });

    const requestId = generatePrefixedUlid("req");
    const firmId = generatePrefixedUlid("firm");
    const tokenHash = sha256Hex(utf8ToBytes("sample-raw-token"));
    const expiresAt = "2026-12-31T23:59:59.000Z";
    const items: CanonicalManifestItemInput[] = [
      {
        itemId: generatePrefixedUlid("itm"),
        sortOrder: 1,
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ["PDF", "PNG"],
        maxFileSizeMb: 25,
        pdfMinPages: 1,
        pdfMaxPages: 20,
      },
      {
        itemId: generatePrefixedUlid("itm"),
        sortOrder: 0,
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ["PDF"],
        maxFileSizeMb: 10,
      },
    ];

    const manifest = signRequestManifest({
      requestId,
      firmId,
      firmKeyVersion: 1,
      firmKeyFingerprint: firmFp,
      capabilityTokenHash: tokenHash,
      expiresAt,
      items,
      skMldsa65: sigKp.mldsa65.secretKey,
      skEd25519: sigKp.ed25519.secretKey,
    });

    const validRes = verifyRequestManifest({
      manifest,
      expectedRequestId: requestId,
      expectedFirmId: firmId,
      expectedFirmKeyVersion: 1,
      expectedFirmKeyFingerprint: firmFp,
      expectedCapabilityTokenHash: tokenHash,
      expectedExpiresAt: expiresAt,
      expectedItems: items,
      pkMldsa65: sigKp.mldsa65.publicKey,
      pkEd25519: sigKp.ed25519.publicKey,
    });
    expect(validRes.valid).toBe(true);

    // Mutate item rule maxFileSizeMb
    const tamperedItems = items.map((it, idx) =>
      idx === 0 ? { ...it, maxFileSizeMb: 100 } : it,
    );
    expect(computeItemRulesHash(tamperedItems)).not.toBe(manifest.payload.itemRulesHash);
    const badRes = verifyRequestManifest({
      manifest,
      expectedRequestId: requestId,
      expectedFirmId: firmId,
      expectedFirmKeyVersion: 1,
      expectedFirmKeyFingerprint: firmFp,
      expectedCapabilityTokenHash: tokenHash,
      expectedExpiresAt: expiresAt,
      expectedItems: tamperedItems,
      pkMldsa65: sigKp.mldsa65.publicKey,
      pkEd25519: sigKp.ed25519.publicKey,
    });
    expect(badRes.valid).toBe(false);

    // Flip 1 bit in manifest Ed25519 signature
    const badEdBytes = base64ToBytes(manifest.signatures.ed25519B64);
    badEdBytes[0] = (badEdBytes[0] ?? 0) ^ 0x01;
    const tamperedManifest = {
      ...manifest,
      signatures: {
        ...manifest.signatures,
        ed25519B64: bytesToBase64(badEdBytes),
      },
    };
    const badSigRes = verifyRequestManifest({
      manifest: tamperedManifest,
      expectedRequestId: requestId,
      expectedFirmId: firmId,
      expectedFirmKeyVersion: 1,
      expectedFirmKeyFingerprint: firmFp,
      expectedCapabilityTokenHash: tokenHash,
      expectedExpiresAt: expiresAt,
      expectedItems: items,
      pkMldsa65: sigKp.mldsa65.publicKey,
      pkEd25519: sigKp.ed25519.publicKey,
    });
    expect(badSigRes.valid).toBe(false);
  });

  it("verifies Stage 1 + Stage 2 compliance receipts and salted plaintext commitments offline", () => {
    const firmKem = generateHybridKemKeypair();
    const firmSig = generateHybridSigKeypair();
    const attSig = generateHybridSigKeypair();

    const firmFp = computeFirmKeyFingerprint({
      mlkem768Pk: firmKem.mlkem768.publicKey,
      x25519Pk: firmKem.x25519.publicKey,
      mldsa65Pk: firmSig.mldsa65.publicKey,
      ed25519Pk: firmSig.ed25519.publicKey,
    });

    const plaintextBytes = utf8ToBytes("%PDF-1.7\nConfidential Tax Return 2025\n");
    const plaintextSha256 = sha256Hex(plaintextBytes);
    const commitmentSalt = randomCsprngBytes(32);
    const saltedCommit = computeSaltedPlaintextCommitment(plaintextSha256, commitmentSalt);

    const requestId = generatePrefixedUlid("req");
    const itemId = generatePrefixedUlid("itm");
    const submissionId = generatePrefixedUlid("sub");
    const receiptId = generatePrefixedUlid("rcpt");

    const payload: ReceiptPayload = {
      receiptId,
      issuedAt: "2026-12-10T12:00:00.000Z",
      firmId: generatePrefixedUlid("firm"),
      firmKeyFingerprint: firmFp,
      requestId,
      items: [
        {
          itemId,
          submissionId,
          submittedAt: "2026-12-10T12:00:00.000Z",
          ciphertextSha256: sha256Hex(utf8ToBytes("encrypted-blob")),
          metadataSha256: sha256Hex(utf8ToBytes("encrypted-meta")),
          saltedPlaintextCommitment: saltedCommit,
          encryptedBytes: 4096,
        },
      ],
      serverAnchor: {
        auditSequence: 7,
        auditEntryHash: sha256Hex(utf8ToBytes("audit-entry-7")),
      },
    };

    const intakeAttestation = signIntakeAttestation({
      payload,
      skMldsa65: attSig.mldsa65.secretKey,
      skEd25519: attSig.ed25519.secretKey,
      pkMldsa65B64: bytesToBase64(attSig.mldsa65.publicKey),
      pkEd25519B64: bytesToBase64(attSig.ed25519.publicKey),
    });

    const firmCountersignature = signFirmCountersignature({
      payload,
      decision: "APPROVED",
      reviewedAt: "2026-12-10T12:05:00.000Z",
      firmKeyFingerprint: firmFp,
      skMldsa65: firmSig.mldsa65.secretKey,
      skEd25519: firmSig.ed25519.secretKey,
      pkMldsa65B64: bytesToBase64(firmSig.mldsa65.publicKey),
      pkEd25519B64: bytesToBase64(firmSig.ed25519.publicKey),
    });

    const serverReceipt: SignedReceiptEnvelope = {
      version: ENVELOPE_VERSIONS.RECEIPT,
      receiptId,
      stage: "FIRM_COUNTERSIGNED",
      payload,
      intakeAttestation,
      firmCountersignature,
    };

    const clientReceipt = assembleClientReceipt(serverReceipt, [
      {
        itemId,
        submissionId,
        commitmentSaltB64: bytesToBase64(commitmentSalt),
        plaintextSha256,
      },
    ]);

    const verifyOk = verifyReceiptOffline({
      receipt: clientReceipt,
      trustedAttestationFingerprint: intakeAttestation.signerKeyFingerprint,
      firmFullPublicKeys: {
        mlkem768PkB64: bytesToBase64(firmKem.mlkem768.publicKey),
        x25519PkB64: bytesToBase64(firmKem.x25519.publicKey),
        mldsa65PkB64: bytesToBase64(firmSig.mldsa65.publicKey),
        ed25519PkB64: bytesToBase64(firmSig.ed25519.publicKey),
      },
      localPlaintextFilesBySubmissionId: {
        [submissionId]: plaintextBytes,
      },
    });
    expect(verifyOk.valid).toBe(true);
    expect(verifyOk.intakeAttestationValid).toBe(true);
    expect(verifyOk.firmCountersignatureValid).toBe(true);
    expect(verifyOk.firmPublicKeyFingerprintValid).toBe(true);
    expect(verifyOk.plaintextCommitmentsValid).toBe(true);

    // Tampered local file fails commitment verification
    const verifyWrongFile = verifyReceiptOffline({
      receipt: clientReceipt,
      localPlaintextFilesBySubmissionId: {
        [submissionId]: utf8ToBytes("%PDF-1.7\nTampered Tax Return\n"),
      },
    });
    expect(verifyWrongFile.valid).toBe(false);
    expect(verifyWrongFile.plaintextCommitmentsValid).toBe(false);
  });
});
