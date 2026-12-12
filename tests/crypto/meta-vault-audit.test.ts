import { validateMnemonic } from "@scure/bip39";
import { wordlist as englishWordlist } from "@scure/bip39/wordlists/english.js";
import { describe, expect, it } from "vitest";
import {
  AUDIT_GENESIS_PREV_HASH,
  ITEM_ID_REGEX,
  REQUEST_ID_REGEX,
  SUBMISSION_ID_REGEX,
  base64ToBytes,
  bytesToBase64,
  computeAuditEntryHash,
  computeAuditPayloadHash,
  createOwnerVaultBundle,
  createPersonalStaffVault,
  createStaffKeyGrant,
  decryptRequestMetadataWithFirmKey,
  decryptRequestMetadataWithRmk,
  decryptReviewNote,
  decryptStaffKeyGrant,
  decryptSubmissionMetadata,
  encryptRequestMetadata,
  encryptReviewNote,
  encryptSubmissionMetadata,
  generatePrefixedUlid,
  randomCsprngBytes,
  recoverPersonalStaffVault,
  rotateOwnerVaultPassphrase,
  rotatePersonalStaffPassphrase,
  rotateWorkspaceKeys,
  sha256Hex,
  unlockOwnerVaultWithPassphrase,
  unlockOwnerVaultWithRecoveryMnemonic,
  unlockPersonalStaffVault,
  utf8ToBytes,
  verifyAuditLogChain,
  type AuditChainEntryInput,
} from "@/lib/crypto";

describe("Metadata Envelopes, Multi-Staff Vault Keyring, Rotation & Audit Chain", () => {
  it("generates valid prefixed CSPRNG ULIDs for req_, itm_, sub_", () => {
    const reqId = generatePrefixedUlid("req");
    const itmId = generatePrefixedUlid("itm");
    const subId = generatePrefixedUlid("sub");
    expect(REQUEST_ID_REGEX.test(reqId)).toBe(true);
    expect(ITEM_ID_REGEX.test(itmId)).toBe(true);
    expect(SUBMISSION_ID_REGEX.test(subId)).toBe(true);
  });

  it("encrypts/decrypts REQUEST_META via both RMK (#k=) and Firm KEM, SUBMISSION_META, and K_feedback", async () => {
    const firmId = generatePrefixedUlid("firm");
    const ownerId = generatePrefixedUlid("usr");
    const ownerVault = await createOwnerVaultBundle({
      firmId,
      userId: ownerId,
      passphrase: "correct-horse-battery-staple!",
    });

    const v1Pub = ownerVault.bundle.publicKeyVersions[0]!;
    const v1Sec = ownerVault.keyring.entries[0]!;

    const requestId = generatePrefixedUlid("req");
    const itemId = generatePrefixedUlid("itm");
    const submissionId = generatePrefixedUlid("sub");

    const { envelope: reqEnv, rmk } = await encryptRequestMetadata({
      requestId,
      firmKeyFingerprint: v1Pub.firmKeyFingerprint,
      firmMlkem768Pk: base64ToBytes(v1Pub.mlkem768PkB64),
      firmX25519Pk: base64ToBytes(v1Pub.x25519PkB64),
      metadata: {
        requestTitle: "2025 Tax Compliance Intake",
        clientDisplayName: "Alice Vance",
        clientEmail: "alice@example.com",
        welcomeNote: "Please upload signed W-2 & ID.",
        capabilityToken: "raw-capability-token-demo",
        itemDefinitions: [
          {
            itemId,
            label: "Government ID",
            required: true,
            allowMultipleFiles: false,
            acceptedFormats: ["PDF", "PNG"],
            maxFileSizeMb: 20,
          },
        ],
      },
    });

    // External Client path: decrypts REQUEST_META using RMK from `#k=`
    const clientDec = await decryptRequestMetadataWithRmk({
      envelope: reqEnv,
      expectedRequestId: requestId,
      rmk,
    });
    expect(clientDec.clientDisplayName).toBe("Alice Vance");
    expect(clientDec.capabilityToken).toBe("raw-capability-token-demo");

    // Firm path: unwraps RMK via ML-KEM-768 + X25519 and decrypts REQUEST_META
    const firmDec = await decryptRequestMetadataWithFirmKey({
      envelope: reqEnv,
      expectedRequestId: requestId,
      skMlkem768: base64ToBytes(v1Sec.skMlkem768B64),
      skX25519: base64ToBytes(v1Sec.skX25519B64),
    });
    expect(firmDec.metadata.clientEmail).toBe("alice@example.com");
    expect(Buffer.from(firmDec.rmk).equals(Buffer.from(rmk))).toBe(true);

    // SUBMISSION_META encrypted to Firm Hybrid KEM
    const subEnv = await encryptSubmissionMetadata({
      requestId,
      itemId,
      submissionId,
      firmKeyFingerprint: v1Pub.firmKeyFingerprint,
      firmMlkem768Pk: base64ToBytes(v1Pub.mlkem768PkB64),
      firmX25519Pk: base64ToBytes(v1Pub.x25519PkB64),
      metadata: {
        originalFilename: "passport_scan.pdf",
        mimeType: "application/pdf",
        plaintextSizeBytes: 123456,
        plaintextSha256: sha256Hex(utf8ToBytes("pdf-bytes")),
        commitmentSaltB64: bytesToBase64(randomCsprngBytes(32)),
        pdfPageCount: 2,
      },
    });
    const decSub = await decryptSubmissionMetadata({
      envelope: subEnv,
      expectedRequestId: requestId,
      expectedItemId: itemId,
      expectedSubmissionId: submissionId,
      skMlkem768: base64ToBytes(v1Sec.skMlkem768B64),
      skX25519: base64ToBytes(v1Sec.skX25519B64),
    });
    expect(decSub.originalFilename).toBe("passport_scan.pdf");
    expect(decSub.pdfPageCount).toBe(2);

    // Feedback / rejection reason encrypted with K_feedback derived from RMK
    const noteEnv = await encryptReviewNote({
      rmk: firmDec.rmk,
      requestId,
      itemId,
      submissionId,
      note: {
        rejectionReason: "Corner of passport photo is cropped.",
        rejectedAt: "2026-12-10T12:15:00.000Z",
        reviewerDisplayLabel: "Compliance Desk",
      },
    });
    const clientNote = await decryptReviewNote({
      rmk,
      envelope: noteEnv,
      expectedRequestId: requestId,
      expectedItemId: itemId,
      expectedSubmissionId: submissionId,
    });
    expect(clientNote.rejectionReason).toBe("Corner of passport photo is cropped.");

    // Wrong RMK or wrong itemId AAD fails
    await expect(
      decryptReviewNote({
        rmk: randomCsprngBytes(32),
        envelope: noteEnv,
        expectedRequestId: requestId,
        expectedItemId: itemId,
      }),
    ).rejects.toThrow();
    await expect(
      decryptReviewNote({
        rmk,
        envelope: noteEnv,
        expectedRequestId: requestId,
        expectedItemId: generatePrefixedUlid("itm"),
      }),
    ).rejects.toThrow();
  });

  it("supports Vault unlock, passphrase rotation preserving BIP-39 recovery key, multi-staff grant, and v1->v2 key rotation", async () => {
    const firmId = generatePrefixedUlid("firm");
    const ownerId = generatePrefixedUlid("usr");
    const staffActiveId = generatePrefixedUlid("usr");
    const staffRevokedId = generatePrefixedUlid("usr");

    const ownerPass1 = "VaultOwnerPassphrase#1";
    const ownerPass2 = "RotatedOwnerPassphrase#2";

    const created = await createOwnerVaultBundle({
      firmId,
      userId: ownerId,
      passphrase: ownerPass1,
    });

    expect(created.recoveryMnemonic.split(" ").length).toBe(24);
    expect(validateMnemonic(created.recoveryMnemonic, englishWordlist)).toBe(true);

    // Wrong passphrase rejected
    await expect(
      unlockOwnerVaultWithPassphrase({
        bundle: created.bundle,
        passphrase: "wrong-passphrase-1234",
      }),
    ).rejects.toThrow();

    // Corrupted BIP-39 mnemonic word fails checksum
    const words = created.recoveryMnemonic.split(" ");
    words[0] = words[0] === "abandon" ? "ability" : "abandon";
    expect(validateMnemonic(words.join(" "), englishWordlist)).toBe(false);
    await expect(
      unlockOwnerVaultWithRecoveryMnemonic({
        bundle: created.bundle,
        mnemonic: words.join(" "),
      }),
    ).rejects.toThrow();

    // Passphrase rotation invalidates old passphrase, accepts new passphrase, AND preserves static recovery mnemonic
    const rotatedPassBundle = await rotateOwnerVaultPassphrase({
      bundle: created.bundle,
      currentPassphrase: ownerPass1,
      newPassphrase: ownerPass2,
    });
    expect(rotatedPassBundle.passphraseEpoch).toBe(2);

    await expect(
      unlockOwnerVaultWithPassphrase({
        bundle: rotatedPassBundle,
        passphrase: ownerPass1,
      }),
    ).rejects.toThrow();

    const unlockedPass2 = await unlockOwnerVaultWithPassphrase({
      bundle: rotatedPassBundle,
      passphrase: ownerPass2,
    });
    const unlockedRec = await unlockOwnerVaultWithRecoveryMnemonic({
      bundle: rotatedPassBundle,
      mnemonic: created.recoveryMnemonic,
    });
    expect(unlockedPass2.keyring.entries[0]!.skMlkem768B64).toBe(
      created.keyring.entries[0]!.skMlkem768B64,
    );
    expect(unlockedRec.keyring.entries[0]!.skEd25519B64).toBe(
      created.keyring.entries[0]!.skEd25519B64,
    );

    // Staff Personal Vaults & staffKeyGrant (v1)
    const staffActive = await createPersonalStaffVault({
      firmId,
      staffUserId: staffActiveId,
      passphrase: "StaffActivePassphrase#1",
    });
    const staffRevoked = await createPersonalStaffVault({
      firmId,
      staffUserId: staffRevokedId,
      passphrase: "StaffRevokedPassphrase#1",
    });

    // Staff passphrase rotation + recovery check
    const staffPassRotated = await rotatePersonalStaffPassphrase({
      bundle: staffActive.bundle,
      currentPassphrase: "StaffActivePassphrase#1",
      newPassphrase: "StaffActivePassphrase#2",
    });
    const staffUnlocked = await unlockPersonalStaffVault({
      bundle: staffPassRotated,
      passphrase: "StaffActivePassphrase#2",
    });
    const staffRecovered = await recoverPersonalStaffVault({
      bundle: staffPassRotated,
      mnemonic: staffActive.recoveryMnemonic,
    });
    expect(
      Buffer.from(staffRecovered.personalKeys.mlkem768Sk).equals(
        Buffer.from(staffUnlocked.personalKeys.mlkem768Sk),
      ),
    ).toBe(true);

    const grantV1Active = await createStaffKeyGrant({
      firmId,
      staffUserId: staffActiveId,
      personalKeyFingerprint: staffActive.bundle.personalKeyFingerprint,
      personalMlkem768Pk: base64ToBytes(
        staffActive.bundle.personalPublicKeys.mlkem768PkB64,
      ),
      personalX25519Pk: base64ToBytes(
        staffActive.bundle.personalPublicKeys.x25519PkB64,
      ),
      keyring: unlockedPass2.keyring,
      grantedByUserId: ownerId,
    });

    const staffDecryptedV1 = await decryptStaffKeyGrant({
      grant: grantV1Active,
      staffPersonalKeys: staffUnlocked.personalKeys,
      expectedFirmId: firmId,
      expectedStaffUserId: staffActiveId,
    });
    expect(staffDecryptedV1.entries.length).toBe(1);

    // Wrong staffUserId AAD rejected
    await expect(
      decryptStaffKeyGrant({
        grant: grantV1Active,
        staffPersonalKeys: staffRevoked.personalKeys,
        expectedFirmId: firmId,
        expectedStaffUserId: staffRevokedId,
      }),
    ).rejects.toThrow();

    // Workspace Keypair Rotation v1 -> v2 (excluding staffRevoked!)
    const rotatedWs = await rotateWorkspaceKeys({
      bundle: rotatedPassBundle,
      vmk: unlockedPass2.vmk,
      keyring: unlockedPass2.keyring,
      activeStaffRecipients: [
        {
          staffUserId: staffActiveId,
          personalKeyFingerprint: staffActive.bundle.personalKeyFingerprint,
          mlkem768PkB64: staffActive.bundle.personalPublicKeys.mlkem768PkB64,
          x25519PkB64: staffActive.bundle.personalPublicKeys.x25519PkB64,
        },
      ],
    });

    expect(rotatedWs.updatedBundle.activeKeyVersion).toBe(2);
    expect(rotatedWs.updatedBundle.publicKeyVersions[0]!.status).toBe("HISTORICAL");
    expect(rotatedWs.updatedBundle.publicKeyVersions[1]!.status).toBe("ACTIVE");
    expect(rotatedWs.updatedStaffGrants.length).toBe(1);

    const staffDecryptedV2 = await decryptStaffKeyGrant({
      grant: rotatedWs.updatedStaffGrants[0]!,
      staffPersonalKeys: staffUnlocked.personalKeys,
      expectedFirmId: firmId,
      expectedStaffUserId: staffActiveId,
    });
    expect(staffDecryptedV2.entries.map((e) => e.keyVersion)).toEqual([1, 2]);

    // Encrypt submission under v2 public keys -> active staff decrypts; revoked staff (no v2 key) cannot
    const v2Pub = rotatedWs.newPublicKeyVersion;
    const subReqId = generatePrefixedUlid("req");
    const subItemId = generatePrefixedUlid("itm");
    const subId = generatePrefixedUlid("sub");
    const v2SubMeta = await encryptSubmissionMetadata({
      requestId: subReqId,
      itemId: subItemId,
      submissionId: subId,
      firmKeyFingerprint: v2Pub.firmKeyFingerprint,
      firmMlkem768Pk: base64ToBytes(v2Pub.mlkem768PkB64),
      firmX25519Pk: base64ToBytes(v2Pub.x25519PkB64),
      metadata: {
        originalFilename: "v2_doc.pdf",
        mimeType: "application/pdf",
        plaintextSizeBytes: 500,
        plaintextSha256: sha256Hex(utf8ToBytes("v2-data")),
        commitmentSaltB64: bytesToBase64(randomCsprngBytes(32)),
      },
    });

    const staffV2Entry = staffDecryptedV2.entries.find((e) => e.keyVersion === 2)!;
    const decV2 = await decryptSubmissionMetadata({
      envelope: v2SubMeta,
      expectedRequestId: subReqId,
      expectedItemId: subItemId,
      expectedSubmissionId: subId,
      skMlkem768: base64ToBytes(staffV2Entry.skMlkem768B64),
      skX25519: base64ToBytes(staffV2Entry.skX25519B64),
    });
    expect(decV2.originalFilename).toBe("v2_doc.pdf");

    // Revoked staff only has v1 keys -> fails to decrypt v2 ciphertext
    const v1EntryOnly = created.keyring.entries[0]!;
    await expect(
      decryptSubmissionMetadata({
        envelope: v2SubMeta,
        expectedRequestId: subReqId,
        expectedItemId: subItemId,
        expectedSubmissionId: subId,
        skMlkem768: base64ToBytes(v1EntryOnly.skMlkem768B64),
        skX25519: base64ToBytes(v1EntryOnly.skX25519B64),
      }),
    ).rejects.toThrow();
  });

  it("verifies 25-entry hash-chained audit log and pinpoints payload mutation or row deletion", () => {
    const entries: AuditChainEntryInput[] = [];
    let prevHash = AUDIT_GENESIS_PREV_HASH;

    for (let seq = 1; seq <= 25; seq++) {
      const payload = { step: seq, detail: `event-${seq}` };
      const payloadHash = computeAuditPayloadHash(payload);
      const timestampIsoUtc = `2026-12-10T12:${String(seq).padStart(2, "0")}:00.000Z`;
      const eventType = seq === 1 ? "GENESIS" : "SUBMISSION_RECEIVED";
      const actorType = seq === 1 ? "OWNER" : "CLIENT";
      const actorId = seq === 1 ? "usr_owner" : "client_portal";
      const requestId = seq === 1 ? null : "req_01J00000000000000000000000";

      const entryHash = computeAuditEntryHash({
        prevHash,
        sequence: seq,
        timestampIsoUtc,
        eventType,
        actorType,
        actorId,
        requestId,
        payloadHash,
      });

      entries.push({
        sequence: seq,
        prevHash,
        entryHash,
        timestampIsoUtc,
        eventType,
        actorType,
        actorId,
        requestId,
        payload,
        payloadHash,
      });
      prevHash = entryHash;
    }

    const validRes = verifyAuditLogChain(entries);
    expect(validRes.chainValid).toBe(true);
    expect(validRes.verifiedCount).toBe(25);

    // Tamper payload at sequence 12
    const mutated = entries.map((e) =>
      e.sequence === 12 ? { ...e, payload: { step: 12, detail: "tampered" } } : e,
    );
    const mutatedRes = verifyAuditLogChain(mutated);
    expect(mutatedRes.chainValid).toBe(false);
    expect(mutatedRes.brokenAtSequence).toBe(12);

    // Tamper timestamp at sequence 5
    const badTimestamp = entries.map((e) =>
      e.sequence === 5 ? { ...e, timestampIsoUtc: "2026-12-10T99:99:99.000Z" } : e,
    );
    const tsRes = verifyAuditLogChain(badTimestamp);
    expect(tsRes.chainValid).toBe(false);
    expect(tsRes.brokenAtSequence).toBe(5);

    // Delete row #12
    const deleted = entries.filter((e) => e.sequence !== 12);
    const delRes = verifyAuditLogChain(deleted);
    expect(delRes.chainValid).toBe(false);
    expect(delRes.brokenAtSequence).toBe(13);
  });
});
