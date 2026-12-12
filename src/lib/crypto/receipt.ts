import { sha256Hex } from "./aead";
import {
  DOMAIN_PREFIX,
  ENVELOPE_VERSIONS,
  HYBRID_SIG_ALG,
} from "./constants";
import { base64ToBytes, concatBytes, utf8ToBytes } from "./encoding";
import {
  computeFirmKeyFingerprint,
  computeSignerKeyFingerprint,
  signHybrid,
  verifyHybridSignature,
} from "./hybrid-sig";
import { canonicalizeJsonBytes } from "./jcs";
import { verifySaltedPlaintextCommitment } from "./meta-envelope";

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
  mldsa65PkB64: string;
  ed25519PkB64: string;
}

export interface IntakeAttestationBlock {
  signerRole: "INTAKE_ATTESTATION_V1";
  signerKeyFingerprint: string;
  alg: typeof HYBRID_SIG_ALG;
  publicKeys: HybridSignatureBlock;
  signatures: {
    mlDsa65B64: string;
    ed25519B64: string;
  };
}

export type CountersignDecision = "APPROVED" | "REJECTED" | "REVISION_REQUESTED";

export interface FirmCountersignatureBlock {
  signerRole: "FIRM_VAULT_SIGNER_V1";
  firmKeyFingerprint: string;
  reviewedAt: string;
  decision: CountersignDecision;
  alg: typeof HYBRID_SIG_ALG;
  publicKeys: HybridSignatureBlock;
  signatures: {
    mlDsa65B64: string;
    ed25519B64: string;
  };
}

export interface ClientLocalDisclosure {
  note: string;
  items: Array<{
    itemId: string;
    submissionId: string;
    commitmentSaltB64: string;
    plaintextSha256: string;
  }>;
}

export interface SignedReceiptEnvelope {
  version: typeof ENVELOPE_VERSIONS.RECEIPT;
  receiptId: string;
  stage: "INTAKE_ATTESTATION" | "FIRM_COUNTERSIGNED";
  payload: ReceiptPayload;
  intakeAttestation: IntakeAttestationBlock;
  firmCountersignature?: FirmCountersignatureBlock;
  clientLocalDisclosure?: ClientLocalDisclosure;
}

export interface VerifyReceiptOfflineParams {
  receipt: SignedReceiptEnvelope;
  trustedAttestationFingerprint?: string;
  firmFullPublicKeys?: {
    mlkem768PkB64: string;
    x25519PkB64: string;
    mldsa65PkB64: string;
    ed25519PkB64: string;
  };
  localPlaintextFilesBySubmissionId?: Record<string, Uint8Array>;
}

export interface VerifyReceiptOfflineResult {
  valid: boolean;
  intakeAttestationValid: boolean;
  firmCountersignatureValid: boolean | null;
  firmPublicKeyFingerprintValid: boolean | null;
  plaintextCommitmentsValid: boolean | null;
  errors: string[];
}

export function buildIntakeAttestationPreimage(
  payload: ReceiptPayload,
): Uint8Array<ArrayBuffer> {
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.RECEIPT_SIG),
    canonicalizeJsonBytes(payload),
  );
}

export function buildFirmCountersigPreimage(params: {
  payload: ReceiptPayload;
  reviewedAt: string;
  decision: CountersignDecision;
}): Uint8Array<ArrayBuffer> {
  const stage2Obj = {
    payload: params.payload,
    intakePayloadSha256: sha256Hex(canonicalizeJsonBytes(params.payload)),
    reviewedAt: params.reviewedAt,
    decision: params.decision,
  };
  return concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.FIRM_COUNTERSIG),
    canonicalizeJsonBytes(stage2Obj),
  );
}

/**
 * Creates Stage 1 Intake Attestation signature block (server-side Portal Witness).
 */
export function signIntakeAttestation(params: {
  payload: ReceiptPayload;
  skMldsa65: Uint8Array;
  skEd25519: Uint8Array;
  pkMldsa65B64: string;
  pkEd25519B64: string;
}): IntakeAttestationBlock {
  const pkMldsa65 = base64ToBytes(params.pkMldsa65B64);
  const pkEd25519 = base64ToBytes(params.pkEd25519B64);
  const signerKeyFingerprint = computeSignerKeyFingerprint({
    mldsa65Pk: pkMldsa65,
    ed25519Pk: pkEd25519,
  });

  const preimage = buildIntakeAttestationPreimage(params.payload);
  const sig = signHybrid(preimage, params.skMldsa65, params.skEd25519);

  return {
    signerRole: "INTAKE_ATTESTATION_V1",
    signerKeyFingerprint,
    alg: HYBRID_SIG_ALG,
    publicKeys: {
      mldsa65PkB64: params.pkMldsa65B64,
      ed25519PkB64: params.pkEd25519B64,
    },
    signatures: {
      mlDsa65B64: sig.mlDsa65B64,
      ed25519B64: sig.ed25519B64,
    },
  };
}

/**
 * Creates Stage 2 Firm Countersignature block (in-browser by Firm Reviewer with Unlocked Vault).
 */
export function signFirmCountersignature(params: {
  payload: ReceiptPayload;
  decision: CountersignDecision;
  reviewedAt?: string;
  firmKeyFingerprint: string;
  skMldsa65: Uint8Array;
  skEd25519: Uint8Array;
  pkMldsa65B64: string;
  pkEd25519B64: string;
}): FirmCountersignatureBlock {
  const reviewedAt = params.reviewedAt ?? new Date().toISOString();
  const preimage = buildFirmCountersigPreimage({
    payload: params.payload,
    reviewedAt,
    decision: params.decision,
  });
  const sig = signHybrid(preimage, params.skMldsa65, params.skEd25519);

  return {
    signerRole: "FIRM_VAULT_SIGNER_V1",
    firmKeyFingerprint: params.firmKeyFingerprint,
    reviewedAt,
    decision: params.decision,
    alg: HYBRID_SIG_ALG,
    publicKeys: {
      mldsa65PkB64: params.pkMldsa65B64,
      ed25519PkB64: params.pkEd25519B64,
    },
    signatures: {
      mlDsa65B64: sig.mlDsa65B64,
      ed25519B64: sig.ed25519B64,
    },
  };
}

/**
 * Attaches client-only `commitmentSaltB64` & `plaintextSha256` locally for downloaded receipt JSON
 * (never stored on server).
 */
export function assembleClientReceipt(
  serverReceipt: SignedReceiptEnvelope,
  disclosures: ClientLocalDisclosure["items"],
): SignedReceiptEnvelope {
  return {
    ...serverReceipt,
    clientLocalDisclosure: {
      note: "Client-held commitment preimage; NOT stored on server.",
      items: disclosures,
    },
  };
}

/**
 * Strictly verifies Stage 1 Intake Attestation, optional Stage 2 Firm Countersignature,
 * public key fingerprints, and optional local plaintext file commitments offline.
 */
export function verifyReceiptOffline(
  params: VerifyReceiptOfflineParams,
): VerifyReceiptOfflineResult {
  const { receipt } = params;
  const errors: string[] = [];

  if (receipt.version !== ENVELOPE_VERSIONS.RECEIPT) {
    errors.push(`Unsupported receipt version: ${String(receipt.version)}`);
  }
  if (receipt.receiptId !== receipt.payload.receiptId) {
    errors.push("Receipt ID mismatch between envelope and payload.");
  }

  let intakeAttestationValid = false;
  try {
    const att = receipt.intakeAttestation;
    const pkMldsa = base64ToBytes(att.publicKeys.mldsa65PkB64);
    const pkEd = base64ToBytes(att.publicKeys.ed25519PkB64);
    const derivedAttFp = computeSignerKeyFingerprint({
      mldsa65Pk: pkMldsa,
      ed25519Pk: pkEd,
    });
    if (derivedAttFp !== att.signerKeyFingerprint) {
      errors.push("Intake attestation public key fingerprint mismatch.");
    } else if (
      params.trustedAttestationFingerprint &&
      derivedAttFp !== params.trustedAttestationFingerprint
    ) {
      errors.push("Intake attestation key fingerprint does not match trusted platform key.");
    } else if (att.alg !== HYBRID_SIG_ALG) {
      errors.push(`Unsupported intake attestation algorithm: ${String(att.alg)}`);
    } else {
      const preimage = buildIntakeAttestationPreimage(receipt.payload);
      intakeAttestationValid = verifyHybridSignature(
        preimage,
        base64ToBytes(att.signatures.mlDsa65B64),
        base64ToBytes(att.signatures.ed25519B64),
        pkMldsa,
        pkEd,
      );
      if (!intakeAttestationValid) {
        errors.push("Stage 1 Intake Attestation dual signature (ML-DSA-65 + Ed25519) failed.");
      }
    }
  } catch (err) {
    errors.push(
      `Intake attestation verification error: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  let firmCountersignatureValid: boolean | null = null;
  let firmPublicKeyFingerprintValid: boolean | null = null;

  if (receipt.firmCountersignature) {
    try {
      const fc = receipt.firmCountersignature;
      if (fc.firmKeyFingerprint !== receipt.payload.firmKeyFingerprint) {
        firmCountersignatureValid = false;
        errors.push("Firm countersignature fingerprint does not match payload.firmKeyFingerprint.");
      } else if (fc.alg !== HYBRID_SIG_ALG) {
        firmCountersignatureValid = false;
        errors.push(`Unsupported firm countersignature algorithm: ${String(fc.alg)}`);
      } else {
        const pkMldsa = base64ToBytes(fc.publicKeys.mldsa65PkB64);
        const pkEd = base64ToBytes(fc.publicKeys.ed25519PkB64);

        if (params.firmFullPublicKeys) {
          const derivedFirmFp = computeFirmKeyFingerprint({
            mlkem768Pk: base64ToBytes(params.firmFullPublicKeys.mlkem768PkB64),
            x25519Pk: base64ToBytes(params.firmFullPublicKeys.x25519PkB64),
            mldsa65Pk: base64ToBytes(params.firmFullPublicKeys.mldsa65PkB64),
            ed25519Pk: base64ToBytes(params.firmFullPublicKeys.ed25519PkB64),
          });
          firmPublicKeyFingerprintValid =
            derivedFirmFp === receipt.payload.firmKeyFingerprint &&
            params.firmFullPublicKeys.mldsa65PkB64 === fc.publicKeys.mldsa65PkB64 &&
            params.firmFullPublicKeys.ed25519PkB64 === fc.publicKeys.ed25519PkB64;

          if (!firmPublicKeyFingerprintValid) {
            errors.push("Firm public keys do not match payload.firmKeyFingerprint.");
          }
        }

        const preimage2 = buildFirmCountersigPreimage({
          payload: receipt.payload,
          reviewedAt: fc.reviewedAt,
          decision: fc.decision,
        });

        firmCountersignatureValid = verifyHybridSignature(
          preimage2,
          base64ToBytes(fc.signatures.mlDsa65B64),
          base64ToBytes(fc.signatures.ed25519B64),
          pkMldsa,
          pkEd,
        );
        if (!firmCountersignatureValid) {
          errors.push("Stage 2 Firm Countersignature dual signature (ML-DSA-65 + Ed25519) failed.");
        }
      }
    } catch (err) {
      firmCountersignatureValid = false;
      errors.push(
        `Firm countersignature verification error: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  }

  let plaintextCommitmentsValid: boolean | null = null;
  if (params.localPlaintextFilesBySubmissionId) {
    const disclosures = receipt.clientLocalDisclosure?.items ?? [];
    plaintextCommitmentsValid = true;
    for (const [subId, fileBytes] of Object.entries(
      params.localPlaintextFilesBySubmissionId,
    )) {
      const itemEntry = receipt.payload.items.find((i) => i.submissionId === subId);
      const discEntry = disclosures.find((d) => d.submissionId === subId);
      if (!itemEntry || !discEntry) {
        plaintextCommitmentsValid = false;
        errors.push(`Missing receipt item or commitmentSalt for submission ${subId}.`);
        continue;
      }
      const res = verifySaltedPlaintextCommitment({
        plaintextBytes: fileBytes,
        commitmentSaltB64: discEntry.commitmentSaltB64,
        expectedSaltedCommitment: itemEntry.saltedPlaintextCommitment,
      });
      if (!res.valid) {
        plaintextCommitmentsValid = false;
        errors.push(`Plaintext salted commitment mismatch for submission ${subId}.`);
      }
    }
  }

  const valid =
    errors.length === 0 &&
    intakeAttestationValid &&
    (firmCountersignatureValid === null || firmCountersignatureValid === true) &&
    (firmPublicKeyFingerprintValid === null || firmPublicKeyFingerprintValid === true) &&
    (plaintextCommitmentsValid === null || plaintextCommitmentsValid === true);

  return {
    valid,
    intakeAttestationValid,
    firmCountersignatureValid,
    firmPublicKeyFingerprintValid,
    plaintextCommitmentsValid,
    errors,
  };
}
