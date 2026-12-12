import { ENVELOPE_VERSIONS, type SignedReceiptEnvelope } from '@/lib/crypto';
import type {
  DocumentRequest,
  FirmVault,
  StaffPersonalVault,
  Submission,
  SubmissionReceipt,
} from '@/lib/db/types';

export function toOwnerVaultBundle(vault: FirmVault) {
  return {
    version: ENVELOPE_VERSIONS.VAULT_BUNDLE,
    firmId: vault.workspaceId,
    userId: vault.ownerUserId,
    passphraseEpoch: vault.passphraseEpoch,
    keyRingEpoch: vault.keyRingEpoch,
    activeKeyVersion: vault.activeKeyVersion,
    activeFirmKeyFingerprint: vault.activeFirmKeyFingerprint,
    publicKeyVersions: vault.publicKeyVersions,
    passphraseWrapper: vault.passphraseWrapper,
    recoveryWrapper: vault.recoveryWrapper,
    encryptedWorkspaceKeyring: vault.encryptedWorkspaceKeyring,
    createdAt: vault.createdAt,
    rotatedAt: vault.rotatedAt,
  };
}

export function toPersonalStaffVaultBundle(vault: StaffPersonalVault) {
  return {
    version: ENVELOPE_VERSIONS.STAFF_VAULT_BUNDLE,
    firmId: vault.workspaceId,
    staffUserId: vault.userId,
    passphraseEpoch: vault.passphraseEpoch,
    personalKeyFingerprint: vault.personalKeyFingerprint,
    personalPublicKeys: vault.personalPublicKeys,
    passphraseWrapper: vault.passphraseWrapper,
    recoveryWrapper: vault.recoveryWrapper,
    personalEncryptedKeys: vault.personalEncryptedKeys,
  };
}

export function sanitizeRequestForFirm(request: DocumentRequest) {
  const { passcodeHash: _passcodeHash, ...safe } = request;
  return safe;
}

export function sanitizeSubmissionForPortal(submission: Submission) {
  const { storageObjectKey: _storageObjectKey, ...safe } = submission;
  return safe;
}

export function toSignedReceiptEnvelope(
  receipt: SubmissionReceipt,
): SignedReceiptEnvelope {
  return {
    version: ENVELOPE_VERSIONS.RECEIPT,
    receiptId: receipt.id,
    stage: receipt.stage,
    payload: receipt.receiptPayload,
    intakeAttestation: receipt.intakeAttestation as unknown as SignedReceiptEnvelope['intakeAttestation'],
    ...(receipt.firmCountersignature
      ? {
          firmCountersignature:
            receipt.firmCountersignature as unknown as SignedReceiptEnvelope['firmCountersignature'],
        }
      : {}),
  };
}
