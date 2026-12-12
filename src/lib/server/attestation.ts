import fs from 'node:fs';
import path from 'node:path';
import {
  CRYPTO_SIZES,
  DOMAIN_PREFIX,
  HYBRID_SIG_ALG,
  base64ToBytes,
  bytesToBase64,
  canonicalizeJsonBytes,
  computeSignerKeyFingerprint,
  concatBytes,
  generateHybridSigKeypair,
  signHybrid,
  signIntakeAttestation,
  utf8ToBytes,
  type IntakeAttestationBlock,
  type ReceiptPayload,
} from '@/lib/crypto';
import type { HybridSignatureBlock } from '@/lib/db/types';

export interface AttestationKeyFile {
  signerRole: 'INTAKE_ATTESTATION_V1';
  alg: typeof HYBRID_SIG_ALG;
  signerKeyFingerprint: string;
  mldsa65PkB64: string;
  mldsa65SkB64: string;
  ed25519PkB64: string;
  ed25519SkB64: string;
  createdAt: string;
}

export interface AttestationPublicKeyInfo {
  signerRole: 'INTAKE_ATTESTATION_V1';
  signerKeyFingerprint: string;
  mldsa65PkB64: string;
  ed25519PkB64: string;
}

interface LoadedAttestationKeys {
  info: AttestationPublicKeyInfo;
  skMldsa65: Uint8Array<ArrayBuffer>;
  skEd25519: Uint8Array<ArrayBuffer>;
}

interface GlobalAttestationHolder {
  __cipherintakeAttestationKeys?: LoadedAttestationKeys;
}

const globalHolder = globalThis as unknown as GlobalAttestationHolder;

function parseAndValidateKeyPayload(raw: unknown): LoadedAttestationKeys {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Invalid attestation key JSON payload.');
  }
  const obj = raw as Partial<AttestationKeyFile>;
  if (
    obj.signerRole !== 'INTAKE_ATTESTATION_V1' ||
    obj.alg !== HYBRID_SIG_ALG ||
    typeof obj.signerKeyFingerprint !== 'string' ||
    typeof obj.mldsa65PkB64 !== 'string' ||
    typeof obj.mldsa65SkB64 !== 'string' ||
    typeof obj.ed25519PkB64 !== 'string' ||
    typeof obj.ed25519SkB64 !== 'string'
  ) {
    throw new Error('Missing required fields in attestation key JSON.');
  }

  const pkMldsa65 = base64ToBytes(obj.mldsa65PkB64);
  const skMldsa65 = base64ToBytes(obj.mldsa65SkB64);
  const pkEd25519 = base64ToBytes(obj.ed25519PkB64);
  const skEd25519 = base64ToBytes(obj.ed25519SkB64);

  if (
    pkMldsa65.byteLength !== CRYPTO_SIZES.MLDSA65_PK ||
    skMldsa65.byteLength !== CRYPTO_SIZES.MLDSA65_SK ||
    pkEd25519.byteLength !== CRYPTO_SIZES.ED25519_PK ||
    skEd25519.byteLength !== CRYPTO_SIZES.ED25519_SK
  ) {
    throw new Error('Attestation key lengths do not match ML-DSA-65 + Ed25519 specification.');
  }

  const derivedFp = computeSignerKeyFingerprint({
    mldsa65Pk: pkMldsa65,
    ed25519Pk: pkEd25519,
  });
  if (derivedFp !== obj.signerKeyFingerprint) {
    throw new Error('Attestation signerKeyFingerprint mismatch.');
  }

  return {
    info: {
      signerRole: 'INTAKE_ATTESTATION_V1',
      signerKeyFingerprint: derivedFp,
      mldsa65PkB64: obj.mldsa65PkB64,
      ed25519PkB64: obj.ed25519PkB64,
    },
    skMldsa65,
    skEd25519,
  };
}

function loadOrCreateAttestationKeys(): LoadedAttestationKeys {
  if (globalHolder.__cipherintakeAttestationKeys) {
    return globalHolder.__cipherintakeAttestationKeys;
  }

  const envJson = process.env.ATTESTATION_KEY_JSON?.trim();
  if (envJson) {
    const loaded = parseAndValidateKeyPayload(JSON.parse(envJson));
    globalHolder.__cipherintakeAttestationKeys = loaded;
    return loaded;
  }

  const keyPath = path.resolve(
    process.env.ATTESTATION_KEY_PATH?.trim() || './data/attestation-key.json',
  );

  if (fs.existsSync(keyPath)) {
    const fileText = fs.readFileSync(keyPath, 'utf8');
    const loaded = parseAndValidateKeyPayload(JSON.parse(fileText));
    globalHolder.__cipherintakeAttestationKeys = loaded;
    return loaded;
  }

  const kp = generateHybridSigKeypair();
  const signerKeyFingerprint = computeSignerKeyFingerprint({
    mldsa65Pk: kp.mldsa65.publicKey,
    ed25519Pk: kp.ed25519.publicKey,
  });

  const payload: AttestationKeyFile = {
    signerRole: 'INTAKE_ATTESTATION_V1',
    alg: HYBRID_SIG_ALG,
    signerKeyFingerprint,
    mldsa65PkB64: bytesToBase64(kp.mldsa65.publicKey),
    mldsa65SkB64: bytesToBase64(kp.mldsa65.secretKey),
    ed25519PkB64: bytesToBase64(kp.ed25519.publicKey),
    ed25519SkB64: bytesToBase64(kp.ed25519.secretKey),
    createdAt: new Date().toISOString(),
  };

  fs.mkdirSync(path.dirname(keyPath), { recursive: true });
  fs.writeFileSync(keyPath, `${JSON.stringify(payload, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });

  const loaded = parseAndValidateKeyPayload(payload);
  globalHolder.__cipherintakeAttestationKeys = loaded;
  return loaded;
}

export function getAttestationPublicKeys(): AttestationPublicKeyInfo {
  return loadOrCreateAttestationKeys().info;
}

export function signReceiptStage1(payload: ReceiptPayload): IntakeAttestationBlock {
  const keys = loadOrCreateAttestationKeys();
  return signIntakeAttestation({
    payload,
    skMldsa65: keys.skMldsa65,
    skEd25519: keys.skEd25519,
    pkMldsa65B64: keys.info.mldsa65PkB64,
    pkEd25519B64: keys.info.ed25519PkB64,
  });
}

export function signAuditCheckpoint(params: {
  firmId: string;
  sequence: number;
  entryHash: string;
  timestampIsoUtc: string;
}): HybridSignatureBlock {
  const keys = loadOrCreateAttestationKeys();
  const checkpointObj = {
    firmId: params.firmId,
    sequence: params.sequence,
    entryHash: params.entryHash,
    timestamp: params.timestampIsoUtc,
  };
  const preimage = concatBytes(
    utf8ToBytes(DOMAIN_PREFIX.AUDIT_CHECKPOINT),
    canonicalizeJsonBytes(checkpointObj),
  );
  const sig = signHybrid(preimage, keys.skMldsa65, keys.skEd25519);

  return {
    signerRole: 'INTAKE_ATTESTATION_V1',
    signerKeyFingerprint: keys.info.signerKeyFingerprint,
    alg: HYBRID_SIG_ALG,
    publicKeys: {
      mldsa65PkB64: keys.info.mldsa65PkB64,
      ed25519PkB64: keys.info.ed25519PkB64,
    },
    signatures: {
      mlDsa65B64: sig.mlDsa65B64,
      ed25519B64: sig.ed25519B64,
    },
  };
}

export function resetAttestationKeysForTests(): void {
  globalHolder.__cipherintakeAttestationKeys = undefined;
}
