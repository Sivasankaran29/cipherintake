#!/usr/bin/env node

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";

const KEY_FP_PREFIX = utf8ToBytes("CipherIntake-v1-KeyFP\x00");

function toBase64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function generateAttestationKey() {
  const mldsa = ml_dsa65.keygen();
  const ed = ed25519.keygen();

  const fingerprintInput = concatBytes(
    KEY_FP_PREFIX,
    mldsa.publicKey,
    ed.publicKey,
  );
  const signerKeyFingerprint = bytesToHex(sha256(fingerprintInput));

  return {
    signerRole: "INTAKE_ATTESTATION_V1",
    alg: "ML-DSA-65+Ed25519",
    signerKeyFingerprint,
    mldsa65PkB64: toBase64(mldsa.publicKey),
    mldsa65SkB64: toBase64(mldsa.secretKey),
    ed25519PkB64: toBase64(ed.publicKey),
    ed25519SkB64: toBase64(ed.secretKey),
    createdAt: new Date().toISOString(),
  };
}

const pretty = process.argv.includes("--pretty");
const keyPayload = generateAttestationKey();

process.stdout.write(
  pretty
    ? `${JSON.stringify(keyPayload, null, 2)}\n`
    : `${JSON.stringify(keyPayload)}\n`,
);
