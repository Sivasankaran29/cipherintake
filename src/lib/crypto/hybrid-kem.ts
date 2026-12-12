import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { CRYPTO_SIZES, DOMAIN_PREFIX } from "./constants";
import { concatBytes, isAllZeroBytes, utf8ToBytes, zeroize } from "./encoding";

export interface HybridKemKeypair {
  mlkem768: {
    publicKey: Uint8Array<ArrayBuffer>;
    secretKey: Uint8Array<ArrayBuffer>;
  };
  x25519: {
    publicKey: Uint8Array<ArrayBuffer>;
    secretKey: Uint8Array<ArrayBuffer>;
  };
}

export interface HybridEncapsulationResult {
  kekWrap: Uint8Array<ArrayBuffer>;
  ctMlkem: Uint8Array<ArrayBuffer>;
  ephPkX25519: Uint8Array<ArrayBuffer>;
}

export interface HybridDecapsulationParams {
  ctMlkem: Uint8Array;
  ephPkX25519: Uint8Array;
  skMlkem: Uint8Array;
  skX25519: Uint8Array;
  pkMlkem?: Uint8Array;
  pkX25519?: Uint8Array;
}

/**
 * Generates independent ML-KEM-768 and X25519 keypairs using CSPRNG entropy.
 */
export function generateHybridKemKeypair(): HybridKemKeypair {
  const mlkemKp = ml_kem768.keygen();
  const x25519Kp = x25519.keygen();
  return {
    mlkem768: {
      publicKey: mlkemKp.publicKey,
      secretKey: mlkemKp.secretKey,
    },
    x25519: {
      publicKey: x25519Kp.publicKey,
      secretKey: x25519Kp.secretKey,
    },
  };
}

function combineHybridSecrets(
  ssMlkem: Uint8Array,
  ssX25519: Uint8Array,
  pkMlkem: Uint8Array,
  pkX25519: Uint8Array,
  ctMlkem: Uint8Array,
  ephPkX25519: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const ikm = concatBytes(ssMlkem, ssX25519);
  const salt = concatBytes(pkMlkem, pkX25519, ctMlkem, ephPkX25519);
  const info = utf8ToBytes(DOMAIN_PREFIX.HYBRID_KEM_INFO);
  try {
    const out = hkdf(sha256, ikm, salt, info, CRYPTO_SIZES.AES256_KEY);
    const copy = new Uint8Array(new ArrayBuffer(out.byteLength));
    copy.set(out);
    return copy;
  } finally {
    zeroize(ikm);
  }
}

/**
 * Encapsulates a 256-bit KEK_wrap using ML-KEM-768 + X25519 with transcript-bound HKDF-SHA-256.
 */
export function hybridEncapsulate(
  pkMlkem: Uint8Array,
  pkX25519: Uint8Array,
): HybridEncapsulationResult {
  if (pkMlkem.byteLength !== CRYPTO_SIZES.MLKEM768_PK) {
    throw new Error(
      `Invalid ML-KEM-768 public key length: expected ${CRYPTO_SIZES.MLKEM768_PK}, got ${pkMlkem.byteLength}`,
    );
  }
  if (pkX25519.byteLength !== CRYPTO_SIZES.X25519_PK) {
    throw new Error(
      `Invalid X25519 public key length: expected ${CRYPTO_SIZES.X25519_PK}, got ${pkX25519.byteLength}`,
    );
  }
  if (isAllZeroBytes(pkX25519)) {
    throw new Error("Rejected all-zero X25519 recipient public key.");
  }

  let ephSkX25519: Uint8Array | undefined;
  let ssMlkem: Uint8Array | undefined;
  let ssX25519: Uint8Array | undefined;

  try {
    const mlkemEnc = ml_kem768.encapsulate(pkMlkem);
    ssMlkem = mlkemEnc.sharedSecret;

    const eph = x25519.keygen();
    ephSkX25519 = eph.secretKey;
    ssX25519 = x25519.getSharedSecret(ephSkX25519, pkX25519);

    if (isAllZeroBytes(ssX25519)) {
      throw new Error("Rejected RFC 7748 all-zero X25519 shared secret.");
    }

    const kekWrap = combineHybridSecrets(
      ssMlkem,
      ssX25519,
      pkMlkem,
      pkX25519,
      mlkemEnc.cipherText,
      eph.publicKey,
    );

    return {
      kekWrap,
      ctMlkem: mlkemEnc.cipherText,
      ephPkX25519: eph.publicKey,
    };
  } finally {
    zeroize(ephSkX25519, ssMlkem, ssX25519);
  }
}

/**
 * Decapsulates KEK_wrap using ML-KEM-768 + X25519 and identical transcript commitment.
 */
export function hybridDecapsulate(
  params: HybridDecapsulationParams,
): Uint8Array<ArrayBuffer> {
  const { ctMlkem, ephPkX25519, skMlkem, skX25519 } = params;

  if (ctMlkem.byteLength !== CRYPTO_SIZES.MLKEM768_CT) {
    throw new Error(
      `Invalid ML-KEM-768 ciphertext length: expected ${CRYPTO_SIZES.MLKEM768_CT}, got ${ctMlkem.byteLength}`,
    );
  }
  if (ephPkX25519.byteLength !== CRYPTO_SIZES.X25519_PK) {
    throw new Error(
      `Invalid X25519 ephemeral public key length: expected ${CRYPTO_SIZES.X25519_PK}, got ${ephPkX25519.byteLength}`,
    );
  }
  if (skMlkem.byteLength !== CRYPTO_SIZES.MLKEM768_SK) {
    throw new Error(
      `Invalid ML-KEM-768 secret key length: expected ${CRYPTO_SIZES.MLKEM768_SK}, got ${skMlkem.byteLength}`,
    );
  }
  if (skX25519.byteLength !== CRYPTO_SIZES.X25519_SK) {
    throw new Error(
      `Invalid X25519 secret key length: expected ${CRYPTO_SIZES.X25519_SK}, got ${skX25519.byteLength}`,
    );
  }
  if (isAllZeroBytes(ephPkX25519)) {
    throw new Error("Rejected all-zero X25519 ephemeral public key.");
  }

  const pkMlkem = params.pkMlkem ?? ml_kem768.getPublicKey(skMlkem);
  const pkX25519 = params.pkX25519 ?? x25519.getPublicKey(skX25519);

  if (pkMlkem.byteLength !== CRYPTO_SIZES.MLKEM768_PK) {
    throw new Error(
      `Invalid ML-KEM-768 public key length: expected ${CRYPTO_SIZES.MLKEM768_PK}, got ${pkMlkem.byteLength}`,
    );
  }
  if (pkX25519.byteLength !== CRYPTO_SIZES.X25519_PK) {
    throw new Error(
      `Invalid X25519 public key length: expected ${CRYPTO_SIZES.X25519_PK}, got ${pkX25519.byteLength}`,
    );
  }

  let ssMlkem: Uint8Array | undefined;
  let ssX25519: Uint8Array | undefined;

  try {
    ssMlkem = ml_kem768.decapsulate(ctMlkem, skMlkem);
    ssX25519 = x25519.getSharedSecret(skX25519, ephPkX25519);

    if (isAllZeroBytes(ssX25519)) {
      throw new Error("Rejected RFC 7748 all-zero X25519 shared secret.");
    }

    return combineHybridSecrets(
      ssMlkem,
      ssX25519,
      pkMlkem,
      pkX25519,
      ctMlkem,
      ephPkX25519,
    );
  } finally {
    zeroize(ssMlkem, ssX25519);
  }
}
