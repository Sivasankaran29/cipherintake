import { sha256 } from "@noble/hashes/sha2.js";
import { CRYPTO_SIZES } from "./constants";
import {
  bytesToHex,
  randomCsprngBytes,
  toArrayBuffer,
  toArrayBufferView,
} from "./encoding";

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto (globalThis.crypto.subtle) is unavailable.");
  }
  return subtle;
}

export function sha256Bytes(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const digest = sha256(data);
  const out = new Uint8Array(new ArrayBuffer(digest.byteLength));
  out.set(digest);
  return out;
}

export function sha256Hex(data: Uint8Array): string {
  return bytesToHex(sha256Bytes(data));
}

export async function importAes256GcmKey(
  rawKey: Uint8Array,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  if (rawKey.byteLength !== CRYPTO_SIZES.AES256_KEY) {
    throw new Error(`Invalid AES-256-GCM key length: ${rawKey.byteLength}`);
  }
  return getSubtleCrypto().importKey(
    "raw",
    toArrayBuffer(rawKey),
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

export async function aes256GcmEncryptWithKey(
  cryptoKey: CryptoKey,
  plaintext: Uint8Array,
  aad: Uint8Array,
  iv?: Uint8Array,
): Promise<{ iv: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> }> {
  const nonce = iv ? toArrayBufferView(iv) : randomCsprngBytes(CRYPTO_SIZES.AES_GCM_IV);
  if (nonce.byteLength !== CRYPTO_SIZES.AES_GCM_IV) {
    throw new Error(`Invalid AES-GCM IV length: ${nonce.byteLength}`);
  }
  const encrypted = await getSubtleCrypto().encrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: toArrayBufferView(aad),
      tagLength: 128,
    },
    cryptoKey,
    toArrayBufferView(plaintext),
  );
  return {
    iv: nonce,
    ciphertext: new Uint8Array(encrypted),
  };
}

export async function aes256GcmDecryptWithKey(
  cryptoKey: CryptoKey,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (iv.byteLength !== CRYPTO_SIZES.AES_GCM_IV) {
    throw new Error(`Invalid AES-GCM IV length: ${iv.byteLength}`);
  }
  if (ciphertext.byteLength < CRYPTO_SIZES.AES_GCM_TAG) {
    throw new Error("AES-GCM ciphertext shorter than 16-byte authentication tag.");
  }
  const decrypted = await getSubtleCrypto().decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBufferView(iv),
      additionalData: toArrayBufferView(aad),
      tagLength: 128,
    },
    cryptoKey,
    toArrayBufferView(ciphertext),
  );
  return new Uint8Array(decrypted);
}

export async function aes256GcmEncrypt(
  rawKey: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
  iv?: Uint8Array,
): Promise<{ iv: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> }> {
  const cryptoKey = await importAes256GcmKey(rawKey, ["encrypt"]);
  return aes256GcmEncryptWithKey(cryptoKey, plaintext, aad, iv);
}

export async function aes256GcmDecrypt(
  rawKey: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const cryptoKey = await importAes256GcmKey(rawKey, ["decrypt"]);
  return aes256GcmDecryptWithKey(cryptoKey, iv, ciphertext, aad);
}
