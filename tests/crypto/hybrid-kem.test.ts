import { describe, expect, it } from "vitest";
import {
  CRYPTO_SIZES,
  generateHybridKemKeypair,
  hybridDecapsulate,
  hybridEncapsulate,
} from "@/lib/crypto";

describe("Hybrid KEM (ML-KEM-768 + X25519)", () => {
  it("generates keys of exact FIPS 203 & RFC 7748 byte lengths and completes round-trip", () => {
    const kp = generateHybridKemKeypair();
    expect(kp.mlkem768.publicKey.byteLength).toBe(CRYPTO_SIZES.MLKEM768_PK);
    expect(kp.mlkem768.secretKey.byteLength).toBe(CRYPTO_SIZES.MLKEM768_SK);
    expect(kp.x25519.publicKey.byteLength).toBe(CRYPTO_SIZES.X25519_PK);
    expect(kp.x25519.secretKey.byteLength).toBe(CRYPTO_SIZES.X25519_SK);

    const enc = hybridEncapsulate(kp.mlkem768.publicKey, kp.x25519.publicKey);
    expect(enc.ctMlkem.byteLength).toBe(CRYPTO_SIZES.MLKEM768_CT);
    expect(enc.ephPkX25519.byteLength).toBe(CRYPTO_SIZES.X25519_PK);
    expect(enc.kekWrap.byteLength).toBe(CRYPTO_SIZES.AES256_KEY);

    const dec = hybridDecapsulate({
      ctMlkem: enc.ctMlkem,
      ephPkX25519: enc.ephPkX25519,
      skMlkem: kp.mlkem768.secretKey,
      skX25519: kp.x25519.secretKey,
      pkMlkem: kp.mlkem768.publicKey,
      pkX25519: kp.x25519.publicKey,
    });
    expect(Buffer.from(dec).equals(Buffer.from(enc.kekWrap))).toBe(true);
  });

  it("derives mismatching KEK_wrap if 1 bit is flipped in ML-KEM-768 ciphertext", () => {
    const kp = generateHybridKemKeypair();
    const enc = hybridEncapsulate(kp.mlkem768.publicKey, kp.x25519.publicKey);
    const tamperedCt = new Uint8Array(enc.ctMlkem);
    tamperedCt[42] = (tamperedCt[42] ?? 0) ^ 0x01;

    const dec = hybridDecapsulate({
      ctMlkem: tamperedCt,
      ephPkX25519: enc.ephPkX25519,
      skMlkem: kp.mlkem768.secretKey,
      skX25519: kp.x25519.secretKey,
      pkMlkem: kp.mlkem768.publicKey,
      pkX25519: kp.x25519.publicKey,
    });
    expect(Buffer.from(dec).equals(Buffer.from(enc.kekWrap))).toBe(false);
  });

  it("derives mismatching KEK_wrap if 1 bit is flipped in X25519 ephemeral public key", () => {
    const kp = generateHybridKemKeypair();
    const enc = hybridEncapsulate(kp.mlkem768.publicKey, kp.x25519.publicKey);
    const tamperedEph = new Uint8Array(enc.ephPkX25519);
    tamperedEph[10] = (tamperedEph[10] ?? 0) ^ 0x80;

    const dec = hybridDecapsulate({
      ctMlkem: enc.ctMlkem,
      ephPkX25519: tamperedEph,
      skMlkem: kp.mlkem768.secretKey,
      skX25519: kp.x25519.secretKey,
      pkMlkem: kp.mlkem768.publicKey,
      pkX25519: kp.x25519.publicKey,
    });
    expect(Buffer.from(dec).equals(Buffer.from(enc.kekWrap))).toBe(false);
  });

  it("binds recipient public keys into the HKDF combiner transcript", () => {
    const kp = generateHybridKemKeypair();
    const enc = hybridEncapsulate(kp.mlkem768.publicKey, kp.x25519.publicKey);

    const modifiedPkMlkem = new Uint8Array(kp.mlkem768.publicKey);
    modifiedPkMlkem[0] = (modifiedPkMlkem[0] ?? 0) ^ 0x01;

    const dec = hybridDecapsulate({
      ctMlkem: enc.ctMlkem,
      ephPkX25519: enc.ephPkX25519,
      skMlkem: kp.mlkem768.secretKey,
      skX25519: kp.x25519.secretKey,
      pkMlkem: modifiedPkMlkem,
      pkX25519: kp.x25519.publicKey,
    });
    expect(Buffer.from(dec).equals(Buffer.from(enc.kekWrap))).toBe(false);
  });

  it("rejects all-zero and low-order X25519 public keys", () => {
    const kp = generateHybridKemKeypair();
    const allZero = new Uint8Array(32);
    expect(() => hybridEncapsulate(kp.mlkem768.publicKey, allZero)).toThrow();

    // Small-order point 1 (little-endian [1, 0, ...])
    const orderFourPoint = new Uint8Array(32);
    orderFourPoint[0] = 1;
    expect(() => hybridEncapsulate(kp.mlkem768.publicKey, orderFourPoint)).toThrow();

    const enc = hybridEncapsulate(kp.mlkem768.publicKey, kp.x25519.publicKey);
    expect(() =>
      hybridDecapsulate({
        ctMlkem: enc.ctMlkem,
        ephPkX25519: allZero,
        skMlkem: kp.mlkem768.secretKey,
        skX25519: kp.x25519.secretKey,
      }),
    ).toThrow();
  });
});
