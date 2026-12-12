# CipherIntake — Post-Quantum Cryptography & Application Security Specification (v1.0)

> **Document Status:** Phase 1 Architecture & Cryptographic Specification  
> **Target Runtimes:** Node.js `v24.14.0+` (Server / Tests) & Modern Browsers (Chrome 113+, Firefox 113+, Safari 16.4+, Edge 113+ in Secure Contexts)  
> **Standards Referenced:** NIST FIPS 203 (ML-KEM), NIST FIPS 204 (ML-DSA), NIST SP 800-38D (AES-GCM), RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 5869 (HKDF), RFC 8018 (PBKDF2), RFC 9106 (Argon2id), RFC 8785 (JCS), BIP-39  

---

## 1. Executive Summary & Security Objectives

**CipherIntake** is a zero-knowledge, hybrid post-quantum secure document intake and compliance vault. External clients submit sensitive documents and structured metadata to a Firm without creating user accounts; all document content, original filenames, client PII, and rejection feedback are encrypted client-side in the browser before touching CipherIntake servers or object storage.

### Core Cryptographic Guarantees
1. **Post-Quantum Confidentiality (HNDL Resistance):** All File Data Encryption Keys (DEKs) and Metadata DEKs are encapsulated using a **Hybrid KEM (`ML-KEM-768` + `X25519`)** with a transcript-bound `HKDF-SHA-256` combiner. An adversary capturing ciphertexts today cannot decrypt them even with a future cryptographically relevant quantum computer (CRQC) unless they break **both** `ML-KEM-768` *and* `X25519`.
2. **Post-Quantum Non-Repudiation & Integrity:** All compliance receipts and audit checkpoints are signed using **Hybrid Dual Signatures (`ML-DSA-65` + `Ed25519`)**. Verification strictly requires **both** signatures to validate against canonical, domain-separated bytes.
3. **Zero-Knowledge Server Blindness:** The server never receives plaintext documents, original filenames, client PII inside encrypted metadata, Vault Master Passphrases, Recovery Keys, or raw Capability Tokens.
4. **Chunk-Level Authenticated Streaming:** Large files (up to 100 MB+) are encrypted in fixed chunks via `AES-256-GCM` with per-chunk binary Additional Authenticated Data (AAD) binding the file header hash, request/item/submission IDs, chunk index, and final-chunk flag—preventing chunk reordering, truncation, extension, or cross-request ciphertext transplantation.
5. **Tamper-Evident Auditability:** Every intake, review, download, and revocation event is recorded in a SHA-256 hash-chained audit log anchored into submission receipts.

---

## 2. Verified Cryptographic Libraries & Runtime Compatibility

All cryptographic primitives run identically in modern browsers and Node.js `v24.14.0+` using **audited pure TypeScript/JavaScript (`@noble/*` / `@scure/*`)** combined with **native WebCrypto (`globalThis.crypto.subtle`)** and **Node 24 `node:crypto`** (server-only for Argon2id passcode hashing and constant-time comparisons).

### 2.1 Verified npm Package Matrix

| Package | Verified Version | Exact ESM Import Path(s) | Primitives Used | Runtime Target |
| :--- | :--- | :--- | :--- | :--- |
| `@noble/post-quantum` | `0.8.0` | `@noble/post-quantum/ml-kem.js`<br>`@noble/post-quantum/ml-dsa.js` | `ml_kem768` (FIPS 203)<br>`ml_dsa65` (FIPS 204) | Browser + Node 24 |
| `@noble/curves` | `2.5.0` | `@noble/curves/ed25519.js` | `x25519` (RFC 7748)<br>`ed25519` (RFC 8032) | Browser + Node 24 |
| `@noble/hashes` | `2.5.0` | `@noble/hashes/hkdf.js`<br>`@noble/hashes/sha2.js`<br>`@noble/hashes/utils.js` | `hkdf`, `sha256`, `concatBytes`, `randomBytes`, `utf8ToBytes`, `bytesToHex`, `hexToBytes` | Browser + Node 24 |
| `@scure/bip39` | `2.5.0` | `@scure/bip39`<br>`@scure/bip39/wordlists/english.js` | `entropyToMnemonic`, `mnemonicToEntropy`, `validateMnemonic` | Browser + Node 24 |
| WebCrypto API (Built-in) | Standard | `globalThis.crypto.subtle`<br>`globalThis.crypto.getRandomValues` | `AES-GCM` (256-bit), `PBKDF2` (SHA-256), `SHA-256`, CSPRNG | Browser + Node 24 (`v24.14.0` verified) |
| Node Crypto (Built-in) | Node `24.14.0` | `node:crypto` | `argon2` (Argon2id), `timingSafeEqual`, `randomBytes` | **Server-Only (Node 24)** |

### 2.2 Verified API Signatures (Checked Against Package Type Declarations)

```ts
// 1. ML-KEM-768 (@noble/post-quantum@0.8.0/ml-kem.js)
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
// Lengths: publicKey=1184, secretKey=2400, cipherText=1088, sharedSecret=32, seed=64, msgRand=32
const kp = ml_kem768.keygen(); // -> { secretKey: Uint8Array<ArrayBuffer>, publicKey: Uint8Array<ArrayBuffer> }
const enc = ml_kem768.encapsulate(kp.publicKey); // -> { cipherText, sharedSecret }
const ss = ml_kem768.decapsulate(enc.cipherText, kp.secretKey); // -> Uint8Array<ArrayBuffer>

// 2. ML-DSA-65 (@noble/post-quantum@0.8.0/ml-dsa.js)
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
// Lengths: publicKey=1952, secretKey=4032, signature=3309, seed=32
const dsaKp = ml_dsa65.keygen(); // -> { secretKey, publicKey }
const sig = ml_dsa65.sign(msgBytes, dsaKp.secretKey, { context: ctxBytes }); // -> Uint8Array<ArrayBuffer>
// CRITICAL: Note argument order: verify(sig, msg, publicKey, opts)
const ok = ml_dsa65.verify(sig, msgBytes, dsaKp.publicKey, { context: ctxBytes }); // -> boolean

// 3. X25519 & Ed25519 (@noble/curves@2.5.0/ed25519.js)
import { x25519, ed25519 } from '@noble/curves/ed25519.js';
// X25519: publicKey=32, secretKey=32, sharedSecret=32
const xKp = x25519.keygen(); // -> { secretKey, publicKey }
const xSs = x25519.getSharedSecret(xKp.secretKey, peerPublicKey); // rejects low-order peer points
// Ed25519: publicKey=32, secretKey=32, signature=64
const edKp = ed25519.keygen(); // -> { secretKey, publicKey }
const edSig = ed25519.sign(msgBytes, edKp.secretKey); // -> Uint8Array<ArrayBuffer>
// CRITICAL: zip215: false enforces strict RFC 8032 / FIPS 186-5 canonical verification
const edOk = ed25519.verify(edSig, msgBytes, edKp.publicKey, { zip215: false }); // -> boolean

// 4. HKDF & SHA-256 (@noble/hashes@2.5.0)
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes, randomBytes } from '@noble/hashes/utils.js';
const okm = hkdf(sha256, ikm, salt, info, 32); // -> Uint8Array<ArrayBuffer>
```

### 2.3 Why Audited Pure TS (`@noble/*`) + WebCrypto Over WASM / Native Addons
1. **Strict CSP Compatibility:** Pure TS requires **no** `'wasm-unsafe-eval'` or `'unsafe-eval'` in Content-Security-Policy headers, eliminating WASM JIT attack surface and strict-CSP deployment failures.
2. **Zero Native Build Toolchains:** Avoids `node-gyp` / C++ compiler toolchain failures on Windows (`win32`), macOS, and serverless Linux containers.
3. **Isomorphic Determinism:** The exact same TypeScript module (`packages/crypto` or `src/lib/crypto`) executes in browser Web Workers, Next.js client components, and Node 24 Vitest/API handlers.
4. **CSPRNG Guarantee:** `@noble/*` delegates `randomBytes()` strictly to `globalThis.crypto.getRandomValues` (OS CSPRNG via WebCrypto in browsers and OpenSSL `RAND_bytes` in Node 24), throwing immediately if unavailable.
5. **Constant-Time & Side-Channel Discipline:** `@noble/curves` and `@noble/post-quantum` avoid secret-dependent branching and table lookups; secret buffers (`Uint8Array`) are explicitly zeroized via `.fill(0)` in `finally` blocks immediately after key wrapping, decapsulation, or signing.
6. **Explicit Non-Use of `@noble/post-quantum/hybrid.js` Preset `ml_kem768_x25519`:** In `@noble/post-quantum@0.8.0`, the `ml_kem768_x25519` preset uses a hard-coded `\.//^\` domain separator and omits `ct_mlkem || pk_mlkem` from its combiner hash. CipherIntake implements an **explicit, custom transcript-bound `HKDF-SHA-256` combiner** directly over `ml_kem768` and `x25519` to guarantee full IND-CCA2 ciphertext/public-key binding per IETF CFRG hybrid KEM guidance.

---

## 3. NIST PQC Algorithms, Parameter Sets & Hybrid Constructions

### 3.1 Algorithm & Byte-Length Reference Table

| Component | Standard | Parameter Set | Public Key | Secret Key | Ciphertext / Sig | Shared Secret / Digest |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| PQ KEM | NIST FIPS 203 | `ML-KEM-768` (Cat 3) | 1,184 B | 2,400 B | 1,088 B | 32 B |
| Classical KEM | RFC 7748 | `X25519` | 32 B | 32 B | 32 B (eph PK) | 32 B |
| PQ Signature | NIST FIPS 204 | `ML-DSA-65` (Cat 3) | 1,952 B | 4,032 B | 3,309 B | — |
| Classical Signature | RFC 8032 | `Ed25519` | 32 B | 32 B | 64 B | — |
| Symmetric AEAD | NIST SP 800-38D | `AES-256-GCM` | — | 32 B (key) | 12 B IV + 16 B tag | — |
| Hash / KDF | FIPS 180-4 / RFC 5869 | `SHA-256` / `HKDF-SHA-256` | — | — | — | 32 B |
| Vault Passphrase KDF | RFC 8018 / OWASP | `PBKDF2-HMAC-SHA-256` (600,000 iters) | — | — | 16 B salt | 32 B |
| Account Login & Portal Passcode KDF | RFC 9106 | `Argon2id` (`m=65536 KiB, t=3, p=1`) | — | — | 16 B salt | 32 B |

---

### 3.2 Hybrid KEM: `CipherIntake-v1-HybridKEM-MLKEM768-X25519`

#### Key Generation (Firm Vault Setup)
- Generate `ml_kem768` keypair from fresh 64-byte CSPRNG entropy (`ml_kem768.keygen()`).
- Generate `x25519` keypair from fresh **independent** 32-byte CSPRNG entropy (`x25519.keygen()`).
- **Invariant:** Never derive both `ML-KEM-768` and `X25519` keys from a single 32-byte seed, preventing single-seed entropy collapse.

#### Encapsulation (`hybridEncapsulate(pk_mlkem, pk_x25519)`)
1. **Strict Input Validation:** Assert `pk_mlkem.length === 1184` and `pk_x25519.length === 32`.
2. **ML-KEM-768 Encapsulate:**  
   `{ cipherText: ct_mlkem, sharedSecret: ss_mlkem } = ml_kem768.encapsulate(pk_mlkem)` (`ct_mlkem` = 1,088 B, `ss_mlkem` = 32 B).
3. **Ephemeral X25519 ECDH:**  
   `{ secretKey: eph_sk_x25519, publicKey: eph_pk_x25519 } = x25519.keygen()`  
   `ss_x25519 = x25519.getSharedSecret(eph_sk_x25519, pk_x25519)` (32 B).
4. **RFC 7748 All-Zero Check (Constant-Time):**  
   Compute `acc = ss_x25519[0] | ss_x25519[1] | ... | ss_x25519[31]`. If `acc === 0`, abort immediately (rejects non-contributory small-subgroup keys).
5. **Transcript-Bound HKDF-SHA-256 Combiner:**
   ```text
   ikm  = ss_mlkem || ss_x25519                                        // 64 bytes
   salt = pk_mlkem || pk_x25519 || ct_mlkem || eph_pk_x25519           // 2,336 bytes (1184+32+1088+32)
   info = utf8("CipherIntake-v1-HybridKEM-MLKEM768-X25519")            // 41 bytes
   KEK_wrap = HKDF-SHA-256(ikm, salt, info, 32)                        // 32 bytes
   ```
6. **Zeroization:** Zeroize `eph_sk_x25519`, `ss_mlkem`, `ss_x25519`, and `ikm` via `.fill(0)` in `finally`.
7. **Output:** `{ kekWrap: Uint8Array(32), ctMlkem: Uint8Array(1088), ephPkX25519: Uint8Array(32) }`.

#### Decapsulation (`hybridDecapsulate(ct_mlkem, eph_pk_x25519, sk_mlkem, sk_x25519, pk_mlkem, pk_x25519)`)
1. Validate lengths: `ct_mlkem === 1088`, `eph_pk_x25519 === 32`, `sk_mlkem === 2400`, `sk_x25519 === 32`, `pk_mlkem === 1184`, `pk_x25519 === 32`.
2. `ss_mlkem = ml_kem768.decapsulate(ct_mlkem, sk_mlkem)` (implicit rejection per FIPS 203 if `ct_mlkem` is invalid).
3. `ss_x25519 = x25519.getSharedSecret(sk_x25519, eph_pk_x25519)` + constant-time all-zero check.
4. Derive `KEK_wrap` via the identical `HKDF-SHA-256(ikm, salt, info, 32)` transcript combiner.
5. Zeroize `ss_mlkem`, `ss_x25519`, and `ikm` in `finally`.

---

### 3.3 Hybrid Signatures: `CipherIntake-v1-HybridSig-MLDSA65-Ed25519`

#### Key Generation
- Independent CSPRNG keypairs: `ml_dsa65.keygen()` (`pk=1952B, sk=4032B`) and `ed25519.keygen()` (`pk=32B, sk=32B`).

#### Canonical Signing Input & Domain Separation
1. All signed JSON payloads MUST be serialized via **RFC 8785 JSON Canonicalization Scheme (JCS)**:
   - Object keys sorted lexicographically by UTF-16 code units recursively.
   - No insignificant whitespace (`:` and `,` with zero spaces).
   - Properties with `undefined` omitted; numbers serialized per ES2015 `Number.prototype.toString` / IEEE-754 shortest representation; strings UTF-8 encoded with minimal escaping.
2. Construct the domain-separated signing message `M_sig`:
   ```text
   M_sig = utf8("CipherIntake-v1-ReceiptSig\x00") || canonicalJsonBytes
   ```
   (For Firm countersignatures, audit checkpoints, and request manifests, substitute domain prefixes `"CipherIntake-v1-FirmCountersig\x00"`, `"CipherIntake-v1-AuditCheckpoint\x00"`, and `"CipherIntake-v1-RequestManifest\x00"` respectively.)

#### Signing Procedure
- `ctx = utf8("CipherIntake-v1")` (15 bytes, passed as FIPS 204 context string).
- `sig_mldsa65 = ml_dsa65.sign(M_sig, sk_mldsa65, { context: ctx })` (3,309 bytes; uses hedged fresh CSPRNG randomness by default).
- `sig_ed25519 = ed25519.sign(M_sig, sk_ed25519)` (64 bytes).

#### Mandatory Dual-Verification Rule
```ts
function verifyHybridSignature(
  M_sig: Uint8Array,
  sigMldsa65: Uint8Array,
  sigEd25519: Uint8Array,
  pkMldsa65: Uint8Array,
  pkEd25519: Uint8Array
): boolean {
  if (
    sigMldsa65.length !== 3309 ||
    sigEd25519.length !== 64 ||
    pkMldsa65.length !== 1952 ||
    pkEd25519.length !== 32
  ) {
    return false;
  }
  const ctx = utf8ToBytes('CipherIntake-v1');
  let mldsaValid = false;
  let edValid = false;
  try {
    mldsaValid = ml_dsa65.verify(sigMldsa65, M_sig, pkMldsa65, { context: ctx });
    edValid = ed25519.verify(sigEd25519, M_sig, pkEd25519, { zip215: false });
  } catch {
    return false;
  }
  return mldsaValid === true && edValid === true;
}
```
> **Security Rule:** Failure of **either** `ML-DSA-65` **or** `Ed25519` unconditionally invalidates the signature. Both algorithms are always evaluated (no permissive fallback).

---

### 3.4 Symmetric AEAD (`AES-256-GCM`)
- **Algorithm:** `AES-256-GCM` via `globalThis.crypto.subtle` (`{ name: 'AES-GCM', length: 256 }`).
- **Key:** Fresh 256-bit (32-byte) CSPRNG `DEK` per file or metadata object (never reused across objects).
- **IV / Nonce:** Fresh 96-bit (12-byte) CSPRNG IV generated via `crypto.getRandomValues(new Uint8Array(12))` for **every single encryption call and every single file chunk**. Because each file/metadata blob uses a fresh random 256-bit `DEK`, the 96-bit IV collision probability within a single `DEK` (even for 10,000 chunks) is $< 2^{-69}$ (far below NIST SP 800-38D's $2^{-32}$ limit).
- **Authentication Tag:** 128-bit (`tagLength: 128`).
- **AAD Binding:** Every `AES-256-GCM` operation MUST pass structured domain-separated `additionalData` binding context identifiers so ciphertexts cannot be transplanted across objects, users, chunks, or requests.

---

### 3.5 Passphrase KDF, Recovery Key & Vault Master Key Hierarchy

To support **passphrase rotation without invalidating the Recovery Key or re-encrypting historical files**, CipherIntake uses a two-tier Vault wrapping hierarchy:

```text
  [User Passphrase] + [16B salt_pass]          [256-bit Recovery Entropy] + [16B salt_rec]
           │                                                  │
   PBKDF2-HMAC-SHA-256 (600,000 iters)                 HKDF-SHA-256 (info="...RecoveryKEK")
           │                                                  │
           ▼                                                  ▼
     KEK_pass (32B)                                    KEK_recovery (32B)
           │                                                  │
           └───────► wraps (AES-256-GCM) ◄────────────────────┘
                              │
                              ▼
               Vault Master Key (VMK, 32B CSPRNG)
                              │
                              ▼ wraps (AES-256-GCM + AAD)
     Firm Private Keys: (sk_mlkem768 || sk_x25519 || sk_mldsa65 || sk_ed25519)
```

#### 1. Vault Master Passphrase KDF (Browser + Node 24 Primary)
- **Algorithm:** WebCrypto `PBKDF2` with `SHA-256`, **`iterations = 600_000`** (OWASP 2023+ minimum for PBKDF2-HMAC-SHA256), `salt = 16 bytes CSPRNG`, output `32 bytes` (`KEK_pass`).
- **Why WebCrypto PBKDF2-SHA-256 as primary for browser Vault unlock:** Executes natively in browser C++/hardware crypto off the JS heap in ~100–250 ms, works identically in all modern browsers and Node 24 (`globalThis.crypto.subtle`), requires zero WASM compilation, and avoids Windows native addon build failures.
- **Passphrase Minimum Policy:** Minimum 12 characters enforced client-side before key derivation.
- **Rotation Behavior (`passphraseEpoch` vs `keyVersion`):** Changing the Vault passphrase generates a fresh `salt_pass`, derives a new `KEK_pass'`, re-wraps the existing 32-byte `VMK` under `KEK_pass'`, increments `passphraseEpoch`, and overwrites `passphraseWrapper` on the server—immediately invalidating the old passphrase wrapper while preserving `recoveryWrapper`, active asymmetric `keyVersion`s, and historical decryption keys.

#### 2. 256-Bit Recovery Key (BIP-39 24-Word Mnemonic with SHA-256 Checksum)
- **Generation:**
  1. Generate `entropy_rec = crypto.getRandomValues(new Uint8Array(32))` (256 bits).
  2. Encode via `@scure/bip39`: `mnemonic = entropyToMnemonic(entropy_rec, wordlist)` -> **24 English words** (256 bits entropy + 8-bit `SHA-256(entropy_rec)` checksum = 264 bits = 24 × 11-bit indices).
- **Derivation of `KEK_recovery`:**
  1. Decode & validate checksum via `entropy_rec = mnemonicToEntropy(normalizedMnemonic, wordlist)` (throws immediately on typo or checksum failure).
  2. Derive `KEK_recovery = hkdf(sha256, entropy_rec, salt_rec, utf8ToBytes('CipherIntake-v1-RecoveryKEK'), 32)` where `salt_rec` is a 16-byte CSPRNG salt stored in `recoveryWrapper`.
  3. Zeroize `entropy_rec` and `KEK_recovery` immediately after wrapping/unwrapping `VMK`.

#### 3. Server-Side Account Login Password & Portal Passcode KDF
- Node 24's built-in **`node:crypto.argon2('argon2id', ...)`** is used server-side for **both**:
  1. **Firm & Staff Account Login Passwords** (standard authentication credentials stored in `users.password_hash`, separate from the zero-knowledge Vault Master Passphrase), and
  2. **Optional External Client Portal Passcodes** (request-level gate stored in `requests.passcode_hash`).
- **Parameters:** `memory`: `65536` KiB (64 MiB), `passes`: `3`, `parallelism`: `1`, `nonce`: 16-byte CSPRNG salt, `tagLength`: `32` bytes.
- **Verification:** Executed server-side using `node:crypto.timingSafeEqual` on the 32-byte derived digest with strict per-account / per-token + per-IP rate limiting and progressive lockout.

---

## 4. Exact Binary & JSON Envelope Formats

### 4.1 Firm Key Fingerprint Definition
Every Firm's active hybrid public key bundle has a deterministic 64-character lowercase hex SHA-256 fingerprint:
```text
firmKeyFingerprint = hex(SHA-256(
  utf8("CipherIntake-v1-KeyFP\x00") ||
  pk_mlkem768 (1184B) ||
  pk_x25519   (32B)   ||
  pk_mldsa65  (1952B) ||
  pk_ed25519  (32B)
))
```

---

### 4.2 Vault Key Bundle Format (`v1` JSON Schema — Owner Workspace Vault)

Stored in PostgreSQL (`firm_vaults` / `staff_personal_vaults`). All secret key material is encrypted client-side before upload. To support zero-downtime workspace keypair rotation without re-encrypting historical files, the Owner's encrypted blob stores a **multi-version Workspace Keyring** (`v1..vN`).

```json
{
  "version": "cipherintake-vault-v1",
  "firmId": "firm_01J...",
  "userId": "usr_01J...",
  "passphraseEpoch": 1,
  "keyRingEpoch": 2,
  "activeKeyVersion": 2,
  "activeFirmKeyFingerprint": "b7c9...64-hex-chars...",
  "publicKeyVersions": [
    {
      "keyVersion": 1,
      "status": "HISTORICAL",
      "firmKeyFingerprint": "a3f1...64-hex-chars...",
      "kemAlg": "ML-KEM-768+X25519",
      "sigAlg": "ML-DSA-65+Ed25519",
      "mlkem768PkB64": "<base64 of 1184 bytes>",
      "x25519PkB64": "<base64 of 32 bytes>",
      "mldsa65PkB64": "<base64 of 1952 bytes>",
      "ed25519PkB64": "<base64 of 32 bytes>",
      "createdAt": "2026-12-10T11:00:00.000Z",
      "retiredAt": "2026-12-10T11:30:00.000Z"
    },
    {
      "keyVersion": 2,
      "status": "ACTIVE",
      "firmKeyFingerprint": "b7c9...64-hex-chars...",
      "kemAlg": "ML-KEM-768+X25519",
      "sigAlg": "ML-DSA-65+Ed25519",
      "mlkem768PkB64": "<base64 of 1184 bytes>",
      "x25519PkB64": "<base64 of 32 bytes>",
      "mldsa65PkB64": "<base64 of 1952 bytes>",
      "ed25519PkB64": "<base64 of 32 bytes>",
      "createdAt": "2026-12-10T11:30:00.000Z",
      "retiredAt": null
    }
  ],
  "passphraseWrapper": {
    "kdfAlg": "PBKDF2-HMAC-SHA-256",
    "iterations": 600000,
    "saltB64": "<base64 of 16 bytes>",
    "wrapAlg": "AES-256-GCM",
    "ivB64": "<base64 of 12 bytes>",
    "wrappedVmkCtB64": "<base64 of 48 bytes (32B VMK + 16B GCM tag)>"
  },
  "recoveryWrapper": {
    "kdfAlg": "HKDF-SHA-256-BIP39-256",
    "saltB64": "<base64 of 16 bytes>",
    "wrapAlg": "AES-256-GCM",
    "ivB64": "<base64 of 12 bytes>",
    "wrappedVmkCtB64": "<base64 of 48 bytes (32B VMK + 16B GCM tag)>"
  },
  "encryptedWorkspaceKeyring": {
    "encAlg": "AES-256-GCM",
    "ivB64": "<base64 of 12 bytes>",
    "ciphertextB64": "<base64 of AES-256-GCM(UTF-8 WorkspaceKeyring JSON)>"
  },
  "createdAt": "2026-12-10T11:00:00.000Z",
  "rotatedAt": "2026-12-10T11:30:00.000Z"
}
```

#### Exact AAD & Plaintext Layout Inside `VaultKeyBundle`
- **AAD for `passphraseWrapper` (`wrappedVmkCtB64`):**  
  `utf8("CipherIntake-v1-WrapVMK-Pass\x00") || utf8(firmId) || 0x00 || utf8(userId) || uint32BE(passphraseEpoch)`
- **AAD for `recoveryWrapper` (`wrappedVmkCtB64`):**  
  `utf8("CipherIntake-v1-WrapVMK-Rec\x00") || utf8(firmId) || 0x00 || utf8(userId) || uint32BE(1)` (pinned to epoch `1` so `passphraseEpoch` increments never break the static recovery wrapper!)
- **Plaintext of `encryptedWorkspaceKeyring` (JSON array of all non-purged workspace versions `1..N`):**
  ```json
  {
    "version": "cipherintake-keyring-v1",
    "firmId": "firm_01J...",
    "keyRingEpoch": 2,
    "entries": [
      {
        "keyVersion": 1,
        "firmKeyFingerprint": "a3f1...64-hex...",
        "skMlkem768B64": "<base64 of 2400 bytes>",
        "skX25519B64": "<base64 of 32 bytes>",
        "skMldsa65B64": "<base64 of 4032 bytes>",
        "skEd25519B64": "<base64 of 32 bytes>"
      }
    ]
  }
  ```
- **AAD for `encryptedWorkspaceKeyring`:**  
  `utf8("CipherIntake-v1-WorkspaceKeyring\x00") || utf8(firmId) || 0x00 || utf8(userId) || uint32BE(keyRingEpoch)`

---

### 4.2.1 Multi-Staff Personal Vault, `staffKeyGrant`, and Workspace Key Rotation

To support multiple `STAFF_REVIEWER` users per Firm without sharing a single Vault Master Passphrase or exposing keys to the server, CipherIntake separates **Personal Staff Vaults** from **Firm Workspace Keyring Grants (`staffKeyGrant`)**.

#### 1. Personal Staff Vault (`PersonalStaffVaultBundle`)
Each `STAFF_REVIEWER` initializes a personal Vault protected by their own Master Passphrase (`PBKDF2-SHA-256`, 600k iters) and 24-word BIP-39 Recovery Key, generating a personal Hybrid KEM keypair (`personalMlkem768` + `personalX25519`):

```json
{
  "version": "cipherintake-staff-vault-v1",
  "firmId": "firm_01J...",
  "staffUserId": "usr_staff_01J...",
  "passphraseEpoch": 1,
  "personalKeyFingerprint": "e9d2...64-hex-chars...",
  "personalPublicKeys": {
    "kemAlg": "ML-KEM-768+X25519",
    "mlkem768PkB64": "<base64 of 1184 bytes>",
    "x25519PkB64": "<base64 of 32 bytes>"
  },
  "passphraseWrapper": {
    "kdfAlg": "PBKDF2-HMAC-SHA-256",
    "iterations": 600000,
    "saltB64": "<base64 of 16 bytes>",
    "wrapAlg": "AES-256-GCM",
    "ivB64": "<base64 of 12 bytes>",
    "wrappedVmkCtB64": "<base64 of 48 bytes>"
  },
  "recoveryWrapper": {
    "kdfAlg": "HKDF-SHA-256-BIP39-256",
    "saltB64": "<base64 of 16 bytes>",
    "wrapAlg": "AES-256-GCM",
    "ivB64": "<base64 of 12 bytes>",
    "wrappedVmkCtB64": "<base64 of 48 bytes>"
  },
  "personalEncryptedKeys": {
    "encAlg": "AES-256-GCM",
    "ivB64": "<base64 of 12 bytes>",
    "ciphertextB64": "<base64 of (2432 + 16 = 2448 bytes: sk_mlkem768 || sk_x25519)>"
  }
}
```
- **AAD for `personalEncryptedKeys`:**  
  `utf8("CipherIntake-v1-PersonalStaffKeys\x00") || utf8(firmId) || 0x00 || utf8(staffUserId) || 0x00 || utf8(personalKeyFingerprint)`

#### 2. `staffKeyGrant` Envelope (Owner-to-Staff Keyring Delegation)
When a Firm Owner (`FIRM_OWNER`, Vault `UNLOCKED`) grants Vault access to an active `STAFF_REVIEWER`:
1. Owner's browser verifies the Staff Reviewer's `personalPublicKeys` hash to `personalKeyFingerprint` (and checks the signed/authenticated staff profile).
2. Owner's browser generates a fresh 256-bit `GrantDEK`, encrypts the **Workspace Keyring** JSON (containing all non-purged versions `1..N`) with `AES-256-GCM(GrantDEK, keyringIv, AAD_staffKeyring)`.
3. Owner's browser runs `hybridEncapsulate(staff.personalMlkem768Pk, staff.personalX25519Pk)` to derive `KEK_grant` and wraps `GrantDEK` with `AES-256-GCM(KEK_grant, grantDekIv, AAD_staffGrantDek)`.

```json
{
  "version": "cipherintake-staff-grant-v1",
  "grantId": "grt_01J...",
  "firmId": "firm_01J...",
  "staffUserId": "usr_staff_01J...",
  "personalKeyFingerprint": "e9d2...64-hex...",
  "keyRingEpoch": 2,
  "includedKeyVersions": [1, 2],
  "kemAlg": "CipherIntake-v1-HybridKEM-MLKEM768-X25519",
  "aeadAlg": "AES-256-GCM",
  "mlkemCiphertextB64": "<base64 of 1088 bytes>",
  "x25519EphemeralPkB64": "<base64 of 32 bytes>",
  "wrappedGrantDekIvB64": "<base64 of 12 bytes>",
  "wrappedGrantDekCtB64": "<base64 of 48 bytes>",
  "keyringIvB64": "<base64 of 12 bytes>",
  "keyringCtB64": "<base64 of encrypted WorkspaceKeyring JSON + 16B GCM tag>",
  "grantedByUserId": "usr_owner_01J...",
  "grantedAt": "2026-12-10T11:30:05.000Z",
  "revokedAt": null
}
```
- **AAD for `wrappedGrantDekCtB64`:**  
  `utf8("CipherIntake-v1-StaffGrantDEK\x00") || utf8(firmId) || 0x00 || utf8(staffUserId) || uint32BE(keyRingEpoch)`
- **AAD for `keyringCtB64`:**  
  `utf8("CipherIntake-v1-StaffKeyring\x00") || utf8(firmId) || 0x00 || utf8(staffUserId) || uint32BE(keyRingEpoch)`
- **Staff Unlock Flow:** Staff Reviewer unlocks their Personal Staff Vault with their own passphrase (or 24-word recovery key) -> unwraps `GrantDEK` -> decrypts Workspace Keyring `v1..vN` into JS closure memory -> can decrypt any request/submission across versions `1..N` and countersign receipts with the active Workspace signing key (`vN`).

#### 3. Workspace Keypair Rotation (`vN -> vN+1`)
When the Firm Owner rotates the Workspace Hybrid Keypairs (`vN -> vN+1`) in-browser:
1. Generate fresh independent `ML-KEM-768 + X25519 + ML-DSA-65 + Ed25519` keypairs for `keyVersion = N + 1` and compute the new `activeFirmKeyFingerprint`.
2. Mark `keyVersion = N` as `HISTORICAL` (decrypt-only for previously encrypted requests/files) and `keyVersion = N + 1` as `ACTIVE` (used for all new requests, new client submissions, and new countersignatures).
3. Increment `keyRingEpoch`, append `vN+1` private keys into the Workspace Keyring (preserving `v1..vN` unless explicitly purged by admin policy), and re-wrap the Owner's `encryptedWorkspaceKeyring` under the Owner's `VMK`.
4. Atomically re-wrap the updated Workspace Keyring (`v1..vN+1`) into fresh `staffKeyGrant` envelopes **only** for `ACTIVE` (non-revoked) staff members, revoking/omitting any deactivated staff. Revoked staff members cryptographically cannot decrypt any request or submission created under `vN+1`.

---

### 4.3 Encrypted File Envelope (`.cipherintake.enc` Binary Format)

Used for every client document uploaded to S3/R2/local object storage. Supports streaming encryption and decryption in bounded memory.

> **Client-Generated CSPRNG ULIDs (Pre-Encryption Identity Binding):**  
> Before computing any `AES-256-GCM` AAD or uploading ciphertext, the initiating browser generates globally unique, time-sortable CSPRNG ULIDs: `requestId` (`req_<26-char Crockford ULID>`), `itemId` (`itm_<26-char Crockford ULID>`), and `submissionId` (`sub_<26-char Crockford ULID>`). Because these IDs are generated client-side prior to encryption, AAD binding can be computed offline before any server round-trip. The server validates strict prefixed ULID syntax (`^(req|itm|sub)_[0-9A-HJKMNP-TV-Z]{26}$`) and enforces database primary/unique key uniqueness (rejecting collisions or malformed IDs with `400`/`409`).

#### Binary Wire Layout

| Byte Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0..7` | 8 B | ASCII+NUL | `magic` | Exact bytes: `43 49 45 4E 43 30 31 00` (`"CIENC01\x00"`) |
| `8..9` | 2 B | `uint16 BE` | `version` | `0x0001` |
| `10..11` | 2 B | `uint16 BE` | `flags` | `0x0001` (`CHUNKED_AEAD`) |
| `12..15` | 4 B | `uint32 BE` | `chunkSize` | Max plaintext bytes per chunk. Default: `4194304` (4 MiB). Allowed range: `65536..16777216` (64 KiB – 16 MiB). |
| `16..19` | 4 B | `uint32 BE` | `headerLength` | Byte length `H` of UTF-8 JSON Header. **Hard limit:** `1 <= H <= 65536` (64 KiB). |
| `20..(20+H-1)` | `H` B | UTF-8 JSON | `jsonHeader` | Unencrypted cryptographic envelope header (contains **zero** PII/filenames). |
| `(20+H)..EOF` | Variable | Chunk Stream | `chunks[0..N-1]` | Exactly `header.chunkCount` sequential chunk records. |

#### JSON Header Schema (`jsonHeader`)
```json
{
  "requestId": "req_01J...",
  "itemId": "itm_01J...",
  "submissionId": "sub_01J...",
  "firmKeyFingerprint": "a3f1...64-hex...",
  "kemAlg": "CipherIntake-v1-HybridKEM-MLKEM768-X25519",
  "aeadAlg": "AES-256-GCM",
  "mlkemCiphertextB64": "<base64 of 1088 bytes>",
  "x25519EphemeralPkB64": "<base64 of 32 bytes>",
  "wrappedDekIvB64": "<base64 of 12 bytes>",
  "wrappedDekCtB64": "<base64 of 48 bytes (32B DEK + 16B GCM tag)>",
  "chunkCount": 3
}
```
> **Note:** Original filename, MIME type, exact plaintext byte size, and plaintext SHA-256 are **NOT** placed in `jsonHeader`; they reside exclusively inside the Encrypted Item Metadata Envelope (Section 4.4) so neither object storage nor `jsonHeader` leaks document identity or exact plaintext size modulo chunk padding/overhead.

#### DEK Wrapping AAD
The 32-byte File `DEK` is encrypted using `KEK_wrap` (from `hybridEncapsulate`) with `AES-256-GCM` and:
```text
AAD_wrappedDek = utf8("CipherIntake-v1-FileDEK\x00") ||
                 utf8(requestId) || 0x00 ||
                 utf8(itemId) || 0x00 ||
                 utf8(submissionId) || 0x00 ||
                 utf8(firmKeyFingerprint)
```

#### Chunk Record Binary Format (`chunk[i]` for `0 <= i < chunkCount`)

| Relative Offset | Size | Type | Field | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0..3` | 4 B | `uint32 BE` | `chunkIndex` | Must strictly equal `i` (`0, 1, ..., chunkCount - 1`). |
| `4..15` | 12 B | `bytes` | `iv` | Fresh 96-bit CSPRNG IV for this chunk. |
| `16..(16+L+15)` | `L + 16` B | `bytes` | `ciphertextAndTag` | `AES-256-GCM` output (`L` bytes ciphertext + 16-byte auth tag). For `i < chunkCount - 1`, `L === chunkSize`. For `i === chunkCount - 1`, `0 <= L <= chunkSize` (supports zero-byte files cleanly with `chunkCount = 1, L = 0`). |

#### Per-Chunk AAD Binary Layout (Exact Anti-Tamper Binding)
```text
headerHash = SHA-256(rawJsonHeaderBytes)   // 32 bytes
isFinal    = (i === header.chunkCount - 1) ? 0x01 : 0x00

AAD_chunk[i] =
  magic (8B) ||
  version (2B uint16 BE) ||
  flags (2B uint16 BE) ||
  chunkSize (4B uint32 BE) ||
  headerHash (32B) ||
  utf8(requestId) || 0x00 ||
  utf8(itemId) || 0x00 ||
  utf8(submissionId) || 0x00 ||
  uint32BE(i) ||
  uint8(isFinal)
```
**Decoder Validation Rules (Fail Closed):**
1. Reject if `magic !== "CIENC01\x00"`, `version !== 1`, `headerLength > 65536`, or `header.chunkCount < 1`.
2. Verify `header.requestId`, `header.itemId`, and `header.submissionId` match the expected database submission context before decrypting.
3. For each chunk `i`, verify `record.chunkIndex === i`, decrypt with `AAD_chunk[i]`, and verify EOF occurs **immediately** after chunk `chunkCount - 1` (trailing garbage bytes MUST cause rejection).

---

### 4.4 Encrypted Metadata Envelopes (JSON)

CipherIntake defines two distinct metadata envelopes matching the access boundary of each party. Both bind client-generated CSPRNG ULIDs (`req_<ulid>`, `itm_<ulid>`, `sub_<ulid>`) into their AEAD AADs prior to server persistence; the server validates strict ULID format and uniqueness on receipt.

#### A. Request Metadata Envelope (`scope = "REQUEST_META"`, `RMK` Dual-Path Access)
Created by the Firm browser when creating a request (`requestTitle`, `clientDisplayName`, `clientEmail`, `internalCaseRef`, `welcomeNote`, `capabilityToken`, `itemDefinitions` containing item labels, instructions, accepted types, and max sizes).

Because **both** the Firm (with an Unlocked Vault) **and** the External Client (who holds only the invite link and lacks the Firm's private key) MUST read `REQUEST_META`:
1. Firm browser generates a fresh 256-bit **Request Metadata Key (`RMK`)** via `crypto.getRandomValues(new Uint8Array(32))`.
2. Firm browser encrypts the 256-byte-padded `REQUEST_META` JSON with `AES-256-GCM(RMK, payloadIv, AAD_reqMetaPayload)`.
3. Firm browser wraps `RMK` using the Firm's **active `ML-KEM-768 + X25519` public key** (`hybridEncapsulate` -> `KEK_wrap` -> `AES-256-GCM(KEK_wrap, wrappedRmkIv, AAD_firmWrappedRmk)`) so Firm Owner & authorized Staff Reviewers can unwrap `RMK` anytime from their Workspace Keyring (even across devices, including recovering `capabilityToken` to re-copy the invite link!).
4. Firm browser encodes `RMK` into the invite URL fragment `#k=<base64url(RMK)>` (`/portal/<rawToken>#k=<rmkBase64Url>`). **Neither `rawToken` nor `RMK` (`#k=`) is ever transmitted in plaintext to the server.**

```json
{
  "version": "cipherintake-reqmeta-v1",
  "scope": "REQUEST_META",
  "requestId": "req_01J...",
  "firmKeyFingerprint": "b7c9...64-hex...",
  "kemAlg": "CipherIntake-v1-HybridKEM-MLKEM768-X25519",
  "aeadAlg": "AES-256-GCM",
  "firmWrappedRmk": {
    "mlkemCiphertextB64": "<base64 of 1088 bytes>",
    "x25519EphemeralPkB64": "<base64 of 32 bytes>",
    "ivB64": "<base64 of 12 bytes>",
    "ciphertextB64": "<base64 of 48 bytes (32B RMK + 16B GCM tag)>"
  },
  "payloadIvB64": "<base64 of 12 bytes>",
  "payloadCtB64": "<base64 of ciphertext + 16B GCM tag>"
}
```
- **AAD for `firmWrappedRmk.ciphertextB64`:**  
  `utf8("CipherIntake-v1-FirmWrapRMK\x00") || utf8(requestId) || 0x00 || utf8(firmKeyFingerprint)`
- **AAD for `payloadCtB64` (`REQUEST_META`):**  
  `utf8("CipherIntake-v1-ReqMetaPayload\x00") || utf8(requestId)`  
  *(Note: `payloadCtB64` AAD binds `requestId` so External Clients—who know `requestId` from the portal API bootstrap response and `RMK` from `#k=`—can decrypt `REQUEST_META` independently of Firm key rotations.)*

#### B. Item Submission Metadata Envelope (`scope = "SUBMISSION_META"`, Firm-Only Hybrid KEM)
Created by the External Client in-browser (`originalFilename`, `mimeType`, `plaintextSizeBytes`, `plaintextSha256`, `commitmentSaltB64`, `pdfPageCount`, `imageDimensions`, `clientNotes`). Encrypted directly to the Firm's active `ML-KEM-768 + X25519` public key using a fresh 256-bit `DEK`.

```json
{
  "version": "cipherintake-meta-v1",
  "scope": "SUBMISSION_META",
  "requestId": "req_01J...",
  "itemId": "itm_01J...",
  "submissionId": "sub_01J...",
  "firmKeyFingerprint": "b7c9...64-hex...",
  "kemAlg": "CipherIntake-v1-HybridKEM-MLKEM768-X25519",
  "aeadAlg": "AES-256-GCM",
  "mlkemCiphertextB64": "<base64 of 1088 bytes>",
  "x25519EphemeralPkB64": "<base64 of 32 bytes>",
  "wrappedDekIvB64": "<base64 of 12 bytes>",
  "wrappedDekCtB64": "<base64 of 48 bytes>",
  "payloadIvB64": "<base64 of 12 bytes>",
  "payloadCtB64": "<base64 of ciphertext + 16B GCM tag>"
}
```
- **AAD for `wrappedDekCtB64` (`SUBMISSION_META`):**  
  `utf8("CipherIntake-v1-MetaDEK\x00") || utf8("SUBMISSION_META") || 0x00 || utf8(requestId) || 0x00 || utf8(itemId) || 0x00 || utf8(submissionId) || 0x00 || utf8(firmKeyFingerprint)`
- **AAD for `payloadCtB64` (`SUBMISSION_META`):**  
  `utf8("CipherIntake-v1-MetaPayload\x00") || utf8("SUBMISSION_META") || 0x00 || utf8(requestId) || 0x00 || utf8(itemId) || 0x00 || utf8(submissionId) || 0x00 || utf8(firmKeyFingerprint)`
- **Plaintext JSON Padding (Metadata Length Obfuscation):** Plaintext UTF-8 JSON for both `REQUEST_META` and `SUBMISSION_META` is padded with trailing ASCII spaces (`0x20`) up to the next 256-byte boundary before `AES-256-GCM` encryption (`JSON.parse` ignores trailing whitespace natively), hiding small differences in filename/email length.

---

### 4.5 Client Feedback / Rejection Reason Envelope (Derived from `RMK` / `#k=`)

Because External Clients have **no user account or asymmetric keypair**, CipherIntake derives item-level rejection feedback encryption keys directly from the request's 256-bit **`RMK`** carried in the single URL fragment (`https://<host>/portal/<rawToken>#k=<rmkBase64Url>`).

1. **Creation (Firm Browser):**
   - `RMK` (32 bytes CSPRNG) is generated once at request creation, wrapped into `firmWrappedRmk` inside `REQUEST_META`, and encoded into `#k=<rmkBase64Url>`.
2. **Rejection Encryption (Firm Reviewer Browser):**
   - Unwrap `RMK` from `REQUEST_META.firmWrappedRmk` using the Firm's Unlocked Workspace Keyring (`hybridDecapsulate`).
   - Derive item-specific feedback key directly from `RMK`:
     ```text
     K_feedback = HKDF-SHA-256(
       ikm  = RMK,
       salt = utf8(requestId),
       info = utf8("CipherIntake-v1-FeedbackKey\x00") || utf8(itemId),
       L    = 32
     )
     ```
   - Encrypt `{ "rejectionReason": "...", "rejectedAt": "...", "reviewerDisplayLabel": "..." }` with `AES-256-GCM(K_feedback, iv_12B, AAD_feedback)`:
     ```text
     AAD_feedback = utf8("CipherIntake-v1-FeedbackAAD\x00") || utf8(requestId) || 0x00 || utf8(itemId) || 0x00 || utf8(submissionId)
     ```
3. **Client Decryption (External Client Browser):**
   - Browser reads `window.location.hash` (`#k=<rmkBase64Url>`), decodes `RMK`, decrypts `REQUEST_META` (request title, client name, welcome note, item labels), AND derives `K_feedback` to decrypt any attached rejection reason locally.
4. **Honest Edge Case & UX Fallback:**
   - If a messaging app or user strips the `#k=...` URL fragment, the server still authorizes the request via `<rawToken>` (allowing re-upload into generic item slots), and the UI displays: *"Encrypted request details and reviewer feedback require the complete original invite link (including `#k=...`)."*

---

### 4.6 Tamper-Evident Hybrid Signed Receipt Envelope (`.cipherintake-receipt.json`)

#### Two-Stage Zero-Knowledge Signing Architecture
To issue an immediately verifiable post-quantum receipt at upload time **without** giving the server or external client access to the Firm's private signing key, CipherIntake separates **Intake Attestation** from **Firm Compliance Countersignature**:

1. **Stage 1 — `INTAKE_ATTESTATION` (Issued at Upload Time):**
   - Signed by the **CipherIntake Platform Intake Attestation Hybrid Key** (`ML-DSA-65 + Ed25519`, server-isolated signing key) over the receipt payload containing:
     - `ciphertextSha256` (SHA-256 of `.cipherintake.enc`)
     - `metadataSha256` (SHA-256 of encrypted `SUBMISSION_META` JSON)
     - `saltedPlaintextCommitment = hex(SHA-256("CipherIntake-v1-PlaintextCommit\x00" || commitmentSalt_32B || plaintextSha256_32B))`
     - `firmKeyFingerprint`, `requestId`, `itemId`, `submissionId`, `issuedAt`, and `serverAnchor` (hash-chained audit log sequence + `entryHash`).
   - **Why `saltedPlaintextCommitment` instead of raw `plaintextSha256`?** Exposing raw `plaintextSha256` to the server would allow a malicious server to run dictionary/rainbow attacks against known public documents (e.g., blank tax forms or standard contracts). Because `commitmentSalt` (32B CSPRNG) is encrypted inside `SUBMISSION_META` (known only to Client & Firm), the server remains blind to document contents while the Client (who saves `commitmentSalt` locally inside their downloaded `.cipherintake-receipt.json` under `clientLocalDisclosure`, stripped before server storage) or the Firm can later prove exact plaintext match to any third-party auditor!
2. **Stage 2 — `FIRM_COUNTERSIGNED` (Issued When Firm Approves/Verifies):**
   - When the Firm Reviewer decrypts the submission in-browser, verifies `SHA-256(decryptedBytes) === metadata.plaintextSha256` and `saltedPlaintextCommitment`, and clicks **Approve & Countersign**, the Reviewer's browser signs the Stage 2 canonical payload using the **Firm's Vault Hybrid Signing Key (`ML-DSA-65 + Ed25519`)**.

#### Exact `.cipherintake-receipt.json` Schema
```json
{
  "version": "cipherintake-receipt-v1",
  "receiptId": "rcpt_01J...",
  "stage": "FIRM_COUNTERSIGNED",
  "payload": {
    "receiptId": "rcpt_01J...",
    "issuedAt": "2026-12-10T11:15:00.000Z",
    "firmId": "firm_01J...",
    "firmKeyFingerprint": "a3f1...64-hex...",
    "requestId": "req_01J...",
    "items": [
      {
        "itemId": "itm_01J...",
        "submissionId": "sub_01J...",
        "submittedAt": "2026-12-10T11:15:00.000Z",
        "ciphertextSha256": "9b2c...64-hex...",
        "metadataSha256": "4e1d...64-hex...",
        "saltedPlaintextCommitment": "7f8a...64-hex...",
        "encryptedBytes": 1048912
      }
    ],
    "serverAnchor": {
      "auditSequence": 42,
      "auditEntryHash": "c0de...64-hex..."
    }
  },
  "intakeAttestation": {
    "signerRole": "INTAKE_ATTESTATION_V1",
    "signerKeyFingerprint": "d4e5...64-hex...",
    "alg": "ML-DSA-65+Ed25519",
    "publicKeys": {
      "mldsa65PkB64": "<base64 of 1952 bytes>",
      "ed25519PkB64": "<base64 of 32 bytes>"
    },
    "signatures": {
      "mlDsa65B64": "<base64 of 3309 bytes>",
      "ed25519B64": "<base64 of 64 bytes>"
    }
  },
  "firmCountersignature": {
    "signerRole": "FIRM_VAULT_SIGNER_V1",
    "firmKeyFingerprint": "a3f1...64-hex...",
    "reviewedAt": "2026-12-10T11:42:10.000Z",
    "decision": "APPROVED",
    "alg": "ML-DSA-65+Ed25519",
    "publicKeys": {
      "mldsa65PkB64": "<base64 of 1952 bytes>",
      "ed25519PkB64": "<base64 of 32 bytes>"
    },
    "signatures": {
      "mlDsa65B64": "<base64 of 3309 bytes>",
      "ed25519B64": "<base64 of 64 bytes>"
    }
  },
  "clientLocalDisclosure": {
    "note": "Optional client-held commitment preimage; NOT stored on server.",
    "items": [
      {
        "itemId": "itm_01J...",
        "submissionId": "sub_01J...",
        "commitmentSaltB64": "<base64 of 32 bytes>",
        "plaintextSha256": "1a2b...64-hex..."
      }
    ]
  }
}
```

#### Exact Signing Bytes & `/verify` Verification Rules
- **Stage 1 Signing Bytes:**  
  `M_intake = utf8("CipherIntake-v1-ReceiptSig\x00") || JCS(receipt.payload)`
- **Stage 2 Signing Bytes (binds Stage 1 payload + `reviewedAt` + `decision` + Stage 1 attestation hash):**  
  ```text
  stage2Obj = {
    payload: receipt.payload,
    intakePayloadSha256: hex(SHA-256(JCS(receipt.payload))),
    reviewedAt: receipt.firmCountersignature.reviewedAt,
    decision: receipt.firmCountersignature.decision
  }
  M_firm = utf8("CipherIntake-v1-FirmCountersig\x00") || JCS(stage2Obj)
  ```
- **Verification (`/verify` Offline + Optional Online Anchor Check):**
  1. Verify embedded `intakeAttestation.publicKeys` hash to `intakeAttestation.signerKeyFingerprint` (and cross-check `/api/v1/attestation-keys` when online).
  2. Run `verifyHybridSignature(M_intake, ...)` — BOTH `ML-DSA-65` and `Ed25519` MUST return `true`.
  3. If `firmCountersignature` is present:
     - Verify `firmCountersignature.publicKeys` match `payload.firmKeyFingerprint` (requiring the Firm's KEM public keys from `/api/v1/verify/public-keys?fp=...` when online, or full key fingerprint verification when all 4 public keys are supplied).
     - Run `verifyHybridSignature(M_firm, ...)` — BOTH `ML-DSA-65` and `Ed25519` MUST return `true`.
  4. If the verifier drops a local plaintext file on `/verify` alongside `commitmentSaltB64` (from `clientLocalDisclosure`), `/verify` computes `SHA-256(file)` and `saltedPlaintextCommitment` locally and confirms exact cryptographic match without uploading the file!

---

### 4.7 Request Manifest Signature (`requestManifestSignature`)

To guarantee that server-visible request rules (`expiresAt`, `capabilityTokenHash`, `itemRulesHash`, item constraints, and Firm key version) cannot be tampered with by an intermediary or rogue database mutation—and to bind client-generated ULIDs (`req_<ulid>`, `itm_<ulid>`) to the Firm's identity—the Firm browser signs a **`requestManifestSignature`** whenever creating a request (`POST /api/v1/requests`) or rotating its capability link (`POST /api/v1/requests/:id/rotate-link`).

#### Canonical `itemRulesHash` & Manifest Payload
1. Sort the request's items ascending by `sortOrder` (`sortOrder ASC`) and project each item strictly to its rule fields:
   ```ts
   type CanonicalManifestItem = {
     itemId: string;           // "itm_<26-char ULID>"
     sortOrder: number;
     required: boolean;
     allowMultipleFiles: boolean;
     acceptedFormats: string[]; // e.g. ["PDF", "PNG", "JPG"]
     maxFileSizeMb: number;
     pdfMinPages: number | null;
     pdfMaxPages: number | null;
     imageMinWidthPx: number | null;
     imageMinHeightPx: number | null;
   };
   ```
2. Compute `itemRulesHash`:
   ```text
   itemRulesHash = hex(SHA-256(JCS(canonicalItems)))
   ```
3. Construct the canonical `payload` object:
   ```json
   {
     "version": "cipherintake-manifest-v1",
     "requestId": "req_01J...",
     "firmId": "firm_01J...",
     "firmKeyVersion": 2,
     "firmKeyFingerprint": "b7c9...64-hex...",
     "capabilityTokenHash": "8c1f...64-hex...",
     "expiresAt": "2026-12-24T11:00:00.000Z",
     "itemRulesHash": "3a9d...64-hex..."
   }
   ```
4. Construct domain-separated signing bytes and sign with the Firm's **active `ML-DSA-65 + Ed25519` workspace signing key** (`ctx = utf8("CipherIntake-v1")`):
   ```text
   M_manifest = utf8("CipherIntake-v1-RequestManifest\x00") || JCS(manifestPayload)
   ```

#### JSON Envelope Schema (`requestManifestSignature`)
```json
{
  "version": "cipherintake-manifest-v1",
  "firmKeyVersion": 2,
  "firmKeyFingerprint": "b7c9...64-hex...",
  "alg": "ML-DSA-65+Ed25519",
  "payload": {
    "version": "cipherintake-manifest-v1",
    "requestId": "req_01J...",
    "firmId": "firm_01J...",
    "firmKeyVersion": 2,
    "firmKeyFingerprint": "b7c9...64-hex...",
    "capabilityTokenHash": "8c1f...64-hex...",
    "expiresAt": "2026-12-24T11:00:00.000Z",
    "itemRulesHash": "3a9d...64-hex..."
  },
  "signatures": {
    "mlDsa65B64": "<base64 of 3309 bytes>",
    "ed25519B64": "<base64 of 64 bytes>"
  }
}
```

#### Server & Portal Verification Rules
- **Server (`POST /api/v1/requests` and `POST /api/v1/requests/:id/rotate-link`):**
  1. Look up the Firm's `publicKeyVersions` entry matching `firmKeyVersion` and verify `firmKeyFingerprint === payload.firmKeyFingerprint` and that `firmKeyVersion` is `ACTIVE` (or valid for rotation).
  2. Recompute `itemRulesHash` from the submitted `items` array (sorted by `sortOrder ASC`) and verify strict equality with `payload.itemRulesHash`.
  3. Confirm `payload.requestId`, `payload.firmId`, `payload.capabilityTokenHash`, and `payload.expiresAt` match the request parameters byte-for-byte.
  4. Run `verifyHybridSignature(M_manifest, mlDsa65, ed25519, pkMldsa65, pkEd25519)` — **BOTH** `ML-DSA-65` and `Ed25519` MUST return `true`; otherwise reject with `400 INVALID_MANIFEST_SIGNATURE`.
- **External Client Portal (`/portal/[token]`):** Can optionally verify `requestManifestSignature` locally against the Firm's public key bundle (`/api/v1/verify/public-keys?fp=...`) before encrypting sensitive documents, proving that the item constraints and target `firmKeyFingerprint` were genuinely authorized by the Firm.

---

## 5. Capability Token & Passcode Gate Design

### 5.1 Capability Token Generation & Storage
- **Entropy:** `rawTokenBytes = crypto.getRandomValues(new Uint8Array(32))` (256 bits).
- **Encoding:** 43-character URL-safe unpadded `base64url` (`[A-Za-z0-9_-]{43}`).
- **Server Storage Invariant:** The database (`requests.capability_token_hash`) stores **ONLY** `hex(SHA-256(utf8(rawToken)))` (indexed unique column). The raw token is **never** persisted on the server or written to server logs.
- **Verification:** On every `/portal/[token]` or `/api/v1/portal/[token]/*` request, the server computes `SHA-256(utf8(suppliedToken))`, looks up the record, and confirms constant-time equality (`node:crypto.timingSafeEqual`).

### 5.2 Optional Client Passcode Gate
- If enabled by Firm:
  1. Server hashes the passcode with `node:crypto.argon2('argon2id', { message: passcode, nonce: salt16B, parallelism: 1, tagLength: 32, passes: 3, memory: 65536 })`.
  2. Verification uses `timingSafeEqual` on the derived 32-byte digest.
  3. Upon valid passcode verification, the server issues a short-lived (`15 min`), `HttpOnly`, `SameSite=Strict`, `Secure` (in production) HMAC-SHA-256 or DB-backed session cookie scoped strictly to `requestId` (`Path=/api/v1/portal`).
  4. **Brute-Force Protection:**
     - Per-token + per-IP rate limit: max **5 attempts per 15 minutes**; after **10 consecutive failed attempts**, the request's portal gate enters a **hard lockout** requiring Firm manual reset or link regeneration (audit-logged).

### 5.3 Revocation, Expiry & Single-Use / Multi-Item Semantics
- Server enforces `status IN ('ACTIVE', 'PARTIAL_SUBMISSION', 'REVISION_REQUESTED')`, `revokedAt IS NULL`, and `expiresAt > NOW()` inside a serializable/atomic database check on every metadata fetch, upload URL issuance, and submission commit.
- Revoking a request sets `status = 'REVOKED'` (or transitions to `EXPIRED` with `revokedAt`), clears any active intake passcode session, and appends a `REQUEST_REVOKED` entry to the audit chain.

---

## 6. Tamper-Evident Hash-Chained Audit Log

Every security-relevant action produces an append-only row in `audit_logs` per Firm (or global ledger per Firm partition).

### 6.1 Canonical Entry & Chaining Formula
- **Genesis Seed (`sequence = 0`):** `prevHash = "0000000000000000000000000000000000000000000000000000000000000000"` (64 zeros).
- **Entry Serialization & Hash:**
  ```text
  payloadHash = hex(SHA-256(JCS(eventPayload)))
  entryPreimage =
    utf8("CipherIntake-v1-AuditEntry\x00") ||
    utf8(prevHash) || 0x00 ||
    uint64BE(sequence) ||
    utf8(timestampIsoUtc) || 0x00 ||
    utf8(eventType) || 0x00 ||
    utf8(actorType) || 0x00 ||
    utf8(actorId) || 0x00 ||
    utf8(requestId ?? "NONE") || 0x00 ||
    utf8(payloadHash)

  entryHash = hex(SHA-256(entryPreimage))
  ```
- **Database Concurrency & Append-Only Enforcement:**
  - `UNIQUE (firm_id, sequence)` and `UNIQUE (firm_id, entry_hash)` constraints.
  - Inserts acquire a `SELECT ... FOR UPDATE` row lock on the Firm's head pointer (`firm_audit_heads`) inside a `SERIALIZABLE` / transactional lock so sequence numbers are strictly monotonic (`1, 2, 3, ...`) with zero forks or gaps.
  - Application DB role has `INSERT` + `SELECT` privileges on `audit_logs` (no `UPDATE` or `DELETE` in normal operation).
- **Optional Checkpoint Signing:**
  - Every `N = 50` entries (or on demand), the Intake Attestation Key signs `{ firmId, sequence, entryHash, timestamp }` using `ML-DSA-65 + Ed25519` (`"CipherIntake-v1-AuditCheckpoint\x00"`), anchoring the chain externally against full-DB rewrite attacks.
- **Chain Verification Algorithm:**
  - Walk rows ordered by `sequence ASC` from `1` to `max`: verify `row.sequence === prevSeq + 1`, `row.prevHash === prevEntryHash`, recompute `payloadHash` and `entryHash`, and assert `row.entryHash === recomputedEntryHash`. Any single-bit mutation, deletion, insertion, or reordering breaks all subsequent `entryHash` links.

---

## 7. Full Threat Model, Cyberattack Prevention Matrix & Honest Cryptographic Boundaries

### 7.1 Threat Model & Prevention Matrix

| # | Threat / Attack Vector | Adversary Capability | Mitigation & Cryptographic / AppSec Control |
| :--- | :--- | :--- | :--- |
| 1 | **Harvest-Now-Decrypt-Later (HNDL)** | Nation-state captures DB backups & S3 blobs today, decrypts with future CRQC | All DEKs wrapped with **Hybrid `ML-KEM-768` + `X25519`** transcript-bound HKDF combiner; attacker must break **both** FIPS 203 lattice hardness and Curve25519 ECDLP. |
| 2 | **Full Database + Object Storage Breach** | Attacker dumps PostgreSQL + S3/R2 buckets | Encrypted files (`.cipherintake.enc`), `SUBMISSION_META`, `REQUEST_META`, and Vault private keys are all AES-256-GCM encrypted; capability tokens stored as `SHA-256(token)`; passcodes hashed via Argon2id; zero plaintext recovery without Firm Vault passphrase/recovery key. |
| 3 | **Audit Log Tampering / History Rewriting** | Rogue DB admin or attacker with SQL write attempts to delete/modify log entries | Monotonic `sequence` + SHA-256 `prevHash -> entryHash` chaining + periodic `ML-DSA-65 + Ed25519` signed checkpoints + receipt `serverAnchor` pinning `auditSequence` & `auditEntryHash` in client-held receipts. |
| 4 | **Capability Link Brute-Force / Enumeration / Replay** | Automated scanning of `/portal/[token]` or passcode guessing | 256-bit CSPRNG token ($2^{256}$ search space); DB stores `SHA-256(token)` with `timingSafeEqual`; Argon2id passcode gate with 5-attempt/15m rate limit + 10-failure lockout; strict expiry & revocation checks. |
| 5 | **XSS / CSRF / Clickjacking / CSP Bypass** | Malicious script injection attempting to steal unlocked Vault keys or `#k` | Strict CSP (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'`); zero third-party analytics/CDN scripts; Vault keys kept strictly in JS closure memory (never `localStorage`/`sessionStorage`), wiped on lock/idle timeout; `X-Frame-Options: DENY`; `SameSite=Strict` cookies + CSRF origin checks. |
| 6 | **Path Traversal & Malicious Filename Injection** | Client uploads `../../etc/passwd` or `<script>.pdf` as filename | Original filename is encrypted inside `SUBMISSION_META` and never used as an object-storage key (storage keys use server-generated opaque UUIDv7/ULID paths like `blobs/<firmId>/<submissionId>.cipherintake.enc`). On browser download, decrypted filename is sanitized (strip path separators `/ \ ..`, control chars, null bytes, leading dots, truncate to 255 chars) and rendered safely via React text nodes (no `dangerouslySetInnerHTML`). |
| 7 | **MIME Spoofing & Polyglot File Upload** | Client renames `.exe`/HTML polyglot as `passport.pdf` | Server enforces strict max encrypted blob size; client-side magic-byte inspection (`%PDF-`, PNG/JPEG headers) validates declared item type before encryption; Firm browser renders previews via sandboxed PDF/image blobs (`Content-Security-Policy: sandbox` / `Blob` URLs with forced `download` attribute for untrusted types) never executing inline HTML/SVG scripts! |
| 8 | **SSRF / DoS / Large-File Memory Exhaustion** | Attacker uploads multi-GB payload or oversized JSON header to crash browser/server | Server issues size-bounded upload constraints (default max **50 MB** per item, configurable); `.cipherintake.enc` parser enforces `headerLength <= 65536` and `chunkSize <= 16 MiB` before allocation; streaming chunked encryption/decryption processes 4 MiB chunks sequentially without loading multiple copies in RAM; zero server-side URL fetching (no SSRF surface). |
| 9 | **Cross-Request Ciphertext Transplant / Chunk Reordering** | Attacker swaps `.cipherintake.enc` chunks or moves ciphertext from Item A to Item B | Every chunk's `AES-256-GCM` AAD binds `magic || version || flags || chunkSize || SHA-256(jsonHeader) || requestId || itemId || submissionId || chunkIndex || isFinalChunk`; DEK wrap AAD binds `requestId || itemId || submissionId || firmKeyFingerprint`. Any swap, reorder, or truncation fails GCM tag verification immediately. |
| 10 | **Key Compromise & Insider Threat** | Compromised Firm reviewer account or stolen Vault backup | Vault private keys require user's Master Passphrase (`PBKDF2` 600k iters) or 24-word Recovery Key; auto-lock after inactivity wipes memory; Firm role separation (Admin vs Reviewer); `keyVersion` tracking + key rotation capability; server admins cannot decrypt any Vault or client data. |

---

### 7.2 Honest Cryptographic Boundaries (Zero-Knowledge Transparency)

CipherIntake makes the following **explicit, honest** distinction between server-visible operational metadata and strictly zero-knowledge data:

| Data Category | Visibility to CipherIntake Server | Rationale / Tradeoff |
| :--- | :--- | :--- |
| **Document Plaintext Bytes** | **Zero-Knowledge (Blind)** | Encrypted in-browser into `.cipherintake.enc` before upload. |
| **Original Filename, MIME, Page Count, Notes** | **Zero-Knowledge (Blind)** | Encrypted inside `SUBMISSION_META` (256B-padded JSON). |
| **Raw `plaintextSha256`** | **Zero-Knowledge (Blind)** | Hidden inside `SUBMISSION_META`; server only sees `saltedPlaintextCommitment` using a 256-bit secret salt. |
| **Client Name, Email, Case Ref, Instructions, Request Title** | **Zero-Knowledge (Blind)** | Encrypted inside `REQUEST_META` under 256-bit `RMK` (`firmWrappedRmk` for Firm; `#k=` fragment for Client). |
| **Reviewer Rejection Reasons** | **Zero-Knowledge (Blind)** | Encrypted via `K_feedback` derived via HKDF-SHA-256 from `RMK` (`#k=`). |
| **Firm/Staff Private Keys & Vault Passphrases** | **Zero-Knowledge (Blind)** | Wrapped client-side via `PBKDF2` / `HKDF(Recovery)` into `VMK`, or delegated via `staffKeyGrant`. |
| **Raw Capability Token (`rawToken`) & `#k` (`RMK`)** | **Zero-Knowledge (Blind)** | Server stores only `SHA-256(rawToken)`; `#k=` never leaves browser in HTTP requests. |
| **Request ID, Item ID, Submission ID, Status, Timestamps** | **Visible to Server** | Required for routing, workflow state (`PENDING`, `APPROVED`, `REJECTED`), expiry, and audit logs. |
| **Encrypted Blob Size (`encryptedBytes`)** | **Visible to Server** | Required for storage quotas, DoS limits, and S3/R2 object accounting (approximates plaintext size within chunk/tag overhead). |
| **Firm Account Email, Firm Name, Billing Tier** | **Visible to Server** | Required for Firm authentication, RBAC, and SaaS operations. |
| **Client IP Address / User-Agent (Transient)** | **Visible to Server** | Required for rate-limiting, passcode brute-force lockout, and security telemetry. |
| **Client-Side Web JS Integrity Trust Boundary** | **Trust-On-First-Use (Web App)** | As with all browser-based E2EE web apps, a compromised server serving malicious JS could attempt key exfiltration. Mitigated by strict CSP, deterministic reproducible builds, Subresource Integrity (SRI) where applicable, zero third-party scripts, and support for offline verification of receipts. |

---

## 8. Cryptographic Test Suite Specification (Phase 2 Blueprint)

Phase 2 MUST implement an automated Vitest suite (`tests/crypto/*.test.ts`) covering every invariant below with **zero skipped or mocked crypto assertions**:

1. **Hybrid KEM (`ML-KEM-768 + X25519`) Tests:**
   - Valid keygen + encapsulate + decapsulate round-trip produces identical 32-byte `KEK_wrap`.
   - Flipping 1 bit in `ct_mlkem` causes decapsulation mismatch (`KEK_wrap_enc !== KEK_wrap_dec`).
   - Flipping 1 bit in `eph_pk_x25519` causes decapsulation mismatch.
   - Flipping 1 bit in `pk_mlkem` or `pk_x25519` passed to combiner produces a different `KEK_wrap` (transcript binding test).
   - Low-order / all-zero `X25519` peer public key (e.g., `new Uint8Array(32)`) is rejected.

2. **Hybrid Signatures (`ML-DSA-65 + Ed25519`) Tests:**
   - Sign + dual-verify succeeds on RFC 8785 canonical receipt payload.
   - **Single-algorithm tamper rejection:**
     - Flipping 1 bit in `mlDsa65` signature while keeping `ed25519` valid MUST return `false`.
     - Flipping 1 bit in `ed25519` signature while keeping `mlDsa65` valid MUST return `false`.
     - Modifying 1 character in `receipt.payload` MUST return `false`.
   - Domain separation test: signing identical JSON under `ReceiptSig` domain fails verification under `FirmCountersig`, `AuditCheckpoint`, or `RequestManifest` domain.
   - Stage 1 (`INTAKE_ATTESTATION`) + Stage 2 (`FIRM_COUNTERSIGNED`) end-to-end verification + `saltedPlaintextCommitment` verification against raw file bytes.
   - `requestManifestSignature` test: canonical `itemRulesHash` + `M_manifest` dual-signature verification passes; mutating any item rule (`maxFileSizeMb`, `acceptedFormats`, `sortOrder`), `capabilityTokenHash`, `expiresAt`, or flipping 1 bit in either signature fails verification.

3. **`.cipherintake.enc` Chunked Streaming AEAD Tests:**
   - Round-trip encryption & decryption for: 0-byte file, 1-byte file, exact 1-chunk boundary (`4,194,304` bytes), multi-chunk (`4,194,305` bytes), and **large-file boundary test (`12 MB` and `50 MB`)** verifying bounded chunked processing.
   - Flipping 1 bit in `jsonHeader` fails chunk 0 AAD authentication.
   - Flipping 1 bit in chunk `i` ciphertext or auth tag fails decryption.
   - Swapping chunk `0` and chunk `1` fails decryption (chunk index AAD binding).
   - Truncating the last chunk (removing chunk `N-1` and patching `header.chunkCount`? Fails headerHash; removing chunk `N-1` without patching? Fails `isFinalChunk === 1` / EOF check).
   - **Cross-request ciphertext transplant:** Encrypting under `req_A / itm_A` and attempting decryption with expected context `req_B / itm_B` MUST fail immediately.

4. **Vault Key Bundle, Passphrase Rotation, Recovery Key & Multi-Staff Delegation Tests:**
   - Setup Owner Vault -> unlock with correct passphrase -> decrypt all 4 private keys (`ml_kem768`, `x25519`, `ml_dsa65`, `ed25519`) and verify byte-for-byte equality.
   - Unlock with wrong passphrase throws/fails AES-GCM tag check.
   - Recover Vault using 24-word BIP-39 mnemonic -> succeeds; corrupting 1 word fails BIP-39 checksum (`validateMnemonic === false`).
   - **Passphrase rotation test (`passphraseEpoch`):** Rotate passphrase -> old passphrase fails to unlock new bundle; new passphrase unlocks same Workspace Keyring; 24-word Recovery Key **still** unlocks the exact same Workspace Keyring!
   - **Multi-staff `staffKeyGrant` & Workspace Key Rotation (`vN -> vN+1`) test:** Owner creates `staffKeyGrant` to Staff Reviewer's `personalPublicKeys` -> Staff unlocks Personal Vault and decrypts `v1` Workspace Keyring -> Owner rotates Workspace Keypair to `v2` and re-wraps `v1..v2` only to active Staff -> Active Staff can decrypt both `v1` and `v2` payloads; revoked/excluded Staff cannot decrypt `v2` payloads; wrong `staffUserId` or `keyRingEpoch` AAD fails decryption.

5. **Capability Token, `RMK` (`#k=`), Feedback Key (`K_feedback`) & Audit Chain Tests:**
   - `rawToken` hashes to DB `tokenHash`; wrong token rejected in constant time.
   - `REQUEST_META` encrypted under `RMK` decrypts both via Client `#k=<rmkBase64Url>` AND via Firm Vault unwrapping `firmWrappedRmk`.
   - `K_feedback` derived from `RMK` encrypts/decrypts rejection reason; wrong `RMK` (`#k=`) or wrong `itemId` AAD fails AES-GCM.
   - **Hash-chain audit log tamper detection:** Append 25 events -> `verifyAuditChain()` returns `true`; mutating `payload`, `timestamp`, `actorId`, or deleting row `#12` causes `verifyAuditChain()` to pinpoint the exact corrupted `sequence` and fail.
