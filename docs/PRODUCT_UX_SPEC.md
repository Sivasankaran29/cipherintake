# CipherIntake — Complete Product & UX Specification

**Document Version:** 1.0.0  
**Status:** Approved Phase 1 Planning Baseline  
**Classification:** Zero-Knowledge Post-Quantum Compliance Portal  
**Target Cryptographic Profile:** Hybrid Post-Quantum Cryptography (FIPS 203 `ML-KEM-768` + `X25519`, FIPS 204 `ML-DSA-65` + `Ed25519`, `AES-256-GCM`, Browser `PBKDF2-HMAC-SHA-256` [600k iter], Server `Argon2id`, `HKDF-SHA-256`, `SHA-256`)

---

## 1. Product Vision & Zero-Knowledge Compliance Principles

### 1.1 Strategic Positioning & Problem Statement

Regulated organizations—accounting and tax practices, law firms, wealth managers, fintech compliance teams, and healthcare/insurance providers—collect highly sensitive documents (government IDs, tax returns, bank statements, medical records, discovery evidence) from external clients every day. Traditional "secure portals" and email attachments fail on three critical fronts:

1. **Harvest-Now, Decrypt-Later (HNDL) Exposure:** Adversaries routinely intercept and archive encrypted TLS traffic and classical RSA/ECC-encrypted cloud storage blobs today, waiting for fault-tolerant quantum computers (Shor's algorithm) to retroactively decrypt long-retention compliance files (7–30+ year statutory retention windows).
2. **Server-Side Plaintext Exposure:** Conventional portals decrypt uploaded files on the vendor's backend to scan, preview, or re-encrypt with vendor-managed KMS keys. A single backend breach, subpoena, insider threat, or misconfigured bucket exposes all client PII.
3. **Weak Submission Provenance:** Standard upload portals provide mutable database timestamps ("Uploaded at 14:02") that lack cryptographic non-repudiation for regulatory audits or legal disputes.

**CipherIntake** solves all three problems in a single, friction-free browser experience:

- **Harvest-Now-Decrypt-Later (HNDL) Defense:** All document payloads and sensitive metadata are encrypted **inside the sender's browser** before a single byte leaves the device, using a randomly generated `AES-256-GCM` Data Encryption Key (DEK) wrapped via **Hybrid Post-Quantum Key Encapsulation (`ML-KEM-768` + `X25519`)**. Even if an attacker steals the entire database and transport logs today and acquires a cryptanalytically relevant quantum computer in the future, they cannot break both `ML-KEM-768` (module-lattice) and `X25519` (elliptic curve) combined via `HKDF-SHA-256`.
- **True Server-Blind Zero-Knowledge Architecture:** The CipherIntake server never sees plaintext documents, file names, MIME types, client names, request titles, rejection reasons, vault passphrases, recovery keys, or unencrypted private keys. The server stores strictly authenticated `.cipherintake.enc` ciphertexts, opaque UUIDs, salted/hashed capability tokens, public keys, and wrapped key envelopes.
- **Zero-Account External Client Friction:** External clients do **not** register, remember passwords, or install software. They click a capability link (`/portal/{token}#k={fragmentKey}`), optionally enter a 6-digit/alphanumeric passcode, pass instant local pre-flight validation (magic bytes, size, PDF page count, image resolution), encrypt locally in-browser into `.cipherintake.enc`, and upload.
- **Tamper-Evident Hybrid PQC Signed Receipts:** Every submission generates a downloadable `.cipherintake-receipt.json` and printable PDF/HTML summary featuring two-stage **Hybrid Post-Quantum Digital Signatures (`ML-DSA-65` + `Ed25519`)** (`INTAKE_ATTESTATION` at upload, upgraded to `FIRM_COUNTERSIGNED` upon firm approval), incorporating a client-salted plaintext hash commitment (`saltedPlaintextCommitment = hex(SHA-256("CipherIntake-v1-PlaintextCommit\x00" || commitmentSalt_32B || plaintextSha256_32B))`). Anyone can verify submission integrity and timestamp authenticity offline or online at `/verify` without exposing the document or its raw hash to the server.
- **Verifiable Security Telemetry:** The `/security` inspector lets compliance officers and security auditors inspect live wrapped DEKs, verify hash-chained audit logs, and run non-destructive cryptographic tamper tests (ciphertext bit-flip rejection, DB breach simulation, receipt tamper detection, brute-force lockouts).

---

### 1.2 Core Zero-Knowledge Guarantees (The Server-Blind Boundary)

| Data Asset | Plaintext Location | Server Storage Representation | Server Access Level |
| :--- | :--- | :--- | :--- |
| **Uploaded Document Binary** | Client browser (pre-upload) & Unlocked Firm browser (post-download) | `.cipherintake.enc` (`"CIENC01\x00"` header + 4 MiB chunked `AES-256-GCM` ciphertext blobs with binary per-chunk AAD) | **Zero-Knowledge (Opaque Ciphertext)** |
| **Document File Name, Size, MIME, Plaintext SHA-256** | Client browser & Unlocked Firm browser | Encrypted inside `encryptedItemMetadata` (`AES-256-GCM` with `SUBMISSION_META` AAD under item DEK) | **Zero-Knowledge (Opaque Ciphertext)** |
| **Document Encryption Key (DEK)** | Ephemeral in-memory during encrypt/decrypt | `ML-KEM-768` ciphertext (1088B) + `X25519` ephemeral pubkey (32B) + `AES-256-GCM` wrapped 32B DEK (`HKDF-SHA-256` `CipherIntake-v1-HybridKEM-MLKEM768-X25519`) | **Zero-Knowledge (Wrapped to Firm Public Key)** |
| **Request Title, Client Name, Client Email/Ref, Instructions** | Firm browser (Unlocked) & Client browser (via `#k=` fragment) | Encrypted inside `encryptedRequestMetadata` (`AES-256-GCM` under `RMK` wrapped to Firm PK + Client Fragment Key) | **Zero-Knowledge (Opaque Ciphertext)** |
| **Rejection / Revision Reasons** | Firm browser (Unlocked) & Client browser | Encrypted inside `encryptedReviewNote` (`AES-256-GCM` under `K_feedback = HKDF-SHA-256(RMK, utf8(requestId), "CipherIntake-v1-FeedbackKey\x00" \|\| itemId, 32)`) | **Zero-Knowledge (Opaque Ciphertext)** |
| **Firm Passphrase & Recovery Key** | Firm user memory / offline 24-word BIP-39 Recovery Kit | **Never transmitted to server.** Only `passphraseWrapper` (`kdfAlg: "PBKDF2-HMAC-SHA-256"`, `iterations: 600000`, `saltB64`) & `recoveryWrapper` (`saltB64`) stored | **Zero-Knowledge (Never Leaves Browser)** |
| **Firm Vault Master Key (`VMK`) & Private Keys (`sk_kem`, `sk_x25519`, `sk_dsa`, `sk_ed25519`)** | Firm browser heap memory **only while Vault is UNLOCKED** | Two-tier envelope: `encryptedWorkspaceKeyring` (or `personalEncryptedKeys` for staff) under 32B `VMK` + `passphraseWrapper` (`KEK_pass` via `PBKDF2-HMAC-SHA-256`) & `recoveryWrapper` (`KEK_recovery` via `HKDF-SHA-256` from BIP-39 entropy) | **Zero-Knowledge (Encrypted Two-Tier Keyring)** |
| **Portal Capability Token** | Invite URL path (`/portal/{token}`) | `SHA-256(token)` lookup hash | **One-Way Hash Only** |
| **Portal URL Fragment Key (`#k=...`)** | Invite URL fragment (never sent in HTTP requests per RFC 3986) | **Never transmitted to server** | **Zero-Knowledge (Browser Fragment Only)** |
| **Optional Portal Passcode** | Firm creator & Client input | Server-side `Argon2id` (`node:crypto.argon2`, `m=65536 KiB, t=3, p=1`, 16B `requestSalt`) verifier hash | **One-Way Verifier Only** |
| **Client Unsalted File SHA-256** | Client browser & local `.cipherintake-receipt.json` (`clientLocalDisclosure.items[].commitmentSaltB64` kept local) | Only `saltedPlaintextCommitment = hex(SHA-256("CipherIntake-v1-PlaintextCommit\x00" \|\| commitmentSalt_32B \|\| plaintextSha256_32B))` stored in signed receipt log | **Zero-Knowledge (Pre-image Resistant Commitment)** |
| **Operational Metadata (Required by Server)** | Firm & Server | `firmId`, `requestId`, `itemId`, `status`, `expiresAt`, `reminderSchedule`, `cipherSizeBytes`, `auditChainHash` | **Plaintext Structural Metadata (Non-PII)** |

> **Strict PII Exclusion Rule:** Request titles, client display names, client email addresses used for display, custom item labels, and rejection reasons MUST NEVER be sent to the backend in plaintext. If optional automated email reminder dispatch is enabled in a workspace, only an explicit opt-in "Dispatch Notification Address" (encrypted at rest or tokenized via workspace webhook relay) is used solely at dispatch time, or reminders run via privacy-preserving webhook/local demo queue without exposing document contents.

---

### 1.3 Visual Trust Model & Cryptographic UX Language

CipherIntake enforces an unmistakable, calm, high-trust visual language so both compliance staff and non-technical clients always know **where keys live** and **what state the vault is in**.

#### A. Vault State Visual System (Firm Workspace)
1. **Unlocked Vault State (`UNLOCKED`)**:
   - **Header Pill:** Emerald/Teal badge (`#059669` bg tint, `#10B981` border) with unlocked padlock icon: `Vault Unlocked • PQC Keys in Memory • Auto-lock 14:32`.
   - **Behavior:** Clicking the pill offers immediate `Lock Vault Now` or `Adjust Timeout`. Decrypted document previews, client names, request titles, and approve/reject actions are active.
2. **Locked Vault State (`LOCKED`)**:
   - **Header Pill:** Amber/Slate badge (`#D97706` bg tint) with locked padlock icon: `Vault Locked • Click to Unlock`.
   - **UI Rendering:** Structural tables, request UUIDs, statuses, counts, and timestamps remain visible, while all zero-knowledge fields (Client Name, Request Title, File Previews, Rejection Reasons) render blurred/redacted placeholders (`[Encrypted — Unlock Vault to Decrypt]`) alongside a non-blocking **Unlock Vault Modal / Inline Gate** with Passphrase input and `Use Recovery Key` fallback.
3. **Uninitialized Vault State (`UNINITIALIZED`)**:
   - **Header Pill:** Crimson/Indigo alert badge: `Vault Setup Required`.
   - **UI Rendering:** All workspace actions (`Create Request`, `Create Template`, `Review Submissions`) route directly to `/vault/setup` until key generation and Recovery Kit confirmation are completed.

#### B. Client-Side Crypto Indicators (Both Firm & Client Portals)
- **Zero-Knowledge Shield Pill:** Always anchored in top chrome (`Client-Side Encrypted • ML-KEM-768 + AES-256-GCM`). Clicking opens a concise "How Your Data Is Protected" popover showing the exact native WebCrypto & pure-TypeScript PQC steps (strict zero-WASM CSP compliance).
- **Pre-Upload Pipeline Stepper (External Client Portal):** Replaces generic "Uploading..." spinners with a transparent 4-phase progress bar:
  1. `1. Local Pre-Flight Check` (Magic bytes, size, PDF/image inspection)
  2. `2. Generating Ephemeral AES-256-GCM Key`
  3. `3. Hybrid PQC Wrap (ML-KEM-768 + X25519)`
  4. `4. Uploading Ciphertext & Signing PQC Receipt`
- **No-Plaintext Guarantee Footer:** Visible on `/portal/[token]` and `/verify`: `"Your files are encrypted inside your browser before transmission. CipherIntake servers cannot read your documents."`

---

## 2. Actors & RBAC Permission Matrix

### 2.1 Actor Definitions

| Actor | Authentication Mechanism | Key Material Held | Primary Responsibilities |
| :--- | :--- | :--- | :--- |
| **Firm Owner / Admin** | Email + Password + MFA/Session Cookie (Auth) **plus** Firm Vault Passphrase (Cryptographic) | Personal Staff Keys + **Workspace Admin Authority** over Firm `ML-KEM-768/X25519` & `ML-DSA-65/Ed25519` Keyring | Register workspace, initialize/rotate PQC Vault, export Recovery Kit, invite/revoke Staff Reviewers, manage workspace retention & purge policies, full template/request/review/security permissions. |
| **Staff Reviewer** | Invited Email + Password + Session Cookie (Auth) **plus** Personal Vault Passphrase (Cryptographic) | Personal `ML-KEM-768/X25519` Keypair + **Owner-granted wrapped copy of Workspace Keyring** | Unlock Vault in browser, create/clone/edit checklist templates, create & manage document requests, decrypt & preview client submissions, approve/reject/request revisions, trigger/preview reminders, view `/security` telemetry. |
| **External Client** | **No Account.** Capability Token in URL path (`/portal/{token}`) + Fragment Metadata Key (`#k=...`) + Optional 6-digit/alphanumeric Passcode | Ephemeral session AES-256-GCM DEKs per file + Fragment `RMK` in browser memory + Local `commitmentSaltB64` | Open portal link, pass optional passcode gate, inspect checklist requirements, run local pre-flight checks, encrypt (`.cipherintake.enc`) & upload files, re-upload rejected/revision-requested items, download PQC-signed `.cipherintake-receipt.json` & summary. |
| **Public Verifier** | **No Account / Anonymous.** Public access to `/verify` | None (uses embedded/publicly pinned Portal Witness `ML-DSA-65` + `Ed25519` public keys) | Upload or paste `.cipherintake-receipt.json`, optionally select local original file for zero-upload commitment match, verify hybrid `ML-DSA-65` & `Ed25519` signatures offline in-browser, optionally run online anchor check. |

> **Multi-Staff Key Grant Mechanism (Zero-Knowledge Staff Onboarding):**  
> When a **Staff Reviewer** accepts an invitation, their browser generates a personal `ML-KEM-768 + X25519` keypair protected by their own passphrase. Their status becomes `PENDING_KEY_GRANT`. The **Firm Owner/Admin** (with Vault `UNLOCKED`) clicks `Grant Vault Access` in `/settings`, which wraps the active Workspace Private Keyring (`sk_kem`, `sk_x25519`, `sk_dsa`, `sk_ed25519`) to the Staff Reviewer's public key. The server never sees the unwrapped keyring.

---

### 2.2 Complete RBAC Permission Matrix

**Legend:**
- `ALLOW` = Permitted unconditionally by role
- `ALLOW (UNLOCKED)` = Permitted **only** when the actor's browser PQC Vault is in `UNLOCKED` state
- `ALLOW (SCOPED)` = Permitted only for the specific request tied to the capability token / receipt
- `DENY` = Blocked at both UI and API/cryptographic layer (`HTTP 403` / missing key material)

| Resource / Action | Firm Owner / Admin | Staff Reviewer | External Client | Public Verifier |
| :--- | :--- | :--- | :--- | :--- |
| **Workspace Registration & Initial Vault Setup (`/vault/setup`)** | `ALLOW` | `DENY` | `DENY` | `DENY` |
| **Export / Confirm Recovery Kit** | `ALLOW (UNLOCKED)` | `DENY` | `DENY` | `DENY` |
| **Unlock / Lock Own Vault Session** | `ALLOW` | `ALLOW` | `DENY` | `DENY` |
| **Rotate Vault Passphrase (Re-wrap Personal Keyring)** | `ALLOW (UNLOCKED)` | `ALLOW (UNLOCKED)` | `DENY` | `DENY` |
| **Recover Vault via 24-Word BIP-39 Recovery Key** | `ALLOW` | `ALLOW` (Personal) | `DENY` | `DENY` |
| **Rotate Workspace PQC Keypair (`vN -> vN+1`)** | `ALLOW (UNLOCKED)` | `DENY` | `DENY` | `DENY` |
| **Update Workspace Profile, Retention & Purge Policies (`/settings`)** | `ALLOW` | `DENY` | `DENY` | `DENY` |
| **Invite Staff Reviewer / Grant Keyring / Change Role / Revoke Staff** | `ALLOW (UNLOCKED)` (for key grant) / `ALLOW` (revoke) | `DENY` | `DENY` | `DENY` |
| **View Checklist Templates (`/templates`)** | `ALLOW` | `ALLOW` | `DENY` | `DENY` |
| **Create / Clone / Edit / Archive Checklist Templates** | `ALLOW` | `ALLOW` | `DENY` | `DENY` |
| **Create New Document Request (`/requests/new`)** | `ALLOW (UNLOCKED)` | `ALLOW (UNLOCKED)` | `DENY` | `DENY` |
| **View Request List & Statuses (`/dashboard`)** | `ALLOW` (Metadata decrypted only if `UNLOCKED`) | `ALLOW` (Metadata decrypted only if `UNLOCKED`) | `DENY` | `DENY` |
| **Revoke / Extend Expiry / Regenerate Passcode on Request** | `ALLOW (UNLOCKED)` | `ALLOW (UNLOCKED)` | `DENY` | `DENY` |
| **Access Client Portal (`/portal/[token]`) & Unlock Passcode Gate** | `DENY` (Preview only via Firm view) | `DENY` | `ALLOW (SCOPED)` | `DENY` |
| **Encrypt & Upload Submission Item(s) + Download Receipt** | `DENY` | `DENY` | `ALLOW (SCOPED)` | `DENY` |
| **Decrypt & Preview/Download Client Submissions (`/requests/[id]`)** | `ALLOW (UNLOCKED)` | `ALLOW (UNLOCKED)` | `DENY` | `DENY` |
| **Approve / Reject / Request Revision on Item (with Encrypted Reason)** | `ALLOW (UNLOCKED)` | `ALLOW (UNLOCKED)` | `DENY` | `DENY` |
| **Re-Upload Rejected / Revision-Requested Item** | `DENY` | `DENY` | `ALLOW (SCOPED)` | `DENY` |
| **View Reminder Queue / Trigger Manual Reminder / Preview Log** | `ALLOW (UNLOCKED)` | `ALLOW (UNLOCKED)` | `DENY` | `DENY` |
| **Mark Request Completed / Archive Request** | `ALLOW (UNLOCKED)` | `ALLOW (UNLOCKED)` | `DENY` | `DENY` |
| **Execute Cryptographic Secure Purge (`PURGED` — destroy wrapped DEKs & ciphertexts)** | `ALLOW` (Requires typing confirmation phrase) | `DENY` | `DENY` | `DENY` |
| **View Security Audit Log & Run Cyberattack Defense Lab (`/security`)** | `ALLOW` | `ALLOW` (Read + Non-destructive tests) | `DENY` | `DENY` |
| **Verify `.cipherintake-receipt.json` Offline & Online (`/verify`)** | `ALLOW` | `ALLOW` | `ALLOW` | `ALLOW` |

---

## 3. Complete Inventory of Application Functions & Modules

### Module 1: Auth & Session Module
- **Purpose:** Manages firm/staff identity authentication separately from zero-knowledge cryptographic key access.
- **Core Functions:**
  - `registerFirmOwner(firmName, fullName, email, authPassword)`: Creates workspace tenant, user record (`role: OWNER`), server-side password hash (`node:crypto.argon2` `Argon2id`, `m=65536 KiB, t=3, p=1`—distinct from browser Vault Passphrase), and issues authenticated session cookie (`HttpOnly`, `SameSite=Strict`, `Secure`).
  - `loginUser(email, authPassword)`: Verifies credentials with constant-time comparison and per-IP/per-email sliding-window rate limiting (5 attempts / 15 min), returns workspace role, vault initialization status (`UNINITIALIZED` vs `INITIALIZED`), and encrypted key envelopes.
  - `acceptStaffInvite(inviteToken, fullName, authPassword)`: Validates unexpired staff invitation, creates `STAFF_REVIEWER` account, initializes `users.vault_key_status = UNINITIALIZED` (enum: `UNINITIALIZED | PENDING_KEY_GRANT | ACTIVE_GRANTED | REVOKED`).
  - `logoutUser()`: Invalidates server session token AND triggers `VaultContext.lockAndZeroMemory()`.
- **Separation Principle:** Changing login password NEVER affects Vault decryption keys; compromising auth session alone NEVER reveals plaintext documents.

### Module 2: PQC Client-Side Key Vault & Recovery Module
- **Purpose:** Executes all asymmetric/symmetric key generation, wrapping, unlocking, auto-locking, passphrase rotation, and recovery purely inside the browser using native WebCrypto (`crypto.subtle`) and pure-TypeScript PQC primitives (strict zero-WASM `'wasm-unsafe-eval'` CSP discipline).
- **Two-Tier `VMK` Key Hierarchy:**
  - A 32-byte random `VMK` (**Vault Master Key**) encrypts `VaultKeyBundle` (`{ sk_kem, sk_x25519, sk_dsa, sk_ed25519, keyVersion }`) via `AES-256-GCM` -> `encryptedWorkspaceKeyring` (for Firm Owners, or `personalEncryptedKeys` for Staff Reviewers' personal keypairs).
  - `VMK` is independently wrapped twice: (1) under `KEK_pass` (`PBKDF2-HMAC-SHA-256`, `600,000` iterations, 16-byte CSPRNG salt) -> `passphraseWrapper` (which embeds `{ kdfAlg: "PBKDF2-HMAC-SHA-256", iterations: 600000, saltB64 }`), and (2) under `KEK_recovery` (`HKDF-SHA-256(entropy_rec, salt_rec, "CipherIntake-v1-RecoveryKEK", 32)`) -> `recoveryWrapper` (which stores `saltB64 = base64(salt_rec)`).
- **Core Functions:**
  - `generateWorkspaceVault(passphrase)`:
    1. Generates 16-byte CSPRNG `salt` and derives `KEK_pass = PBKDF2-HMAC-SHA-256(passphrase, salt, 600000)`.
    2. Generates 32-byte CSPRNG `VMK` (`Vault Master Key`).
    3. Generates Hybrid Encryption Keypair: `ML-KEM-768` (`pk_kem`, `sk_kem`) + `X25519` (`pk_x25519`, `sk_x25519`).
    4. Generates Hybrid Workspace Signing Keypair: `ML-DSA-65` (`pk_dsa`, `sk_dsa`) + `Ed25519` (`pk_ed25519`, `sk_ed25519`).
    5. Generates 256-bit `entropy_rec` encoded as a **24-word BIP-39 recovery mnemonic** (`@scure/bip39`, with built-in 8-bit SHA-256 checksum) and 16-byte `salt_rec`, and derives `KEK_recovery = HKDF-SHA-256(entropy_rec, salt_rec, "CipherIntake-v1-RecoveryKEK", 32)`.
    6. Encrypts serialized `VaultKeyBundle` under `VMK` (`AES-256-GCM` -> `encryptedWorkspaceKeyring`, or `personalEncryptedKeys` for staff), wraps `VMK` under `KEK_pass` (`passphraseWrapper`), and wraps `VMK` under `KEK_recovery` (`recoveryWrapper` storing `saltB64`).
    7. Computes `firmKeyFingerprint = hex(SHA-256("CipherIntake-v1-KeyFP\x00" || pk_mlkem768 || pk_x25519 || pk_mldsa65 || pk_ed25519))`.
    8. Uploads **only** public keys, `encryptedWorkspaceKeyring` (or `personalEncryptedKeys`), `passphraseWrapper` (with embedded `kdfAlg`/`iterations`/`saltB64`), and `recoveryWrapper` (with `saltB64`) to server.
  - `unlockVaultWithPassphrase(passphrase)`: Fetches `passphraseWrapper` and `encryptedWorkspaceKeyring` (or `personalEncryptedKeys` + `staffKeyGrant` if Staff Reviewer), derives `KEK_pass` via `PBKDF2-HMAC-SHA-256`, unwraps `VMK`, decrypts `VaultKeyBundle` into volatile JS memory, and starts idle auto-lock timer. Throws `InvalidPassphraseError` on GCM auth tag failure (no partial decryption).
  - `unlockVaultWithRecoveryKey(bip39Mnemonic)`: Validates 24-word BIP-39 mnemonic & 8-bit SHA-256 checksum via `@scure/bip39` to recover `entropy_rec`, reads `salt_rec` from `recoveryWrapper.saltB64`, derives `KEK_recovery = HKDF-SHA-256(entropy_rec, salt_rec, "CipherIntake-v1-RecoveryKEK", 32)`, unwraps `VMK`, decrypts `encryptedWorkspaceKeyring` (or `personalEncryptedKeys`) into memory, and transitions vault to `RECOVERY_REQUIRED` -> prompts mandatory new passphrase setting before normal dashboard use.
  - `lockVault()`: Overwrites all secret key & `VMK` `Uint8Array` buffers with `0x00`, clears React/store state, sets `vaultState = LOCKED`.
  - `rotateVaultPassphrase(currentPassphrase, newPassphrase)`: Verifies `currentPassphrase` by unwrapping `VMK` from `passphraseWrapper`, derives `KEK_pass_new` (`PBKDF2-HMAC-SHA-256`, `600,000` iterations, fresh 16B `saltB64`), increments `passphraseEpoch`, re-wraps the **same `VMK`** into a new `passphraseWrapper`, and sends `{ passphraseEpoch, passphraseWrapper, isStaffPersonal? }` to `PUT /api/v1/vault/passphrase`. Because `VMK` and `recoveryWrapper` remain untouched, **passphrase rotation never invalidates the printed BIP-39 Recovery Kit**.
  - `rotateWorkspaceKeypair()`: Generates `vN+1` PQC keypairs (`ROTATING_KEYS`), re-encrypts updated `VaultKeyBundle` under `VMK` into `encryptedWorkspaceKeyring`, re-wraps active `staffKeyGrants` for non-revoked staff, publishes new `firmPublicKeys` for future requests while keeping historical encrypted key versions archived in `VaultKeyRing` so older submissions remain decryptable.

### Module 3: Checklist Template Engine
- **Purpose:** Provides reusable, compliance-grade document collection blueprints with strict per-item validation constraints.
- **Pre-Seeded System Templates (Clonable & Editable):**
  1. **Tax Pack (Individual & Business):** Government Photo ID, W-2 / 1099 Income Statements, Prior Year Tax Return (1040/1120), Bank Interest Summary (Optional).
  2. **KYC / AML Onboarding:** Passport / National ID (Front & Back), Proof of Residential Address (< 90 days), Certificate of Incorporation, Beneficial Ownership Declaration (UBO >= 25%).
  3. **Legal Discovery & Litigation Intake:** Executed Retainer Agreement, Chronological Correspondence Bundle (PDF), Financial Ledger Export, Witness Contact Sheet (Optional).
  4. **Medical & Insurance Claim Pack:** Claim Intake Form, Diagnostic / Physician Summary, Itemized Billing Statement, Insurance Policy Card (Front & Back).
- **Template & Item Schema:**
  - Template fields: `name`, `category` (`TAX`, `KYC_AML`, `LEGAL`, `MEDICAL`, `CUSTOM`), `description`, `isArchived`, `items[]`.
  - Per-Item Rule fields:
    - `label` (max 120 chars), `instructions` (max 1000 chars), `required` (`boolean`)
    - `acceptedFormats`: subset of `PDF`, `PNG`, `JPEG`, `WEBP`, `DOCX`, `XLSX`, `CSV`, `TXT` (mapped to strict MIME + magic-byte signatures)
    - `maxFileSizeMb`: `1` to `100` MB (default `25` MB)
    - `pdfMinPages` / `pdfMaxPages` (optional integer bounds when `PDF` accepted)
    - `imageMinWidthPx` / `imageMinHeightPx` (optional integer bounds when `PNG/JPEG/WEBP` accepted, e.g., `800x600` for readable ID scans)
    - `allowMultipleFiles`: `boolean` (default `false`, max 5 files per item if `true`)
- **Functions:** `listTemplates`, `cloneTemplate`, `createTemplate`, `updateTemplate`, `archiveTemplate`, `validateTemplateRules`.

### Module 4: Document Request & Capability-Link Lifecycle Module
- **Purpose:** Creates, distributes, monitors, and revokes zero-knowledge collection requests linked to external clients via capability URLs.
- **Core Functions:**
  - `createRequest(wizardPayload)`:
    1. Requires `UNLOCKED` Vault.
    2. Browser generates client-side ULIDs `requestId = "req_<ulid>"` and per-item `itemId = "itm_<ulid>"` locally *before* computing `AAD_firmWrappedRmk` and `AAD_reqMetaPayload`.
    3. Generates 256-bit `capabilityToken` (server stores `SHA-256(capabilityToken)` only), 256-bit `RMK` (Request Metadata Key), and `requestSalt` (16B).
    4. Encrypts `{ requestTitle, clientName, clientReference, clientEmailMaskedHint, customMessage, itemLabelsAndInstructions[] }` with `AES-256-GCM` under `RMK` (using `AAD_reqMetaPayload`) -> `encryptedRequestMetadata`.
    5. Wraps `RMK` using Firm `ML-KEM-768 + X25519` public key (using `AAD_firmWrappedRmk`) -> `firmWrappedRmk`.
    6. Generates capability URL: `https://{origin}/portal/{capabilityToken}#k={base64url(RMK)}`.
    7. If passcode enabled: generates or validates 6-digit numeric / 8-char alphanumeric `passcode` and transmits over TLS for immediate server-side `node:crypto.argon2` hashing (`Argon2id`, `m=65536 KiB, t=3, p=1`, 16B `requestSalt`) and immediate memory wipe of plaintext passcode (only verifier stored on server).
    8. Persists request (`requestId`, `status: ACTIVE`), structural checklist items (`itemId`, `itemRules`, `status: PENDING_UPLOAD`), `expiresAt`, and `reminderCadence`.
  - `revokeCapabilityLink(requestId)`: Immediately invalidates `tokenHash` and sets `status: REVOKED` (or generates replacement token while invalidating prior link).
  - `extendRequestExpiry(requestId, newExpiresAt)`: Extends deadline for `ACTIVE`, `EXPIRED`, or `REVOKED` requests.
  - `generateInviteQrAndSnippet(fullCapabilityUrl, passcodeHint)`: Renders local-only QR code (`<canvas>`/`<svg>`, never sent to third-party QR APIs!) and copyable email/SMS message template.

### Module 5: Client Zero-Knowledge Portal & Pre-Flight Validator Module
- **Purpose:** Enables zero-account external clients to inspect checklists, validate files strictly before encryption, encrypt in-browser into `.cipherintake.enc`, and upload with resilient retry.
- **Core Functions:**
  - `resolvePortalCapability(token, urlFragmentKey)`: Calls `GET /api/v1/portal/{token}`. If `passcodeRequired: true`, renders Passcode Gate first; on unlock, receives `encryptedRequestMetadata` and decrypts checklist locally using `#k=urlFragmentKey`.
  - `runLocalPreFlightValidation(file, itemRules)`:
    1. **Extension & MIME Check:** Validates extension + browser MIME type against `itemRules.acceptedFormats`.
    2. **Magic-Byte Signature Inspection:** Reads first 16–32 bytes (`File.slice(0, 32)`) to verify actual binary file headers (`%PDF-` = `25 50 44 46 2D`, PNG = `89 50 4E 47 0D 0A 1A 0A`, JPEG = `FF D8 FF`, WEBP = `52 49 46 46 .. 57 45 42 50`, ZIP/DOCX/XLSX = `50 4B 03 04` + central directory check). Prevents renamed `.exe`/`.html` spoofing.
    3. **Size Check:** Ensures `file.size > 0` and `file.size <= maxFileSizeMb * 1024 * 1024`.
    4. **PDF Structural & Page Count Inspection:** Parses PDF header/EOF/page tree in-browser to verify non-corrupted PDF, detect encrypted/password-locked PDFs (warns/blocks if rule requires readable PDF), and verify `pdfMinPages <= pageCount <= pdfMaxPages`.
    5. **Image Dimension Inspection:** Decodes via `createImageBitmap` / `Image()` locally to verify `naturalWidth >= imageMinWidthPx` and `naturalHeight >= imageMinHeightPx`.
  - `encryptAndUploadItem(file, itemId, firmPublicKeys)`:
    1. Generates client-side `submissionId = "sub_<ulid>"` locally *before* computing `.cipherintake.enc` `jsonHeader`, `AAD_wrappedDek`, `AAD_chunk[i]`, and `SUBMISSION_META` AAD.
    2. Generates random 256-bit `DEK` + per-chunk 96-bit nonces + 32-byte `commitmentSalt` (`commitmentSaltB64`).
    3. Computes `plaintextSha256 = SHA-256(fileBytes)` and `saltedPlaintextCommitment = hex(SHA-256("CipherIntake-v1-PlaintextCommit\x00" || commitmentSalt_32B || plaintextSha256_32B))`.
    4. Encrypts `itemMetadata = { fileName, mimeType, fileSizeBytes, plaintextSha256, uploadedAtClientIso }` using `DEK` (`AES-256-GCM` with `SUBMISSION_META` AAD).
    5. Encrypts `fileBytes` into `.cipherintake.enc` format (`"CIENC01\x00"` 8-byte magic header + `jsonHeader` + 4 MiB chunked `AES-256-GCM` frames with binary per-chunk `AAD_chunk[i] = magic || version || flags || chunkSize || SHA-256(rawJsonHeaderBytes) || requestId || 0x00 || itemId || 0x00 || submissionId || 0x00 || uint32BE(i) || uint8(isFinal)`).
    6. Performs `ML-KEM-768.encapsulate(firmPublicKeys.pk_kem)` -> `(ct_mlkem, ss_mlkem)` and ephemeral `X25519` DH (`firmPublicKeys.pk_x25519`) -> `(eph_pk_x25519, ss_x25519)`.
    7. Derives `KWK = HKDF-SHA-256(ikm = ss_mlkem || ss_x25519, salt = pk_mlkem || pk_x25519 || ct_mlkem || eph_pk_x25519, info = "CipherIntake-v1-HybridKEM-MLKEM768-X25519", L = 32)` and wraps `DEK` (`AES-256-GCM` with `AAD_wrappedDek` -> `wrappedDek`).
    8. Uploads `.cipherintake.enc` encrypted blob + `submissionId` + `wrappedDek` + `ct_mlkem` + `eph_pk_x25519` + `encryptedItemMetadata` + `saltedPlaintextCommitment` (never `plaintextSha256` or `commitmentSaltB64`) to `POST /api/v1/portal/{token}/submissions` with resumable/idempotent chunk retry (up to 3 automatic exponential-backoff retries).

### Module 6: Tamper-Evident Hybrid PQC Receipt & Verification Module
- **Purpose:** Provides two-stage cryptographic, non-repudiable proof of submission and firm verification (`INTAKE_ATTESTATION` -> `FIRM_COUNTERSIGNED`), verifiable offline or online using canonical `.cipherintake-receipt.json`.
- **Canonical `.cipherintake-receipt.json` Schema:**
  - `version: "cipherintake-receipt-v1"`, `receiptId`, `stage: "INTAKE_ATTESTATION" | "FIRM_COUNTERSIGNED"`
  - `payload: { receiptId, issuedAt, firmId, firmKeyFingerprint, requestId, items: [{ itemId, submissionId, submittedAt, ciphertextSha256, metadataSha256, saltedPlaintextCommitment, encryptedBytes }], serverAnchor: { auditSequence, auditEntryHash } }`
  - `intakeAttestation: { signerRole, signerKeyFingerprint, alg, publicKeys: { mldsa65PkB64, ed25519PkB64 }, signatures: { mlDsa65B64, ed25519B64 } }`
  - `firmCountersignature` (present when `stage === "FIRM_COUNTERSIGNED"`; contains firm signer metadata + `mlDsa65B64` + `ed25519B64`)
  - `clientLocalDisclosure: { note, items: [{ itemId, submissionId, commitmentSaltB64, plaintextSha256 }] }` (populated strictly client-side; stripped before server storage)
- **Core Functions:**
  - `issueIntakeAttestationReceipt(submissionRecord)` (**Stage 1 — `INTAKE_ATTESTATION`**): Server Portal Witness constructs canonical RFC 8785 JSON of `payload`, signs with **both** `ML-DSA-65` and `Ed25519` into `intakeAttestation`, and returns the signed receipt envelope.
  - `assembleClientReceipt(signedEnvelope, disclosureItems)`: Client attaches `clientLocalDisclosure: { note, items: [{ itemId, submissionId, commitmentSaltB64, plaintextSha256 }] }` locally (never sent to server) into `.cipherintake-receipt.json` and renders a printable HTML/PDF-print view containing `receiptId`, `stage`, `payload.issuedAt`, `payload.items[].saltedPlaintextCommitment`, `payload.serverAnchor`, and verification instructions.
  - `countersignReceiptOnApproval(receiptId, firmSigningKeys)` (**Stage 2 — `FIRM_COUNTERSIGNED`**): When a Firm Reviewer approves the submitted item in `/requests/[id]`, their browser signs the canonical receipt + approval attestation with the Firm's `ML-DSA-65 + Ed25519` workspace signing key into `firmCountersignature`, upgrading `stage` to `"FIRM_COUNTERSIGNED"` (available for re-download by client and verifier).
  - `verifyReceiptOffline(receiptJson, optionalLocalFile)`:
    1. Validates JSON schema (`version === "cipherintake-receipt-v1"`, `stage` in `["INTAKE_ATTESTATION", "FIRM_COUNTERSIGNED"]`).
    2. Canonicalizes `payload` (stripping `clientLocalDisclosure` & signature envelopes).
    3. Verifies Stage 1 Portal Witness `intakeAttestation.signatures.ed25519B64` + `mlDsa65B64` against `intakeAttestation.publicKeys` / pinned Witness public keys.
    4. If `stage === "FIRM_COUNTERSIGNED"`, additionally verifies `firmCountersignature` (`ML-DSA-65` + `Ed25519`) against `firmPublicKeys`.
    5. If `optionalLocalFile` provided: finds matching entry in `clientLocalDisclosure.items[]` and computes `hex(SHA-256("CipherIntake-v1-PlaintextCommit\x00" || commitmentSalt_32B || SHA-256(file)))` in-browser, checking exact equality with `payload.items[].saltedPlaintextCommitment`.
    6. Returns explicit dual-algorithm pass/fail breakdown (`Witness ML-DSA-65: PASS/FAIL`, `Witness Ed25519: PASS/FAIL`, `Firm Countersignature: PASS/FAIL/NOT_APPLICABLE`, `File Commitment: MATCH/MISMATCH/NOT_TESTED`).
  - `verifyReceiptOnlineAnchor(receiptId, auditEntryHash)`: Queries `/api/v1/verify/{receiptId}` to verify `payload.serverAnchor` (`auditSequence`, `auditEntryHash`) exists in the server's append-only hash-chained transparency log and checks `stage` (`INTAKE_ATTESTATION` vs `FIRM_COUNTERSIGNED`) and revocation/purge status.

### Module 7: Firm Review, Encrypted Feedback & Compliance Audit Module
- **Purpose:** Allows authorized firm users (with Vault `UNLOCKED`) to decrypt `.cipherintake.enc` payloads, inspect, approve (with Stage 2 `FIRM_COUNTERSIGNED` receipt countersigning), reject, or request revisions with zero-knowledge feedback.
- **Core Functions:**
  - `decryptRequestAndItems(requestId, vaultKeys)`: Unwraps `RMK` via `ML-KEM-768 + X25519` (`HKDF-SHA-256`), decrypts `encryptedRequestMetadata`, then for each submitted item unwraps `DEK`, decrypts `encryptedItemMetadata`, and verifies `ciphertextSha256`.
  - `decryptAndPreviewFile(submissionId, vaultKeys)`: Streams/parses `.cipherintake.enc` (`"CIENC01\x00"` header + 4 MiB chunks with binary per-chunk `AAD_chunk[i]`), decrypts into an in-memory `Blob` URL (`URL.createObjectURL`), verifies decrypted `SHA-256(plaintext) === itemMetadata.plaintextSha256`, renders sandboxed inline PDF/image preview (with strict CSP `sandbox` / `object-src` isolation) or secure download, and revokes `Blob` URL on navigation/lock.
  - `submitItemReview(itemId, decision, plainReasonText)`:
    - `decision` in `APPROVED | REJECTED | REVISION_REQUESTED`.
    - For `APPROVED`: executes Stage 2 `FIRM_COUNTERSIGNED` signing using Firm `ML-DSA-65 + Ed25519` workspace signing key and attaches `firmCountersignature` to the item's receipt.
    - For `REJECTED` or `REVISION_REQUESTED`: derives `K_feedback = HKDF-SHA-256(ikm = RMK, salt = utf8(requestId), info = utf8("CipherIntake-v1-FeedbackKey\x00") || utf8(itemId), L = 32)` and encrypts `plainReasonText` (mandatory, min 10 chars, max 1000 chars) via `AES-256-GCM` -> `encryptedReviewNote`.
    - Signs review decision hash with Firm's `ML-DSA-65 + Ed25519` workspace signing key and updates server status.
    - When at least one item becomes `REJECTED` or `REVISION_REQUESTED`, request transitions to `REVISION_REQUESTED` so the client portal re-opens upload slots for those specific items.

### Module 8: Reminder Cadence & Archival / Secure Purge Module
- **Purpose:** Automates polite follow-ups for incomplete requests and enforces compliant retention, archival, and irreversible cryptographic erasure.
- **Core Functions:**
  - `configureReminderCadence(requestId, cadenceConfig)`: Supports `OFF`, `GENTLE_3D` (every 3 days), `STANDARD_2D` (every 2 days), `URGENT_24H` (every 24h), and `EXPIRY_MINUS_24H` (24h before deadline), with max reminder cap (default 5 reminders).
  - `evaluateAndDispatchReminders()`: Scheduled background job / local demo manual trigger (`Send Reminder Now` / `Preview Dispatch Log`) checks `ACTIVE`, `PARTIAL_SUBMISSION`, and `REVISION_REQUESTED` requests where `nextReminderAt <= now`. Logs immutable reminder events (`reminderId`, `requestId`, `channel: EMAIL_SIMULATION | WEBHOOK`, `dispatchedAtUtc`, `deliveryStatus: DELIVERED | SIMULATED`) without attaching plaintext document details.
  - `archiveRequest(requestId)`: Marks `COMPLETED`, `EXPIRED`, or `REVOKED` request as `ARCHIVED` (read-only compliance cold storage; capability link disabled).
  - `securePurgeRequest(requestId, confirmationPhrase)`: Irreversibly deletes all `.cipherintake.enc` ciphertext blobs, `wrappedDek` envelopes, `encryptedRequestMetadata`, `encryptedItemMetadata`, and `encryptedReviewNote`, retains **only** the minimal anonymized tombstoned audit receipt anchor (`PURGED` event in hash chain) for statutory proof of deletion.

### Module 9: Security Audit & Cyberattack Defense Inspector Module
- **Purpose:** Provides live cryptographic observability, tamper-evident hash-chain verification, and non-destructive interactive attack simulations (`/security`).
- **Core Functions:**
  - `getCryptographicTelemetry(workspaceId)`: Reports active PQC algorithm suite (`ML-KEM-768`, `X25519`, `ML-DSA-65`, `Ed25519`, `AES-256-GCM`, Browser `PBKDF2-HMAC-SHA-256` [600k iter], Server `Argon2id`, `HKDF-SHA-256`), key fingerprint, wrapped DEK count, HNDL protection coverage (`100%` of submissions), and rate-limiter counters.
  - `verifyAuditHashChain(workspaceId)`: Streams the workspace's tamper-evident audit log entries starting from `firm_audit_heads` initial anchor `sequence = 0` (`64 x '0'`) through the first persisted `audit_logs` row (`sequence = 1`, `GENESIS`) to `HEAD`, recomputing `entryHash = SHA-256(previousHash || canonicalEventPayload)` across every entry, and reports `CHAIN_VALID` or pinpoints the exact tampered sequence index.
  - `runNonDestructiveDefenseLab(testType)`:
    1. **Ciphertext Bit-Flip Test:** Clones a `.cipherintake.enc` encrypted chunk in sandbox memory, flips 1 bit of ciphertext or GCM tag, attempts decryption -> demonstrates deterministic `AES-256-GCM` authentication tag rejection.
    2. **Simulated Database Breach View:** Queries actual raw database row representation of a selected request/submission -> visually proves the attacker sees only opaque Base64/hex ciphertexts, `wrappedDek`, and zero filenames or client PII.
    3. **Receipt Tamper Simulation:** Clones a valid `.cipherintake-receipt.json`, alters `payload.issuedAt` by `+1 second` or modifies `payload.items[0].saltedPlaintextCommitment` -> runs `ML-DSA-65 + Ed25519` verification -> demonstrates immediate cryptographic `FAIL`.
    4. **Brute-Force Rate-Limit Telemetry Test:** Executes synthetic invalid passcode probes against a dedicated test harness endpoint (non-destructive to real client links) -> demonstrates `429 Too Many Requests` exponential lockout and audit event capture.

### Module 10: Workspace Settings & Staff Management Module
- **Purpose:** Centralizes firm configuration, staff lifecycle, cryptographic key management, and retention/purge governance (`/settings`).
- **Core Functions:**
  - `updateWorkspaceProfile(firmDisplayName, complianceContactEmail, defaultTimezone)`.
  - `manageStaffInvitesAndGrants()`: Invite staff by email (`STAFF_REVIEWER`), revoke pending invite, execute `grantWorkspaceKeyringToStaff(staffId)` (while Vault `UNLOCKED`), demote/deactivate staff, trigger key rotation upon staff offboarding.
  - `configureVaultSecurity(autoLockMinutes, requirePasscodeByDefault, defaultLinkExpiryDays)`.
  - `configureRetentionPolicy(autoArchiveAfterDays, autoPurgeAfterDays, legalHoldOverride)`.

---
## 4. Detailed Use Cases (UC-01 through UC-09)

---

### UC-01: Firm Registration, Workspace Setup & Client-Side PQC Vault Keypair Generation

- **ID:** `UC-01`
- **Title:** Firm Registration, Workspace Setup & Client-Side PQC Vault Keypair Generation + Recovery Kit Export
- **Actor(s):** Firm Owner / Admin
- **Preconditions:**
  - Actor has no active CipherIntake workspace for the supplied email address.
  - Actor is accessing `/auth/register` over HTTPS (or `localhost` in local dev) in a native WebCrypto (`crypto.subtle`) capable browser.
- **Step-by-Step Main Flow:**
  1. Actor navigates to `/auth/register` and enters **Firm Name** (`2–100` chars), **Full Name** (`2–80` chars), **Work Email** (valid RFC 5322 email), and **Account Login Password** (min `10` chars, distinct from future Vault Passphrase).
  2. Client validates field formats and submits `POST /api/v1/auth/register`.
  3. Server hashes `authPassword` via `node:crypto.argon2` (`Argon2id`, `m=65536 KiB, t=3, p=1`), creates `Workspace` (`vaultStatus: UNINITIALIZED`) and `User` (`role: OWNER`), initializes `firm_audit_heads` at `sequence = 0` (`64 x '0'`), writes `sequence = 1` (`GENESIS`) into `audit_logs`, sets `HttpOnly` session cookie, and returns `201 Created`.
  4. Application automatically redirects Actor to `/vault/setup`.
  5. On `/vault/setup`, Actor enters a **Master Vault Passphrase** (min `12` chars, strength meter requires `zxcvbn >= 3` / strong entropy) and **Confirm Passphrase**.
  6. Actor clicks `Generate Post-Quantum Vault Keys`.
  7. Browser executes two-tier `VMK` cryptographic setup locally via native WebCrypto + pure-TypeScript PQC (displaying live 4-step progress indicator):
     - Generates 16-byte CSPRNG `salt` and derives `KEK_pass = PBKDF2-HMAC-SHA-256(passphrase, salt, 600000)` via `crypto.subtle`.
     - Generates 32-byte CSPRNG `VMK` (**Vault Master Key**).
     - Generates Hybrid Encryption Keypair: `ML-KEM-768` (`pk_kem`, `sk_kem`) + `X25519` (`pk_x25519`, `sk_x25519`).
     - Generates Hybrid Workspace Signing Keypair: `ML-DSA-65` (`pk_dsa`, `sk_dsa`) + `Ed25519` (`pk_ed25519`, `sk_ed25519`).
     - Generates 256-bit CSPRNG `entropy_rec` encoded as a **24-word BIP-39 recovery mnemonic** (`@scure/bip39` with 8-bit SHA-256 checksum) and 16-byte `salt_rec`, and derives `KEK_recovery = HKDF-SHA-256(entropy_rec, salt_rec, "CipherIntake-v1-RecoveryKEK", 32)`.
     - Serializes `{ sk_kem, sk_x25519, sk_dsa, sk_ed25519, keyVersion: 1 }` and encrypts it with `AES-256-GCM` under `VMK` -> `encryptedWorkspaceKeyring` (or `personalEncryptedKeys` when a Staff Reviewer initializes `?mode=staff`).
     - Computes `firmKeyFingerprint = hex(SHA-256("CipherIntake-v1-KeyFP\x00" || pk_mlkem768 || pk_x25519 || pk_mldsa65 || pk_ed25519))`.
     - Wraps `VMK` independently twice with `AES-256-GCM`: once under `KEK_pass` -> `passphraseWrapper` (embedding `{ kdfAlg: "PBKDF2-HMAC-SHA-256", iterations: 600000, saltB64 }`), and once under `KEK_recovery` -> `recoveryWrapper` (storing `saltB64 = base64(salt_rec)`).
  8. UI displays the **Mandatory Recovery Kit Step** (for both Firm Owners and Staff Reviewers): Actor must download `cipherintake-recovery-kit-{slug}.txt` (or print the Recovery Kit sheet containing the 24-word BIP-39 mnemonic) AND complete an interactive **Confirmation Check** (re-entering 3 randomly requested words from their 24-word mnemonic, e.g., Word #4, #11, #19, plus checking `"I understand CipherIntake cannot reset my Vault Passphrase without this Recovery Kit"`).
  9. Once confirmation passes, browser calls `POST /api/v1/vault/initialize` sending **only** `{ keyVersion: 1, pk_kem, pk_x25519, pk_dsa, pk_ed25519, firmKeyFingerprint, encryptedWorkspaceKeyring, passphraseWrapper, recoveryWrapper }` (or `personalEncryptedKeys` for staff).
  10. Server verifies public key lengths/formats, stores key bundles, updates `Workspace.vaultStatus = INITIALIZED`, logs `VAULT_INITIALIZED` to hash-chained `audit_logs`, and returns `200 OK`.
  11. Browser keeps decrypted keys and `VMK` in volatile memory (`VaultState = UNLOCKED`) and navigates to `/dashboard`.
- **Alternative / Error Flows:**
  - **A1 (Email Already Registered):** Step 3 returns `409 Conflict`; UI displays inline error `"An account with this email already exists"` with a link to `/auth/login`.
  - **A2 (Weak Vault Passphrase):** Step 5 disables `Generate` button and shows exact missing criteria (length < 12, common dictionary pattern, or matches login password).
  - **A3 (Browser Tab Closed Before Step 9):** Because keys were not submitted to server, `Workspace.vaultStatus` remains `UNINITIALIZED`; upon next login, Actor is routed directly back to `/vault/setup` to regenerate cleanly.
  - **A4 (Recovery Confirmation Mismatch):** Step 8 highlights mismatched word positions in crimson and blocks `Complete Vault Setup` until exact match.
  - **A5 (WebCrypto Unavailable):** Displays fatal compatibility banner detailing missing browser `crypto.subtle` / `crypto.getRandomValues` secure context without transmitting partial data.
- **Postconditions:**
  - Workspace has registered v1 Hybrid PQC public keys and two-tier zero-knowledge `VMK` envelopes (`encryptedWorkspaceKeyring`, `passphraseWrapper`, `recoveryWrapper`).
  - Firm Owner's browser has `VaultState = UNLOCKED` and holds an offline 24-word BIP-39 Recovery Kit.
- **Zero-Knowledge / PQC Boundary Notes:**
  - Neither `passphrase`, `KEK_pass`, `VMK`, the 24-word BIP-39 mnemonic, `KEK_recovery`, nor any plaintext private key (`sk_kem`, `sk_x25519`, `sk_dsa`, `sk_ed25519`) ever crosses the network boundary.
  - Both `ML-KEM-768` (FIPS 203) and `X25519` provide immediate HNDL protection for all subsequent requests.

---

### UC-02: Vault Unlock, Lock, Idle Auto-Lock, Passphrase Rotation & Key Recovery

- **ID:** `UC-02`
- **Title:** Vault Unlock, Manual/Refresh Lock, Idle Auto-Lock, Passphrase Rotation & Key Recovery
- **Actor(s):** Firm Owner / Admin, Staff Reviewer
- **Preconditions:**
  - Actor is authenticated into a workspace whose `vaultStatus` is `INITIALIZED`.
  - For Staff Reviewer: Firm Owner has already granted an encrypted Workspace Keyring copy (`staffKeyGrant`).
- **Step-by-Step Main Flow (Standard Unlock & Auto-Lock):**
  1. Actor logs in on `/auth/login` (or refreshes browser tab on `/dashboard` or `/requests/[id]`).
  2. Because `VMK` and private keys exist strictly in volatile JS memory, page load/refresh initializes `VaultState = LOCKED`.
  3. UI renders structural workspace chrome with redacted placeholders (`[Encrypted — Unlock Vault to Decrypt]`) and opens the **Vault Unlock Modal** (or inline banner on `/dashboard`).
  4. Actor enters **Vault Passphrase** and clicks `Unlock Vault`.
  5. Browser fetches `passphraseWrapper` (with embedded `kdfAlg`, `iterations`, `saltB64`) and `encryptedWorkspaceKeyring` (or `personalEncryptedKeys` + `staffKeyGrant` if Staff Reviewer), runs `PBKDF2-HMAC-SHA-256` (`600,000` iterations) via native `crypto.subtle` to derive `KEK_pass`, unwraps `VMK`, and decrypts `encryptedWorkspaceKeyring` (or `personalEncryptedKeys`) via `AES-256-GCM`.
  6. On success, browser loads `VaultKeyBundle` into volatile `Uint8Array` memory buffers, sets `VaultState = UNLOCKED`, starts countdown timer (default `15:00`, reset on mouse/keyboard/API activity), and immediately decrypts visible request metadata on screen.
  7. When Actor clicks `Lock Vault` OR idle timer hits `00:00` OR Actor logs out/refreshes tab, browser zeroes all key & `VMK` buffers (`buf.fill(0)`), revokes any open decrypted `Blob` preview URLs, and transitions immediately to `LOCKED`.
- **Alternative / Error Flows (Wrong Passphrase, Passphrase Rotation, Key Recovery):**
  - **A1 (Wrong Passphrase):** `AES-256-GCM` authentication tag verification on `passphraseWrapper` fails deterministically in browser. Memory remains clean, `VaultState` stays `LOCKED`, UI displays `"Incorrect Vault Passphrase. Zero-knowledge verification failed locally."` after a 500ms anti-hammering local delay.
  - **A2 (Passphrase Rotation — While Unlocked on `/settings`):**
    1. Actor enters `Current Passphrase`, `New Passphrase` (min 12 chars, `zxcvbn >= 3`), and `Confirm New Passphrase`.
    2. Browser verifies `Current Passphrase` locally by unwrapping `VMK` from `passphraseWrapper`, generates fresh 16B `saltB64`, derives `KEK_pass_new` via `PBKDF2-HMAC-SHA-256` (`600,000` iterations), increments `passphraseEpoch`, re-wraps the **same `VMK`** into a new `passphraseWrapper` (embedding `{ kdfAlg, iterations, saltB64 }`), and sends `{ passphraseEpoch, passphraseWrapper, isStaffPersonal? }` to `PUT /api/v1/vault/passphrase`.
    3. Server updates only `passphraseWrapper` + `passphraseEpoch` and logs `VAULT_PASSPHRASE_ROTATED` in audit chain. **Because `VMK`, `encryptedWorkspaceKeyring`, and `recoveryWrapper` do not change, rotating the Vault Passphrase does NOT invalidate the printed 24-word BIP-39 Recovery Kit** or any existing client links/submissions.
  - **A3 (Key Recovery via 24-Word BIP-39 Recovery Key):**
    1. On the Unlock Modal, Actor clicks `Forgot Passphrase? Use Recovery Key`.
    2. UI switches to Recovery Mode (`RECOVERY_REQUIRED` flow) prompting for the 24-word BIP-39 recovery mnemonic (or upload of `cipherintake-recovery-kit.txt`).
    3. Browser validates the 24-word BIP-39 mnemonic & 8-bit SHA-256 checksum via `@scure/bip39` to recover `entropy_rec`, reads `salt_rec` from `recoveryWrapper.saltB64`, derives `KEK_recovery = HKDF-SHA-256(entropy_rec, salt_rec, "CipherIntake-v1-RecoveryKEK", 32)`, unwraps `VMK` from `recoveryWrapper`, and decrypts `encryptedWorkspaceKeyring` (or `personalEncryptedKeys`).
    4. If valid, UI forces Actor to enter and confirm a **New Vault Passphrase**, generates fresh 16B `saltB64` + `KEK_pass_new` via `PBKDF2-HMAC-SHA-256` (`600,000` iterations), increments `passphraseEpoch`, re-wraps `VMK` into a new `passphraseWrapper`, uploads `{ passphraseEpoch, passphraseWrapper, isStaffPersonal? }` via `POST /api/v1/vault/recover`, unlocks Vault, and logs `VAULT_RECOVERED_VIA_KEY`.
    5. If BIP-39 checksum fails or `recoveryWrapper` GCM tag fails, UI shows `"Invalid 24-word BIP-39 Recovery Key (checksum or cryptographic verification failed)."`
  - **A4 (Staff Reviewer Pending Key Grant):** If Staff Reviewer created their personal keypair but Owner has not yet approved their grant, unlock succeeds for personal keys only and UI shows `"Awaiting Firm Owner Vault Key Grant"` banner.
- **Postconditions:**
  - Vault transitions reliably between `LOCKED`, `UNLOCKED`, and `RECOVERY_REQUIRED` with zero key persistence across browser storage layers.
- **Zero-Knowledge / PQC Boundary Notes:**
  - Passphrase verification occurs 100% locally via `PBKDF2-HMAC-SHA-256` + `AES-256-GCM` tag check; the server cannot verify, guess, or brute-force the passphrase online.
  - No key material (`VMK`, `KEK_pass`, `KEK_recovery`, or private keys) is ever placed in `localStorage`, `sessionStorage`, `IndexedDB`, or cookies.

---

### UC-03: Creating, Cloning, Editing, and Archiving Checklist Templates

- **ID:** `UC-03`
- **Title:** Managing Reusable Onboarding & Compliance Checklist Templates
- **Actor(s):** Firm Owner / Admin, Staff Reviewer
- **Preconditions:**
  - Actor is authenticated and navigates to `/templates`.
- **Step-by-Step Main Flow:**
  1. Actor views `/templates`, displaying 4 pre-seeded system templates (**Tax Pack**, **KYC/AML Onboarding**, **Legal Discovery**, **Medical & Insurance Claim Pack**) alongside custom workspace templates.
  2. Actor clicks `Clone` on **KYC/AML Onboarding** (or clicks `+ New Template`) to open the Template Builder Drawer.
  3. Actor edits **Template Name** (`"KYC/AML — High-Net-Worth Individual"`), **Category** (`KYC_AML`), and **Description**.
  4. For each checklist item, Actor configures:
     - **Item Label** (e.g., `"Passport Photo Page"`), **Instructions** (`"Color scan, all four corners visible, unexpired"`), **Required Toggle** (`true`).
     - **Accepted Formats** (`PDF`, `PNG`, `JPEG`).
     - **Max File Size** (`15 MB`).
     - **Conditional Constraints:** `PDF Page Count` (`min: 1`, `max: 4` when `PDF` selected) and `Image Minimum Resolution` (`1000 x 700 px` when `PNG/JPEG` selected).
     - **Allow Multiple Files** (`false`).
  5. Actor reorders items via drag-and-drop or up/down keyboard controls and clicks `Save Template`.
  6. Client validates all item rules (`min <= max`, at least 1 item, at least 1 accepted format per item) and sends `POST /api/v1/templates` (or `PUT /api/v1/templates/{id}`).
  7. Server persists template and logs `TEMPLATE_CREATED` / `TEMPLATE_UPDATED` in audit chain.
- **Alternative / Error Flows:**
  - **A1 (System Template Direct Edit Attempt):** Pre-seeded templates are immutable system baselines; clicking `Edit` prompts `"Clone to Custom Template"` so default compliance blueprints remain intact.
  - **A2 (Invalid Constraint Bounds):** Entering `pdfMinPages: 5, pdfMaxPages: 2` triggers inline validation error `"Minimum pages cannot exceed maximum pages"` and prevents save.
  - **A3 (Archiving a Template):** Actor clicks `Archive` on a custom template -> confirmation modal notes `"Existing active requests using this template will not be affected"` -> server sets `isArchived: true` and hides from default request wizard list (recoverable via `"Show Archived"` filter).
- **Postconditions:**
  - Template is saved and immediately selectable in `/requests/new`.
- **Zero-Knowledge / PQC Boundary Notes:**
  - Reusable templates contain generic compliance structures (non-PII). When instantiated into a Client Document Request (`UC-04`), custom client-specific item labels/instructions are encrypted under the Request Metadata Key (`RMK`).

---

### UC-04: Creating a Client Document Request with Capability Link, Optional Passcode & Encrypted Metadata

- **ID:** `UC-04`
- **Title:** Creating a Zero-Knowledge Client Document Request & Capability Link
- **Actor(s):** Firm Owner / Admin, Staff Reviewer
- **Preconditions:**
  - Actor is authenticated AND `VaultState == UNLOCKED` (firm public keys + signing keys loaded).
- **Step-by-Step Main Flow:**
  1. Actor navigates to `/requests/new` (3-Step Wizard).
  2. **Step 1 — Select Template & Customize Checklist:** Actor picks a template (e.g., `KYC/AML — High-Net-Worth Individual`) or builds ad-hoc items, optionally edits item labels/instructions/rules for this specific client, and clicks `Next`.
  3. **Step 2 — Client Details & Security Policy:**
     - Actor enters **Request Title** (e.g., `"2026 Onboarding — Meridian Holdings"`), **Client Display Name** (`"Elena Vance"`), **Client Reference / Email Hint** (`"e.vance@meridian.example"`), and **Optional Welcome Note**.
     - Actor configures **Link Expiry** (`7 days`, `14 days`, `30 days`, or custom date/time up to 90 days).
     - Actor toggles **Require Passcode Gate** (`ON` by default or `OFF`), chooses `Auto-Generate 6-Digit Code` (e.g., `849203`) or `Custom 6–12 Char Alphanumeric Passcode`.
     - Actor selects **Automated Reminder Cadence** (`OFF`, `GENTLE_3D`, `STANDARD_2D`, `URGENT_24H`, `EXPIRY_MINUS_24H`).
  4. **Step 3 — Encrypt Metadata & Generate Capability Link:** Actor reviews summary and clicks `Encrypt & Create Request`.
  5. Browser performs client-side cryptographic preparation:
     - Generates client-side ULIDs `requestId = "req_<ulid>"` and per-item `itemId = "itm_<ulid>"` locally *before* computing `AAD_firmWrappedRmk`, `AAD_reqMetaPayload`, or calling `POST /api/v1/requests`.
     - Generates 256-bit `capabilityToken`, computes `tokenHash = SHA-256(capabilityToken)`.
     - Generates 256-bit `RMK` (`Request Metadata Key`).
     - Encrypts `{ requestTitle, clientName, clientReference, welcomeNote, customItemsMetadata[] }` using `AES-256-GCM` under `RMK` with `AAD_reqMetaPayload` (bound to `requestId`) -> `encryptedRequestMetadata`.
     - Wraps `RMK` to the Firm's active `ML-KEM-768 + X25519` public key (`keyVersion`) with `AAD_firmWrappedRmk` (bound to `requestId`) -> `firmWrappedRmk` + `rmkKemCiphertext` + `rmkEphPubX25519`.
     - Signs structural manifest `{ requestId, tokenHash, keyVersion, expiresAt, itemRulesHash }` with Firm `ML-DSA-65 + Ed25519` workspace signing key -> `requestManifestSignature`.
  6. Browser submits `POST /api/v1/requests` over TLS containing `requestId`, `tokenHash`, `encryptedRequestMetadata`, `firmWrappedRmk`, `itemRules[]` (with client-generated `itemId`s and non-PII constraints), optional raw `passcode` (server computes `node:crypto.argon2` `Argon2id` hash with `m=65536 KiB, t=3, p=1` and 16B `requestSalt`, immediately wiping plaintext passcode from memory), `expiresAt`, `reminderCadence`, and `requestManifestSignature`.
  7. Server persists `DocumentRequest` (`requestId`, `status: ACTIVE`) and returns `201 Created`.
  8. Browser constructs the complete link `https://{origin}/portal/{capabilityToken}#k={base64url(RMK)}` (storing `#k=` strictly in browser memory for display), renders QR code locally, and displays one-click **Copy Secure Link**, **Copy Passcode Separately (Out-of-Band Best Practice)**, and **View Request Workspace** button.
- **Alternative / Error Flows:**
  - **A1 (Vault Locked During Wizard):** If Vault locks mid-wizard, `Encrypt & Create Request` triggers the inline Unlock Modal without losing form inputs; once unlocked, encryption proceeds seamlessly.
  - **A2 (Invalid Expiry Date):** Selecting a past date fails client & server validation (`400 Bad Request`).
  - **A3 (Weak Custom Passcode):** Fewer than 6 chars or sequential `123456` warns user and blocks submission if policy enforces non-trivial codes.
- **Postconditions:**
  - Request exists on server in `ACTIVE` state with zero plaintext PII stored on server.
  - Capability link with `#k=` fragment is ready for out-of-band delivery to External Client.
- **Zero-Knowledge / PQC Boundary Notes:**
  - `RMK` in `#k=...` is never transmitted in HTTP requests per RFC 3986 fragment rules.
  - Even if a server admin inspects the database, `Request Title` and `Client Name` are opaque `AES-256-GCM` ciphertexts.

---

### UC-05: Client Portal Access, Local Pre-Flight Validation & Hybrid PQC Encrypted Upload

- **ID:** `UC-05`
- **Title:** Zero-Account Client Portal Access, Passcode Gate, Local Pre-Flight Validation & Hybrid PQC Upload
- **Actor(s):** External Client
- **Preconditions:**
  - Client possesses a valid capability link `/portal/{capabilityToken}#k={rmkBase64Url}` and (if enabled) the 6-digit/alphanumeric passcode.
  - Request status is `ACTIVE`, `PARTIAL_SUBMISSION`, or `REVISION_REQUESTED`, and `now < expiresAt`.
- **Step-by-Step Main Flow:**
  1. Client opens `/portal/{capabilityToken}#k={rmkBase64Url}` in their browser.
  2. Browser extracts `capabilityToken` (path) and `RMK` (`window.location.hash`), immediately clearing or keeping `#k=` solely in JS memory (`history.replaceState` optional or preserved for refresh convenience in tab).
  3. Browser calls `GET /api/v1/portal/{tokenHashOrToken}` (sending `token` over TLS; server hashes with `SHA-256` to look up request).
  4. **If Passcode Gate Enabled:** Server returns `{ passcodeRequired: true, requestStatus, expiresAt, firmDisplayName }` without returning `encryptedRequestMetadata`. UI displays a clean 6-digit/alphanumeric Passcode Gate. Client enters passcode -> `POST /api/v1/portal/{token}/unlock` -> server verifies `Argon2id` hash and returns short-lived scoped Portal Session Token + `encryptedRequestMetadata` + `firmPublicKeys` + `checklistItems`.
  5. Browser decrypts `encryptedRequestMetadata` locally using `RMK` from `#k=`, rendering the personalized Request Title, Firm Welcome Note, Checklist Items (status badges: `Required`, `Optional`, `Submitted`, `Revision Requested`), and any encrypted reviewer feedback notes.
  6. Client drags and drops (or browses for) a file onto an item card (e.g., `Passport Photo Page`).
  7. **Local Pre-Flight Validator runs instantaneously in-browser (zero network upload):**
     - Checks extension & MIME type against `acceptedFormats`.
     - Reads first 32 bytes for **Magic-Byte Signature** verification (`FF D8 FF` for JPEG, `89 50 4E 47` for PNG, `%PDF-` for PDF, etc.).
     - Checks `file.size <= maxFileSizeMb`.
     - If PDF: parses page tree locally -> verifies readable non-corrupt PDF and `pdfMinPages <= pageCount <= pdfMaxPages`.
     - If Image: decodes dimensions locally -> verifies `width >= imageMinWidthPx` and `height >= imageMinHeightPx`.
     - Displays instant green Pre-Flight Pass badge (`"Valid PDF • 2 pages • 1.8 MB • Ready to Encrypt"`).
  8. Client clicks `Encrypt & Submit Document` (or submits item-by-item / batch).
  9. Browser displays the **4-Phase Client-Side Crypto Stepper**:
     - Phase 1 (`Pre-Flight Verified`): Confirms local checks and generates client-side `submissionId = "sub_<ulid>"` locally *before* computing `.cipherintake.enc` `jsonHeader`, `AAD_wrappedDek`, `AAD_chunk[i]`, `SUBMISSION_META` AAD, or calling `POST /api/v1/portal/{token}/submissions`.
     - Phase 2 (`AES-256-GCM Encryption`): Generates 256-bit `DEK` and 32-byte `commitmentSalt` (`commitmentSaltB64`); computes `plaintextSha256 = SHA-256(fileBytes)` and `saltedPlaintextCommitment = hex(SHA-256("CipherIntake-v1-PlaintextCommit\x00" || commitmentSalt_32B || plaintextSha256_32B))`; encrypts `itemMetadata` under `DEK` (with `SUBMISSION_META` AAD) and encodes `fileBytes` into `.cipherintake.enc` (`"CIENC01\x00"` 8-byte header + `jsonHeader` + 4 MiB chunked `AES-256-GCM` frames with binary per-chunk `AAD_chunk[i] = magic || version || flags || chunkSize || SHA-256(rawJsonHeaderBytes) || requestId || 0x00 || itemId || 0x00 || submissionId || 0x00 || uint32BE(i) || uint8(isFinal)`).
     - Phase 3 (`Hybrid PQC Key Wrap`): Runs `ML-KEM-768.encapsulate(firmPublicKeys.pk_kem)` -> `(ct_mlkem, ss_mlkem)` + ephemeral `X25519` ECDH with `firmPublicKeys.pk_x25519` -> `(eph_pk_x25519, ss_x25519)` -> derives `KWK = HKDF-SHA-256(ikm = ss_mlkem || ss_x25519, salt = pk_mlkem || pk_x25519 || ct_mlkem || eph_pk_x25519, info = "CipherIntake-v1-HybridKEM-MLKEM768-X25519", L = 32)` -> wraps `DEK` (`AES-256-GCM` with `AAD_wrappedDek` -> `wrappedDek`).
     - Phase 4 (`Uploading Ciphertext`): Uploads `.cipherintake.enc` blob + `submissionId` + `wrappedDek` + `ct_mlkem` + `eph_pk_x25519` + `encryptedItemMetadata` + `saltedPlaintextCommitment` (never `plaintextSha256` or `commitmentSaltB64`) to `POST /api/v1/portal/{token}/submissions` with live byte progress bar and automatic retry (3x exponential backoff on transient network drop).
  10. Server verifies `ciphertextSha256` matches uploaded `.cipherintake.enc` blob, updates item status to `SUBMITTED`, transitions request from `ACTIVE` to `PARTIAL_SUBMISSION` (or `IN_REVIEW` once all required items are submitted), issues Stage 1 `INTAKE_ATTESTATION` signed PQC Receipt (`UC-06`), and returns `201 Created`.
- **Alternative / Error Flows:**
  - **A1 (Missing `#k=` Fragment):** Client clicked a stripped link without `#k=...`. UI keeps token authenticated if passcode passes, and displays a friendly recovery prompt: `"Your link is missing the local decryption key fragment (#k=...). Please paste the full invite link sent by your advisor."`
  - **A2 (Pre-Flight Validation Failure):**
    - Spoofed file (e.g., `malware.exe` renamed to `id.pdf`): Magic-byte check fails -> red alert `"File signature mismatch: this file is not a valid PDF document. Nothing was uploaded."`
    - Oversized file / PDF page limit exceeded / blurry low-res image: Clear specific message (`"Image resolution is 400x300px; minimum required is 1000x700px"`).
  - **A3 (Passcode Brute-Force Lockout):** 5 consecutive wrong passcodes trigger `429 Too Many Requests` (`Retry-After: 900s`), locks portal input with countdown timer, and logs `PORTAL_PASSCODE_LOCKOUT` to firm's `/security` audit log.
  - **A4 (Expired or Revoked Link):** Server returns `410 Gone` (`EXPIRED` or `REVOKED`); UI renders clear message instructing client to contact the requesting firm for a new invite link.
  - **A5 (Network Interruption Mid-Upload):** Client retries automatically up to 3 times; if still offline, displays `"Connection lost during encrypted upload. Your file remains encrypted locally—click Retry Upload."`
- **Postconditions:**
  - Encrypted `.cipherintake.enc` document blob and PQC-wrapped DEK stored on server; plaintext never left client device.
  - Stage 1 `INTAKE_ATTESTATION` tamper-evident receipt generated (`UC-06`).
- **Zero-Knowledge / PQC Boundary Notes:**
  - Magic-byte inspection, PDF page parsing, image dimension decoding, `SHA-256` hashing, `AES-256-GCM` chunked `.cipherintake.enc` encryption, and `ML-KEM-768 + X25519` encapsulation execute 100% inside the client browser.

---

### UC-06: Tamper-Evident Hybrid PQC Receipt Generation & Offline/Online Verification

- **ID:** `UC-06`
- **Title:** Two-Stage Hybrid ML-DSA-65 + Ed25519 Submission Receipt Issuance (`INTAKE_ATTESTATION` & `FIRM_COUNTERSIGNED`) & Independent Verification
- **Actor(s):** External Client, Public Verifier, Firm Owner / Staff
- **Preconditions:**
  - Encrypted submission completed (`UC-05` Step 10), or Verifier holds a `.cipherintake-receipt.json` file (and optionally the original plaintext file).
- **Step-by-Step Main Flow (Issuance & Verification):**
  1. Upon server receipt of encrypted `.cipherintake.enc` upload in `UC-05`, Portal Witness Service appends event to `audit_logs` (linked via `firm_audit_heads`, starting from `sequence = 0` (`64 x '0'`) and `audit_logs` `sequence = 1` (`GENESIS`)) producing `{ auditSequence, auditEntryHash }`.
  2. **Stage 1 (`INTAKE_ATTESTATION`):** Portal Witness signs canonical RFC 8785 JSON of `payload: { receiptId, issuedAt, firmId, firmKeyFingerprint, requestId, items: [{ itemId, submissionId, submittedAt, ciphertextSha256, metadataSha256, saltedPlaintextCommitment, encryptedBytes }], serverAnchor: { auditSequence, auditEntryHash } }` with **both** `ML-DSA-65` and `Ed25519` into `intakeAttestation: { signerRole, signerKeyFingerprint, alg, publicKeys: { mldsa65PkB64, ed25519PkB64 }, signatures: { mlDsa65B64, ed25519B64 } }`.
  3. Client browser receives the Stage 1 receipt envelope (`version: "cipherintake-receipt-v1"`, `receiptId`, `stage: "INTAKE_ATTESTATION"`, `payload`, `intakeAttestation`), attaches `clientLocalDisclosure: { note, items: [{ itemId, submissionId, commitmentSaltB64, plaintextSha256 }] }` locally (never sent to server) into `.cipherintake-receipt.json`, and presents two actions on `/portal/[token]`:
     - `Download PQC Receipt (.json)` (`receipt-{receiptIdShort}.cipherintake-receipt.json`)
     - `Print / Save PDF Summary`
  4. **Stage 2 (`FIRM_COUNTERSIGNED` — Upon Approval in `UC-07`):** When Firm Reviewer approves the item, their browser countersigns the canonical receipt + approval attestation with the Firm's `ML-DSA-65 + Ed25519` workspace signing key into `firmCountersignature`, upgrading `stage` to `"FIRM_COUNTERSIGNED"` (providing dual-party Witness + Firm verification).
  5. Later, any **Public Verifier** (client, regulator, opposing counsel, firm auditor) navigates to `/verify`.
  6. Verifier drops `.cipherintake-receipt.json` (or pastes raw JSON) into the Receipt Inspector.
  7. **Optional Original File Match:** Verifier optionally drops the original plaintext document into the local File Matcher dropzone (`"Checked locally in browser — never uploaded"`).
  8. Browser executes **Offline Verification Mode** immediately (works even with network disconnected):
     - Reconstructs canonical `payload` stripping `clientLocalDisclosure` and signature envelopes.
     - Verifies Stage 1 Portal Witness `intakeAttestation.signatures.ed25519B64` + `mlDsa65B64` against `intakeAttestation.publicKeys` / pinned Witness public keys.
     - If `stage === "FIRM_COUNTERSIGNED"`, also verifies Stage 2 `firmCountersignature` (`ML-DSA-65` + `Ed25519`) against `firmPublicKeys`.
     - If original file supplied: looks up item in `clientLocalDisclosure.items[]` and computes `hex(SHA-256("CipherIntake-v1-PlaintextCommit\x00" || commitmentSalt_32B || SHA-256(fileBytes)))` locally, comparing to `payload.items[].saltedPlaintextCommitment`.
  9. If online and Verifier clicks `Also Verify Server Transparency Anchor` (default `ON` when online, toggleable to `Strict Offline Mode`): browser calls `GET /api/v1/verify/{receiptId}` to confirm `payload.serverAnchor` (`auditSequence`, `auditEntryHash`) matches server transparency log, checks `stage` (`INTAKE_ATTESTATION` vs `FIRM_COUNTERSIGNED`), and checks if submission was later `PURGED` or `ACTIVE`.
  10. UI renders explicit cryptographic breakdown cards: `Receipt Stage: INTAKE_ATTESTATION / FIRM_COUNTERSIGNED`, `Witness ML-DSA-65 (Post-Quantum): PASS`, `Witness Ed25519 (Classical): PASS`, `Firm Countersignature: PASS / NOT_APPLICABLE`, `File Commitment Match: EXACT MATCH` (or `NOT TESTED`), and `Transparency Anchor: CONFIRMED`.
- **Alternative / Error Flows:**
  - **A1 (Tampered Receipt JSON):** If even 1 character of `payload.issuedAt`, `payload.items[].saltedPlaintextCommitment`, `stage`, or `payload.serverAnchor.auditEntryHash` is altered, both `ML-DSA-65` and `Ed25519` checks return `FAIL — Signature Mismatch (Receipt Tampered)`, highlighted in crimson.
  - **A2 (Wrong Original File Supplied):** Signatures `PASS`, while `File Commitment Match` returns `MISMATCH — The selected file does not match the document attested by this receipt`.
  - **A3 (Receipt After Secure Purge):** Offline signatures still `PASS` (cryptographic proof that submission occurred!), while Online Transparency Anchor reports `"Anchored in Log — Underlying Ciphertext Securely Purged on {purgedAt}"`.
- **Postconditions:**
  - Verifier obtains deterministic, post-quantum-resilient proof of submission timing, firm approval attestation (if Stage 2), and exact file identity without revealing document contents to any third party.
- **Zero-Knowledge / PQC Boundary Notes:**
  - Because `clientLocalDisclosure.items[].commitmentSaltB64` is never stored on the server, the server cannot perform dictionary checks against `saltedPlaintextCommitment`, yet the client + `.cipherintake-receipt.json` proves exact file identity offline.

---

### UC-07: Firm In-Browser Decryption, Per-Item Review & Client Revision Re-Upload

- **ID:** `UC-07`
- **Title:** Firm In-Browser Decryption, Per-Item Approve (Stage 2 Receipt Countersign) / Reject / Request Revision & Client Re-Upload
- **Actor(s):** Firm Owner / Admin, Staff Reviewer, External Client
- **Preconditions:**
  - At least one item has been submitted (`status: SUBMITTED`) on a request.
  - Firm actor is logged in and navigates to `/requests/[id]`.
- **Step-by-Step Main Flow:**
  1. Actor opens `/requests/[id]`. If `VaultState == LOCKED`, UI masks client name, request title, and file names, showing `Unlock Vault to Decrypt Submissions`. Actor unlocks via passphrase (`UC-02`).
  2. Once `UNLOCKED`, browser fetches encrypted request envelope and submission descriptors, unwraps `RMK` via `ML-KEM-768 + X25519` (`HKDF-SHA-256`), decrypts request metadata and item metadata, and displays decrypted file names, sizes, timestamps, and submission status badges.
  3. Actor clicks `Decrypt & Preview` on a submitted item (e.g., `Passport Photo Page`).
  4. Browser fetches `.cipherintake.enc` ciphertext blob + `wrappedDek` + `ct_mlkem` + `eph_pk_x25519`:
     - Unwraps `DEK` via `ML-KEM-768.decapsulate(sk_kem, ct_mlkem)` + `X25519.dh(sk_x25519, eph_pk_x25519)` -> `HKDF-SHA-256(ikm = ss_mlkem || ss_x25519, salt = pk_mlkem || pk_x25519 || ct_mlkem || eph_pk_x25519, info = "CipherIntake-v1-HybridKEM-MLKEM768-X25519", L = 32)`.
     - Parses `"CIENC01\x00"` header + `jsonHeader` and decrypts 4 MiB chunks via `AES-256-GCM` with binary per-chunk `AAD_chunk[i]`, verifies `SHA-256(fileBytes) === itemMetadata.plaintextSha256`.
     - Renders preview in a sandboxed viewer (`PDF` canvas/iframe or `Image` preview) or offers `Save Decrypted Copy`.
  5. Actor selects review decision:
     - **Option A (`Approve`):** Browser signs Stage 2 `FIRM_COUNTERSIGNED` attestation (`firmCountersignature`) using Firm's `ML-DSA-65 + Ed25519` workspace signing key, submits approval to server (upgrading the item's receipt to `FIRM_COUNTERSIGNED`), and marks item `APPROVED`. If all required items are now `APPROVED`, Actor can click `Mark Request Completed` (or auto-prompt completion).
     - **Option B (`Reject` or `Request Revision`):** Opens structured feedback box (`min 10 chars`, e.g., `"Top-right corner of passport is cropped and MRZ strip is unreadable. Please re-scan at >= 1000px."`). Browser derives `K_feedback = HKDF-SHA-256(ikm = RMK, salt = utf8(requestId), info = utf8("CipherIntake-v1-FeedbackKey\x00") || utf8(itemId), L = 32)`, encrypts reason text via `AES-256-GCM` -> `encryptedReviewNote`, and sends `POST /api/v1/requests/{id}/items/{itemId}/review`.
  6. Server updates item status to `REJECTED` or `REVISION_REQUESTED`, transitions request status to `REVISION_REQUESTED`, and logs `ITEM_REVIEWED` in audit chain.
  7. Client receives notification (or revisits `/portal/{token}#k=...`), enters passcode if gated, and sees the item marked `Revision Requested` with the **decrypted reason note** displayed cleanly inside their browser.
  8. Client re-runs local pre-flight check, encrypts replacement file into a fresh `.cipherintake.enc` with a **fresh** `DEK` + `ML-KEM-768` wrap, uploads new submission (`version: 2`), and receives a new Stage 1 `INTAKE_ATTESTATION` signed PQC receipt.
- **Alternative / Error Flows:**
  - **A1 (Vault Auto-Locks During Preview):** Browser immediately revokes `URL.createObjectURL(...)`, clears decrypted PDF/image buffers from DOM & memory, and overlays the Lock Gate.
  - **A2 (Ciphertext Integrity Failure):** If stored `.cipherintake.enc` ciphertext was corrupted or tampered, `AES-256-GCM` throws auth error; UI shows `"Cryptographic integrity check failed (GCM tag mismatch). Inspect /security audit lab."`
  - **A3 (Empty Rejection Reason):** UI blocks `Reject` / `Request Revision` unless at least 10 characters of actionable reason are provided.
- **Postconditions:**
  - Every file decryption occurred strictly inside the firm reviewer's browser; server never held decrypted file or decrypted rejection text.
  - Approved items carry Stage 2 `FIRM_COUNTERSIGNED` receipts signed by both Portal Witness and Firm Vault keys.
- **Zero-Knowledge / PQC Boundary Notes:**
  - Reviewer feedback is encrypted with `K_feedback` derived from `RMK` via `HKDF-SHA-256` (`salt = utf8(requestId)`, `info = "CipherIntake-v1-FeedbackKey\x00" || utf8(itemId)`), ensuring the server cannot infer sensitive compliance failures (e.g., `"Sanctions match"` or `"Expired SSN card"`) from rejection notes.

---

### UC-08: Automated Reminder Cadence, Request Completion, Archival & Cryptographic Secure Purge

- **ID:** `UC-08`
- **Title:** Polite Reminder Cadence, Completion, Compliance Archival & Cryptographic Secure Purge
- **Actor(s):** Firm Owner / Admin, Staff Reviewer (Reminder/Archive), Firm Owner Only (Secure Purge)
- **Preconditions:**
  - Request exists in `ACTIVE`, `PARTIAL_SUBMISSION`, `REVISION_REQUESTED`, `COMPLETED`, or `EXPIRED`.
- **Step-by-Step Main Flow (Reminders & Archival):**
  1. For incomplete requests with `reminderCadence != OFF`, scheduled background worker (every 15 minutes) checks requests where `now >= nextReminderAt` and `remindersSent < maxReminders` (default `5`).
  2. Worker dispatches polite reminder event via configured channel (Webhook / Simulated Email Log for local demo—containing only the firm name, non-PII deadline countdown, and a reminder prompt without file names or client PII) and advances `nextReminderAt`.
  3. On `/requests/[id]` or `/dashboard` Reminder Queue, Firm Reviewer can inspect `Reminder History`, preview the exact zero-PII reminder payload, or click `Send Polite Reminder Now` (rate-limited to max 1 manual trigger per 12h per request unless in demo mode).
  4. Once all required items are `APPROVED`, Reviewer clicks `Complete Request` -> `status = COMPLETED`, capability upload link automatically enters read-only receipt-download mode (no new uploads allowed).
  5. When active intake closes, Reviewer clicks `Archive Request` -> `status = ARCHIVED` (retained under workspace retention policy; decryptable when Vault `UNLOCKED`).
- **Step-by-Step Main Flow (Cryptographic Secure Purge — Firm Owner Only):**
  6. Firm Owner opens an `ARCHIVED`, `COMPLETED`, or `EXPIRED` request (or retention policy flags request eligible for purge) and clicks `Cryptographic Secure Purge`.
  7. Modal warns: `"This permanently destroys all encrypted documents (.cipherintake.enc), wrapped DEKs, and encrypted metadata. Signed audit tombstones remain for compliance proof. This action is IRREVERSIBLE."`
  8. Owner must type exact confirmation phrase `PURGE REQUEST` (and optionally click checkbox confirming no active legal hold).
  9. Server deletes `.cipherintake.enc` ciphertext object blobs (overwriting/unlinking storage objects), zeroes/deletes `wrappedDek`, `ct_mlkem`, `eph_pk_x25519`, `encryptedItemMetadata`, `encryptedRequestMetadata`, `encryptedReviewNote`, and `tokenHash`, sets `status = PURGED`, and appends `REQUEST_CRYPTO_PURGED` to the tamper-evident audit hash chain.
- **Alternative / Error Flows:**
  - **A1 (Staff Reviewer Attempts Purge):** Button is disabled with tooltip `"Firm Owner permission required for irreversible cryptographic purge"`, and API enforces `403 Forbidden`.
  - **A2 (Legal Hold Enabled):** In `/settings`, if `legalHoldOverride == true` on workspace or request, Purge button is blocked with `"Blocked by Active Legal Hold"`.
- **Postconditions:**
  - Purged requests have zero recoverable key material or ciphertext anywhere on disk; audit chain preserves cryptographic proof of when purge occurred.
- **Zero-Knowledge / PQC Boundary Notes:**
  - Deleting wrapped DEKs + `.cipherintake.enc` ciphertexts guarantees **cryptographic erasure** alongside storage deletion, neutralizing any residual snapshot backups.

---

### UC-09: Security Audit Log Verification & Interactive Cyberattack Defense Inspector

- **ID:** `UC-09`
- **Title:** Live PQC Telemetry, Hash-Chained Audit Verification & Non-Destructive Attack Defense Lab
- **Actor(s):** Firm Owner / Admin, Staff Reviewer
- **Preconditions:**
  - Actor is authenticated and navigates to `/security`.
- **Step-by-Step Main Flow:**
  1. Actor opens `/security`. Page loads live cryptographic telemetry without requiring Vault unlock for structural inspection (optional Vault unlock enables live local wrap/unwrap roundtrip verification).
  2. **Section A — PQC & HNDL Posture Overview:** Displays active ciphersuites (`ML-KEM-768` FIPS 203, `X25519`, `ML-DSA-65` FIPS 204, `Ed25519`, `AES-256-GCM`, Browser `PBKDF2-HMAC-SHA-256` [600k iter], Server `Argon2id`, `HKDF-SHA-256`), Workspace Key Fingerprint, Portal Witness Public Key Fingerprint, total protected submissions, and `HNDL Coverage: 100%`.
  3. **Section B — Wrapped DEK & Envelope Inspector:** Actor picks any submission UUID and inspects its actual stored cryptographic envelope (`.cipherintake.enc` header `"CIENC01\x00"`, `ct_mlkem` size `1088 B`, `eph_pk_x25519` size `32 B`, `wrappedDek` Base64 prefix, `saltedPlaintextCommitment`, and zero plaintext fields).
  4. **Section C — Tamper-Evident Hash-Chained Audit Log Verifier:** Actor clicks `Verify Full Audit Chain`. UI verifies the chain from `firm_audit_heads` anchor `sequence = 0` (`64 x '0'`) through the first persisted `audit_logs` row (`sequence = 1`, `GENESIS`) to `HEAD` (`#N`), recomputing `SHA-256(prevHash || eventPayload)` in-browser and displaying `CHAIN INTEGRITY: VERIFIED (N/N blocks valid)`.
  5. **Section D — Interactive Non-Destructive Cyberattack Defense Lab:** Actor runs any of 4 live verification tests:
     - **Test 1 (Ciphertext Bit-Flip Tamper Test):** Clones a `.cipherintake.enc` chunk payload in sandbox memory, flips bit `0x01` at byte offset 42, attempts `AES-256-GCM` decryption -> displays exact error `OperationError / GCM Authentication Tag Mismatch — Tampered Payload Rejected`.
     - **Test 2 (Database Breach Simulation):** Fetches raw JSON projection exactly as stored in PostgreSQL/SQLite for a selected request -> highlights that `clientName`, `fileName`, and binary `.cipherintake.enc` blobs are strictly unreadable ciphertexts (`zero plaintext leaked`).
     - **Test 3 (Signed Receipt Tampering Test):** Clones a real submission receipt, alters `payload.issuedAt` by `+1 second`, executes `ML-DSA-65 + Ed25519` verification -> displays `ML-DSA-65: FAIL | Ed25519: FAIL — Forgery Blocked`.
     - **Test 4 (Passcode Brute-Force Rate-Limiter Probe):** Sends 6 rapid wrong passcode attempts against an isolated sandbox test token -> plots live `HTTP 401 -> 401 -> 401 -> 401 -> 401 -> 429 Locked (900s)` response telemetry and records test event.
- **Alternative / Error Flows:**
  - **A1 (Hash Chain Break Detected):** If database tampering occurred outside the app, Section C pinpoints exact `sequenceNumber`, expected vs actual hash, and displays critical crimson alert `"AUDIT LOG TAMPERING DETECTED AT ENTRY #X"`.
  - **A2 (No Submissions Yet in Fresh Workspace):** Tests 1 & 3 automatically synthesize an in-memory ephemeral test vector (`"Synthetic Test Document"`) so the Defense Lab works immediately even on a brand-new workspace.
- **Postconditions:**
  - Actor obtains verifiable, auditor-ready evidence of CipherIntake's HNDL, integrity, zero-knowledge, and rate-limiting defenses without altering production client data.
- **Zero-Knowledge / PQC Boundary Notes:**
  - All attack simulations are strictly read-only or ephemeral-sandboxed; real user ciphertexts and audit chains are never mutated by defense tests.

---
## 5. Complete End-to-End User Flows (Mermaid Diagrams)

### 5.1 End-to-End Firm & Client Zero-Knowledge Lifecycle

```mermaid
flowchart TD
    A["Firm Owner Registers Account (/auth/register)"] --> B["Client-Side Vault Setup (/vault/setup)"]
    B --> C["Generate ML-KEM-768 + X25519 + ML-DSA-65 + Ed25519 Keys in Browser"]
    C --> D["Wrap VMK via PBKDF2-HMAC-SHA-256 Passphrase & BIP-39 Recovery KEK"]
    D --> E["Upload Public Keys + Encrypted VMK Envelopes Only to Server"]
    E --> F["Firm Unlocks Vault in Volatile Memory (/dashboard)"]
    F --> G["Select Template (/templates) & Create Request (/requests/new)"]
    G --> H["Encrypt Request Metadata under RMK & Wrap RMK to Firm Public Key"]
    H --> I["Generate Capability Link (/portal/token#k=RMK) + Optional Passcode"]
    I --> J["External Client Opens Capability Link (/portal/token)"]
    J --> K{"Passcode Gate Enabled?"}
    K -- "Yes" --> L["Client Enters Passcode (Server Argon2id Check, 5-Try Limit)"]
    K -- "No" --> M["Browser Decrypts Checklist Locally Using #k= Fragment"]
    L --> M
    M --> N["Client Drops File -> Local Pre-Flight Check (Magic Bytes, Size, PDF/Image)"]
    N --> O{"Pre-Flight Valid?"}
    O -- "No" --> P["Block Upload Locally & Show Specific Rule Error"]
    P --> N
    O -- "Yes" --> Q["Encrypt File into .cipherintake.enc & Metadata via Ephemeral AES-256-GCM DEK"]
    Q --> R["Wrap DEK via Firm ML-KEM-768 + X25519 (HKDF-SHA-256)"]
    R --> S["Upload .cipherintake.enc + Wrapped DEK + saltedPlaintextCommitment"]
    S --> T["Witness Signs Stage 1 INTAKE_ATTESTATION Receipt (ML-DSA-65 + Ed25519)"]
    T --> U["Client Downloads .cipherintake-receipt.json (with clientLocalDisclosure.items)"]
    U --> V["Anyone Verifies Stage 1 or 2 Receipt Offline or Online (/verify)"]
    T --> W["Firm Opens Request (/requests/id) with Vault UNLOCKED"]
    W --> X["Browser Unwraps DEK & Decrypts .cipherintake.enc Locally for Preview"]
    X --> Y{"Reviewer Decision"}
    Y -- "Approve" --> Z["Mark Item APPROVED & Countersign Stage 2 FIRM_COUNTERSIGNED Receipt"]
    Y -- "Reject / Request Revision" --> AA["Encrypt Rejection Reason under K_feedback (HKDF-SHA-256) -> Client Re-Uploads"]
    AA --> J
    Z --> AB["All Required Items Approved -> Complete & Archive or Cryptographic Secure Purge"]
```

---

### 5.2 Document Request & Checklist Item Lifecycle

#### A. Document Request Lifecycle (`stateDiagram-v2`)

```mermaid
stateDiagram-v2
    [*] --> DRAFT : "Wizard initialized locally"
    DRAFT --> ACTIVE : "Metadata encrypted & capability link issued"
    ACTIVE --> PARTIAL_SUBMISSION : "First item encrypted & uploaded"
    ACTIVE --> EXPIRED : "Deadline reached before completion"
    ACTIVE --> REVOKED : "Firm revokes capability link"
    PARTIAL_SUBMISSION --> IN_REVIEW : "All required items submitted"
    PARTIAL_SUBMISSION --> EXPIRED : "Deadline reached before completion"
    PARTIAL_SUBMISSION --> REVOKED : "Firm revokes capability link"
    IN_REVIEW --> REVISION_REQUESTED : "Reviewer rejects or requests revision on >= 1 item"
    REVISION_REQUESTED --> IN_REVIEW : "Client re-uploads encrypted replacement"
    REVISION_REQUESTED --> EXPIRED : "Deadline reached before revision submitted"
    REVISION_REQUESTED --> REVOKED : "Firm revokes capability link"
    IN_REVIEW --> COMPLETED : "All required items APPROVED"
    COMPLETED --> ARCHIVED : "Manual archive or retention policy transition"
    EXPIRED --> ARCHIVED : "Compliance retention archive"
    REVOKED --> ARCHIVED : "Compliance retention archive"
    EXPIRED --> ACTIVE : "Firm extends expiry date"
    COMPLETED --> PURGED : "Firm Owner executes Cryptographic Secure Purge"
    ARCHIVED --> PURGED : "Firm Owner or retention schedule executes Secure Purge"
    EXPIRED --> PURGED : "Firm Owner executes Cryptographic Secure Purge"
    REVOKED --> PURGED : "Firm Owner executes Cryptographic Secure Purge"
    PURGED --> [*] : "Wrapped DEKs & ciphertexts destroyed; audit tombstone retained"
```

#### B. Individual Checklist Item Lifecycle (`stateDiagram-v2`)

```mermaid
stateDiagram-v2
    [*] --> PENDING_UPLOAD : "Item created in request"
    PENDING_UPLOAD --> SUBMITTED : "Client pre-flight passes & PQC ciphertext uploaded"
    SUBMITTED --> UNDER_PREVIEW : "Firm reviewer decrypts in-browser"
    UNDER_PREVIEW --> APPROVED : "Reviewer approves document"
    UNDER_PREVIEW --> REJECTED : "Reviewer rejects with encrypted reason"
    UNDER_PREVIEW --> REVISION_REQUESTED : "Reviewer requests updated scan or pages"
    REJECTED --> SUBMITTED : "Client uploads new encrypted version"
    REVISION_REQUESTED --> SUBMITTED : "Client uploads revised encrypted version"
    APPROVED --> PURGED : "Parent request cryptographically purged"
```

---

### 5.3 Firm PQC Vault State Machine

```mermaid
stateDiagram-v2
    [*] --> UNINITIALIZED : "Firm Owner registered, no PQC keys yet"
    UNINITIALIZED --> UNLOCKED : "Browser generates PQC keys & confirms Recovery Kit"
    UNLOCKED --> LOCKED : "Manual Lock, Idle Auto-Lock, Logout, or Tab Refresh"
    LOCKED --> UNLOCKED : "Passphrase derives KEK_pass (PBKDF2), unwraps VMK & decrypts VaultKeyBundle"
    LOCKED --> LOCKED : "Wrong Passphrase (GCM tag fails; memory stays clean)"
    LOCKED --> RECOVERY_REQUIRED : "24-Word BIP-39 Recovery Key derives KEK_recovery & unwraps VMK"
    RECOVERY_REQUIRED --> UNLOCKED : "User sets New Passphrase (re-wraps VMK; Recovery Kit stays valid)"
    UNLOCKED --> ROTATING_KEYS : "Owner triggers Workspace Keypair Rotation (vN to vN+1)"
    ROTATING_KEYS --> UNLOCKED : "New PQC keys published & active staff grants re-wrapped"
```

---
## 6. All 12 Page Designs (Exact UI/UX Specifications)

### Global Design System & Responsive Breakpoints (Applies Across All Routes)
- **Breakpoints:**
  - **Desktop:** `>= 1280px` (12-column grid, persistent left sidebar `240px` on Firm workspace routes, max content width `1280px`).
  - **Tablet:** `768px – 1279px` (collapsible drawer sidebar `240px` or icon-rail `64px`, 2-column card grids).
  - **Mobile:** `<= 767px` (bottom/hamburger navigation drawer, single-column stacked cards, sticky bottom primary CTA where helpful, `44x44px` min tap targets).
- **Typography & Trust Tokens:** Monospace (`JetBrains Mono` / `ui-monospace`) strictly used for cryptographic fingerprints, SHA-256 hashes, capability tokens, receipt IDs, and algorithm badges; Sans-serif (`Inter` / `system-ui`) for workflow UI.
- **Persistent Firm Workspace Chrome (Routes `/dashboard`, `/templates`, `/requests/new`, `/requests/[id]`, `/security`, `/settings`):**
  - Left Sidebar: Brand logo (`CipherIntake`), Nav Links (`Dashboard`, `Templates`, `New Request`, `Security Inspector`, `Settings`), and Public Tool Link (`Verify Receipt ↗` -> `/verify`).
  - Top Utility Bar (`64px` height): Page breadcrumb/title (left); **PQC Vault Status Pill** (`Unlocked • 14:22` | `Locked • Click to Unlock` | `Setup Required`), **Crypto Suite Badge** (`ML-KEM-768 + ML-DSA-65`), and User Avatar Menu (`Name`, `Role Badge`, `Lock Vault`, `Sign Out`) (right).

---

### Route 1: `/` — Public Landing, HNDL Explainer & Quick Demo Entry

- **Layout Hierarchy:**
  - Single-column vertical marketing & interactive architecture showcase (`max-w-7xl` centered):
    1. Top Public Navbar (`72px`).
    2. Split Hero Section (Left: Value proposition + Primary/Secondary CTAs; Right: Interactive "Server-Blind Zero-Knowledge Flow" live diagram card).
    3. 3-Column Trust Pillar Grid ("HNDL Post-Quantum Defense", "Zero-Account Client Pre-Flight", "Hybrid Signed Receipts").
    4. Interactive "Try Live Demo" Strip (Direct links to Demo Firm Register, Sample `/verify` Receipt Tester, and `/security` Architecture Preview).
    5. Cryptographic Specifications Table (`ML-KEM-768`, `X25519`, `ML-DSA-65`, `Ed25519`, `AES-256-GCM`, `PBKDF2-HMAC-SHA-256`, `Argon2id`, `HKDF-SHA-256`).
    6. Footer with Zero-Knowledge Guarantee Statement & `/verify` link.
- **Header / Nav Chrome:**
  - Brand Wordmark (`CipherIntake` + Shield Icon), Anchors (`How HNDL Defense Works`, `Cryptographic Suite`, `Compliance`), Utility Links (`Verify Receipt` -> `/verify`, `Sign In` -> `/auth/login`, Primary CTA `Create Firm Vault` -> `/auth/register`).
- **Exact Components & Fields:**
  - **Hero Primary CTA:** `Start Free Firm Workspace` (routes to `/auth/register`).
  - **Hero Secondary CTA:** `Verify a PQC Receipt` (routes to `/verify`).
  - **Interactive HNDL Toggle Widget (No form submit):** Toggle switch `[View as: Client Browser]` vs `[View as: Compromised Server Database]` showing real-time visual diff between plaintext file (`Passport_Scan.pdf`) and stored `.cipherintake.enc` (`AES-256-GCM` chunked ciphertext + `ML-KEM-768` wrapped DEK).
- **Client & Server Validation Rules:**
  - Public static/SSR route; no user form inputs. Redirects authenticated users only if they click `Go to Dashboard` (shown in top nav instead of `Sign In` when session cookie exists).
- **Empty State:** Not applicable (always populated with product content and sample cryptographic vector toggle).
- **Loading State:** Instant SSR render; interactive HNDL preview widget shows subtle `150ms` pulse skeleton only if native WebCrypto capability check is initializing.
- **Error State:** If browser lacks `window.crypto.subtle` or `crypto.getRandomValues` (e.g., insecure HTTP non-localhost origin), displays non-blocking top warning banner: `"Secure Context (HTTPS) required for client-side Post-Quantum encryption."`
- **Locked-Vault State:** Not applicable (public marketing page; if signed-in firm user visits `/`, top nav shows `Dashboard` CTA without decrypting any workspace data).
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** 2-column 55/45 Hero split, 3-column Trust Pillar grid, 6-row spec table.
  - **Tablet (`768px–1279px`):** 2-column Hero stacks to 1-column if `< 1024px`, 2-column Trust Grid with 3rd card spanning full width.
  - **Mobile (`<=767px`):** Hamburger menu for nav links (`Verify Receipt` remains visible outside menu), stacked full-width CTAs (`min-height: 48px`), horizontal scroll wrapper around spec table.

---

### Route 2: `/auth/register` — Firm Owner Registration

- **Layout Hierarchy:**
  - Centered split auth card (`max-w-4xl`, 2 columns on desktop: Left `45%` Zero-Knowledge onboarding promise + 3-step stepper preview `[1. Account -> 2. PQC Vault Setup -> 3. Recovery Kit]`; Right `55%` Registration Form).
- **Header / Nav Chrome:**
  - Minimal Auth Header: `CipherIntake` logo (links to `/`), right side `"Already have a workspace? Sign In"` -> `/auth/login`.
- **Exact Components & Fields:**
  - **Firm / Organization Name** (`text`, required, placeholder `"e.g., Vance & Sterling LLP"`, `2–100` chars).
  - **Your Full Name** (`text`, required, placeholder `"e.g., Marcus Sterling"`, `2–80` chars).
  - **Work Email** (`email`, required, placeholder `"marcus@vance-sterling.com"`, max `254` chars).
  - **Account Login Password** (`password` with show/hide eye toggle, required, min `10` chars, max `128` chars, helper caption: `"Used only to sign in. Next step creates your separate Master Vault Passphrase."`).
  - **Confirm Login Password** (`password`, required, must match).
  - **Terms & Zero-Knowledge Acknowledgment Checkbox** (`checkbox`, required: `"I understand CipherIntake operates on a zero-knowledge architecture and never stores my plaintext documents or Vault Passphrase."`).
  - **Submit Button:** `Create Workspace & Continue to Vault Setup`.
- **Client & Server Validation Rules:**
  - **Client:** Real-time blur validation on email regex (RFC 5322), password length `>= 10` (with at least 1 uppercase/lowercase/number or >= 14 chars passphrase), exact match check on confirm field, non-empty firm & full name trimmed of leading/trailing whitespace.
  - **Server (`POST /api/v1/auth/register`):** Validates all fields via strict schema, checks email uniqueness (`409 Conflict` if duplicate), enforces IP registration rate limit (`10/hour` -> `429`), hashes password with `Argon2id`, sets `HttpOnly; SameSite=Strict` session cookie.
- **Empty State:** Initial clean form with inline helper callout explaining Step 2 (`Vault Setup`).
- **Loading State:** Submit button enters disabled spinner state (`Creating Workspace...`); all inputs become `readonly` during network roundtrip.
- **Error State:**
  - Field-level crimson validation text directly below offending input (`aria-invalid="true"`).
  - Top form alert banner for `409 Conflict` (`"This email is already registered. Sign in instead."`) or `500/Network Error` (`"Unable to reach registration service. No data was saved."`).
- **Locked-Vault State:** Not applicable (pre-vault registration route; successful registration transitions directly to `/vault/setup` with `UNINITIALIZED` vault).
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** Side-by-side 2-column card centered vertically.
  - **Tablet (`768px–1279px`):** Left info panel stacks cleanly above or collapses into compact 3-step horizontal progress header above the form (`max-w-lg`).
  - **Mobile (`<=767px`):** Compact 3-step stepper header + full-width single-column form (`16px` font-size on inputs to prevent iOS zoom).

---

### Route 3: `/auth/login` — Firm & Staff Sign In

- **Layout Hierarchy:**
  - Centered single-column card (`max-w-md`) on subtle geometric grid background, with contextual Staff Invite banner if `?invite={token}` query parameter is present.
- **Header / Nav Chrome:**
  - Minimal Auth Header: `CipherIntake` logo (`/`), right side `"New firm? Create Workspace"` -> `/auth/register`, `"Verify Receipt"` -> `/verify`.
- **Exact Components & Fields:**
  - **Work Email** (`email`, required, autofocus, placeholder `"you@firm.com"`).
  - **Account Login Password** (`password` with show/hide toggle, required).
  - **Submit Button:** `Sign In to Workspace`.
  - **Info Callout Footer:** `"Note: Signing in authenticates your session. You will unlock your PQC Vault Passphrase locally on the next screen."`
  - **Invite Acceptance Mode (when `?invite={token}` present):** Pre-fills/locks invited email, adds **Full Name** (`text`, `2–80` chars) and **Create Account Password** (`>= 10` chars) fields, button changes to `Accept Invite & Configure Personal Keys`.
- **Client & Server Validation Rules:**
  - **Client:** Valid email syntax, non-empty password.
  - **Server (`POST /api/v1/auth/login`):** Constant-time password verification, returns generic `"Invalid email or password"` (`401`) to prevent account enumeration, enforces `5 failed attempts / 15 min` lockout (`429 Too Many Requests` with `Retry-After`).
  - **Post-Login Routing:**
    - If `workspace.vaultStatus === "UNINITIALIZED"` (Owner) -> redirect `/vault/setup`.
    - If `user.role === "STAFF_REVIEWER"` and `staffKeyStatus === "UNINITIALIZED"` -> redirect `/vault/setup?mode=staff`.
    - Otherwise -> redirect `/dashboard` (in `LOCKED` vault state, triggering Vault Unlock Modal).
- **Empty State:** Standard clean login form.
- **Loading State:** Button displays spinner (`Authenticating...`), inputs disabled.
- **Error State:** Top crimson alert for `401` (`"Invalid email or password."`), amber countdown alert for `429` (`"Too many failed sign-in attempts. Try again in 14:52."`), or expired invite banner (`"This staff invitation has expired or was already used."`).
- **Locked-Vault State:** Not applicable (authentication precedes vault unlock; user lands in `LOCKED` state upon entering `/dashboard`).
- **Responsive Rules:**
  - **Desktop / Tablet:** Centered `448px` card with generous outer padding.
  - **Mobile (`<=767px`):** Full-bleed container with `16px` horizontal padding, full-width primary CTA.

---

### Route 4: `/vault/setup` — Client-Side PQC Keypair Generation & Recovery Kit

- **Layout Hierarchy:**
  - Focused 3-Step Guided Setup Workspace (`max-w-3xl` centered, zero sidebar distractions so user completes key ceremony safely):
    - Top Step Progress Indicator: `Step 1: Set Master Passphrase` -> `Step 2: Generate Hybrid PQC Keys` -> `Step 3: Download & Verify Recovery Kit`.
- **Header / Nav Chrome:**
  - Minimal Ceremony Header: `CipherIntake` logo, Badge `Client-Side Key Ceremony • Zero Server Access`, `Sign Out` link.
- **Exact Components & Fields:**
  - **Step 1 Fields:**
    - **Master Vault Passphrase** (`password` with toggle, required, min `12` chars, max `128` chars).
    - **Real-Time Entropy & Strength Meter:** `Weak / Fair / Strong / Excellent` bar (`zxcvbn >= 3` required; blocks passphrase identical to account email/name).
    - **Confirm Master Passphrase** (`password`, required, exact match).
    - **CTA:** `Generate Post-Quantum Vault Keys`.
  - **Step 2 (Automated Live Generation View, ~1–2s):**
    - Live animated checklist:
      - `[✓] Deriving KEK_pass via PBKDF2-HMAC-SHA-256 (600,000 iterations)`
      - `[✓] Generating 32-byte Vault Master Key (VMK)`
      - `[✓] Generating ML-KEM-768 + X25519 & ML-DSA-65 + Ed25519 Keypairs`
      - `[✓] Encrypting VaultKeyBundle under VMK (encryptedWorkspaceKeyring / personalEncryptedKeys) & Wrapping VMK with KEK_pass + BIP-39 KEK_recovery`
  - **Step 3 (Mandatory Recovery Kit & Confirmation Gate — Required for Both Firm Owners & Staff Reviewers):**
    - **24-Word BIP-39 Recovery Phrase Grid** (numbered `1..24` in monospace cards with 8-bit SHA-256 checksum, masked by default with `Reveal Phrase` toggle; labeled `"Workspace Vault Recovery Kit"` for Firm Owners or `"Personal Staff Vault Recovery Kit"` when `?mode=staff`).
    - **Action Buttons:** `Download Recovery Kit (.txt)` (triggers local Blob download `cipherintake-recovery-kit-{slug}.txt`), `Print Recovery Sheet` (`window.print()` clean CSS layout), `Copy Recovery Phrase` (auto-clears clipboard notice).
    - **Mandatory Confirmation Quiz:** 3 randomly selected word indices (e.g., `Word #4`, `Word #13`, `Word #22`) as text inputs + Checkbox: `"I have saved my 24-word BIP-39 Recovery Kit offline and understand CipherIntake cannot recover my vault without it."`
    - **Final CTA:** `Complete Vault Setup & Enter Dashboard`.
- **Client & Server Validation Rules:**
  - **Client:** Passphrase `>= 12` chars & strength score `>= 3`; cannot proceed from Step 3 until download/print clicked (or explicit `"I copied it"` acknowledgment) AND all 3 confirmation word inputs match exact generated BIP-39 words (case-insensitive trimmed).
  - **Server (`POST /api/v1/vault/initialize`):** Validates exact byte lengths of `pk_kem` (`1184 B`), `pk_x25519` (`32 B`), `pk_dsa` (`1952 B`), `pk_ed25519` (`32 B`), embedded `passphraseWrapper` (`kdfAlg: "PBKDF2-HMAC-SHA-256"`, `iterations >= 600000`, `saltB64` 16B), `recoveryWrapper` (`saltB64` 16B), and non-empty `encryptedWorkspaceKeyring` (or `personalEncryptedKeys` when `?mode=staff`). Rejects if already initialized (`409 Conflict`).
- **Empty State:** Not applicable (always starts at Step 1 when `vaultStatus === UNINITIALIZED`).
- **Loading State:** Step 2 displays live deterministic cryptographic step checklist; Step 3 submission button shows `Registering Public Keys...`.
- **Error State:**
  - Mismatched recovery verification words highlight individual word boxes in red (`"Does not match Word #13"`).
  - If server initialization returns error, keys remain staged in memory with `Retry Registration` button so user does not lose their Recovery Kit.
- **Locked-Vault State:** Represents the `UNINITIALIZED` transition state; once completed, browser holds `VaultState = UNLOCKED`. If user navigates here when already initialized, auto-redirects to `/dashboard`.
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** `max-w-3xl` card, 24-word recovery grid in 4 columns x 6 rows.
  - **Tablet (`768px–1279px`):** 24-word grid in 3 columns x 8 rows; 3 quiz inputs side-by-side.
  - **Mobile (`<=767px`):** 24-word grid in 2 columns x 12 rows; quiz inputs stacked vertically; sticky bottom `Complete Vault Setup` button.

---

### Route 5: `/dashboard` — Firm Operations Overview & Vault Gate

- **Layout Hierarchy:**
  - Persistent Left Sidebar + Top Utility Bar + Main Canvas:
    1. **Vault Status Banner** (if `LOCKED`, prominent top amber banner with `Unlock Vault` button; if `UNLOCKED`, subtle emerald auto-lock timer in header).
    2. **4-Card KPI Strip:** `Active Requests`, `Pending Review`, `Completed (30d)`, `HNDL PQC Protected (100%)`.
    3. **Quick Action Bar:** `+ New Document Request` (`/requests/new`), `Browse Templates` (`/templates`), `Inspect Security Lab` (`/security`).
    4. **Active Requests & Pending Reviews Table** (filterable by status tabs: `All`, `Needs Review`, `Waiting on Client`, `Revision Requested`, `Completed`, `Archived`).
    5. **Right / Bottom Card: Upcoming Reminder Queue** (next scheduled dispatches + quick `Preview` / `Trigger Now` controls).
- **Header / Nav Chrome:**
  - Full Firm Workspace Chrome (`Dashboard` active in sidebar) + Vault Status Pill + Auto-Lock Countdown.
- **Exact Components & Fields:**
  - **Status Filter Pills:** `All`, `ACTIVE`, `PARTIAL_SUBMISSION`, `IN_REVIEW`, `REVISION_REQUESTED`, `COMPLETED`, `ARCHIVED`, `EXPIRED`, `REVOKED`.
  - **Search Input:** `search` (`placeholder: "Search decrypted client name or request title..."`; disabled with tooltip `"Unlock vault to search encrypted metadata"` when `LOCKED`).
  - **Requests Data Table Columns:**
    - `Request Title & Client` (Decrypted when `UNLOCKED`; `[Encrypted Metadata — Unlock Vault]` badge when `LOCKED`)
    - `Progress` (e.g., `3 / 4 items uploaded`)
    - `Status Badge` (color-coded pill)
    - `Expiry` (relative countdown, e.g., `In 5 days`)
    - `Next Reminder` (timestamp or `Paused`)
    - `Actions` (`Open Workspace` -> `/requests/[id]`, `Copy Link` if active, `Send Reminder`).
- **Client & Server Validation Rules:**
  - Search filters purely in-browser over decrypted metadata array (server never searches encrypted client names!).
  - Pagination / limit validation (`page >= 1`, `limit <= 50`) on `GET /api/v1/requests`.
- **Empty State:**
  - **No Requests Yet:** Centered illustration + `"No client document requests yet. Create a zero-knowledge intake link in under 60 seconds."` + Primary CTA `Create First Request` (`/requests/new`) + Secondary CTA `Explore Templates` (`/templates`).
  - **No Filter Match:** `"No requests match '{query}' or selected status filter."` + `Clear Filters` button.
- **Loading State:** 4 KPI skeleton cards + 5 shimmer table rows (`animate-pulse`) while fetching encrypted envelopes and decrypting in browser.
- **Error State:** Non-destructive error card if API fails (`"Could not load requests. Retry"`), or per-row warning icon if a specific request used an older/unavailable key version.
- **Locked-Vault State:**
  - Table rows render **without error** using structural server fields (`Request #a8f2`, `3/4 items`, `IN_REVIEW`, `Expires in 5 days`), while `Title` and `Client Name` show masked lock pills (`[Encrypted — Unlock Vault]`).
  - Top Banner + Dismissible Modal prompt for **Vault Passphrase** (`Unlock Vault` / `Use Recovery Key`). Unlocking immediately decrypts all rows in place without reloading the page.
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** 4-column KPI row, full 6-column table, side-by-side Reminder Queue card below or 8/4 split.
  - **Tablet (`768px–1279px`):** 2x2 KPI grid, table hides `Next Reminder` column (accessible in row detail), sidebar collapses to icon rail.
  - **Mobile (`<=767px`):** 2x2 compact KPI grid, table transforms into stacked Request Cards showing Title/Client, Status Pill, Progress Bar, and `Open` button.

---

### Route 6: `/templates` — Checklist Template Library & Rule Builder

- **Layout Hierarchy:**
  - Persistent Firm Workspace Chrome + Main Canvas:
    1. Page Header (`Checklist Templates` + Search/Category Filter + `+ New Custom Template` CTA).
    2. Section 1: **Pre-Seeded Compliance Baselines** (4 System Cards: `Tax Pack`, `KYC/AML Onboarding`, `Legal Discovery`, `Medical & Insurance Claim Pack`).
    3. Section 2: **Workspace Custom Templates Grid** (User-created & cloned templates).
    4. **Slide-Over Template Builder Drawer** (`640px` wide on right when creating/editing/cloning).
- **Header / Nav Chrome:**
  - Full Firm Workspace Chrome (`Templates` active in sidebar).
- **Exact Components & Fields:**
  - **Filter Controls:** Category dropdown (`All`, `TAX`, `KYC_AML`, `LEGAL`, `MEDICAL`, `CUSTOM`), Toggle `Show Archived Templates`.
  - **Template Card:** Title, Category Badge, System/Custom Tag, Item Count (`4 items • 3 required`), Allowed Format Pills (`PDF`, `PNG`, `JPEG`), Actions (`Use in Request` -> `/requests/new?templateId=...`, `Clone`, `Edit` [custom only], `Archive` [custom only]).
  - **Builder Drawer Fields:**
    - **Template Name** (`text`, required, `3–100` chars).
    - **Category** (`select`: `TAX | KYC_AML | LEGAL | MEDICAL | CUSTOM`).
    - **Description** (`textarea`, optional, max `400` chars).
    - **Checklist Items Repeater List** (min `1` item, max `30` items; drag/arrow reorder + delete):
      - `Item Label` (`text`, required, `2–120` chars)
      - `Client Instructions` (`textarea`, optional, max `1000` chars)
      - `Required` (`switch`, default `true`)
      - `Allow Multiple Files` (`switch`, default `false`, max `5`)
      - `Accepted Formats` (`multi-select checkboxes`: `PDF`, `PNG`, `JPEG`, `WEBP`, `DOCX`, `XLSX`, `CSV`, `TXT`)
      - `Max File Size (MB)` (`number`, `1–100`, default `25`)
      - `PDF Min Pages` / `PDF Max Pages` (`number`, shown only if `PDF` checked; `1–500`)
      - `Image Min Width (px)` / `Image Min Height (px)` (`number`, shown only if `PNG/JPEG/WEBP` checked; `100–10000`)
- **Client & Server Validation Rules:**
  - Must have `>= 1` item; each item must select `>= 1` accepted format; `pdfMinPages <= pdfMaxPages`; `maxFileSizeMb` between `1` and `100`.
  - System templates reject direct `PUT/DELETE` on server (`403 Immutable System Template`); user must `Clone`.
- **Empty State:** Custom Templates section shows `"No custom templates yet. Clone any compliance baseline above or build one from scratch."` + `+ Create Template` button.
- **Loading State:** 4 skeleton template cards (`h-48`) during fetch; drawer Save button shows spinner (`Saving Template...`).
- **Error State:** Inline field errors inside Builder Drawer next to invalid item rule (scrolls directly to offending item card).
- **Locked-Vault State:** Templates are non-PII structural blueprints, so `/templates` remains **fully browsable, editable, and clonable** even when Vault is `LOCKED`. Clicking `Use in Request` routes to `/requests/new` where Vault unlock is prompted before encrypting client metadata.
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** 2-column or 3-column card grid; `640px` slide-over drawer.
  - **Tablet (`768px–1279px`):** 2-column card grid; `520px` slide-over drawer.
  - **Mobile (`<=767px`):** 1-column card stack; Builder Drawer opens as full-screen modal (`100vw x 100dvh`) with sticky top header and bottom Save bar.

---
### Route 7: `/requests/new` — 3-Step Zero-Knowledge Request Wizard

- **Layout Hierarchy:**
  - Persistent Firm Workspace Chrome + Centered Wizard Container (`max-w-4xl`):
    - Top 3-Step Horizontal Stepper:
      1. `1. Select Template & Checklist`
      2. `2. Client Details & Security Options`
      3. `3. Encrypt & Issue Capability Link`
- **Header / Nav Chrome:**
  - Full Firm Workspace Chrome (`New Request` active) + `Cancel & Return to Dashboard` link.
- **Exact Components & Fields:**
  - **Step 1 — Template & Checklist Items:**
    - **Template Selector** (searchable dropdown or radio cards: Pre-seeded + Custom Templates + `"Start Blank"`).
    - **Editable Per-Request Item List:** Inline add/remove/reorder items and edit `label`, `instructions`, `required`, `acceptedFormats`, `maxFileSizeMb`, PDF/image rules without mutating the source template.
    - **Button:** `Continue to Client & Security`.
  - **Step 2 — Client Metadata & Security Policy:**
    - **Request Title** (`text`, required, `3–120` chars, placeholder `"e.g., 2026 Corporate Tax Intake — Acme Corp"`, badge `Encrypted Client-Side`).
    - **Client Display Name** (`text`, required, `2–80` chars, placeholder `"e.g., Jordan Patel"`, badge `Encrypted Client-Side`).
    - **Client Reference / Email Hint** (`text`, optional, max `120` chars, placeholder `"e.g., j.patel@acmecorp.com or Matter #409"`, badge `Encrypted Client-Side`).
    - **Welcome Instructions for Client** (`textarea`, optional, max `1000` chars).
    - **Link Expiration** (`select` + date/time picker: `7 Days`, `14 Days`, `30 Days`, `Custom Date (1–90 days)`).
    - **Passcode Protection Toggle** (`switch`, default `ON`):
      - Radio: `Auto-Generate 6-Digit Passcode` (displays generated `6-digit` code with `Regenerate` button) OR `Custom Passcode` (`text`, `6–16` alphanumeric chars).
    - **Reminder Cadence** (`select`: `OFF`, `GENTLE_3D`, `STANDARD_2D`, `URGENT_24H`, `EXPIRY_MINUS_24H`).
    - **Buttons:** `Back`, `Review & Encrypt`.
  - **Step 3 — Encrypt Metadata & Capability Link Output:**
    - **Pre-Creation Summary Card** showing encrypted fields vs structural non-PII fields.
    - **Primary Action:** `Encrypt Metadata & Generate Capability Link`.
    - **Post-Creation Success Panel (replaces summary in-place):**
      - **Zero-Knowledge Invite Link Box** (`/portal/{token}#k={rmkBase64Url}`, masked toggle + `Copy Full Invite Link`).
      - **Separate Passcode Box** (if enabled: `Copy Passcode Separately` with warning `"Send passcode via SMS/call—never in the same email as the link"`).
      - **Local QR Code Canvas** (generated in-browser; `Download QR PNG`).
      - **Copyable Invite Email Draft** (polite pre-formatted message).
      - **CTA:** `Open Request Workspace` -> `/requests/[id]`.
- **Client & Server Validation Rules:**
  - **Client:** Step 1 requires `>= 1` checklist item; Step 2 requires `requestTitle`, `clientName`, `expiresAt > now + 1 hour`, and valid passcode (`>= 6` chars) if toggle `ON`.
  - **Server (`POST /api/v1/requests`):** Validates client-generated `requestId` (`req_<ulid>`) and `itemId`s (`itm_<ulid>`), `tokenHash` uniqueness (`64`-hex SHA-256), `expiresAt` bounds (`<= 90 days` default max), non-empty `encryptedRequestMetadata` & `firmWrappedRmk`, valid `requestManifestSignature` (`ML-DSA-65 + Ed25519`), and `itemRules[]` integrity.
- **Empty State:** If user selects `"Start Blank"`, displays single empty item builder card with `Add First Document Requirement`.
- **Loading State:** Step 3 encryption displays brief 3-stage crypto micro-progress (`Generating RMK -> Encrypting Client Metadata -> Signing Manifest`).
- **Error State:** If submission fails, form inputs remain intact in Step 2/3 state with retry banner; if `422` validation fails, highlights exact step indicator in red.
- **Locked-Vault State:**
  - If user opens `/requests/new` while Vault is `LOCKED`, Steps 1–2 may be drafted or immediately gated behind an inline **Unlock Vault Required Banner** (`"Unlock your PQC Vault to encrypt client metadata and sign this request"`), and Step 3 (`Encrypt Metadata & Generate Capability Link`) strictly blocks until `VaultState === UNLOCKED`.
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** `max-w-4xl` wizard, 2-column form grid in Step 2 (Client Info left / Security Policy right), side-by-side Link + QR Code in Step 3.
  - **Tablet (`768px–1279px`):** Step 2 stacks Security Policy below Client Info; stepper remains horizontal with compact labels.
  - **Mobile (`<=767px`):** Stepper compresses to `Step X of 3: {Title}`; all inputs full-width; sticky bottom `Back / Continue` bar.

---

### Route 8: `/requests/[id]` — Request Detail, In-Browser Decryption & Review Workspace

- **Layout Hierarchy:**
  - Persistent Firm Workspace Chrome + Split Detail Workspace:
    1. **Top Request Header Card:** Decrypted Request Title, Client Name, Status Pill (`ACTIVE`..`PURGED`), Expiry Countdown, Capability Link Controls (`Copy Link` [note below], `Rotate/Revoke Link`, `Extend Expiry`), and `Complete` / `Archive` / `Secure Purge` actions.
    2. **Main 2-Column Workspace (8/4 Split on Desktop):**
       - **Left (`66%`) — Checklist Items & Decrypted Document Review Panel:** Accordion/cards per checklist item with status, client submission metadata, `Decrypt & Preview` inline sandboxed viewer, `Download Decrypted`, and Per-Item Review Controls (`Approve`, `Reject`, `Request Revision` + Encrypted Reason composer).
       - **Right (`33%`) — Operations & Audit Rail:** `Submission Receipts` list (with `/verify` deep links), `Reminder History & Manual Trigger` card, and `Request Audit Events` feed.
  > **Zero-Knowledge Link Copy Note:** Because `#k={RMK}` is never stored on the server, when a Firm user re-opens `/requests/[id]` later with an `UNLOCKED` Vault, the browser decrypts `firmWrappedRmk` using the firm's `ML-KEM-768 + X25519` private key to recover `RMK` locally! If the user needs to re-share the link, `Regenerate / Copy Link` rotates `capabilityToken` (or re-assembles the fragment `#k={RMK}` if token was stored encrypted inside `firmWrappedRmk` metadata—specifically, storing `capabilityToken` inside `encryptedRequestMetadata` allows unlocked Firm reviewers to copy the exact active invite link anytime without the server knowing the raw token!).
- **Header / Nav Chrome:**
  - Full Firm Workspace Chrome + Breadcrumb `Dashboard / Requests / {Decrypted Request Title or Request #id}`.
- **Exact Components & Fields:**
  - **Review Decision Panel (per submitted item):**
    - `Approve Item` (emerald button; executes Stage 2 `FIRM_COUNTERSIGNED` receipt signing using Firm `ML-DSA-65 + Ed25519` key).
    - `Request Revision` / `Reject Item` (amber/crimson buttons -> opens required **Encrypted Feedback Reason** `textarea`, `10–1000` chars, placeholder `"Explain clearly what the client must fix (encrypted with K_feedback = HKDF-SHA-256(RMK, utf8(requestId), 'CipherIntake-v1-FeedbackKey\\x00' || itemId, 32) before saving)..."` + `Submit Encrypted Feedback`).
  - **In-Browser Sandboxed Preview Modal / Inline Drawer:**
    - Streams/parses `.cipherintake.enc` (`"CIENC01\x00"` + 4 MiB chunks) and renders decrypted `PDF` (via canvas/PDF.js or sandboxed Blob `<iframe sandbox>`) or `Image` (`<img>` from `Blob` URL), shows decrypted `SHA-256` verification badge (`Integrity Verified: AES-256-GCM + SHA-256 Match`), `Save Decrypted File`, and `Close & Wipe Preview Buffer`.
  - **Reminder Trigger Controls:** `Send Polite Reminder Now` button + `View Zero-PII Dispatch Payload` modal.
  - **Secure Purge Modal (Firm Owner Only):** Input `type_confirmation` (`text`, must equal `"PURGE REQUEST"`), Legal Hold check, `Execute Cryptographic Purge` crimson button.
- **Client & Server Validation Rules:**
  - `Reject` / `Request Revision` strictly requires `10–1000` chars encrypted note.
  - `Extend Expiry` requires future date `> now` and `<= 180 days`.
  - `Secure Purge` requires `role === OWNER`, `legalHold === false`, and exact `"PURGE REQUEST"` confirmation string.
- **Empty State:**
  - For items with `PENDING_UPLOAD`: `"Awaiting client upload. Rules: PDF/PNG, max 15 MB."`
  - For Reminder History when 0 sent: `"No reminders dispatched yet. Next scheduled check: {nextReminderAt}."`
- **Loading State:** Skeleton header + item cards; clicking `Decrypt & Preview` shows localized spinner (`Unwrapping ML-KEM-768 DEK -> Decrypting .cipherintake.enc chunks...`).
- **Error State:**
  - `404 Not Found` if request ID invalid.
  - `GCM Authentication Failed` alert on item card if ciphertext was altered (links directly to `/security` inspector).
  - If request is `PURGED`, displays tombstone banner: `"This request was cryptographically purged on {purgedAt}. All ciphertexts and wrapped keys have been destroyed."`
- **Locked-Vault State:**
  - **Crucial Enforcement:** Page loads structural item list (`Item 1: SUBMITTED`, `Item 2: PENDING_UPLOAD`, timestamps, statuses), while **all** Request Title, Client Name, Item Labels, File Names, Preview buttons, and Approve/Reject actions are locked and masked (`[Locked — Unlock Vault to Decrypt & Review]`).
  - Prominent inline **Vault Unlock Card** sits directly above the checklist; unlocking immediately decrypts metadata and activates review controls. If Vault auto-locks while previewing a file, the preview DOM node and `Blob` URL are wiped within `<50ms`.
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** 8/4 split columns; inline preview pane expands smoothly or opens `900px` centered modal.
  - **Tablet (`768px–1279px`):** Single-column stacked layout (Checklist panel above Reminders & Receipts rail).
  - **Mobile (`<=767px`):** Full-width item accordions, full-screen modal for decrypted file preview, sticky bottom bar for `Approve` / `Request Revision`.

---

### Route 9: `/portal/[token]` — External Client Zero-Account Portal

- **Layout Hierarchy:**
  - Distraction-free, high-trust Client Portal (`max-w-3xl` centered, zero firm navigation):
    1. **Trust & Firm Header:** Firm Display Name, `Zero-Knowledge Encrypted Portal` shield badge, Expiry Countdown (`Expires in 6 days`), and `"How Encryption Works"` popover.
    2. **Passcode Gate Card** (shown exclusively if passcode enabled & session not yet unlocked).
    3. **Welcome & Checklist Progress Bar** (`2 of 4 required documents submitted`).
    4. **Checklist Item Cards** (with per-item rules summary, encrypted reviewer feedback callouts for rejected/revision items, drag-and-drop zone, local pre-flight results, 4-phase crypto stepper, and `Download PQC Receipt` actions).
    5. **All-Done Confirmation Banner** (once all required items are submitted).
- **Header / Nav Chrome:**
  - Client-only Brand Header: Firm Name + `Powered by CipherIntake PQC` + `Verify Receipt` external link (`/verify`). No login/sidebar/account menus.
- **Exact Components & Fields:**
  - **Passcode Gate Form (if gated):**
    - **Access Passcode** (`text` / `password` toggle, `6–16` chars, `autocomplete="one-time-code"`, autofocus).
    - **Button:** `Unlock Document Checklist`.
    - **Remaining Attempts Indicator** (shown after first miss: `"4 attempts remaining before 15-minute security lockout"`).
  - **Missing `#k=` Fragment Recovery Input (only if `#k=` missing):**
    - **Full Invite Link or Key Fragment** (`text`, placeholder `"Paste full invite link including #k=..."`).
  - **Per-Item Upload Dropzone:**
    - File picker (`<input type="file" accept="...">`) + Drag-and-Drop target.
    - **Pre-Flight Badge List:** `Format & Magic Bytes [PASS/FAIL]`, `File Size [PASS/FAIL]`, `PDF Pages / Image Resolution [PASS/FAIL]`.
    - **4-Phase Crypto Stepper:** `1. Pre-Flight` -> `2. .cipherintake.enc (AES-256-GCM)` -> `3. ML-KEM-768 + X25519 Wrap` -> `4. Upload & Receipt` (with byte progress `%` and `Retry` button on error).
    - **Post-Upload Receipt Actions:** `Download Receipt (.cipherintake-receipt.json)`, `Print Summary` (Stage 1 `INTAKE_ATTESTATION` receipt with local `clientLocalDisclosure.items[].commitmentSaltB64`).
- **Client & Server Validation Rules:**
  - **Client Pre-Flight (100% Local Before Encryption/Upload):**
    - Magic-byte header check (`%PDF-`, PNG, JPEG, WEBP, DOCX/XLSX ZIP signature, plain UTF-8 text).
    - File size `> 0` and `<= maxFileSizeMb`.
    - PDF parser verifies readable PDF structure and `pdfMinPages <= pages <= pdfMaxPages`.
    - Image bitmap decoder verifies `width >= imageMinWidthPx` and `height >= imageMinHeightPx`.
  - **Server:**
    - `POST /api/v1/portal/{token}/unlock`: Verifies `node:crypto.argon2` `Argon2id` passcode hash, enforces `5 attempts / 15 min` lockout (`429`).
    - `POST /api/v1/portal/{token}/submissions`: Enforces valid portal session, request status in `[ACTIVE, PARTIAL_SUBMISSION, REVISION_REQUESTED]`, `now < expiresAt`, `ciphertextSize <= maxAllowedBytes`, and `.cipherintake.enc` `ciphertextSha256` integrity match.
- **Empty State:** Checklist items prior to upload show crisp rule pills (`Accepted: PDF, PNG • Max 15 MB • Min 800x600px`) and `"Drop file here or browse"` prompt.
- **Loading State:**
  - Initial load: clean skeleton card while resolving capability token.
  - During encryption/upload: animated 4-phase pipeline with exact MB/s or percentage bar and disabled duplicate clicks.
- **Error State:**
  - **Invalid / Revoked / Expired Token (`404` / `410`):** Dedicated calm status card: `"This document request link has expired or been revoked by {Firm Name}. Please request a new link from your advisor."`
  - **Pre-Flight Rejected:** Crimson border on dropzone with exact actionable reason (`"File 'scan.pdf' is actually an HTML webpage (magic bytes mismatch). Please export a real PDF."`).
  - **Upload Network Drop:** Amber alert with `Retry Encrypted Upload` button (keeps locally encrypted chunk/key state if in same session).
- **Locked-Vault State:** Not applicable (External Client has no Firm Vault; access is gated by Capability Token + `#k=` Fragment Key + Optional Passcode Gate).
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** `max-w-3xl` centered container with spacious drag-and-drop zones.
  - **Tablet (`768px–1279px`):** `max-w-2xl` container, 2-column rule badges.
  - **Mobile (`<=767px`):** Full-width cards, dropzone switches label to `"Tap to Choose File or Take Photo"` (`capture` optional for mobile ID photos), 4-phase stepper displays compact vertical checklist, `48px` tall buttons.

---

### Route 10: `/verify` — Public Tamper-Evident PQC Receipt Verifier

- **Layout Hierarchy:**
  - Public Single-Page Tool (`max-w-4xl` centered):
    1. **Verifier Header & Mode Toggle:** Title `"Post-Quantum Receipt Verifier"`, Badge `"100% Offline-Capable Browser Verification"`, Toggle `[Offline + Online Server Anchor Check]` vs `[Strict Offline Verification Only]`.
    2. **2-Panel Input Area:**
       - **Left/Top — Receipt Input:** Dropzone for `.cipherintake-receipt.json` OR Paste JSON textarea + `Load Sample Valid Receipt` / `Load Sample Tampered Receipt` demo buttons.
       - **Right/Bottom — Optional Original File Verification:** Dropzone `"Optional: Select Original Document to Match Commitment (Checked Locally — Never Uploaded)"`.
    3. **Cryptographic Verification Verdict Banner** (`ALL CHECKS PASSED` in Emerald OR `VERIFICATION FAILED — TAMPER DETECTED` in Crimson).
    4. **Granular Dual-Signature & Integrity Breakdown Grid (5 Cards):**
       - Card 1: `Receipt Stage Badge` (`INTAKE_ATTESTATION` vs `FIRM_COUNTERSIGNED`).
       - Card 2: `Portal Witness ML-DSA-65 (FIPS 204 Post-Quantum)` -> `PASS / FAIL` + signature bytes & Witness Key Fingerprint.
       - Card 3: `Portal Witness Ed25519 (Classical)` -> `PASS / FAIL` (plus `Firm Countersignature ML-DSA-65 + Ed25519: PASS / FAIL` when `FIRM_COUNTERSIGNED`).
       - Card 4: `Original File Commitment (SHA-256 + clientLocalDisclosure.items[].commitmentSaltB64)` -> `EXACT MATCH / MISMATCH / NOT PROVIDED`.
       - Card 5: `Transparency Log Anchor (Online Check)` -> `CONFIRMED AT SEQUENCE #N / PURGED TOMBSTONE / OFFLINE SKIPPED`.
- **Header / Nav Chrome:**
  - Public Nav Chrome (`/` link, `Verify Receipt` active, `Firm Sign In` -> `/auth/login`). If visited by an authenticated Firm user, preserves a subtle `"← Back to Dashboard"` utility link.
- **Exact Components & Fields:**
  - **Receipt File Dropzone** (`.json`, `.cipherintake-receipt.json`, max `1 MB`).
  - **Raw Receipt JSON Textarea** (`textarea`, monospace, max `64 KB`, placeholder `Paste .cipherintake-receipt.json contents...`).
  - **Original Document Dropzone** (`any file`, processed strictly via `FileReader` / `Streams` `SHA-256` in browser—zero HTTP upload).
  - **Verification Mode Switch** (`switch`, default `Online Anchor Check ON` when `navigator.onLine === true`).
  - **Action Buttons:** `Verify Receipt Now`, `Clear / Reset`, `Try Valid Demo Receipt`, `Try Tampered Demo Receipt`.
- **Client & Server Validation Rules:**
  - **Client:** Validates JSON syntax, presence of canonical `.cipherintake-receipt.json` fields (`version === "cipherintake-receipt-v1"`, `receiptId`, `stage`, `payload.issuedAt`, `payload.items[].saltedPlaintextCommitment`, `payload.serverAnchor.auditSequence`, `payload.serverAnchor.auditEntryHash`, `intakeAttestation.signatures.mlDsa65B64`, `intakeAttestation.signatures.ed25519B64`, plus `firmCountersignature` when `stage === "FIRM_COUNTERSIGNED"`), and Base64/hex encoding lengths before running verification.
  - **Server (`GET /api/v1/verify/{receiptId}` — optional when Online Mode ON):** Read-only lookup returning `{ exists, stage, serverAnchor: { auditSequence, auditEntryHash }, issuedAt, requestStatus, purgedAt }`. No file data ever sent.
- **Empty State:** Clean dual input state with `"Drop a .cipherintake-receipt.json file to verify cryptographic proof of submission"` and quick one-click demo buttons so evaluators can test immediately.
- **Loading State:** Brief `100ms–300ms` signature verification spinner (`Verifying ML-DSA-65 & Ed25519 Signatures...`).
- **Error State:**
  - Malformed JSON: `"Invalid JSON format at line X. Please upload an unmodified .cipherintake-receipt.json file."`
  - Tampered signature: Explicit crimson breakdown showing which fields or signatures failed verification.
  - Network error during Online Anchor Check: Offline signature verdict still renders (`ML-DSA-65: PASS`), while Card 4 gracefully shows `"Offline / Server unreachable — Local offline signatures remain valid."`
- **Locked-Vault State:** Not applicable (100% public cryptographic verification using public Witness keys; requires zero Vault access).
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** Side-by-side Receipt & File dropzones, 2x2 Breakdown Grid.
  - **Tablet (`768px–1279px`):** Stacked dropzones, 2x2 Breakdown Grid.
  - **Mobile (`<=767px`):** Single-column stacked layout, collapsible raw JSON viewer, 1-column Breakdown Cards.

---

### Route 11: `/security` — Security Audit & Cyberattack Defense Inspector

- **Layout Hierarchy:**
  - Persistent Firm Workspace Chrome + 4-Section Inspector Dashboard (`max-w-7xl`):
    1. **Section 1: Live PQC & HNDL Posture Header Strip** (4 Cards: `Key Encapsulation: ML-KEM-768 + X25519`, `Signatures: ML-DSA-65 + Ed25519`, `Symmetric Cipher: AES-256-GCM`, `HNDL Protection: 100% Client-Encrypted`).
    2. **Section 2: Tamper-Evident Hash-Chained Audit Log & Live Verifier** (Table of cryptographic audit events + `Verify Full Audit Chain` button + Integrity Banner).
    3. **Section 3: Wrapped DEK & Zero-Knowledge Envelope Inspector** (Select any request/submission UUID -> side-by-side raw `.cipherintake.enc` `"CIENC01\x00"` metadata + `1088B ML-KEM-768` envelope breakdown).
    4. **Section 4: Interactive Non-Destructive Cyberattack Defense Lab** (4 interactive test cards with `Run Defense Test` triggers and live console/pass-fail output).
- **Header / Nav Chrome:**
  - Full Firm Workspace Chrome (`Security Inspector` active in sidebar).
- **Exact Components & Fields:**
  - **Audit Log Filter:** Event type (`ALL`, `VAULT_*`, `REQUEST_*`, `SUBMISSION_*`, `PORTAL_PASSCODE_LOCKOUT`, `PURGE_*`) + `Verify Full Audit Chain` primary button + `Export Audit Proof (.json)`.
  - **Envelope Inspector Selector:** Dropdown of Request UUIDs / Submission UUIDs.
  - **Defense Lab Cards (4 Interactive Tests):**
    1. `Simulate Ciphertext Bit-Flip Attack` -> Select target `.cipherintake.enc` submission (or synthetic vector) + `Flip 1 Bit & Attempt Decrypt` button -> displays hex diff & `AES-256-GCM Tag Mismatch Rejected`.
    2. `Simulate Compromised Database Breach` -> `Inspect Raw Server DB Row` button -> renders exact JSON stored in DB showing `0` plaintext filenames, `0` client names, `0` passphrases.
    3. `Simulate Receipt Timestamp / Hash Tampering` -> `Alter payload.issuedAt +1s & Verify PQC Receipt` button -> executes `ML-DSA-65 + Ed25519` verify and displays `BOTH SIGNATURES FAIL`.
    4. `Simulate Passcode Brute-Force Probe` -> `Run 6-Attempt Rate-Limit Test` button (targets isolated ephemeral test endpoint) -> displays live HTTP status sequence `[401, 401, 401, 401, 401, 429 Locked 900s]`.
- **Client & Server Validation Rules:**
  - Defense Lab endpoints strictly restricted to authenticated Firm users (`OWNER` or `STAFF_REVIEWER`) and rate-limited (`max 20 lab runs / minute`) to prevent self-DoS.
  - Brute-force probe runs exclusively against a dedicated synthetic test token—never mutating real client request lockout counters.
- **Empty State:** In a brand-new workspace with 0 submissions, `firm_audit_heads` starts at `sequence = 0` (`64 x '0'`) and `audit_logs` already displays `sequence = 1` (`GENESIS`) + `VAULT_INITIALIZED` entries, while Defense Lab uses auto-generated in-memory test vectors so all 4 tests execute immediately.
- **Loading State:** Audit chain verifier shows live progress counter (`Verifying Block 14 of 42...`); Defense Lab cards show localized spinner during test execution.
- **Error State:** If `Verify Full Audit Chain` detects a broken link, locks banner to crimson `CRITICAL: AUDIT CHAIN HASH MISMATCH AT ENTRY #N` with expected vs stored SHA-256 digests.
- **Locked-Vault State:** `/security` remains **fully accessible while Vault is `LOCKED`** (proving that security telemetry, hash-chain verification, wrapped DEK inspection, and DB breach simulation work without exposing any plaintext!). If user unlocks Vault, Envelope Inspector gains an optional `"Verify Live ML-KEM-768 Unwrap Locally"` check button.
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** 4-column PQC header strip, 2x2 Defense Lab grid, full-width Audit Log table.
  - **Tablet (`768px–1279px`):** 2x2 PQC header strip, 2x2 Defense Lab grid, horizontally scrollable monospace hash columns.
  - **Mobile (`<=767px`):** 1-column stacked cards; long SHA-256 / Base64 strings truncate cleanly (`abc123...def890`) with `Copy Full Hash` button.

---

### Route 12: `/settings` — Workspace Governance, Staff Key Grants, Vault & Retention Policy

- **Layout Hierarchy:**
  - Persistent Firm Workspace Chrome + Tabbed Settings Workspace (`max-w-5xl`):
    - Horizontal Sub-Navigation Tabs:
      1. `Workspace Profile`
      2. `Staff & Vault Access`
      3. `Vault Security & Key Rotation`
      4. `Reminders & Retention Policy`
- **Header / Nav Chrome:**
  - Full Firm Workspace Chrome (`Settings` active in sidebar).
- **Exact Components & Fields:**
  - **Tab 1 — Workspace Profile (`OWNER` edit, `STAFF` read-only):**
    - **Firm Display Name** (`text`, `2–100` chars).
    - **Compliance Contact Email** (`email`, optional).
    - **Default Timezone** (`select`, IANA timezone list).
    - **Save Profile** button.
  - **Tab 2 — Staff & Vault Access (`OWNER` only; `STAFF` sees own key status):**
    - **Invite Staff Reviewer Form:** `Staff Email` (`email`, required), `Role` (`STAFF_REVIEWER`), `Send Invite` button (generates invite link + email/demo invite preview).
    - **Staff Directory Table:** Name, Email, Role, Key Status (`UNINITIALIZED`, `PENDING_KEY_GRANT`, `ACTIVE_GRANTED`, `REVOKED`), Actions (`Grant Vault Keyring` [requires `UNLOCKED` Vault — wraps workspace private keys to staff `ML-KEM-768 + X25519` public key], `Revoke Access` [triggers prompt recommending Workspace Keypair Rotation]).
  - **Tab 3 — Vault Security & Key Rotation:**
    - **Idle Auto-Lock Timeout** (`select`: `5 min`, `15 min [Default]`, `30 min`, `60 min`).
    - **Rotate Vault Passphrase Form (Personal — Owner & Staff):** `Current Passphrase`, `New Passphrase` (`>= 12` chars + strength meter), `Confirm New Passphrase`, `Rotate Passphrase` button (re-wraps `VMK` under fresh `PBKDF2-HMAC-SHA-256` `passphraseWrapper` and increments `passphraseEpoch`; preserves printed BIP-39 Recovery Kit).
    - **Re-Download / Verify Recovery Kit (`OWNER` & `UNLOCKED` — plus Staff Personal Recovery Verification):** Button to verify current 24-word BIP-39 Recovery Key against `recoveryWrapper` (`KEK_recovery = HKDF-SHA-256(entropy_rec, salt_rec, "CipherIntake-v1-RecoveryKEK", 32)` where `salt_rec` is in `recoveryWrapper.saltB64`) or re-print kit.
    - **Rotate Workspace PQC Keypair (`OWNER` & `UNLOCKED` only):** Danger/High-Trust Card explaining `vN -> vN+1` rotation (generates fresh `ML-KEM-768 + X25519 + ML-DSA-65 + Ed25519` keys, re-encrypts `VaultKeyBundle` under `VMK` into `encryptedWorkspaceKeyring`, re-wraps active non-revoked staff grants, archives `vN` private keys inside encrypted keyring for backward decryption). Requires typing `"ROTATE KEYS"`.
  - **Tab 4 — Reminders & Retention Policy (`OWNER` edit, `STAFF` read-only):**
    - **Default Passcode Gate for New Requests** (`switch`, default `ON`).
    - **Default Link Expiry** (`select`: `7`, `14`, `30` days).
    - **Default Reminder Cadence** (`select`: `OFF`, `GENTLE_3D`, `STANDARD_2D`, `URGENT_24H`).
    - **Auto-Archive Completed Requests After** (`number`: `7–365` days, default `30`).
    - **Auto-Purge Eligible Archived Requests After** (`select`: `Never (Manual Only)`, `90 days`, `180 days`, `365 days`, `7 years`).
    - **Global Legal Hold Override** (`switch`, default `OFF`; blocks all automated and manual cryptographic purges when `ON`).
- **Client & Server Validation Rules:**
  - `STAFF_REVIEWER` attempting to modify Workspace Profile, Staff, Keypair Rotation, or Retention sees disabled inputs with `"Firm Owner permission required"` and server returns `403 Forbidden`.
  - Passphrase rotation enforces `>= 12` chars, `zxcvbn >= 3`, and local `AES-256-GCM` verification of `Current Passphrase` before submitting.
  - Workspace Keypair Rotation blocked if `VaultState !== UNLOCKED`.
- **Empty State:** Staff Directory with only Firm Owner shows `"You are the only member of this workspace. Invite Staff Reviewers to delegate encrypted document reviews securely."`
- **Loading State:** Tab skeleton rows; Keyring Grant and Keypair Rotation show step-by-step cryptographic progress overlay (`Wrapping Workspace Keyring via ML-KEM-768...`).
- **Error State:** Incorrect `Current Passphrase` during rotation returns inline error without touching existing server envelopes; duplicate staff email invite returns `409 Conflict`.
- **Locked-Vault State:**
  - Non-cryptographic settings (Workspace Profile, Auto-Lock Timeout, Retention Policy, Staff Revocation) remain accessible when `LOCKED`.
  - Cryptographic actions (`Grant Vault Keyring`, `Rotate Vault Passphrase`, `Rotate Workspace PQC Keypair`, `Recovery Kit Verification`) display a `Vault Locked` gate button (`Unlock Vault to Perform Key Operation`).
- **Responsive Rules:**
  - **Desktop (`>=1280px`):** Horizontal tabs, 2-column form layouts, full Staff table.
  - **Tablet (`768px–1279px`):** Horizontal scrollable tab strip, 1-column form layouts (`max-w-xl`).
  - **Mobile (`<=767px`):** Vertical accordion or scrollable pill tabs, Staff table converts to per-member cards with clear Key Status badge and action button.

---

## 7. Specification Completeness Verification Matrix

| Required Planning Deliverable | Section Reference | Status |
| :--- | :--- | :--- |
| Product Vision, HNDL Defense & Server-Blind Table | Section 1.1 – 1.2 | Complete (Zero TBDs) |
| Visual Trust Model (Locked vs Unlocked & Crypto UX) | Section 1.3 | Complete (Zero TBDs) |
| 4 Actors & Complete RBAC Permission Matrix | Section 2.1 – 2.2 | Complete (23 actions x 4 roles) |
| All 10 Application Modules & Sub-Functions | Section 3 (Modules 1–10) | Complete (Zero TBDs) |
| Detailed Use Cases UC-01 through UC-09 | Section 4 (UC-01 – UC-09) | Complete (All 8 sub-blocks each) |
| Mermaid E2E Flowchart + Request/Item & Vault State Machines | Section 5.1 – 5.3 | Complete (Quoted labels, no HTML) |
| All 12 Route UI/UX Specs (9 sub-specs each) | Section 6 (Routes 1–12) | Complete (Desktop/Tablet/Mobile) |
