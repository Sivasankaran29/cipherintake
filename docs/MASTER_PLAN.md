# CipherIntake — Unified Master Architecture & Implementation Plan

**Document Version:** 1.0.0  
**Phase:** Phase 1 Complete Specification Baseline  
**Project Root:** `C:\Users\sivak\.gemini\antigravity\scratch\cipherintake`  
**Target Runtimes:** Node.js `v24.14.0+` (Server / CLI / Tests) & Modern Browsers (WebCrypto + ES2022)  

---

## 1. Manager Review Log (Cross-Spec Verification & Resolutions)

Before synthesizing this Master Plan, the Engineering Project Manager audited `PRODUCT_UX_SPEC.md` and `PQC_SECURITY_SPEC.md` side-by-side and verified npm package availability on Node `v24.14.0`. Every cross-document ambiguity or contradiction was resolved via specialist revisions:

| # | Audit Finding | Source Conflict | Resolution Applied Across All Specs |
| :---: | :--- | :--- | :--- |
| **1** | **Client Decryption of `REQUEST_META` & Route Path** | `PQC_SECURITY_SPEC.md` originally wrapped `REQUEST_META` solely to the Firm's Hybrid KEM key (which would lock External Clients out of reading request titles/instructions) and used `/r/[token]` + `#ck=`. `PRODUCT_UX_SPEC.md` used `/portal/[token]` + `#k=RMK`. | Unified on `/portal/[token]#k=<rmkBase64Url>`. `REQUEST_META` (including `capabilityToken` for Firm link copy) is encrypted with `AES-256-GCM` under 256-bit `RMK`. `RMK` is delivered to External Clients via the `#k=` URL fragment (never sent to server) AND wrapped to the Firm's active `ML-KEM-768 + X25519` public key (`firmWrappedRmk`). `K_feedback` (for encrypted rejection reasons) is derived directly from `RMK` via `HKDF-SHA-256`, eliminating `#ck=`. |
| **2** | **Browser Vault KDF & CSP Compliance** | `PRODUCT_UX_SPEC.md` initially referenced browser-side `Argon2id` and `HKDF-SHA-512`. `PQC_SECURITY_SPEC.md` chose native WebCrypto `PBKDF2-HMAC-SHA-256` (`600,000` iterations) and `HKDF-SHA-256` to avoid WASM `'wasm-unsafe-eval'` CSP relaxations and Windows native addon failures. | Standardized browser Vault Passphrase KDF on native WebCrypto **`PBKDF2-HMAC-SHA-256` (`600,000` iterations, 16B salt)** and **`HKDF-SHA-256`** everywhere. Retained Node 24 native **`node:crypto.argon2('argon2id', m=65536 KiB, t=3, p=1)`** on the server for Firm/Staff login passwords and optional Portal Passcodes. |
| **3** | **Passphrase Rotation vs Static Recovery Key** | `PRODUCT_UX_SPEC.md` originally wrapped `VaultKeyBundle` directly with `PDK` and `RDK`, leaving unclear how passphrase rotation avoided invalidating the printed Recovery Kit. | Adopted `PQC_SECURITY_SPEC.md`'s two-tier **`VMK` (32B Vault Master Key)** hierarchy: `KEK_pass` (`PBKDF2`) and `KEK_recovery` (`HKDF-SHA-256` from 24-word BIP-39 mnemonic via `@scure/bip39@2.5.0`) independently wrap `VMK`, which wraps the Workspace Keyring. Rotating the Vault Passphrase updates only `passphraseWrapper` (`passphraseEpoch + 1`). |
| **4** | **Multi-Staff Keyring Delegation & Key Rotation** | `PRODUCT_UX_SPEC.md` required multi-staff onboarding (`staffKeyGrant`) and Workspace Keypair Rotation (`vN -> vN+1`), which lacked envelope/AAD schemas in the initial `PQC_SECURITY_SPEC.md`. | Added `PQC_SECURITY_SPEC.md` Section `4.2.1` specifying `PersonalStaffVaultBundle`, `staffKeyGrant` (`cipherintake-staff-grant-v1` wrapped to staff `ML-KEM-768 + X25519` public keys), and multi-version `encryptedWorkspaceKeyring` (`v1..vN`) preserving historical decryption on rotation while excluding revoked staff. |
| **5** | **Envelope & Receipt Naming Alignment** | Minor naming drift existed between `saltedFileCommitment` / `saltedPlaintextCommitment` and receipt stages. | Standardized on `.cipherintake.enc` (`"CIENC01\x00"`, 4 MiB chunked AEAD), `saltedPlaintextCommitment` (`commitmentSaltB64` stored solely inside client-local `clientLocalDisclosure.items[]`), and two-stage `.cipherintake-receipt.json` (`INTAKE_ATTESTATION` + `FIRM_COUNTERSIGNED`, `version: "cipherintake-receipt-v1"`). |
| **6** | **Request Lifecycle Status Enum & npm Package Verification** | `PQC_SECURITY_SPEC.md` used `PARTIALLY_SUBMITTED` while `PRODUCT_UX_SPEC.md` used `PARTIAL_SUBMISSION` + `REVISION_REQUESTED`. | Locked canonical `RequestStatus` enum (`DRAFT`, `ACTIVE`, `PARTIAL_SUBMISSION`, `IN_REVIEW`, `REVISION_REQUESTED`, `COMPLETED`, `EXPIRED`, `REVOKED`, `ARCHIVED`, `PURGED`). Verified exact npm versions against registry (`@noble/post-quantum@0.8.0`, `@noble/curves@2.5.0`, `@noble/hashes@2.5.0`, `@scure/bip39@2.5.0`, `next@16.5.1`, `react@19.3.1`, `vitest@5.1.2`, `zod@4.6.7`, `pg@8.23.1`). |
| **7** | **Pre-Upload AAD Client-Generated ULIDs & `requestManifestSignature`** | `requestId`, `itemId`, and `submissionId` were required in AEAD AADs prior to API submission, and `requestManifestSignature` lacked canonical payload/domain prefix. | Specified client-generated CSPRNG ULIDs (`req_<ulid>`, `itm_<ulid>`, `sub_<ulid>`) validated for format & uniqueness on server (`POST /api/v1/requests`, `POST /api/v1/portal/:token/submissions`), plus `cipherintake-manifest-v1` (`"CipherIntake-v1-RequestManifest\x00"`) specification in `PQC_SECURITY_SPEC.md`. |
| **8** | **Staff Recovery Kit, `COMPLETED` Portal Read-Only Mode & Lockout Reset** | Route 4 skipped Staff Recovery Kit, `MASTER_PLAN.md` conflicted on `COMPLETED` portal status (`410` vs `200`), and passcode hard-lock reset lacked explicit endpoint behavior. | Required 24-word BIP-39 Recovery Kit ceremony for both Owner and Staff in `/vault/setup`, clarified `GET /api/v1/portal/:token` returns `200` read-only receipt mode when `COMPLETED` (`410` strictly for `EXPIRED\|REVOKED\|PURGED`), and added `reset-passcode-lock` + `rotate-link` lockout clearing. |

---

## 2. Verified Technology Stack

| Layer | Technology / Package | Exact Version | Purpose & Rationale |
| :--- | :--- | :--- | :--- |
| **Runtime** | Node.js | `v24.14.0+` | Built-in `node:sqlite`, `node:crypto.argon2('argon2id')`, `globalThis.crypto.subtle`, native TypeScript/ESM execution. |
| **Framework** | Next.js (App Router) + React | `16.5.1` / `19.3.1` | Unified full-stack SSR/CSR routes, API Route Handlers (`/api/v1/*`), strict security headers. |
| **Language & Validation** | TypeScript + Zod | `5.x` / `4.6.7` | End-to-end strict types and runtime API schema validation. |
| **Styling & UI** | Tailwind CSS + Lucide Icons | `4.x` / latest | Responsive 12-route UI, dark/high-trust compliance visual tokens, zero third-party font/CDN runtime leaks. |
| **PQC & Classical Crypto** | `@noble/post-quantum` | `0.8.0` | `ml_kem768` (FIPS 203), `ml_dsa65` (FIPS 204) — audited pure TS, zero WASM `'wasm-unsafe-eval'` CSP issues. |
| **ECC Curves & Hashes** | `@noble/curves` + `@noble/hashes` | `2.5.0` / `2.5.0` | `x25519`, `ed25519` (`zip215: false`), `hkdf(sha256)`, `sha256`. |
| **Recovery Mnemonic** | `@scure/bip39` | `2.5.0` | 24-word English BIP-39 mnemonic encoding 256-bit recovery entropy + 8-bit SHA-256 checksum. |
| **Symmetric / KDF** | WebCrypto (`crypto.subtle`) + `node:crypto` | Built-in | Browser+Node `AES-256-GCM` & `PBKDF2-HMAC-SHA-256` (600k iters); Server-only `Argon2id` & `timingSafeEqual`. |
| **Local QR & PDF Inspection** | `qrcode` (local SVG/Canvas) + pure-TS PDF parser | Latest | Zero external QR API calls; local PDF header/page-count inspection before encryption. |
| **Database (Dual Parity)** | `node:sqlite` (Local) + `pg` (Prod) | Built-in / `8.23.1` | Zero-config local SQLite (`./data/cipherintake.db`) with zero C++ `node-gyp` builds; identical schema & SQL repository parity for PostgreSQL (`DATABASE_DRIVER=sqlite\|postgres`). |
| **Testing** | Vitest + Playwright | `5.1.2` / latest | Unit, PQC round-trip/tamper tests, API integration tests, and real headless browser E2E tests. |

---

## 3. Complete Database Schema (SQLite + PostgreSQL Parity)

### 3.1 Dialect Parity Strategy
All 17 tables share identical column names (snake_case in SQL, camelCase in TypeScript DTOs), foreign keys, unique constraints, and indexes across SQLite (`node:sqlite` with `PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;`) and PostgreSQL (`pg` pool):
- **Timestamps:** ISO-8601 UTC strings (`TEXT` in SQLite, `TIMESTAMPTZ` in PostgreSQL).
- **JSON Payloads:** Serialized JSON (`TEXT` in SQLite, `JSONB` in PostgreSQL).
- **Booleans:** `INTEGER (0|1)` in SQLite mapped to `boolean` in repository layer; `BOOLEAN` in PostgreSQL.
- **Audit Chain Locking:** PostgreSQL uses `BEGIN` + `SELECT ... FROM firm_audit_heads WHERE workspace_id = $1 FOR UPDATE`; SQLite uses `BEGIN IMMEDIATE` transaction serialization around `firm_audit_heads`.

### 3.2 Canonical DDL & Column Specification

#### 1. `workspaces`
| Column | SQLite / PG Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` / `TEXT` | `PRIMARY KEY` | `firm_<ulid>` |
| `name` | `TEXT` / `TEXT` | `NOT NULL` | `2..100` chars |
| `slug` | `TEXT` / `TEXT` | `NOT NULL UNIQUE` | URL-safe firm slug |
| `compliance_contact_email` | `TEXT` / `TEXT` | `NULL` | Optional non-PII contact |
| `default_timezone` | `TEXT` / `TEXT` | `NOT NULL DEFAULT 'UTC'` | IANA timezone |
| `vault_status` | `TEXT` / `TEXT` | `NOT NULL DEFAULT 'UNINITIALIZED'` | `UNINITIALIZED` \| `INITIALIZED` |
| `active_key_version` | `INTEGER` / `INTEGER` | `NOT NULL DEFAULT 0` | `0` until vault initialized, then `1..N` |
| `active_firm_key_fingerprint` | `TEXT` / `TEXT` | `NULL` | 64-char hex SHA-256 |
| `auto_lock_minutes` | `INTEGER` / `INTEGER` | `NOT NULL DEFAULT 15` | `5 \| 15 \| 30 \| 60` |
| `default_passcode_required` | `INTEGER` / `BOOLEAN` | `NOT NULL DEFAULT 1` | Default `true` |
| `default_link_expiry_days` | `INTEGER` / `INTEGER` | `NOT NULL DEFAULT 14` | `1..90` |
| `default_reminder_cadence` | `TEXT` / `TEXT` | `NOT NULL DEFAULT 'STANDARD_2D'` | `OFF\|GENTLE_3D\|STANDARD_2D\|URGENT_24H\|EXPIRY_MINUS_24H` |
| `auto_archive_days` | `INTEGER` / `INTEGER` | `NOT NULL DEFAULT 30` | `7..365` |
| `auto_purge_days` | `INTEGER` / `INTEGER` | `NULL` | `NULL` (Manual Only) or `90\|180\|365\|2555` |
| `legal_hold_override` | `INTEGER` / `BOOLEAN` | `NOT NULL DEFAULT 0` | Blocks all purges when `true` |
| `created_at`, `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | UTC timestamps |

#### 2. `users`
| Column | SQLite / PG Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `usr_<ulid>` |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `email` | `TEXT` | `NOT NULL UNIQUE` | Lowercase normalized |
| `full_name` | `TEXT` | `NOT NULL` | `2..80` chars |
| `role` | `TEXT` | `NOT NULL` | `OWNER` \| `STAFF_REVIEWER` |
| `password_hash` | `TEXT` | `NOT NULL` | Argon2id PHC string (`$argon2id$...`) |
| `status` | `TEXT` | `NOT NULL DEFAULT 'ACTIVE'` | `ACTIVE` \| `REVOKED` |
| `vault_key_status` | `TEXT` | `NOT NULL DEFAULT 'UNINITIALIZED'` | `UNINITIALIZED` \| `PENDING_KEY_GRANT` \| `ACTIVE_GRANTED` \| `REVOKED` |
| `created_at`, `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
- Index: `idx_users_workspace_id(workspace_id)`.

#### 3. `sessions`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `ses_<ulid>` |
| `user_id` | `TEXT` | `NOT NULL REFERENCES users(id) ON DELETE CASCADE` | |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `token_hash` | `TEXT` | `NOT NULL UNIQUE` | 64-hex `SHA-256(rawSessionToken)` |
| `ip_address`, `user_agent` | `TEXT` | `NULL` | Operational security telemetry |
| `expires_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | 24h sliding/fixed session |
| `revoked_at` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
| `created_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |

#### 4. `staff_invites`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `inv_<ulid>` |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `email` | `TEXT` | `NOT NULL` | Normalized lowercase |
| `role` | `TEXT` | `NOT NULL DEFAULT 'STAFF_REVIEWER'` | |
| `invite_token_hash` | `TEXT` | `NOT NULL UNIQUE` | `SHA-256(rawInviteToken)` |
| `invited_by_user_id` | `TEXT` | `NOT NULL REFERENCES users(id)` | |
| `expires_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | Default +7 days |
| `accepted_at`, `revoked_at` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
| `created_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
- Unique partial / app-enforced check: one active pending invite per `(workspace_id, email)`.

#### 5. `firm_vaults`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `vlt_<ulid>` |
| `workspace_id` | `TEXT` | `NOT NULL UNIQUE REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `owner_user_id` | `TEXT` | `NOT NULL REFERENCES users(id)` | |
| `passphrase_epoch` | `INTEGER` | `NOT NULL DEFAULT 1` | Incremented on passphrase rotation |
| `key_ring_epoch` | `INTEGER` | `NOT NULL DEFAULT 1` | Incremented on workspace keypair rotation |
| `active_key_version` | `INTEGER` | `NOT NULL DEFAULT 1` | Current `ACTIVE` version |
| `active_firm_key_fingerprint` | `TEXT` | `NOT NULL` | 64-hex fingerprint |
| `public_key_versions_json` | `TEXT` / `JSONB` | `NOT NULL` | Array of `{ keyVersion, status, firmKeyFingerprint, mlkem768PkB64, x25519PkB64, mldsa65PkB64, ed25519PkB64, createdAt, retiredAt }` |
| `passphrase_wrapper_json` | `TEXT` / `JSONB` | `NOT NULL` | PBKDF2-HMAC-SHA-256 (600k) + AES-GCM wrapped VMK |
| `recovery_wrapper_json` | `TEXT` / `JSONB` | `NOT NULL` | HKDF-SHA-256 (BIP-39) + AES-GCM wrapped VMK |
| `encrypted_workspace_keyring_json` | `TEXT` / `JSONB` | `NOT NULL` | AES-GCM(VMK) ciphertext of `v1..vN` private keys |
| `created_at`, `rotated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |

#### 6. `staff_personal_vaults`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `svlt_<ulid>` |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `user_id` | `TEXT` | `NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE` | |
| `passphrase_epoch` | `INTEGER` | `NOT NULL DEFAULT 1` | |
| `personal_key_fingerprint` | `TEXT` | `NOT NULL` | 64-hex fingerprint |
| `personal_public_keys_json` | `TEXT` / `JSONB` | `NOT NULL` | `mlkem768PkB64`, `x25519PkB64` |
| `passphrase_wrapper_json` | `TEXT` / `JSONB` | `NOT NULL` | |
| `recovery_wrapper_json` | `TEXT` / `JSONB` | `NOT NULL` | |
| `personal_encrypted_keys_json` | `TEXT` / `JSONB` | `NOT NULL` | AES-GCM(VMK) of personal KEM secret keys |
| `created_at`, `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |

#### 7. `staff_key_grants`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `grt_<ulid>` |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `staff_user_id` | `TEXT` | `NOT NULL REFERENCES users(id) ON DELETE CASCADE` | |
| `personal_key_fingerprint` | `TEXT` | `NOT NULL` | |
| `key_ring_epoch` | `INTEGER` | `NOT NULL` | Matches `firm_vaults.key_ring_epoch` |
| `included_key_versions_json` | `TEXT` / `JSONB` | `NOT NULL` | e.g. `[1, 2]` |
| `grant_envelope_json` | `TEXT` / `JSONB` | `NOT NULL` | `cipherintake-staff-grant-v1` |
| `granted_by_user_id` | `TEXT` | `NOT NULL REFERENCES users(id)` | |
| `granted_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
| `revoked_at` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
- Index: `idx_staff_grants_active(workspace_id, staff_user_id, revoked_at)`.

#### 8. `checklist_templates`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `tpl_<ulid>` or `tpl_sys_*` |
| `workspace_id` | `TEXT` | `NULL REFERENCES workspaces(id) ON DELETE CASCADE` | `NULL` = pre-seeded system template |
| `is_system` | `INTEGER` / `BOOLEAN` | `NOT NULL DEFAULT 0` | Immutable when `1` |
| `name` | `TEXT` | `NOT NULL` | `3..100` chars |
| `category` | `TEXT` | `NOT NULL` | `TAX` \| `KYC_AML` \| `LEGAL` \| `MEDICAL` \| `CUSTOM` |
| `description` | `TEXT` | `NOT NULL DEFAULT ''` | Max `400` chars |
| `items_json` | `TEXT` / `JSONB` | `NOT NULL` | Array of structural item rule definitions |
| `is_archived` | `INTEGER` / `BOOLEAN` | `NOT NULL DEFAULT 0` | |
| `created_by_user_id` | `TEXT` | `NULL REFERENCES users(id)` | |
| `created_at`, `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |

#### 9. `document_requests`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `req_<ulid>` |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `created_by_user_id` | `TEXT` | `NOT NULL REFERENCES users(id)` | |
| `template_id` | `TEXT` | `NULL REFERENCES checklist_templates(id)` | Informational origin |
| `firm_key_version` | `INTEGER` | `NOT NULL` | Key version used for `firmWrappedRmk` |
| `firm_key_fingerprint` | `TEXT` | `NOT NULL` | 64-hex |
| `capability_token_hash` | `TEXT` | `NULL UNIQUE` | `SHA-256(rawToken)` (nullable only after `PURGED`) |
| `passcode_required` | `INTEGER` / `BOOLEAN` | `NOT NULL DEFAULT 1` | |
| `passcode_hash` | `TEXT` | `NULL` | Argon2id digest |
| `passcode_failed_attempts` | `INTEGER` | `NOT NULL DEFAULT 0` | Hard-lock at 10 |
| `passcode_locked_until` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
| `encrypted_request_metadata_json` | `TEXT` / `JSONB` | `NULL` | `cipherintake-reqmeta-v1` (`NULL` after `PURGED`) |
| `request_manifest_signature_json` | `TEXT` / `JSONB` | `NOT NULL` | Hybrid `ML-DSA-65 + Ed25519` manifest sig |
| `status` | `TEXT` | `NOT NULL DEFAULT 'ACTIVE'` | `DRAFT\|ACTIVE\|PARTIAL_SUBMISSION\|IN_REVIEW\|REVISION_REQUESTED\|COMPLETED\|EXPIRED\|REVOKED\|ARCHIVED\|PURGED` |
| `expires_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
| `revoked_at`, `completed_at`, `archived_at`, `purged_at` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
| `legal_hold` | `INTEGER` / `BOOLEAN` | `NOT NULL DEFAULT 0` | |
| `reminder_cadence` | `TEXT` | `NOT NULL DEFAULT 'STANDARD_2D'` | `OFF\|GENTLE_3D\|STANDARD_2D\|URGENT_24H\|EXPIRY_MINUS_24H` |
| `max_reminders` | `INTEGER` | `NOT NULL DEFAULT 5` | |
| `reminders_sent` | `INTEGER` | `NOT NULL DEFAULT 0` | |
| `next_reminder_at` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
| `created_at`, `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
- Indexes: `idx_req_workspace_status(workspace_id, status)`, `idx_req_reminders(status, next_reminder_at)`.

#### 10. `request_items`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `itm_<ulid>` |
| `request_id` | `TEXT` | `NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE` | |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `sort_order` | `INTEGER` | `NOT NULL` | `0..29` |
| `required` | `INTEGER` / `BOOLEAN` | `NOT NULL DEFAULT 1` | |
| `allow_multiple_files` | `INTEGER` / `BOOLEAN` | `NOT NULL DEFAULT 0` | Max 5 submissions if `1` |
| `accepted_formats_json` | `TEXT` / `JSONB` | `NOT NULL` | e.g. `["PDF","PNG","JPEG"]` |
| `max_file_size_mb` | `INTEGER` | `NOT NULL DEFAULT 25` | `1..100` |
| `pdf_min_pages`, `pdf_max_pages` | `INTEGER` | `NULL` | Optional PDF bounds |
| `image_min_width_px`, `image_min_height_px` | `INTEGER` | `NULL` | Optional image bounds |
| `status` | `TEXT` | `NOT NULL DEFAULT 'PENDING_UPLOAD'` | `PENDING_UPLOAD\|SUBMITTED\|UNDER_PREVIEW\|APPROVED\|REJECTED\|REVISION_REQUESTED\|PURGED` |
| `encrypted_review_note_json` | `TEXT` / `JSONB` | `NULL` | Encrypted under `K_feedback` (`HKDF(RMK)`); `NULL` after `PURGED` |
| `reviewed_by_user_id` | `TEXT` | `NULL REFERENCES users(id)` | |
| `reviewed_at` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
| `created_at`, `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
- Index: `idx_items_request(request_id, sort_order)`.

#### 11. `submissions`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `sub_<ulid>` |
| `request_id` | `TEXT` | `NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE` | |
| `item_id` | `TEXT` | `NOT NULL REFERENCES request_items(id) ON DELETE CASCADE` | |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `version` | `INTEGER` | `NOT NULL DEFAULT 1` | Increments on re-upload |
| `firm_key_version` | `INTEGER` | `NOT NULL` | |
| `firm_key_fingerprint` | `TEXT` | `NOT NULL` | |
| `storage_object_key` | `TEXT` | `NULL` | Opaque `blobs/<workspaceId>/<subId>.cipherintake.enc` (`NULL` after `PURGED`) |
| `encrypted_bytes` | `INTEGER` | `NOT NULL` | Byte length of `.cipherintake.enc` |
| `ciphertext_sha256` | `TEXT` | `NOT NULL` | 64-hex SHA-256 of `.cipherintake.enc` |
| `metadata_sha256` | `TEXT` | `NOT NULL` | 64-hex SHA-256 of canonical `SUBMISSION_META` JSON |
| `salted_plaintext_commitment` | `TEXT` | `NOT NULL` | 64-hex salted commitment (no raw plaintext SHA-256) |
| `encrypted_item_metadata_json` | `TEXT` / `JSONB` | `NULL` | `cipherintake-meta-v1` (`NULL` after `PURGED`) |
| `receipt_id` | `TEXT` | `NOT NULL` | Links to `submission_receipts.id` |
| `submitted_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
| `purged_at` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
- Index: `idx_submissions_item(item_id, version DESC)`.

#### 12. `submission_receipts`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `rcpt_<ulid>` |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `request_id` | `TEXT` | `NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE` | |
| `item_id` | `TEXT` | `NOT NULL REFERENCES request_items(id) ON DELETE CASCADE` | |
| `submission_id` | `TEXT` | `NOT NULL UNIQUE REFERENCES submissions(id) ON DELETE CASCADE` | |
| `stage` | `TEXT` | `NOT NULL DEFAULT 'INTAKE_ATTESTATION'` | `INTAKE_ATTESTATION` \| `FIRM_COUNTERSIGNED` |
| `receipt_payload_json` | `TEXT` / `JSONB` | `NOT NULL` | Canonical Stage 1 payload (retained even after `PURGED` as tombstone!) |
| `intake_attestation_json` | `TEXT` / `JSONB` | `NOT NULL` | `ML-DSA-65 + Ed25519` Portal Witness sig |
| `firm_countersignature_json` | `TEXT` / `JSONB` | `NULL` | `ML-DSA-65 + Ed25519` Firm Vault sig |
| `audit_sequence` | `INTEGER` | `NOT NULL` | Linked audit log sequence |
| `audit_entry_hash` | `TEXT` | `NOT NULL` | 64-hex |
| `issued_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
| `countersigned_at` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |

#### 13. `reminder_logs`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `rem_<ulid>` |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `request_id` | `TEXT` | `NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE` | |
| `channel` | `TEXT` | `NOT NULL` | `EMAIL_SIMULATION` \| `WEBHOOK` |
| `trigger_type` | `TEXT` | `NOT NULL` | `SCHEDULED` \| `MANUAL` |
| `delivery_status` | `TEXT` | `NOT NULL` | `SIMULATED` \| `DELIVERED` \| `FAILED` |
| `payload_preview_json` | `TEXT` / `JSONB` | `NOT NULL` | Zero-PII payload (`firmName`, `expiresAt`, `pendingCount`) |
| `dispatched_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |

#### 14. `firm_audit_heads`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `workspace_id` | `TEXT` | `PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE` | Lock row for monotonic sequencing |
| `last_sequence` | `INTEGER` | `NOT NULL DEFAULT 0` | Initialized to `0` on workspace registration |
| `last_entry_hash` | `TEXT` | `NOT NULL` | Initialized to Genesis seed `64 x '0'` |
| `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |

#### 15. `audit_logs`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `aud_<ulid>` |
| `workspace_id` | `TEXT` | `NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE` | |
| `sequence` | `INTEGER` | `NOT NULL` | Strictly monotonic `1, 2, 3...` (`sequence = 1` is `GENESIS` workspace registration row with `prev_hash = 64 x '0'`) |
| `prev_hash` | `TEXT` | `NOT NULL` | 64-hex |
| `entry_hash` | `TEXT` | `NOT NULL` | 64-hex |
| `event_type` | `TEXT` | `NOT NULL` | `GENESIS`, `VAULT_*`, `STAFF_*`, `TEMPLATE_*`, `REQUEST_*`, `SUBMISSION_*`, `ITEM_*`, `PORTAL_PASSCODE_LOCKOUT`, `REMINDER_*`, `PURGE_*` |
| `actor_type` | `TEXT` | `NOT NULL` | `OWNER` \| `STAFF_REVIEWER` \| `CLIENT` \| `SYSTEM` |
| `actor_id` | `TEXT` | `NOT NULL` | User ID, `client_portal`, or `system` |
| `request_id` | `TEXT` | `NULL` | Optional request correlation |
| `payload_json` | `TEXT` / `JSONB` | `NOT NULL` | Zero-PII event metadata |
| `payload_hash` | `TEXT` | `NOT NULL` | `SHA-256(JCS(payload_json))` |
| `checkpoint_signature_json` | `TEXT` / `JSONB` | `NULL` | Signed every 50 entries by Intake Attestation key |
| `created_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
- Constraints: `UNIQUE(workspace_id, sequence)`, `UNIQUE(workspace_id, entry_hash)`.

#### 16. `portal_sessions`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PRIMARY KEY` | `pses_<ulid>` |
| `request_id` | `TEXT` | `NOT NULL REFERENCES document_requests(id) ON DELETE CASCADE` | |
| `token_hash` | `TEXT` | `NOT NULL UNIQUE` | `SHA-256(portalSessionCookie)` |
| `ip_hash` | `TEXT` | `NOT NULL` | Salted IP hash for binding/telemetry |
| `expires_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | 15-minute scoped session |
| `revoked_at` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
| `created_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |

#### 17. `rate_limit_buckets`
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `key` | `TEXT` | `PRIMARY KEY` | e.g. `login:<ip>` or `portal_pass:<reqId>` |
| `attempts` | `INTEGER` | `NOT NULL DEFAULT 0` | |
| `window_reset_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |
| `locked_until` | `TEXT` / `TIMESTAMPTZ` | `NULL` | |
| `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | |

---

## 4. Object Storage Layout & Secure Purge Mechanics

- **Storage Interface (`BlobStorageAdapter`):**
  - `putEncryptedBlob(objectKey, bytes)`
  - `getEncryptedBlob(objectKey)`
  - `deleteEncryptedBlob(objectKey, secureOverwrite = true)`
  - `healthCheck()`
- **Object Key Format (Path-Traversal Proof):** Strictly generated server-side as `blobs/${workspaceId}/${submissionId}.cipherintake.enc` after verifying IDs match `^[a-z0-9_]+$`. Client filenames are **never** touched by the filesystem or S3 adapter.
- **Local Driver (`STORAGE_DRIVER=local`):** Stores under `LOCAL_STORAGE_DIR` (default `./data/blobs`), verifies resolved path starts with `path.resolve(LOCAL_STORAGE_DIR)`, and during `securePurgeRequest` overwrites file bytes with `0x00` before `fs.unlink`.
- **S3 / Cloudflare R2 Driver (`STORAGE_DRIVER=s3`):** Uses S3-compatible endpoint (`S3_ENDPOINT`, `S3_BUCKET`, `S3_REGION=auto`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`) with private bucket ACL and server-side opaque object keys.

---

## 5. Complete REST / JSON API Contract (`/api/v1/*`)

**Global API Security Rules:**
- Authenticated Firm routes require valid `HttpOnly; SameSite=Strict` session cookie (`ci_session`) + Origin/Referer verification on mutating (`POST`/`PUT`/`PATCH`/`DELETE`) requests.
- Error Envelope Standard: `{ error: { code: string, message: string, details?: unknown } }`.
- Every encrypted file upload verifies `Content-Length <= maxFileSizeMb * 1024 * 1024 + 131072` (header/chunk overhead) and validates `"CIENC01\x00"` magic bytes + `headerLength <= 65536` before storing.

### 5.1 Health & Platform Attestation Endpoints
| Method & Path | Auth | Request | Response & Codes |
| :--- | :--- | :--- | :--- |
| `GET /api/health` | Public | — | `200 { status: "ok", db: "connected", storage: "ok", cryptoSuite: "ML-KEM-768+X25519 / ML-DSA-65+Ed25519", uptimeSec }` or `503` if DB/storage down |
| `GET /api/v1/attestation-keys` | Public | — | `200 { signerRole: "INTAKE_ATTESTATION_V1", signerKeyFingerprint, mldsa65PkB64, ed25519PkB64 }` |

### 5.2 Auth & Session Endpoints (`/api/v1/auth/*`)
| Method & Path | Auth / Rate Limit | Request Body / Query | Response & Status Codes |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/auth/register` | Public (`10/hr/IP`) | `{ firmName, fullName, email, authPassword }` | `201 { user, workspace }` + sets `ci_session` cookie. `400` validation, `409` duplicate email, `429` rate limit |
| `POST /api/v1/auth/login` | Public (`5/15m/IP+email`) | `{ email, authPassword }` | `200 { user, workspace, vaultBundle, personalVault, staffGrant }` + sets `ci_session`. `401` generic invalid, `429` (`Retry-After`) |
| `POST /api/v1/auth/logout` | Session | — | `200 { ok: true }` (revokes session + clears cookie) |
| `GET /api/v1/auth/me` | Session | — | `200 { user, workspace, vaultBundle, personalVault, staffGrant }` (`401` if unauthenticated) |
| `GET /api/v1/auth/invites/:token` | Public | Param `token` | `200 { workspaceName, email, role, expiresAt }` (`404/410` invalid/expired) |
| `POST /api/v1/auth/invites/:token/accept` | Public (`10/hr/IP`) | `{ fullName, authPassword }` | `201 { user, workspace }` + sets `ci_session` (`409` email exists, `410` expired/revoked) |

### 5.3 Vault, Staff Key Grants & Key Rotation Endpoints (`/api/v1/vault/*`, `/api/v1/settings/*`)
| Method & Path | Auth & Role | Request Body | Response & Status Codes |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/vault/initialize` | `OWNER` | `VaultKeyBundle` (`publicKeyVersions[0]`, `passphraseWrapper`, `recoveryWrapper`, `encryptedWorkspaceKeyring`, `activeFirmKeyFingerprint`) | `200 { workspace, vaultBundle }` (`400` invalid key lengths, `409` already initialized) |
| `POST /api/v1/vault/staff-initialize` | `STAFF_REVIEWER` | `PersonalStaffVaultBundle` (`personalPublicKeys`, `personalKeyFingerprint`, `passphraseWrapper`, `recoveryWrapper`, `personalEncryptedKeys`) | `200 { personalVault, vaultKeyStatus: "PENDING_KEY_GRANT" }` (`409` already initialized) |
| `PUT /api/v1/vault/passphrase` | `OWNER \| STAFF` | `{ passphraseEpoch, passphraseWrapper, isStaffPersonal?: boolean }` | `200 { ok: true, passphraseEpoch }` (`409` stale epoch) |
| `POST /api/v1/vault/recover` | `OWNER \| STAFF` | `{ passphraseEpoch, passphraseWrapper, isStaffPersonal?: boolean }` | `200 { ok: true, passphraseEpoch }` (logs `VAULT_RECOVERED_VIA_KEY`) |
| `POST /api/v1/vault/rotate-workspace-keys` | `OWNER` | `{ keyRingEpoch, newKeyVersion, newPublicKeyVersion, encryptedWorkspaceKeyring, updatedStaffGrants[] }` | `200 { activeKeyVersion, keyRingEpoch, activeFirmKeyFingerprint }` (`403` if staff, `409` stale epoch) |
| `GET /api/v1/settings/workspace` | `OWNER \| STAFF` | — | `200 { workspace, staffMembers[], pendingInvites[] }` |
| `PATCH /api/v1/settings/workspace` | `OWNER` | `{ name?, complianceContactEmail?, defaultTimezone?, autoLockMinutes?, defaultPasscodeRequired?, defaultLinkExpiryDays?, defaultReminderCadence?, autoArchiveDays?, autoPurgeDays?, legalHoldOverride? }` | `200 { workspace }` (`403` if staff) |
| `POST /api/v1/settings/staff/invite` | `OWNER` | `{ email }` | `201 { invite, inviteUrlPreview }` (`409` duplicate active member/invite) |
| `POST /api/v1/settings/staff/:userId/grant` | `OWNER` | `{ grantEnvelope }` (`cipherintake-staff-grant-v1`) | `200 { staffUser, grant }` (`400` staff personal keys missing) |
| `POST /api/v1/settings/staff/:userId/revoke` | `OWNER` | — | `200 { staffUser, recommendKeyRotation: true }` |

### 5.4 Checklist Templates Endpoints (`/api/v1/templates/*`)
| Method & Path | Auth & Role | Request | Response & Status Codes |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/templates` | `OWNER \| STAFF` | Query `?category=&includeArchived=` | `200 { systemTemplates[], customTemplates[] }` |
| `POST /api/v1/templates` | `OWNER \| STAFF` | `{ name, category, description, items[] }` | `201 { template }` (`422` rule bounds invalid) |
| `POST /api/v1/templates/:id/clone` | `OWNER \| STAFF` | `{ name? }` | `201 { template }` |
| `PUT /api/v1/templates/:id` | `OWNER \| STAFF` | `{ name, category, description, items[] }` | `200 { template }` (`403` if `is_system === true`) |
| `POST /api/v1/templates/:id/archive` | `OWNER \| STAFF` | `{ archived: boolean }` | `200 { template }` (`403` if system template) |

### 5.5 Document Requests, Reviews, Reminders & Purge Endpoints (`/api/v1/requests/*`)
| Method & Path | Auth & Role | Request | Response & Status Codes |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/requests` | `OWNER \| STAFF` | Query `?status=&page=1&limit=20` | `200 { items[], total, kpis: { active, pendingReview, completed30d, pqcProtectedPct: 100 } }` |
| `POST /api/v1/requests` | `OWNER \| STAFF` | `{ requestId, templateId?, firmKeyVersion, firmKeyFingerprint, capabilityTokenHash, passcodeRequired, passcode?, encryptedRequestMetadata, requestManifestSignature, expiresAt, reminderCadence, items: [{ itemId, sortOrder, required, allowMultipleFiles, acceptedFormats, maxFileSizeMb, pdfMinPages?, pdfMaxPages?, imageMinWidthPx?, imageMinHeightPx? }] }` | `201 { request, items[] }` (`requestId` & `itemId` are client-generated ULIDs `req_<ulid>` / `itm_<ulid>` for pre-request AAD binding; `400` invalid ULID or `requestManifestSignature` failure, `409` duplicate `requestId`/`tokenHash`, `422` invalid dates/rules) |
| `GET /api/v1/requests/:id` | `OWNER \| STAFF` | Param `id` | `200 { request, items[], submissions[], receipts[], reminderLogs[], auditLogs[] }` (`404` wrong workspace) |
| `POST /api/v1/requests/:id/rotate-link` | `OWNER \| STAFF` | `{ newCapabilityTokenHash, newEncryptedRequestMetadata, newManifestSignature }` | `200 { request }` (invalidates prior token hash, verifies `newManifestSignature`, and resets `passcode_failed_attempts = 0` & `passcode_locked_until = NULL`) |
| `POST /api/v1/requests/:id/reset-passcode-lock` | `OWNER \| STAFF` | `{ newPasscode? }` | `200 { request }` (clears 10-attempt passcode hard-lock `passcode_failed_attempts = 0, passcode_locked_until = NULL`, optionally rotates passcode, logs `REQUEST_PASSCODE_LOCK_RESET`) |
| `POST /api/v1/requests/:id/revoke` | `OWNER \| STAFF` | — | `200 { request }` (`status: REVOKED`, clears active `portal_sessions`) |
| `PATCH /api/v1/requests/:id/expiry` | `OWNER \| STAFF` | `{ expiresAt }` | `200 { request }` (`409` if `COMPLETED \| ARCHIVED \| PURGED \| REVOKED`, `422` if past or >180d) |
| `GET /api/v1/requests/:id/submissions/:subId/blob` | `OWNER \| STAFF` | Params `id, subId` | `200 application/octet-stream` (`.cipherintake.enc` raw encrypted bytes) (`410` if `PURGED`) |
| `POST /api/v1/requests/:id/items/:itemId/review` | `OWNER \| STAFF` | `{ decision: "APPROVED" \| "REJECTED" \| "REVISION_REQUESTED", encryptedReviewNote?, countersignedReceipts?: [{ receiptId, firmCountersignature }] }` | `200 { item, request, updatedReceipts[] }` (`400` missing `encryptedReviewNote` for reject/revision) |
| `POST /api/v1/requests/:id/reminders/trigger` | `OWNER \| STAFF` | — | `201 { reminderLog }` (`429` if triggered <12h unless `DEMO_MODE=true`) |
| `POST /api/v1/requests/reminders/run-due` | `OWNER \| STAFF` | — | `200 { dispatchedCount, logs[] }` (evaluates due reminders) |
| `POST /api/v1/requests/:id/complete` | `OWNER \| STAFF` | — | `200 { request }` (`409` if required items unapproved; read-only receipt mode on portal) |
| `POST /api/v1/requests/:id/archive` | `OWNER \| STAFF` | — | `200 { request }` (allowed from `COMPLETED` or `EXPIRED` or `REVOKED`) |
| `POST /api/v1/requests/:id/purge` | **`OWNER` ONLY** | `{ confirmationPhrase: "PURGE REQUEST" }` | `200 { request, purgedSubmissionsCount }` (`403` if staff, `409` if `legalHold`) |

### 5.6 External Client Portal Endpoints (`/api/v1/portal/*`)
| Method & Path | Auth / Rate Limit | Request | Response & Status Codes |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/portal/:token` | Capability Token (`30/min/IP`) | Param `token` | If passcode required & no valid `ci_portal` cookie: `200 { passcodeRequired: true, unlocked: false, firmName, requestId, status, expiresAt, allowUploads }`. Otherwise: `200 { passcodeRequired, unlocked: true, allowUploads, requestId, firmName, status, expiresAt, firmPublicKeys, encryptedRequestMetadata, items[], submissions[], receipts[] }`. (`404` unknown; `410` strictly for `EXPIRED \| REVOKED \| PURGED`; `COMPLETED` & `ARCHIVED` return `200` with `allowUploads: false` for read-only receipt download!) |
| `POST /api/v1/portal/:token/unlock` | Capability Token (`5/15m` + 10 hard-lock) | `{ passcode }` | `200 { unlocked: true, allowUploads, request, items[], submissions[], receipts[], firmPublicKeys }` + sets `ci_portal` cookie. `401` (`remainingAttempts`), `423/429` locked out, `410` if `EXPIRED \| REVOKED \| PURGED` |
| `POST /api/v1/portal/:token/submissions` | Capability Token + `ci_portal` if gated (`20/min`) | `multipart/form-data` (`submissionId` [`sub_<ulid>`], `itemId` [`itm_<ulid>`], `encryptedBlob` `.cipherintake.enc`, `metadataJson` [`SUBMISSION_META`], `ciphertextSha256`, `metadataSha256`, `saltedPlaintextCommitment`) | `201 { submission, itemStatus, requestStatus, receipt }` (validates client-generated `submissionId` ULID uniqueness & `.cipherintake.enc` `jsonHeader` `{requestId, itemId, submissionId}` match; `400` header/hash mismatch or size exceeded, `409` `COMPLETED`/already approved/max files reached, `410` `EXPIRED \| REVOKED \| PURGED`) |
| `GET /api/v1/portal/:token/receipts/:receiptId` | Capability Token + `ci_portal` if gated | Params `token, receiptId` | `200 { receipt }` (server-stored signed receipt minus `clientLocalDisclosure`) |

### 5.7 Public Verification Endpoints (`/api/v1/verify/*`)
| Method & Path | Auth / Rate Limit | Request | Response & Status Codes |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/verify/:receiptId` | Public (`60/min/IP`) | Param `receiptId` | `200 { exists: true, receiptId, stage, issuedAt, countersignedAt, auditSequence, auditEntryHash, requestStatus, purgedAt, intakeAttestation, firmCountersignature, firmPublicKeys }` (`404` unknown receipt) |
| `GET /api/v1/verify/public-keys` | Public | Query `?fp=<64hex>` | `200 { firmKeyFingerprint, mlkem768PkB64, x25519PkB64, mldsa65PkB64, ed25519PkB64 }` (`404` unknown fingerprint) |

### 5.8 Security Audit & Defense Lab Endpoints (`/api/v1/security/*`)
| Method & Path | Auth & Role | Request | Response & Status Codes |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/security/telemetry` | `OWNER \| STAFF` | — | `200 { ciphersuite, activeKeyFingerprint, witnessKeyFingerprint, totalSubmissions, hndlProtectedPct: 100, lockoutEvents24h, rateLimitEvents24h }` |
| `GET /api/v1/security/audit-logs` | `OWNER \| STAFF` | Query `?eventType=&limit=100&offset=0` | `200 { headSequence, headHash, entries[], total }` |
| `GET /api/v1/security/audit-logs/verify` | `OWNER \| STAFF` | — | `200 { chainValid: boolean, verifiedCount, brokenAtSequence?: number, expectedHash?: string, actualHash?: string }` |
| `GET /api/v1/security/envelopes` | `OWNER \| STAFF` | Query `?requestId=` | `200 { requestsSummary[], rawDbProjectionSample }` (proves zero plaintext in DB rows) |
| `POST /api/v1/security/lab/brute-force-probe` | `OWNER \| STAFF` (`20/min`) | `{ attempts: 6 }` | `200 { sequenceResults: [{ attempt, httpStatus, message, lockedUntil? }] }` (strictly isolated synthetic test bucket; never mutates real client requests) |

---

## 6. Target Directory Structure & Phase 2 Agent Ownership Boundaries

To guarantee zero parallel file overwrites during Phase 2, every directory and file has a **single primary owning specialist**:

```text
cipherintake/
├── docs/                          # Phase 1 & Phase 2 specs, manager notes, CEO approvals
├── data/                          # Runtime local SQLite DB + blobs + dev attestation key (gitignored)
├── migrations/                    # [database-architect]
│   ├── sqlite/001_init.sql
│   └── postgres/001_init.sql
├── src/
│   ├── lib/
│   │   ├── crypto/                # [pqc-security-engineer] Pure TS isomorphic PQC & AEAD library
│   │   │   ├── constants.ts
│   │   │   ├── jcs.ts             # RFC 8785 canonical JSON
│   │   │   ├── hybrid-kem.ts      # ML-KEM-768 + X25519 + HKDF-SHA-256
│   │   │   ├── hybrid-sig.ts      # ML-DSA-65 + Ed25519 dual sign/verify
│   │   │   ├── file-envelope.ts   # .cipherintake.enc chunked AEAD encoder/decoder
│   │   │   ├── meta-envelope.ts   # REQUEST_META, SUBMISSION_META, K_feedback
│   │   │   ├── vault-crypto.ts    # PBKDF2-SHA-256, VMK, BIP-39 recovery, staffKeyGrant
│   │   │   ├── receipt.ts         # Stage 1/2 receipt assembly & offline verifier
│   │   │   └── index.ts
│   │   ├── db/                    # [database-architect]
│   │   │   ├── client.ts          # Dual node:sqlite + pg connection factory
│   │   │   ├── types.ts           # Canonical TS domain interfaces
│   │   │   ├── seed.ts            # 4 pre-seeded system compliance templates
│   │   │   └── repositories/      # Workspace, User, Vault, Template, Request, Audit repos
│   │   ├── server/                # [backend-engineer]
│   │   │   ├── auth.ts            # Argon2id password hash, sessions, CSRF origin check
│   │   │   ├── rate-limit.ts      # Sliding/fixed window rate limiter
│   │   │   ├── storage.ts         # Local filesystem + S3/R2 blob storage adapter
│   │   │   ├── attestation.ts     # Server Portal Witness ML-DSA-65 + Ed25519 signer
│   │   │   └── reminders.ts       # Reminder cadence evaluator & zero-PII dispatch log
│   │   └── client/                # [frontend-engineer]
│   │       ├── preflight.ts       # Magic-byte inspector, PDF page counter, image dim check
│   │       ├── qr.ts              # Local-only QR canvas/SVG generator
│   │       └── vault-context.tsx  # Volatile JS closure VaultState machine + idle auto-lock
│   ├── app/
│   │   ├── api/                   # [backend-engineer] All REST endpoints (/api/health, /api/v1/*)
│   │   ├── (public)/              # [frontend-engineer] /, /verify
│   │   ├── auth/                  # [frontend-engineer] /auth/register, /auth/login
│   │   ├── vault/setup/           # [frontend-engineer] /vault/setup
│   │   ├── (firm)/                # [frontend-engineer] /dashboard, /templates, /requests/new, /requests/[id], /security, /settings
│   │   └── portal/[token]/        # [frontend-engineer] /portal/[token]
│   └── components/                # [frontend-engineer] Shared UI chrome, modals, steppers, previewers
├── tests/
│   ├── crypto/                    # [pqc-security-engineer] Vitest PQC & envelope test suite
│   ├── integration/               # [qa-verification-engineer] DB, API, RBAC, audit chain tests
│   └── e2e/                       # [qa-verification-engineer] Playwright browser tests (UC-01..UC-09)
├── Dockerfile                     # [devops-deployment-engineer]
├── docker-compose.yml             # [devops-deployment-engineer]
├── .env.example                   # [devops-deployment-engineer]
├── next.config.ts                 # [devops-deployment-engineer] Strict CSP & security headers
└── package.json                   # Managed centrally by Engineering PM / shared deps locked upfront
```

### Phase 2 Execution Sequence (Zero-Conflict Ordering)
1. **Wave 1 (Foundation — Parallel on Disjoint Files):**
   - `database-architect`: `migrations/*`, `src/lib/db/*`
   - `pqc-security-engineer`: `src/lib/crypto/*`, `tests/crypto/*`
   - `devops-deployment-engineer`: `.env.example`, `Dockerfile`, `docker-compose.yml`, `next.config.ts`
2. **Wave 2 (Backend & Services):**
   - `backend-engineer`: `src/lib/server/*`, `src/app/api/**/*` (consuming `db` + `crypto` exports)
3. **Wave 3 (Frontend UI & Flows):**
   - `frontend-engineer`: `src/lib/client/*`, `src/components/*`, all 12 App Router pages (consuming `crypto` + REST API)
4. **Wave 4 (Comprehensive QA & CEO Final Approval):**
   - `qa-verification-engineer`: `tests/integration/*`, `tests/e2e/*`, full verification report
   - `ceo-approver`: Final deployment audit against zero-bug & zero-knowledge bar.

---

## 7. Deployment Plan & Environment Configuration

### 7.1 Zero-Config Local Development Mode
Running `npm install && npm run dev` works immediately with zero external Docker/Postgres/S3 dependencies:
- Defaults to `DATABASE_DRIVER=sqlite` (`./data/cipherintake.db`, auto-migrated and seeded with the 4 compliance templates on boot).
- Defaults to `STORAGE_DRIVER=local` (`./data/blobs`).
- Auto-generates and persists a local Portal Witness Hybrid Keypair (`ML-DSA-65 + Ed25519`) at `./data/attestation-key.json` if `ATTESTATION_KEY_JSON` env var is omitted.

### 7.2 Exact `.env.example` Specification
```dotenv
# Runtime
NODE_ENV=development
APP_ORIGIN=http://localhost:3000
DEMO_MODE=true

# Database (sqlite for zero-config local; postgres for production)
DATABASE_DRIVER=sqlite
SQLITE_PATH=./data/cipherintake.db
DATABASE_URL=postgres://cipherintake:changeme@localhost:5432/cipherintake

# Object Storage (local for zero-config local; s3 for Cloudflare R2 / AWS S3 / MinIO)
STORAGE_DRIVER=local
LOCAL_STORAGE_DIR=./data/blobs
S3_ENDPOINT=https://<accountid>.r2.cloudflarestorage.com
S3_REGION=auto
S3_BUCKET=cipherintake-encrypted-blobs
S3_ACCESS_KEY_ID=
S3_SECRET_ACCESS_KEY=

# Security Secrets (auto-generated in local dev if omitted; REQUIRED in production)
SESSION_HMAC_SECRET=
PORTAL_SESSION_SECRET=
ATTESTATION_KEY_JSON=
```

### 7.3 Production Container & Cloud Migration Path
- **Docker Build (`Dockerfile`):** Multi-stage build on `node:24-slim` (`npm ci` -> `next build` standalone -> non-root `node` runtime user exposing port `3000`, `HEALTHCHECK` hitting `/api/health`).
- **Docker Compose (`docker-compose.yml`):** `app` + `postgres:17-alpine` + optional `minio` S3-compatible bucket for local production parity testing.
- **Managed Cloud Path (Render / Fly.io / Railway + Cloudflare R2):**
  1. Provision Managed PostgreSQL and set `DATABASE_DRIVER=postgres` + `DATABASE_URL`.
  2. Provision Cloudflare R2 private bucket (`Zero Egress` for encrypted downloads!) and set `STORAGE_DRIVER=s3` + R2 credentials.
  3. Generate dedicated production `ATTESTATION_KEY_JSON` (`ML-DSA-65 + Ed25519`), `SESSION_HMAC_SECRET`, and `PORTAL_SESSION_SECRET` via one-time setup script (`scripts/gen-attestation-key.mjs`).
  4. Enforce HTTPS termination at edge proxy (`Strict-Transport-Security: max-age=63072000; includeSubDomains`), strict CSP (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`), and `/api/health` readiness probes.
