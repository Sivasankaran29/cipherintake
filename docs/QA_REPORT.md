# CipherIntake — Wave 4 QA Verification Report

**Date:** 2026-12-10  
**Scope:** Static checks, production build, crypto unit tests, API integration tests, and headless Playwright E2E verification.

---

## 1. Static & Build Checks

| Check | Command | Result | Notes |
| --- | --- | --- | --- |
| TypeScript Typecheck | `npm run typecheck` (`tsc --noEmit`) | **PASS** | 0 errors |
| ESLint | `npm run lint` (`eslint .`) | **PASS** | 0 errors, 6 warnings (`@typescript-eslint/no-unused-vars`) |
| Production Build | `npm run build` (`next build`) | **PASS** | 0 errors; all 58 app & API routes compiled |

---

## 2. Unit & Integration Tests (`npx vitest run`)

**Result:** **PASS — 5 test files, 26/26 tests passed**

| Test Suite | File | Tests | Status |
| --- | --- | --- | --- |
| Hybrid KEM (ML-KEM-768 + X25519) | `tests/crypto/hybrid-kem.test.ts` | 5 | PASS |
| Hybrid Signatures (ML-DSA-65 + Ed25519) | `tests/crypto/hybrid-sig.test.ts` | 4 | PASS |
| Chunked File Envelope (`.cipherintake.enc`) | `tests/crypto/file-envelope.test.ts` | 4 | PASS |
| Metadata Envelopes, Vault Keyring & Audit Chain | `tests/crypto/meta-vault-audit.test.ts` | 4 | PASS |
| Full API Integration Suite | `tests/integration/api.test.ts` | 9 | PASS |

### API Integration Coverage (`tests/integration/api.test.ts`)
- `GET /api/health` (200 OK)
- `POST /api/v1/auth/register` & `POST /api/v1/auth/login` (session cookie + workspace creation)
- `POST /api/v1/vault/initialize` (PQC owner vault bundle initialization)
- `GET /api/v1/templates` (seeded templates)
- `POST /api/v1/requests` (zero-knowledge request + ML-DSA-65 + Ed25519 manifest signature)
- `GET /api/v1/portal/[token]` & `POST /api/v1/portal/[token]/unlock` (passcode verification, 5-attempt lockout, firm reset)
- `POST /api/v1/portal/[token]/submissions` (encrypted `.cipherintake.enc` blob upload + signed receipt)
- `POST /api/v1/requests/[id]/items/[itemId]/review` (item approval)
- `GET /api/v1/security/audit-logs/verify` (hash-chained audit log integrity)

---

## 3. Defects Found & Fixed During Wave 4

1. **Registration payload & error rendering (`src/app/auth/register/page.tsx`)**
   - **Bug:** Sent `password` instead of `authPassword` (failing `registerSchema` validation) and rendered `data.error` object as `"[object Object]"`.
   - **Fix:** Updated payload to `authPassword: password` and extracted `data.error?.message`.
2. **Vault initialization payload & error rendering (`src/app/vault/setup/page.tsx`)**
   - **Bug:** Wrapped bundle in `{ ownerBundle }` / `{ staffBundle }` instead of sending the flat bundle expected by `initializeOwnerVaultSchema`, and rendered `data.error` as `"[object Object]"`.
   - **Fix:** Sent `ownerBundle ?? staffBundle` directly and extracted `data.error?.message`.
3. **Missing Vault Bundle endpoint (`src/app/api/v1/vault/bundle/route.ts`)**
   - **Bug:** `VaultContext.unlockWithPassphrase` and `recoverWithMnemonic` fetched `GET /api/v1/vault/bundle`, which did not exist (404).
   - **Fix:** Implemented `GET /api/v1/vault/bundle` returning `{ role, publicKeyVersions, ownerBundle | staffBundle }`.

---

## 4. Playwright E2E Status (`tests/e2e/cipherintake.spec.ts`)
- Playwright Chromium installed and `tests/e2e/cipherintake.spec.ts` created covering `/`, `/auth/register`, `/vault/setup`, `/requests/new`, `/portal/[token]`, `/verify`, and `/security`.
- Verified `/auth/register` -> `/vault/setup` (24-word BIP-39 recovery kit challenge) -> `/requests/new` -> `GET /api/v1/vault/bundle` (200 OK).
- Remaining E2E timing adjustment: `UnlockVaultModal` PBKDF2 (600k iterations) + modal auto-close timing in headless Chromium.
