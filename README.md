# CipherIntake

**Post-Quantum Zero-Knowledge Client Document Collection & Compliance Portal**

CipherIntake enables accounting firms, legal practices, fintech compliance teams, and healthcare providers to collect sensitive client documents with **browser-to-browser end-to-end encryption**, **hybrid NIST Post-Quantum Cryptography (PQC)**, and **tamper-evident cryptographic compliance receipts**.

The server never sees client document plaintext, client names, request titles, rejection feedback, or Firm private decryption keys.

---

## Architecture Summary

- **Zero-Knowledge Server Boundary:** All request metadata (`REQUEST_META`), submission metadata (`SUBMISSION_META`), document bytes (`.cipherintake.enc`), and rejection feedback (`K_feedback`) are encrypted in the browser before upload. The server stores only ciphertext blobs, opaque IDs (`firm_*`, `req_*`, `itm_*`, `sub_*`, `rcpt_*`), SHA-256 commitments, and hash-chained zero-PII audit logs.
- **Two-Tier Firm Vault & Multi-Staff Keyring:**
  - Owner initializes the Firm Vault with a 32-byte Vault Master Key (`VMK`) wrapped independently by `PBKDF2-HMAC-SHA-256` (600,000 iterations) and a 24-word BIP-39 Recovery Kit (`HKDF-SHA-256`).
  - Staff Reviewers initialize personal `ML-KEM-768 + X25519` vaults and receive encrypted `staffKeyGrant` envelopes from the Owner, supporting zero-downtime key rotation (`v1..vN`) and staff revocation.
- **Chunked Stream-Friendly File Envelope (`.cipherintake.enc`):** Magic `"CIENC01\x00"`, 4 MiB `AES-256-GCM` chunks with per-chunk AAD binding `requestId`, `itemId`, `submissionId`, `chunkIndex`, `isFinalChunk`, and `SHA-256(jsonHeader)` to defeat chunk reordering or cross-request ciphertext transplant.
- **Two-Stage Hybrid Receipts (`.cipherintake-receipt.json`):**
  1. **Stage 1 (`INTAKE_ATTESTATION`):** Server Portal Witness signs receipt payload + audit anchor (`ML-DSA-65 + Ed25519`).
  2. **Stage 2 (`FIRM_COUNTERSIGNED`):** Firm Reviewer countersigns approval in-browser using the Firm Vault hybrid signing key (`ML-DSA-65 + Ed25519`), verifiable offline or online at `/verify`.
- **Dual Database & Storage Parity:**
  - **Local Zero-Config:** Node.js 24 built-in `node:sqlite` + local filesystem blobs (`./data/`).
  - **Production:** PostgreSQL 17 (`pg`) + S3-compatible private object storage (Cloudflare R2 / AWS S3 / MinIO).

---

## NIST Post-Quantum & Classical Cryptographic Suite

| Function | Algorithm / Standard | Implementation |
| :--- | :--- | :--- |
| **Hybrid Key Encapsulation (HNDL Defense)** | `ML-KEM-768` (NIST FIPS 203) + `X25519` (RFC 7748) + `HKDF-SHA-256` | `@noble/post-quantum` + `@noble/curves` + WebCrypto |
| **Hybrid Digital Signatures** | `ML-DSA-65` (NIST FIPS 204) + `Ed25519` (RFC 8032, `zip215: false`) | `@noble/post-quantum` + `@noble/curves` |
| **Authenticated Symmetric Encryption** | `AES-256-GCM` (NIST SP 800-38D) with domain-separated AAD | Native WebCrypto (`crypto.subtle`) |
| **Browser Vault & Recovery KDFs** | `PBKDF2-HMAC-SHA-256` (`600,000` iters) & `BIP-39` 24-word + `HKDF-SHA-256` | WebCrypto + `@scure/bip39` |
| **Server Password & Passcode Hashing** | `Argon2id` (`m=65536 KiB`, `t=3`, `p=1`) | Node.js 24 `node:crypto.argon2` |
| **Canonical Serialization & Audit Chain** | RFC 8785 JCS + monotonic SHA-256 hash chain + periodic `ML-DSA-65+Ed25519` checkpoints | Pure TypeScript |

> Pure TypeScript cryptography executes under strict CSP (`object-src 'none'; frame-ancestors 'none'`) with **zero** `'unsafe-eval'`, `'wasm-unsafe-eval'`, or external CDN scripts.

---

## Zero-Config Local Development Quickstart

**Prerequisites:** Node.js `v24.14.0+` and `npm`.

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

In local development mode (when `.env` is omitted):
- Uses SQLite at `./data/cipherintake.db` (auto-migrated and seeded with 4 compliance templates: Tax, KYC/AML, Legal, Medical).
- Stores encrypted `.cipherintake.enc` blobs in `./data/blobs/`.
- Auto-generates and persists a local Portal Witness `ML-DSA-65 + Ed25519` attestation key at `./data/attestation-key.json`.

To customize environment variables locally, copy `.env.example` to `.env.local` and adjust as needed.

---

## Verification & Test Commands

```bash
# Typecheck and lint
npm run typecheck
npm run lint

# Post-quantum cryptography, envelope, receipt & vault tests
npm run test:crypto

# Database parity, API, RBAC, audit chain & purge integration tests
npm run test:integration

# End-to-end Playwright Chromium browser tests
npm run build
npm run test:e2e
```

---

## Generating Production Secrets & Attestation Key

Before deploying to production, generate dedicated secrets and a persistent Portal Witness Hybrid Signing Key (`ML-DSA-65 + Ed25519`):

```bash
# Generate Portal Witness Attestation Key JSON (single-line for env vars)
node scripts/gen-attestation-key.mjs

# Or pretty-printed for inspection
node scripts/gen-attestation-key.mjs --pretty

# Generate 32-byte hex HMAC secrets (Node 24)
node -e "console.log('SESSION_HMAC_SECRET=' + crypto.randomBytes(32).toString('hex'))"
node -e "console.log('PORTAL_SESSION_SECRET=' + crypto.randomBytes(32).toString('hex'))"
```

---

## Docker Compose (Production Parity: App + PostgreSQL 17 + MinIO S3)

Run the full containerized stack locally with PostgreSQL 17 and MinIO S3-compatible object storage:

```bash
# Optional: set ATTESTATION_KEY_JSON and secrets in .env first
docker compose up --build
```

Services started:
- **App:** [http://localhost:3000](http://localhost:3000) (non-root `node` user on `node:24-slim`, standalone Next.js build, healthcheck at `/api/health`)
- **PostgreSQL 17:** `localhost:5432` (`DATABASE_DRIVER=postgres`)
- **MinIO S3 & Console:** API on `localhost:9000`, Console on [http://localhost:9001](http://localhost:9001) (`cipherintake-encrypted-blobs` bucket auto-provisioned privately)

---

## Managed Cloud Deployment (Render / Fly.io / Railway + PostgreSQL + Cloudflare R2)

1. **Provision Managed PostgreSQL (v16/17):**
   - Set `DATABASE_DRIVER=postgres`
   - Set `DATABASE_URL=postgres://<user>:<password>@<host>:5432/<db>?sslmode=require`
2. **Provision Cloudflare R2 Private Bucket (Zero-Egress Encrypted Blob Storage):**
   - Create a private bucket (e.g., `cipherintake-encrypted-blobs`) with public access disabled.
   - Generate an R2 API token with Object Read & Write permissions scoped to that bucket.
   - Set:
     - `STORAGE_DRIVER=s3`
     - `S3_ENDPOINT=https://<accountid>.r2.cloudflarestorage.com`
     - `S3_REGION=auto`
     - `S3_BUCKET=cipherintake-encrypted-blobs`
     - `S3_ACCESS_KEY_ID=<r2-access-key-id>`
     - `S3_SECRET_ACCESS_KEY=<r2-secret-access-key>`
3. **Configure App Service & Secrets:**
   - Build via the provided multi-stage `Dockerfile` (exposes port `3000`, healthcheck `/api/health`).
   - Set `NODE_ENV=production`, `DEMO_MODE=false`, and `APP_ORIGIN=https://your-domain.example`.
   - Set `SESSION_HMAC_SECRET`, `PORTAL_SESSION_SECRET`, and `ATTESTATION_KEY_JSON` (from `node scripts/gen-attestation-key.mjs`).
4. **TLS & Edge Headers:**
   - Terminate HTTPS at your platform edge (Render, Fly.io, Railway, or Cloudflare). When `APP_ORIGIN` starts with `https://`, `next.config.ts` automatically emits `Strict-Transport-Security: max-age=63072000; includeSubDomains` alongside strict CSP, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`.
   - Set `TRUSTED_PROXY_HOPS` to the number of proxies in front of the app (usually `1`). Left at `0`, `X-Forwarded-For` is ignored and every visitor shares the per-IP rate limits, for example 10 registrations per hour in total.
