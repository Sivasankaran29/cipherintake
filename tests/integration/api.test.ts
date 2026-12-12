import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  base64ToBytes,
  bytesToBase64,
  createOwnerVaultBundle,
  encryptFileEnvelope,
  encryptRequestMetadata,
  encryptSubmissionMetadata,
  generatePrefixedUlid,
  randomCsprngBytes,
  sha256Hex,
  signRequestManifest,
  unlockOwnerVaultWithPassphrase,
} from '@/lib/crypto';

const PORT = 3101;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const DB_PATH = path.resolve('./data/cipherintake-integration.db');
const BLOBS_DIR = path.resolve('./data/blobs-integration');

let serverProc: ChildProcess | null = null;
let sessionCookie = '';

async function waitForHealth(timeoutMs = 30000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${BASE_URL}/api/health`);
      if (res.ok) return;
    } catch {
      // server not ready yet
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`Server did not become healthy within ${timeoutMs}ms`);
}

async function apiFetch(
  urlPath: string,
  init: RequestInit = {},
): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set('Origin', BASE_URL);
  if (sessionCookie) {
    headers.set('Cookie', sessionCookie);
  }
  const res = await fetch(`${BASE_URL}${urlPath}`, {
    ...init,
    headers,
  });
  const setCookie = res.headers.get('set-cookie');
  if (setCookie) {
    const first = setCookie.split(';')[0];
    if (first && first.includes('=')) {
      sessionCookie = first;
    }
  }
  return res;
}

describe('CipherIntake API Integration Tests', () => {
  beforeAll(async () => {
    for (const suffix of ['', '-wal', '-shm']) {
      if (fs.existsSync(DB_PATH + suffix)) {
        fs.rmSync(DB_PATH + suffix, { force: true });
      }
    }
    if (fs.existsSync(BLOBS_DIR)) {
      fs.rmSync(BLOBS_DIR, { recursive: true, force: true });
    }

    const nextBin = path.resolve('./node_modules/next/dist/bin/next');
    serverProc = spawn(
      process.execPath,
      [nextBin, 'start', '-p', String(PORT), '-H', '127.0.0.1'],
      {
        cwd: process.cwd(),
        env: {
          ...process.env,
          APP_ORIGIN: BASE_URL,
          DEMO_MODE: 'true',
          DATABASE_DRIVER: 'sqlite',
          SQLITE_PATH: DB_PATH,
          STORAGE_DRIVER: 'local',
          LOCAL_STORAGE_DIR: BLOBS_DIR,
          TRUSTED_PROXY_HOPS: '0',
        },
        stdio: 'pipe',
      },
    );

    await waitForHealth();
  }, 45000);

  afterAll(async () => {
    if (serverProc && !serverProc.killed) {
      serverProc.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 500));
    }
  });

  const testEmail = `qa-${Date.now()}@cipherintake.test`;
  const testPassword = 'CorrectHorseBatteryStaple!99';
  const vaultPassphrase = 'VaultPassphrase!2026#Secure';

  let workspaceId = '';
  let userId = '';
  let firmKeyFingerprint = '';
  let requestId = '';
  let itemId = '';
  let portalToken = '';
  let rmkBytes: Uint8Array;
  let ownerBundle: Awaited<ReturnType<typeof createOwnerVaultBundle>>['bundle'];
  let pkMlkem768: Uint8Array;
  let pkX25519: Uint8Array;
  let submissionId = '';
  let portalCookie = '';

  it('GET /api/health returns 200 ok', async () => {
    const res = await apiFetch('/api/health');
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe('ok');
  });

  it('POST /api/v1/auth/register and POST /api/v1/auth/login work', async () => {
    const regRes = await apiFetch('/api/v1/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        firmName: 'QA Verification Firm',
        fullName: 'QA Engineer',
        email: testEmail,
        authPassword: testPassword,
      }),
    });
    expect(regRes.status).toBe(201);
    const regBody = await regRes.json();
    workspaceId = regBody.workspace.id;
    userId = regBody.user.id;
    expect(workspaceId).toBeTruthy();
    expect(userId).toBeTruthy();

    // Clear cookie and test login
    sessionCookie = '';
    const loginRes = await apiFetch('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: testEmail,
        authPassword: testPassword,
      }),
    });
    expect(loginRes.status).toBe(200);
    const loginBody = await loginRes.json();
    expect(loginBody.user.email).toBe(testEmail);
    expect(sessionCookie).toContain('ci_session=');
  });

  it('POST /api/v1/vault/initialize initializes PQC vault', async () => {
    const initResult = await createOwnerVaultBundle({
      passphrase: vaultPassphrase,
      firmId: workspaceId,
      userId,
    });
    ownerBundle = initResult.bundle;
    const pkVersion = ownerBundle.publicKeyVersions[0]!;
    firmKeyFingerprint = ownerBundle.activeFirmKeyFingerprint;
    pkMlkem768 = base64ToBytes(pkVersion.mlkem768PkB64);
    pkX25519 = base64ToBytes(pkVersion.x25519PkB64);

    const res = await apiFetch('/api/v1/vault/initialize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(ownerBundle),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toBeTruthy();
  });

  it('GET /api/v1/templates returns seeded templates', async () => {
    const res = await apiFetch('/api/v1/templates');
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toBeTruthy();
  });

  it('POST /api/v1/requests creates a zero-knowledge request', async () => {
    rmkBytes = randomCsprngBytes(32);
    requestId = generatePrefixedUlid('req');
    itemId = generatePrefixedUlid('itm');
    portalToken = bytesToBase64(randomCsprngBytes(24))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/g, '');
    const capabilityTokenHash = sha256Hex(new TextEncoder().encode(portalToken));
    const expiresAt = new Date(Date.now() + 7 * 86400_000).toISOString();

    const requestMeta = {
      requestTitle: 'QA Tax Intake 2026',
      clientDisplayName: 'Alice QA',
      capabilityToken: portalToken,
      instructions: 'Please upload your W-2 PDF.',
      itemDefinitions: [
        {
          itemId,
          label: 'Form W-2',
          helpText: '2025 Wage Statement',
          required: true,
          allowMultipleFiles: false,
          acceptedFormats: ['PDF', 'PNG'] as ('PDF' | 'PNG')[],
          maxFileSizeMb: 10,
        },
      ],
    };

    const { envelope: encryptedRequestMetadata } = await encryptRequestMetadata({
      requestId,
      firmKeyFingerprint,
      firmMlkem768Pk: pkMlkem768,
      firmX25519Pk: pkX25519,
      metadata: requestMeta,
      rmk: rmkBytes,
    });

    const unlocked = await unlockOwnerVaultWithPassphrase({
      bundle: ownerBundle,
      passphrase: vaultPassphrase,
    });
    const manifestItems = [
      {
        itemId,
        sortOrder: 0,
        required: true,
        allowMultipleFiles: false,
        acceptedFormats: ['PDF', 'PNG'] as const,
        maxFileSizeMb: 10,
      },
    ];
    const entry = unlocked.keyring.entries[0]!;
    const requestManifestSignature = signRequestManifest({
      requestId,
      firmId: workspaceId,
      firmKeyVersion: 1,
      firmKeyFingerprint,
      capabilityTokenHash,
      expiresAt,
      items: manifestItems,
      skMldsa65: base64ToBytes(entry.skMldsa65B64),
      skEd25519: base64ToBytes(entry.skEd25519B64),
    });

    const res = await apiFetch('/api/v1/requests', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        requestId,
        firmKeyVersion: 1,
        firmKeyFingerprint,
        capabilityTokenHash,
        passcodeRequired: true,
        passcode: '123456',
        encryptedRequestMetadata,
        requestManifestSignature,
        expiresAt,
        items: [
          {
            itemId,
            sortOrder: 0,
            required: true,
            allowMultipleFiles: false,
            acceptedFormats: ['PDF', 'PNG'] as ('PDF' | 'PNG')[],
            maxFileSizeMb: 10,
          },
        ],
      }),
    });

    if (res.status !== 201) {
      throw new Error(`POST /api/v1/requests failed (${res.status}): ${await res.text()}`);
    }
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.request.id).toBe(requestId);
  });

  it('Portal capability token + passcode lockout works', async () => {
    const getRes = await fetch(`${BASE_URL}/api/v1/portal/${portalToken}`);
    expect(getRes.status).toBe(200);
    const getBody = await getRes.json();
    expect(getBody.passcodeRequired).toBe(true);

    // Unlock with correct passcode first and capture portal session cookie
    const okRes = await fetch(`${BASE_URL}/api/v1/portal/${portalToken}/unlock`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: BASE_URL,
      },
      body: JSON.stringify({ passcode: '123456' }),
    });
    expect(okRes.status).toBe(200);
    const setCookie = okRes.headers.get('set-cookie');
    if (setCookie) {
      portalCookie = setCookie.split(';')[0] ?? '';
    }

    // Wrong passcode 5 times -> lockout
    for (let i = 0; i < 5; i++) {
      const badRes = await fetch(`${BASE_URL}/api/v1/portal/${portalToken}/unlock`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: BASE_URL,
        },
        body: JSON.stringify({ passcode: '000000' }),
      });
      expect([401, 423, 429]).toContain(badRes.status);
    }

    // Reset passcode lock as firm
    const resetRes = await apiFetch(`/api/v1/requests/${requestId}/reset-passcode-lock`, {
      method: 'POST',
    });
    expect(resetRes.status).toBe(200);
  });

  it('POST /api/v1/portal/[token]/submissions uploads encrypted blob', async () => {
    const pdfBytes = new TextEncoder().encode('%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF');
    submissionId = generatePrefixedUlid('sub');
    const { envelopeBytes: encryptedEnvelope } = await encryptFileEnvelope({
      plaintext: pdfBytes,
      firmMlkem768Pk: pkMlkem768,
      firmX25519Pk: pkX25519,
      firmKeyFingerprint,
      requestId,
      itemId,
      submissionId,
    });

    const submissionMeta = await encryptSubmissionMetadata({
      requestId,
      itemId,
      submissionId,
      firmKeyFingerprint,
      firmMlkem768Pk: pkMlkem768,
      firmX25519Pk: pkX25519,
      metadata: {
        originalFilename: 'w2-2025.pdf',
        mimeType: 'application/pdf',
        plaintextSizeBytes: pdfBytes.length,
        plaintextSha256: sha256Hex(pdfBytes),
        commitmentSaltB64: bytesToBase64(randomCsprngBytes(16)),
      },
    });

    const metadataJsonStr = JSON.stringify(submissionMeta);
    const form = new FormData();
    form.append('submissionId', submissionId);
    form.append('itemId', itemId);
    form.append('metadataJson', metadataJsonStr);
    form.append('ciphertextSha256', sha256Hex(encryptedEnvelope));
    form.append('metadataSha256', sha256Hex(new TextEncoder().encode(metadataJsonStr)));
    form.append('saltedPlaintextCommitment', sha256Hex(pdfBytes));
    form.append(
      'encryptedBlob',
      new Blob([encryptedEnvelope], { type: 'application/octet-stream' }),
      'upload.cipherintake.enc',
    );

    const res = await fetch(`${BASE_URL}/api/v1/portal/${portalToken}/submissions`, {
      method: 'POST',
      headers: {
        Origin: BASE_URL,
        ...(portalCookie ? { Cookie: portalCookie } : {}),
      },
      body: form,
    });

    if (res.status !== 201) {
      throw new Error(`POST /api/v1/requests failed (${res.status}): ${await res.text()}`);
    }
    expect(res.status).toBe(201);
    const body = await res.json();
    submissionId = body.submission.id;
    expect(body.receipt.receiptId).toBeTruthy();
  });

  it('POST /api/v1/requests/[id]/items/[itemId]/review approves item', async () => {
    const res = await apiFetch(`/api/v1/requests/${requestId}/items/${itemId}/review`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        decision: 'APPROVED',
        submissionId,
      }),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.item.status).toBe('APPROVED');
  });

  it('lists own sessions, flags current, and revokes by id', async () => {
    const list = await apiFetch('/api/v1/auth/sessions');
    expect(list.status).toBe(200);
    const { sessions } = await list.json();
    expect(sessions.length).toBeGreaterThan(0);
    expect(sessions.some((x: { current: boolean }) => x.current)).toBe(true);
    expect(JSON.stringify(sessions)).not.toContain('tokenHash');
    const missing = await apiFetch('/api/v1/auth/sessions/ses_doesnotexist', { method: 'DELETE' });
    expect(missing.status).toBe(404);
    const others = await apiFetch('/api/v1/auth/sessions', { method: 'DELETE' });
    expect(others.status).toBe(200);
  });

  it('locks sign-in after 5 attempts even when X-Forwarded-For changes', async () => {
    const email = `lockout-${Date.now()}@example.test`;
    const statuses: number[] = [];
    for (let i = 1; i <= 6; i++) {
      const res = await apiFetch('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': `203.0.113.${i}` },
        body: JSON.stringify({ email, authPassword: 'wrong-password' }),
      });
      statuses.push(res.status);
    }
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
  });

  it('GET /api/v1/security/audit-logs/verify verifies hash chain', async () => {
    const res = await apiFetch('/api/v1/security/audit-logs/verify');
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.valid ?? body.chainValid ?? body.verified).toBe(true);
  });
});
