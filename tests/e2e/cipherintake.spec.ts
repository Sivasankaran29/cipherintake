import { expect, test } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';

test.describe('CipherIntake End-to-End Zero-Knowledge PQC Flow', () => {
  test.setTimeout(240000);

  test('Full E2E journey: register -> vault setup -> request -> portal upload -> verify -> review -> security', async ({
    page,
    context,
  }) => {
    const pageErrors: string[] = [];
    const consoleErrors: string[] = [];
    const serverErrors: string[] = [];

    page.on('pageerror', (err) => {
      console.log('PAGEERROR:', err.message);
      pageErrors.push(err.message);
    });
    page.on('console', (msg) => {
      // The session check that runs while signing out answers 401 by design.
      if (msg.type() === 'error' && !msg.location().url.endsWith('/api/v1/auth/me')) {
        console.log('CONSOLE ERROR:', msg.text());
        consoleErrors.push(msg.text());
      }
    });
    page.on('response', (res) => {
      if (res.status() >= 500) {
        serverErrors.push(`${res.status()} ${res.url()}`);
      }
    });

    // 1. Landing page /
    await page.goto('/');
    await expect(page.locator('body')).toBeVisible();
    await expect(page.getByText(/CipherIntake/i).first()).toBeVisible();

    // 2. Register -> Vault Setup
    const email = `e2e-${Date.now()}@cipherintake.test`;
    const password = 'E2ePassword!2026#Secure';
    const vaultPassphrase = 'E2eVaultPassphrase!2026#Secure';

    await page.goto('/auth/register');
    await page.getByPlaceholder('Acme Tax & Advisory LLP').fill('E2E PQC Advisory');
    await page.getByPlaceholder('Jane Doe').fill('E2E Tester');
    await page.getByPlaceholder('jane@acmetax.com').fill(email);
    await page.getByPlaceholder('Distinct from your Vault Passphrase').fill(password);
    await page.getByRole('button', { name: 'Continue to PQC Vault Setup' }).click();

    await page.waitForURL(/\/vault\/setup|\/dashboard/, { timeout: 15000 });
    if (!page.url().includes('/vault/setup')) {
      await page.goto('/vault/setup');
    }

    // Generate PQC keys & passphrase
    const passInput = page.locator('input[type="password"]').nth(0);
    await passInput.fill(vaultPassphrase);
    const confirmPassInput = page.locator('input[type="password"]').nth(1);
    if (await confirmPassInput.isVisible().catch(() => false)) {
      await confirmPassInput.fill(vaultPassphrase);
    }

    await page.getByRole('button', { name: /generate|initialize/i }).first().click();

    // Confirm 24-word BIP-39 recovery kit (3 word challenge)
    const confirmBtn = page.getByRole('button', { name: 'Confirm Recovery Kit & Activate Vault' });
    await expect(confirmBtn).toBeVisible({ timeout: 20000 });
    const downloadBtn = page.getByRole('button', { name: /Download Recovery Kit/i });
    if (await downloadBtn.isVisible().catch(() => false)) {
      await downloadBtn.click();
    }
    const mainText = await page.locator('main').innerText();
    const wordMatches = [...mainText.matchAll(/(\d+)\.\s*([a-z]+)/g)];
    const wordMap = new Map<number, string>();
    for (const m of wordMatches) {
      wordMap.set(Number(m[1]), m[2]!);
    }
    const promptMatches = [...mainText.matchAll(/Confirm Word #(\d+)/g)];
    const textboxes = page.locator('main input[type="text"], main input:not([type])');
    for (let i = 0; i < promptMatches.length; i++) {
      const idx = Number(promptMatches[i]![1]);
      const word = wordMap.get(idx) ?? '';
      await textboxes.nth(i).fill(word);
    }
    const [initRes] = await Promise.all([
      page.waitForResponse((r) => r.url().includes('/api/v1/vault/initialize')),
      confirmBtn.click(),
    ]);
    expect(initRes.status()).toBe(200);

    // Sign out, then sign back in with the same account
    await page.waitForURL(/\/dashboard/, { timeout: 30000 });
    await page.getByRole('button', { name: 'Sign Out' }).click();
    await page.waitForURL(/\/auth\/login/);
    await page.getByPlaceholder('jane@acmetax.com').fill(email);
    await page.locator('input[type="password"]').fill(password);
    await page.getByRole('button', { name: 'Sign In' }).click();
    await page.waitForURL(/\/dashboard/, { timeout: 15000 });

    // 3. Create Request (/requests/new)
    await page.getByRole('link', { name: 'New Request' }).first().click();
    await page.waitForURL(/\/requests\/new/, { timeout: 10000 });

    const unlockVaultBtn = page.getByRole('button', { name: 'Unlock Vault' });
    if (await unlockVaultBtn.isVisible().catch(() => false)) {
      await unlockVaultBtn.click();
      const dialog = page.getByRole('dialog');
      await expect(dialog).toBeVisible({ timeout: 10000 });
      await dialog.locator('input[type="password"]').fill(vaultPassphrase);
      await Promise.all([
        page.waitForResponse((r) => r.url().includes('/api/v1/vault/bundle')),
        dialog.locator('input[type="password"]').press('Enter'),
      ]);
      // Wait for PBKDF2 600k + ML-KEM/ML-DSA unwrap to close the modal
      await expect(dialog).toBeHidden({ timeout: 25000 });
    }

    await page.getByPlaceholder('2026 Tax Return Intake').fill('E2E 2026 Tax Return');
    await page.getByPlaceholder('Acme Holdings LLC').fill('Alice E2E');

    // Ensure at least one checklist item is filled if empty
    const itemLabel = page.getByPlaceholder(/e\.g\.|document|item/i).first();
    if (await itemLabel.isVisible().catch(() => false)) {
      const val = await itemLabel.inputValue();
      if (!val) await itemLabel.fill('Form W-2');
    }

    await page.getByLabel(/Require Portal Passcode/).check();
    await page.getByPlaceholder('6+ char passcode').fill('246810');

    const createBtn = page.getByRole('button', { name: /create|generate|encrypt/i }).last();
    const [createReqRes] = await Promise.all([
      page.waitForResponse((r) => r.url().includes('/api/v1/requests') && r.request().method() === 'POST'),
      createBtn.click(),
    ]);
    expect(createReqRes.status()).toBe(201);
    const createReqJson = (await createReqRes.json()) as { request: { id: string } };
    const requestId = createReqJson.request.id;
    expect(requestId).toBeTruthy();

    // Wait for portal link with #k=
    const portalLinkLocator = page.locator('input[value*="/portal/"], a[href*="/portal/"], code:has-text("/portal/")').first();
    await expect(portalLinkLocator).toBeVisible({ timeout: 15000 });
    const portalUrl =
      (await portalLinkLocator.getAttribute('value')) ||
      (await portalLinkLocator.getAttribute('href')) ||
      (await portalLinkLocator.textContent()) ||
      '';
    expect(portalUrl).toContain('/portal/');

    // 4. Client Portal (/portal/[token])
    const portalPage = await context.newPage();
    portalPage.on('pageerror', (err) => pageErrors.push(err.message));
    portalPage.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    portalPage.on('response', (res) => {
      if (res.status() >= 500) serverErrors.push(`${res.status()} ${res.url()}`);
    });

    await portalPage.goto(portalUrl);
    await expect(portalPage.locator('body')).toBeVisible();
    await portalPage.getByPlaceholder('Enter passcode').fill('246810');
    await portalPage.getByRole('button', { name: 'Unlock Portal' }).click();

    // Upload a valid PDF
    const tmpPdf = path.resolve('./data/e2e-sample.pdf');
    fs.mkdirSync(path.dirname(tmpPdf), { recursive: true });
    fs.writeFileSync(
      tmpPdf,
      '%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF',
    );

    const fileInput = portalPage.locator('input[type="file"]').first();
    await fileInput.setInputFiles(tmpPdf);

    const receiptText = portalPage.getByText(/rcpt_[0-9A-HJKMNP-TV-Z]{26}/).first();
    await expect(receiptText).toBeVisible({ timeout: 30000 });
    const [receiptDownload] = await Promise.all([
      portalPage.waitForEvent('download'),
      portalPage.getByRole('button', { name: /Download .cipherintake-receipt/ }).click(),
    ]);
    const receiptJson = fs.readFileSync(await receiptDownload.path(), 'utf8');

    // 5. Verify the downloaded receipt, with the original file (/verify)
    await portalPage.goto('/verify');
    await portalPage.locator('textarea').fill(receiptJson);
    await portalPage.locator('input[type="file"]').setInputFiles(tmpPdf);
    await portalPage.getByRole('button', { name: 'Verify Signatures Offline' }).click();
    await expect(portalPage.getByText('Cryptographic Verification PASSED')).toBeVisible();
    await expect(portalPage.getByText('MATCH', { exact: true })).toBeVisible();
    await portalPage.close();

    // 6. Request Review & In-Browser Decryption (/requests/[id])
    await page.goto(`/requests/${requestId}`);
    // A full page load always locks the vault: unlock it again.
    await page.getByRole('button', { name: 'Unlock Vault', exact: true }).click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('input[type="password"]').fill(vaultPassphrase);
    await dialog.locator('input[type="password"]').press('Enter');
    await expect(dialog).toBeHidden({ timeout: 25000 });

    const decryptBtn = page.getByRole('button', { name: /Decrypt & Download/i }).first();
    await expect(decryptBtn).toBeVisible({ timeout: 15000 });
    const [fileDownload] = await Promise.all([page.waitForEvent('download'), decryptBtn.click()]);
    expect(fileDownload.suggestedFilename()).toBe('e2e-sample.pdf');
    expect(fs.readFileSync(await fileDownload.path())).toEqual(fs.readFileSync(tmpPdf));

    // Ask for a revision; the client reads the note and uploads again
    const note = 'Page two is cropped, please upload it again.';
    await page.getByPlaceholder(/Page 2 of tax return/).fill(note);
    await page.getByRole('button', { name: 'Request Revision' }).click();
    await expect(page.getByText('Item marked REVISION_REQUESTED.')).toBeVisible();

    const clientPage = await context.newPage();
    clientPage.on('pageerror', (err) => pageErrors.push(err.message));
    await clientPage.goto(portalUrl);
    // The passcode session from the first visit is still valid, so no prompt here.
    await expect(clientPage.getByText(note, { exact: false })).toBeVisible({ timeout: 15000 });
    await clientPage.locator('input[type="file"]').first().setInputFiles(tmpPdf);
    await expect(clientPage.getByText(/PQC Receipt Signed/)).toBeVisible({ timeout: 30000 });
    await clientPage.close();

    await page.getByRole('button', { name: 'Approve' }).first().click();
    await expect(page.getByText('Item marked APPROVED.')).toBeVisible();
    await page.getByRole('button', { name: 'Complete', exact: true }).click();
    await expect(page.getByText('Request completed.')).toBeVisible();

    // The dashboard lists it with its decrypted title
    await page.getByRole('link', { name: 'Dashboard' }).click();
    await expect(page.getByText('E2E 2026 Tax Return')).toBeVisible({ timeout: 15000 });

    // Replace the client link, then archive and purge
    await page.getByRole('link', { name: 'Inspect' }).first().click();
    await expect(page.getByRole('heading', { name: 'E2E 2026 Tax Return' })).toBeVisible({ timeout: 15000 });
    await page.getByRole('button', { name: 'Rotate Link' }).click();
    const rotated = await page.getByLabel('New client portal link').inputValue();
    expect(rotated).not.toBe(portalUrl);
    const rotatedPage = await context.newPage();
    await rotatedPage.goto(rotated);
    await rotatedPage.getByPlaceholder('Enter passcode').fill('246810');
    await rotatedPage.getByRole('button', { name: 'Unlock Portal' }).click();
    await expect(rotatedPage.getByRole('heading', { name: 'E2E 2026 Tax Return' })).toBeVisible({ timeout: 15000 });
    await rotatedPage.close();
    await page.getByRole('button', { name: 'Archive' }).click();
    await expect(page.getByText('Request archived.')).toBeVisible();
    page.once('dialog', (dialog) => void dialog.accept('PURGE REQUEST'));
    await page.getByRole('button', { name: 'Secure Purge' }).click();
    await page.waitForURL(/\/dashboard/);

    // Templates load and can fill in a new request
    await page.getByRole('link', { name: 'Templates' }).first().click();
    await page.getByRole('link', { name: 'Use Template' }).first().click();
    await expect(page.getByPlaceholder('2026 Tax Return Intake')).not.toHaveValue('', { timeout: 15000 });

    // 7. Security (/security)
    await page.goto('/security');
    await expect(page.locator('body')).toBeVisible();
    const verifyChainBtn = page.getByRole('button', { name: /Verify Hash Chain/i }).first();
    await expect(verifyChainBtn).toBeVisible({ timeout: 10000 });
    await verifyChainBtn.click();
    await expect(page.getByText(/CHAIN_VALID/)).toBeVisible({ timeout: 10000 });

    const bruteForceBtn = page.getByRole('button', { name: /Test Brute-Force Lockout/i }).first();
    await expect(bruteForceBtn).toBeVisible({ timeout: 10000 });
    await bruteForceBtn.click();
    await expect(page.getByText(/"httpStatus": 429/).first()).toBeVisible({ timeout: 15000 });

    // Assert zero errors
    expect(pageErrors, `Uncaught pageerrors: ${pageErrors.join('; ')}`).toEqual([]);
    expect(consoleErrors, `Console errors: ${consoleErrors.join('; ')}`).toEqual([]);
    expect(serverErrors, `HTTP 5xx responses: ${serverErrors.join('; ')}`).toEqual([]);
  });
});
