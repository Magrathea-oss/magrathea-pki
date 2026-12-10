import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { chromium, expect } from '@playwright/test';

const { PKI_CONSOLE_URL, PKI_CONSOLE_CREDENTIALS, PKI_CONSOLE_CSR, PKI_CONSOLE_ARTIFACTS,
  PKI_CONSOLE_SERIAL, PKI_CONSOLE_SCREENSHOTS } = process.env;
const [username, password] = PKI_CONSOLE_CREDENTIALS.split(':', 2);
const operator = username === 'operator';
const browser = await chromium.launch();

try {
  const page = await browser.newPage({
    baseURL: PKI_CONSOLE_URL,
    ignoreHTTPSErrors: true,
    viewport: operator ? { width: 1440, height: 900 } : { width: 390, height: 844 },
  });
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (event) => {
    if (event.type() === 'error' && event.text().includes('Content Security Policy')) errors.push(event.text());
  });
  await page.goto(new URL('/pki', PKI_CONSOLE_URL).href);
  await expect(page).toHaveURL(new URL('/pki/', PKI_CONSOLE_URL).href);
  await expect(page.getByRole('heading', { name: 'Sign in to the private CA' })).toBeVisible();

  async function signIn(secret) {
    await page.getByLabel('Username').fill(username);
    await page.getByLabel('Password').fill(secret);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  }
  await signIn('rejected-password');
  await expect(page.getByRole('alert')).toContainText('Sign-in failed');
  await signIn(password);
  await expect(page.getByRole('heading', { name: 'Certificates', exact: true })).toBeVisible();
  const records = page.getByRole('list', { name: 'Issued certificates' });
  let activeSerial = PKI_CONSOLE_SERIAL;

  if (operator) {
    await expect(page.getByText('No certificates have been issued.')).toBeVisible();
    await page.getByRole('button', { name: 'Issue certificate', exact: true }).click();
    await page.getByLabel('PKCS#10 certificate signing request').setInputFiles({
      name: 'invalid.csr', mimeType: 'application/pkcs10', buffer: Buffer.from('not a CSR'),
    });
    await page.getByRole('button', { name: 'Submit CSR' }).click();
    await expect(page.getByRole('alert')).toContainText('The CA rejected the request');
    await page.getByLabel('PKCS#10 certificate signing request').setInputFiles(PKI_CONSOLE_CSR);
    await page.getByRole('button', { name: 'Submit CSR' }).click();
    const issued = page.getByRole('status').filter({ hasText: /Certificate \d+ issued/ });
    await expect(issued).toBeVisible();
    activeSerial = (await issued.textContent()).match(/Certificate (\d+) issued/)[1];
  } else {
    await expect(page.getByRole('button', { name: 'Issue certificate', exact: true })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Audit log', exact: true })).toHaveCount(0);
    await expect(records.getByRole('button')).toHaveCount(25);
    await page.getByRole('button', { name: 'Older', exact: true }).click();
    await expect(records.getByRole('button')).toHaveCount(1);
    await expect(records.getByText(`Serial ${activeSerial} ·`, { exact: false })).toHaveCount(0);
    await page.getByRole('button', { name: 'Newest', exact: true }).click();
    const record = records.getByRole('button', { name: new RegExp(`Serial ${activeSerial} ·`) });
    await record.click();
    await expect(page.getByRole('button', { name: 'Revoke certificate', exact: true })).toHaveCount(0);
  }

  await expect(page.getByRole('heading', { name: `Certificate ${activeSerial}`, exact: true })).toBeVisible();
  await expect(page.getByText('CN=Staging Journey Client', { exact: true }).first()).toBeVisible();
  const workspace = await page.locator('main').boundingBox();
  assert.equal(workspace.width, operator ? 1080 : 366);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), operator ? 1440 : 390);

  async function saveDownload(label, filename, expectedExtension) {
    const [download] = await Promise.all([
      page.waitForEvent('download'), page.getByRole('button', { name: label, exact: true }).click(),
    ]);
    assert.ok(download.suggestedFilename().endsWith(expectedExtension));
    await download.saveAs(join(PKI_CONSOLE_ARTIFACTS, filename));
  }
  await saveDownload('Download chain', 'browser-chain.pem', '.pem');
  if (operator) {
    await page.getByRole('button', { name: 'Revoke certificate', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Confirm revocation' })).toBeVisible();
    await page.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Confirm revocation' })).toHaveCount(0);
    await page.getByRole('button', { name: 'Revoke certificate', exact: true }).click();
    await page.getByLabel('Revocation reason').selectOption('KEY_COMPROMISE');
    await page.getByRole('button', { name: 'Confirm revocation' }).click();
    await expect(page.getByRole('status').filter({ hasText: `Certificate ${activeSerial} revoked.` })).toBeVisible();
    await expect(records.getByText('Revoked', { exact: true })).toBeVisible();
  }
  await saveDownload('Download CRL', 'browser-issuer.crl', '.crl');

  if (PKI_CONSOLE_SCREENSHOTS) {
    await mkdir(PKI_CONSOLE_SCREENSHOTS, { recursive: true });
    await page.screenshot({ path: join(PKI_CONSOLE_SCREENSHOTS, operator ? 'desktop.png' : 'mobile.png') });
  }
  if (operator) {
    await page.getByRole('button', { name: 'Audit log', exact: true }).click();
    const audit = page.getByRole('region', { name: 'Certificate operations' });
    await expect(audit.getByRole('listitem')).toHaveCount(2);
    for (const [index, title] of ['Certificate revoked', 'Certificate issued'].entries()) {
      const row = audit.getByRole('listitem').nth(index);
      await expect(row).toContainText(title);
      await expect(row).toContainText(`Serial ${activeSerial} · operator`);
    }
  }

  await page.getByRole('button', { name: 'Sign out', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Sign in to the private CA' })).toBeVisible();
  const stored = await page.evaluate(() => ({
    persistent: Object.keys(localStorage), session: Object.keys(sessionStorage),
  }));
  assert.deepEqual(stored, { persistent: [], session: [] });
  assert.equal((await page.request.get('/api/staging/v1/certificates')).status(), 401);
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
