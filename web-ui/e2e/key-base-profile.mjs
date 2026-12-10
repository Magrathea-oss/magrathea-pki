import { chromium, expect } from '@playwright/test';

// Browser driver for REQ-KMS-KEY-BASE-PROFILE-WEB-001 in features/kms/key-base-profiles.feature.
const [origin, revision] = process.argv.slice(2);
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  await page.goto(origin);
  await page.getByRole('link', { name: 'Generate Key' }).click();
  const selector = page.getByLabel('Base profile', { exact: true });
  const button = page.getByRole('button', { name: 'Generate', exact: true });
  await expect(button).toBeDisabled();
  await selector.selectOption(revision);
  const selected = page.getByLabel('Selected base profile');
  await expect(selected.getByText('EC_P256', { exact: true })).toBeVisible();
  await expect(selected.getByText('SIGN', { exact: true })).toBeVisible();
  await expect(selected.getByText(revision, { exact: true })).toBeVisible();

  const generation = page.waitForResponse(
    (response) =>
      response.url().endsWith('/api/kms/keys') && response.request().method() === 'POST',
  );
  await button.click();
  const response = await generation;
  expect(response.status()).toBe(201);
  expect(response.request().postDataJSON()).toEqual({ profileRevision: revision });
  const { keyId } = await response.json();
  const receipt = page.getByRole('status', { name: 'Generated key' });
  await expect(receipt.getByText(keyId, { exact: true })).toBeVisible();
  await expect(receipt.getByText(revision, { exact: true })).toBeVisible();

  await receipt.getByRole('link', { name: 'View key' }).click();
  await expect(page.getByRole('heading', { name: 'Key Detail' })).toBeVisible();
  await expect(page.getByText(revision, { exact: true })).toBeVisible();
  console.log(`${keyId} ${revision}`);
} finally {
  await browser.close();
}
