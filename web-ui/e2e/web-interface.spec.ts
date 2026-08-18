import { test, expect } from '@playwright/test';

/**
 * Browser-level validation of the shared Magrathea PKI web SPA.
 *
 * The SPA is served by the Vite dev server; the Java HAL API is not wired
 * in this harness, so data-fetching pages truthfully render their error
 * states (role=status + retry control) — this is exactly what
 * REQ-PLATFORM-WEB-INTERFACE-009 requires.
 */

test('SPA loads and renders main navigation', async ({ page }) => {
  await page.goto('/');
  const nav = page.getByRole('navigation', { name: 'Main navigation' });
  await expect(nav).toBeVisible();

  const labels = await page.getByRole('link').allTextContents();
  expect(labels).toContain('Dashboard');
  expect(labels).toContain('Keys (KMS)');
  expect(labels).toContain('Profiles (X.509)');
  expect(labels).toContain('Evaluate Policy');
});

test('route map navigates to the keys page', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('link', { name: 'Keys (KMS)' }).click();
  await expect(page.locator('h1')).toContainText('Keys');
});

test('error state is truthful with retry control (REQ-009)', async ({ page }) => {
  await page.goto('/');
  // No HAL backend in this harness: the dashboard fetch fails.
  const status = page.getByRole('status');
  await expect(status).toBeVisible();
  const retry = page.getByRole('button', { name: 'Retry' });
  await expect(retry).toBeVisible();
});

test('responsive layout keeps navigation reachable (REQ-016)', async ({ page }) => {
  for (const width of [360, 768, 1440]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto('/');
    await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Dashboard' })).toBeVisible();
  }
});
