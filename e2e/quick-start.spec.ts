/**
 * E2E: the quick start page, served with the site's Content-Security-Policy.
 * @license Apache-2.0
 */

import { expect, test } from '@playwright/test';

test('Copy gives a command that a shell accepts', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.goto('/quickstart.html');

  const block = page.locator('.code-block', { hasText: '/api/trust/gate' }).first();
  await expect(block.locator('pre')).toContainText('$ curl');
  await block.getByRole('button').click();
  await expect(block.getByRole('button')).toHaveText('Copied!');

  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied).toMatch(/^curl -sS -X POST "\$EP_BASE\/api\/trust\/gate"/);
  expect(copied).toMatch(/\nJSON$/);
});
