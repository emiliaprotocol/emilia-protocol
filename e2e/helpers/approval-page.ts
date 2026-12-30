// SPDX-License-Identifier: Apache-2.0
// What an approver does on /signoff/[id] once the page is open. Both WebAuthn
// journeys use it, so a change to that page is one change here.

import type { Page } from '@playwright/test';

/** Reviews, types the phrase and signs with the passkey. The caller asserts the outcome. */
export async function approveOnPage(page: Page, actionHash: string): Promise<void> {
  // The server refuses an approval prepared less than 3 seconds after the page
  // was first opened.
  await page.waitForTimeout(3_000);
  // Worked out from the receipt, not read off the page: a page that showed the
  // phrase of another action would keep the button disabled.
  const phrase = `AUTHORIZE LARGE PAYMENT RELEASE ${actionHash.slice(-8).toUpperCase()}`;
  await page.getByLabel('To approve, type the action-specific phrase exactly:').fill(phrase);
  await page.getByRole('button', { name: 'Prepare approval' }).click();
  await page.getByRole('button', { name: 'Confirm & use passkey' }).click();
}
