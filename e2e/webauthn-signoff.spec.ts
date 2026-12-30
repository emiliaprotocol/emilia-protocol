// SPDX-License-Identifier: Apache-2.0
// Class A signoff — full-journey acceptance with a CDP virtual authenticator.
//
// This exercises the REAL WebAuthn stack end to end: the browser creates a
// real CTAP2 credential, sets the UV flag, and produces a real ES256
// assertion — everything a Touch ID run does except the finger. The flow:
//
//   create a throwaway organization → enroll passkey (/approvers/enroll)
//   → mint $82k receipt (signoff required) → request that approver's signoff
//   → review, type the phrase and approve on /signoff/[id] with the device key
//   → receipt reports approved_pending_consume + signoff_key_class 'A'
//   → the agent consumes it, which the approver's authority allows
//
// The SAME virtual authenticator must serve both ceremonies (the private
// key lives in it), so enrollment and signing share one page/CDP session.

import { test, expect } from '@playwright/test';
import { buildRoutes, createTestOrganization } from '../scripts/lib/test-organization.mjs';
import { approveOnPage } from './helpers/approval-page';

// Opt-in: this journey writes an organization, receipts and credentials to the
// dev server's configured Supabase. That must be a project that may hold test
// data, never production, and EP_TEST_DATABASE_URL must be the owner connection
// of that same database. Run it deliberately —
//   E2E_WEBAUTHN=1 EP_TEST_DATABASE_URL=… npx playwright test e2e/webauthn-signoff.spec.ts
// — never implicitly in CI. Leave a minute between runs: the two WebAuthn specs
// together nearly use up the 30 writes a minute the server allows.
test.skip(process.env.E2E_WEBAUTHN !== '1', 'set E2E_WEBAUTHN=1 to run the WebAuthn journey (writes test data)');

const RUN = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`;
const APPROVER_ID = `ep:approver:e2e-${RUN}`;

test('Class A signoff: enroll passkey, gate $82k, sign on device, receipt reports key class A', async ({ page, request, baseURL }) => {
  test.setTimeout(120_000);
  await buildRoutes(baseURL!);

  // Surface browser-side failures in the test output — a dead button or a
  // hydration error is invisible otherwise.
  page.on('console', (msg) => {
    if (msg.type() === 'error' || msg.type() === 'warning') {
      console.log(`[browser ${msg.type()}] ${msg.text()}`);
    }
  });
  page.on('pageerror', (err) => console.log(`[pageerror] ${err.message}`));

  // ── Actors: an initiating agent and a distinct enroller (SoD demands the
  // approver differ from the initiator; the enroller attests the enrollment).
  const { organizationId, agentKey, enrollerKey } = await createTestOrganization(`e2e-webauthn-${RUN}`, [
    { approver: APPROVER_ID, role: 'treasury_controller' },
  ]);

  // ── One virtual authenticator for the whole journey.
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,            // the "biometric" succeeds
      automaticPresenceSimulation: true,
    },
  });

  // ── Enroll the approver's passkey.
  await page.goto('/approvers/enroll');
  await page.fill('#ep-key', enrollerKey);
  await page.fill('#ep-appr', APPROVER_ID);
  await page.fill('#ep-name', 'E2E Treasury Controller');
  await page.getByRole('button', { name: /Create passkey/ }).click();
  await expect(page.getByText(/Enrolled/)).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText(/key class A/)).toBeVisible();

  // ── Agent proposes the wire: $82k + payee bank change → signoff required.
  const mintRes = await request.post('/api/v1/trust-receipts', {
    headers: { Authorization: `Bearer ${agentKey}` },
    data: {
      organization_id: organizationId,
      action_type: 'large_payment_release',
      target_resource_id: `wire/e2e-${RUN}`,
      amount: 82000,
      currency: 'USD',
      target_changed_fields: ['bank_account'],
      risk_flags: ['new_destination', 'after_hours'],
    },
  });
  expect(mintRes.status(), await mintRes.text()).toBe(201);
  const receipt = await mintRes.json();
  expect(receipt.signoff_required, 'an $82k release must require signoff').toBe(true);

  const signoffRes = await request.post('/api/v1/signoffs/request', {
    headers: { Authorization: `Bearer ${agentKey}` },
    data: { receipt_id: receipt.receipt_id, approver_id: APPROVER_ID },
  });
  expect(signoffRes.status(), await signoffRes.text()).toBe(201);
  const { signoff_id } = await signoffRes.json();

  // ── The named human reviews the exact action and signs on their device.
  await page.goto(`/signoff/${signoff_id}`);
  await expect(page.getByText('USD 82000')).toBeVisible();
  await expect(page.getByText(`wire/e2e-${RUN}`).first()).toBeVisible(); // WYSIWYS: canonical bytes render
  await approveOnPage(page, receipt.action_hash);
  await expect(page.getByText(/Signed and approved/)).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText(/key class A/)).toBeVisible();

  // ── The receipt now carries the Class A decision.
  const getRes = await request.get(`/api/v1/trust-receipts/${receipt.receipt_id}`, {
    headers: { Authorization: `Bearer ${agentKey}` },
  });
  expect(getRes.ok()).toBeTruthy();
  const finalReceipt = await getRes.json();
  expect(finalReceipt.receipt_status).toBe('approved_pending_consume');
  expect(finalReceipt.signoff_key_class).toBe('A');

  // ── Replay resistance at the HTTP layer: a second approval attempt with a
  // fresh challenge against the SAME signoff must be refused (already decided).
  const replayOpts = await request.post(`/api/v1/signoffs/${signoff_id}/webauthn-options`, {
    data: { approver_id: APPROVER_ID },
  });
  expect(replayOpts.status()).toBe(409);
  expect((await replayOpts.json()).type).toMatch(/signoff_already_decided$/); // A missing phrase is a 409 too.

  // ── The agent may use the approval, because the approver holds an active
  // authority for this action in the organization's registry.
  const consumeRes = await request.post(`/api/v1/trust-receipts/${receipt.receipt_id}/consume`, {
    headers: { Authorization: `Bearer ${agentKey}` },
    data: { action_hash: receipt.action_hash, executing_system: `e2e-webauthn-${RUN}` },
  });
  expect(consumeRes.status(), await consumeRes.text()).toBe(200);

  console.log(`[e2e] signoff_id=${signoff_id} receipt_id=${receipt.receipt_id} approver=${APPROVER_ID}`);
});
