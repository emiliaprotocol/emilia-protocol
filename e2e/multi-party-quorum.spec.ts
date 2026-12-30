// SPDX-License-Identifier: Apache-2.0
// EP-QUORUM-v1 — multi-party signoff full-journey acceptance.
//
// Exercises the REAL multi-party stack end to end with THREE CDP virtual
// authenticators — one per approver, i.e. genuine multi-device. Each creates a
// real CTAP2 credential, sets UV, and produces a real ES256 assertion (a Touch
// ID run without the finger). The flow proves the security boundary:
//
//   create a throwaway organization → enroll PO, AO, IG passkeys (3 devices);
//     the first counts at once, and PO confirms each further one with their passkey
//   → mint an $82k receipt WITH an ordered quorum_policy (PO→AO→IG)
//   → request signoff (quorum fan-out: one signoff_id per approver)
//   → PO signs   → consume is 403 quorum_not_satisfied
//   → AO signs   → consume is 403 quorum_not_satisfied
//   → IG signs   → consume is 200 (quorum satisfied)
//   → negative: an out-of-order signer is refused before any approval lands
//
// Each approver gets its OWN browser context (its key lives in its own
// authenticator), mirroring three real people on three real devices.

import { test, expect } from '@playwright/test';
import { buildRoutes, createTestOrganization } from '../scripts/lib/test-organization.mjs';
import { approveOnPage } from './helpers/approval-page';

// Opt-in: writes an organization / receipts / credentials / decisions to the
// dev server's configured Supabase. That must be a project that may hold test
// data, never production, and EP_TEST_DATABASE_URL must be the owner connection
// of that same database. Run it deliberately —
//   E2E_WEBAUTHN=1 EP_TEST_DATABASE_URL=… npx playwright test e2e/multi-party-quorum.spec.ts
// — never implicitly in CI. Leave a minute between runs: the two WebAuthn specs
// together nearly use up the 30 writes a minute the server allows.
test.skip(process.env.E2E_WEBAUTHN !== '1', 'set E2E_WEBAUTHN=1 to run the multi-party quorum journey (writes test data)');

const RUN = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`;

const SEATS = [
  { role: 'program_officer',      approver: `ep:approver:e2e-po-${RUN}`, name: 'E2E Program Officer' },
  { role: 'authorizing_official', approver: `ep:approver:e2e-ao-${RUN}`, name: 'E2E Authorizing Official' },
  { role: 'inspector_general',    approver: `ep:approver:e2e-ig-${RUN}`, name: 'E2E Inspector General' },
];

const AUTHENTICATOR = {
  protocol: 'ctap2',
  transport: 'internal',
  hasResidentKey: true,
  hasUserVerification: true,
  isUserVerified: true,           // the "biometric" succeeds
  automaticPresenceSimulation: true,
};

// One isolated device (own context + own virtual authenticator) per approver.
async function newDevice(browser, baseURL) {
  const context = await browser.newContext({ baseURL });
  const page = await context.newPage();
  page.on('pageerror', (err) => console.log(`[pageerror] ${err.message}`));
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: AUTHENTICATOR });
  return { context, page, cdp, authenticatorId };
}

// An approver brings their passkey to somebody else's device, as a phone that is
// scanned in there. Only one authenticator holds it at a time, so it keeps one
// signature counter. The answer takes it home again.
async function bringPasskey(owner, guest) {
  const { credentials: [credential] } = await owner.cdp.send('WebAuthn.getCredentials', { authenticatorId: owner.authenticatorId });
  await owner.cdp.send('WebAuthn.removeCredential', { authenticatorId: owner.authenticatorId, credentialId: credential.credentialId });
  const { authenticatorId } = await guest.cdp.send('WebAuthn.addVirtualAuthenticator', { options: { ...AUTHENTICATOR, transport: 'usb' } });
  await guest.cdp.send('WebAuthn.addCredential', { authenticatorId, credential });
  return async () => {
    const { credentials: [used] } = await guest.cdp.send('WebAuthn.getCredentials', { authenticatorId });
    await guest.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
    await owner.cdp.send('WebAuthn.addCredential', { authenticatorId: owner.authenticatorId, credential: used });
  };
}

// The first passkey of an organization counts at once. Every further approver is
// confirmed by one who has a passkey, on the new approver's own page: `confirmedBy`.
async function enrollPasskey(device, enrollerKey, seat, confirmedBy?) {
  const { page } = device;
  await page.goto('/approvers/enroll');
  await page.fill('#ep-key', enrollerKey);
  await page.fill('#ep-appr', seat.approver);
  await page.fill('#ep-name', seat.name);
  await page.getByRole('button', { name: /Create passkey/ }).click();
  if (confirmedBy) {
    // The new passkey is made by now, on this device. Nothing is enrolled yet.
    await expect(page.getByText('One more step')).toBeVisible({ timeout: 15_000 });
    const takeHome = await bringPasskey(confirmedBy, device);
    await page.getByRole('button', { name: 'Let an approver confirm' }).click();
    await expect(page.getByText(/Enrolled/)).toBeVisible({ timeout: 15_000 });
    await takeHome();
  }
  await expect(page.getByText(/Enrolled/)).toBeVisible({ timeout: 15_000 });
  // Confirmed, so it counts at once. One that waits says from when it counts.
  await expect(page.getByText(/It counts from/)).toHaveCount(0);
}

async function signOn(page, signoffId, actionHash) {
  await page.goto(`/signoff/${signoffId}`);
  await approveOnPage(page, actionHash);
  await expect(page.getByText(/Signed and approved/)).toBeVisible({ timeout: 20_000 });
}

async function tryConsume(request, key, receiptId, actionHash) {
  return request.post(`/api/v1/trust-receipts/${receiptId}/consume`, {
    headers: { Authorization: `Bearer ${key}` },
    data: { action_hash: actionHash, executing_system: `e2e-quorum-${RUN}` },
  });
}

test('EP-QUORUM-v1: ordered 3-party signoff — consume blocked until quorum satisfied', async ({ browser, request, baseURL }) => {
  test.setTimeout(180_000);
  await buildRoutes(baseURL!);

  // ── Actors: an initiating agent + an enroller attesting enrollments. The
  // initiator is distinct from every approver (separation of duties), and each
  // approver holds an authority for the role of their seat.
  const { organizationId, agentKey, enrollerKey } = await createTestOrganization(`e2e-quorum-${RUN}`, SEATS);

  // ── Three devices, three passkeys. The program officer's is the first of the
  // organization, and confirms the other two.
  const devices: any[] = [];
  for (const seat of SEATS) {
    const dev = await newDevice(browser, baseURL);
    await enrollPasskey(dev, enrollerKey, seat, devices[0]);
    devices.push({ ...dev, seat });
  }

  // ── Agent proposes the wire with an ordered quorum requirement (PO→AO→IG).
  const quorumPolicy = {
    mode: 'ordered',
    required: 3,
    approvers: SEATS.map((s) => ({ role: s.role, approver: s.approver })),
    distinct_humans: true,
    window_sec: 3600,
  };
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
      quorum_policy: quorumPolicy,
    },
  });
  expect(mintRes.status(), await mintRes.text()).toBe(201);
  const receipt = await mintRes.json();
  const receiptId = receipt.receipt_id;

  const getRes = await request.get(`/api/v1/trust-receipts/${receiptId}`, { headers: { Authorization: `Bearer ${agentKey}` } });
  const actionHash = (await getRes.json()).action_hash || receipt.action_hash;
  expect(actionHash, 'receipt exposes an action_hash to consume against').toBeTruthy();

  // ── Quorum fan-out: one signoff per roster seat.
  const reqRes = await request.post('/api/v1/signoffs/request', {
    headers: { Authorization: `Bearer ${agentKey}` },
    data: { receipt_id: receiptId },
  });
  expect(reqRes.status(), await reqRes.text()).toBe(201);
  const { signoffs } = await reqRes.json();
  expect(signoffs, 'fan-out returns one signoff per approver').toHaveLength(3);
  const sigByApprover = Object.fromEntries(signoffs.map((s) => [s.approver_id, s.signoff_id]));

  // ── Negative: an out-of-order signer (AO before PO) is refused at signoff.
  // The early gate (canAccept) rejects with quorum_signer_rejected; the UI
  // surfaces the reason rather than a success.
  const ao = devices.find((d) => d.seat.role === 'authorizing_official');
  await ao.page.goto(`/signoff/${sigByApprover[ao.seat.approver]}`);
  await approveOnPage(ao.page, actionHash);
  await expect(ao.page.getByText(/cannot be admitted to the quorum: out_of_order/)).toBeVisible({ timeout: 20_000 });
  await expect(ao.page.getByText(/Signed and approved/)).toHaveCount(0);

  // ── Sign in order, asserting consume is blocked until the quorum holds.
  const ordered = SEATS.map((s) => devices.find((d) => d.seat.approver === s.approver));

  await signOn(ordered[0].page, sigByApprover[ordered[0].seat.approver], actionHash); // PO
  let c = await tryConsume(request, agentKey, receiptId, actionHash);
  expect(c.status(), 'after PO only — quorum not satisfied').toBe(403);
  expect((await c.json()).type || await c.text()).toMatch(/quorum_not_satisfied|signoff/i);

  await signOn(ordered[1].page, sigByApprover[ordered[1].seat.approver], actionHash); // AO
  c = await tryConsume(request, agentKey, receiptId, actionHash);
  expect(c.status(), 'after PO+AO — still not satisfied (needs 3)').toBe(403);

  await signOn(ordered[2].page, sigByApprover[ordered[2].seat.approver], actionHash); // IG
  c = await tryConsume(request, agentKey, receiptId, actionHash);
  expect(c.status(), 'full ordered quorum — consume allowed').toBe(200);
  const consumed = await c.json();
  expect(consumed.status).toBe('consumed');

  console.log(`[e2e] quorum receipt=${receiptId} signoffs=${signoffs.map((s) => s.signoff_id).join(',')}`);

  for (const d of devices) await d.context.close();
});
