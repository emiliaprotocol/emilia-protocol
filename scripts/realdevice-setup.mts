#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Real-device Class A acceptance — the setup half (no finger required here).
//
// Creates a throwaway organization, mints the $82k receipt over HTTP, and
// opens a signoff for one approver. Then prints the two URLs you click in a
// real browser (Safari or Chrome) to do the Touch ID half.
//
// Set EP_TEST_DATABASE_URL, here or in .env.local, to the owner connection of
// a database that may hold test data, never production. Run with the dev
// server up on port 3000, using that same database:
//
//   npm run dev            # in one terminal (or already running)
//   node scripts/realdevice-setup.mjs
//
// The only thing this script can't do is your fingerprint.

import fs from 'node:fs';
import { buildRoutes, createTestOrganization, type TestOrganization } from './lib/test-organization.mjs';

const BASE: string = process.env.EP_LOCAL_BASE || 'http://localhost:3000';
const RUN: string = `${Date.now().toString(36)}`;

// Minimal .env.local loader (no dotenv dep); values are never printed.
for (const line of fs.readFileSync('.env.local', 'utf8').split('\n')) {
  const m: RegExpMatchArray | null = line.match(/^([A-Z0-9_]+)=(.*)$/);
  if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
}

async function post(path: string, body: any, headers: { [key: string]: string } = {}): Promise<{ ok: boolean; status: number; json: any }> {
  const res: Response = await fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const text: string = await res.text();
  let json: any; try { json = JSON.parse(text); } catch { json = { raw: text }; }
  return { ok: res.ok, status: res.status, json };
}

async function main(): Promise<void> {
  try {
    await fetch(`${BASE}/`, { method: 'GET' });
  } catch {
    console.error('\n✗ Cannot reach the dev server at %s. Start it first: npm run dev', BASE);
    process.exit(1);
  }

  // 1. Create the organization: the agent that asks, the approver who decides,
  //    and a separate key that enrolls the approver's passkey.
  const approverId: string = `ep:approver:realdevice-${RUN}`;
  let organization: TestOrganization;
  try {
    organization = await createTestOrganization(`realdevice-${RUN}`, [{ approver: approverId, role: 'treasury_controller' }]);
  } catch (e) {
    console.error('\n✗ Test organization not created: %s', (e as Error).message);
    process.exit(1);
  }
  const { organizationId, agentKey, enrollerKey } = organization;
  await buildRoutes(BASE);

  // 2. Mint the $82k receipt — high amount + bank change ⇒ signoff required.
  const mint = await post('/api/v1/trust-receipts', {
    organization_id: organizationId,
    action_type: 'large_payment_release',
    target_resource_id: `wire/realdevice-${RUN}`,
    amount: 82000,
    currency: 'USD',
    target_changed_fields: ['bank_account'],
    risk_flags: ['new_destination', 'after_hours'],
  }, { Authorization: `Bearer ${agentKey}` });
  if (!mint.ok || !mint.json.signoff_required) {
    console.error('\n✗ Mint failed or signoff not required. status: %s body: %s', mint.status, JSON.stringify(mint.json));
    if (mint.status === 401) console.error('  Does the dev server use the database in EP_TEST_DATABASE_URL?');
    process.exit(1);
  }

  // 3. Open the signoff for that approver.
  const req = await post('/api/v1/signoffs/request', {
    receipt_id: mint.json.receipt_id,
    approver_id: approverId,
  }, { Authorization: `Bearer ${agentKey}` });
  if (!req.ok) {
    console.error('\n✗ Signoff request failed. status: %s body: %s', req.status, JSON.stringify(req.json));
    process.exit(1);
  }

  const signoffUrl: string = `${BASE}/signoff/${req.json.signoff_id}`;
  const consume: string = `curl -sS '${BASE}/api/v1/trust-receipts/${mint.json.receipt_id}/consume' -H 'Authorization: Bearer ${agentKey}'`
    + ` -H 'Content-Type: application/json' -d '${JSON.stringify({ action_hash: mint.json.action_hash, executing_system: 'realdevice' })}'`;
  const b = (s: string): string => `\x1b[1m${s}\x1b[0m`;
  const g = (s: string): string => `\x1b[32m${s}\x1b[0m`;

  console.log('\n%s', b('═══ Class A real-device acceptance — your two-touch checklist ═══'));
  console.log('\nUse %s (not the terminal). Touch ID works on http://localhost.', b('Safari or Chrome'));
  console.log('\n%s', b('STEP 1 — Enroll your Touch ID as the approver key'));
  console.log('  Open:        %s', g(`${BASE}/approvers/enroll`));
  console.log('  EP API key:  %s', enrollerKey);
  console.log('  Approver ID: %s', approverId);
  console.log('  Name:        Real Device Test');
  console.log('  → Click "Create passkey", touch the sensor. Expect: "Enrolled … (key class A)".');
  console.log('\n%s', b('STEP 2 — Sign the $82,000 wire'));
  console.log('  Open:        %s', g(signoffUrl));
  console.log('  → Review the amount + target, then type the phrase the page shows.');
  console.log('  → Click "Prepare approval", at least 3 seconds after the page opened.');
  console.log('  → Check the decision, click "Confirm & use passkey", touch the sensor.');
  console.log('    Expect: "Signed and approved — key class A".');
  console.log('\n%s', b('STEP 3 — Prove it verifies offline (back here in the terminal)'));
  console.log('  Run:         %s', g(`node scripts/e2e-offline-verify.mjs ${req.json.signoff_id}`));
  console.log('  → Expect: VALID ✅, forgery rejected ❌, and your real time_to_sign_ms.');
  console.log('\n%s', b('STEP 4 — Use the approval once'));
  console.log('  Run:         %s', g(consume));
  console.log('  → Expect: "status":"consumed". Run again: refused, already consumed.');
  console.log('\n%s', b('Reference'));
  console.log('  signoff_id:  %s', req.json.signoff_id);
  console.log('  receipt_id:  %s', mint.json.receipt_id);
  console.log('  (Throwaway organization, with authorities that end in 24 hours — fine to leave.)\n');
}

main().catch((e) => { console.error(e); process.exit(1); });
