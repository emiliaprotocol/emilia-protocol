// SPDX-License-Identifier: Apache-2.0
//
// A gate at Class A checks the approver's own signature, so its owner has to pin the
// approver's public key. This enrolls a person through the REAL routes, takes the entry for
// `approverKeys` off the enrollment page, and opens a Gate with it on an approval that the
// real routes sign. Somebody who enrolled earlier reads the same entry later. Only the
// database is stood in for.

import crypto from 'node:crypto';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { createMemoryDatabase, decideWithPasskey, jsonRequest, type MemoryDatabase } from './helpers/guard-approval-world.js';
import { createSoftAuthenticator } from './helpers/soft-webauthn-authenticator.js';

const world = vi.hoisted(() => ({ db: null as any, permissions: {} as Record<string, string[]>, outage: false }));
vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => world.db.client }));
vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => world.db.client,
  authenticateRequest: async (request: Request) => {
    if (world.outage) return { error: 'Authentication service unavailable', code: 'auth_service_unavailable', status: 503 };
    const key = request.headers.get('authorization')?.replace('Bearer ', '') ?? '';
    const entity = world.db.table('entities').find((row: any) => row.key === key);
    return entity ? { entity, permissions: world.permissions[key] } : { error: 'Authentication failed', status: 401 };
  },
}));
vi.mock('@/lib/rate-limit', () => ({ checkRateLimit: async () => ({ allowed: true }), getClientIP: () => '203.0.113.7' }));
vi.mock('@/lib/logger.js', () => ({ logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() } }));

import { POST as registerOptions } from '../app/api/v1/approvers/webauthn/register-options/route.js';
import { POST as registerVerify } from '../app/api/v1/approvers/webauthn/register-verify/route.js';
import { GET as readCredentials } from '../app/api/v1/approvers/webauthn/credentials/route.js';
import { ApproverKeys } from '../app/approvers/enroll/ApproverKeys.js';
import { POST as askForApproval } from '../app/api/v1/approvals/route.js';
import { GET as pollApproval } from '../app/api/v1/approvals/[requestId]/route.js';
import { POST as options } from '../app/api/v1/signoffs/[signoffId]/webauthn-options/route.js';
import { POST as decide } from '../app/api/v1/signoffs/[signoffId]/approve-webauthn/route.js';
import { APPROVAL_REQUIRED_FIELDS, buildPaymentReleaseActionIdentity } from '../lib/approval-acquisition/contract.js';
import { getEvidenceSigningKeypair } from '../lib/guard-evidence-receipt.js';
import { approvalActionHash } from '../packages/require-receipt/index.js';
import { createTrustedActionFirewall } from '../packages/gate/index.js';

const ORIGIN = 'https://www.emiliaprotocol.ai';
const APPROVER = 'cfo@acme.example';
const PAYMENT = {
  action_type: 'payment.release', amount_usd: 40_000, currency: 'USD', payment_instruction_id: 'pi_123',
  beneficiary_account_hash: `sha256:${'a'.repeat(64)}`, counterparty_name: 'Example Supplies',
};
let db: MemoryDatabase;

const answer = async (response: Response) => ({ status: response.status, body: await response.json() as any });
const read = async (approverId: string, key: string) => answer(await readCredentials(
  new Request(`${ORIGIN}/api/v1/approvers/webauthn/credentials?approver_id=${encodeURIComponent(approverId)}`, { headers: { authorization: `Bearer ${key}` } }) as any,
));
/** The entry that the page shows, as somebody copies it. */
const shownOnPage = (passkeys: any[]) => JSON.parse(
  /<pre[^>]*>([\s\S]*)<\/pre>/.exec(renderToStaticMarkup(createElement(ApproverKeys, { passkeys })))![1].replaceAll('&quot;', '"'),
);

/** A person enrolls on the page: the two routes, and a passkey that only this device has. */
async function enroll(approverId: string, key: string) {
  const passkey = createSoftAuthenticator();
  const started = await answer(await registerOptions(jsonRequest({ approver_id: approverId }, key) as any));
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  const attestation = passkey.register({ challenge: started.body.options.challenge, origin: ORIGIN, rpId: 'emiliaprotocol.ai' });
  const enrolled = await answer(await registerVerify(jsonRequest({ approver_id: approverId, attestation }, key) as any));
  return { passkey, enrolled };
}

/** An approval for the payment, given with this passkey and signed by the service. */
async function approval(passkey: ReturnType<typeof createSoftAuthenticator>) {
  const identity = buildPaymentReleaseActionIdentity(PAYMENT);
  if (!identity.ok) throw new Error(identity.detail);
  const action = { ...PAYMENT, action_caid: identity.actionCaid };
  const asked = await answer(await askForApproval(jsonRequest({
    flow: 'EP-APPROVAL-v1',
    challenge: { action: 'payment.release', action_hash: approvalActionHash(action), required_fields: [...APPROVAL_REQUIRED_FIELDS] },
    action, approver_id: APPROVER, idempotency_key: crypto.randomUUID(),
  }, 'ept_live_acme') as any));
  expect(asked.status, JSON.stringify(asked.body)).toBe(201);
  const signoffId = asked.body.approval_url.split('/').at(-1);
  expect((await decideWithPasskey(db, { options, decide } as any, { approverId: APPROVER, passkey }, signoffId)).status).toBe(200);
  const polled = await answer(await pollApproval(new Request(`${ORIGIN}/api/v1/approvals/x`, {
    headers: { authorization: `EP-Approval ${asked.body.poll_token}` },
  }) as any, { params: Promise.resolve({ requestId: asked.body.request_id }) }));
  return polled.body.receipt;
}

/** The gate of the README, with this pin for the approver. */
async function pay(receipt: any, approverKeys: any) {
  const gate: any = createTrustedActionFirewall({
    trustedKeys: [getEvidenceSigningKeypair()!.publicKeySpkiB64u], audience: 'ep:org:org_acme:production', approverKeys,
    rpId: 'emiliaprotocol.ai', allowedOrigins: [ORIGIN], allowEphemeralStore: true,
  } as any);
  const out = await gate.run({ selector: { protocol: 'mcp', tool: 'release_payment' }, receipt, observedAction: PAYMENT }, async () => 'paid');
  return out.ok ? out.result : `${out.authorization.reason}: ${out.authorization.detail}`;
}

beforeEach(() => {
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', 'shadow'); // who may start a payment is tested elsewhere
  vi.stubEnv('EP_APPROVAL_TOKEN_ENCRYPTION_ACTIVE_KEY_ID', '2026-07-v1');
  vi.stubEnv('EP_APPROVAL_TOKEN_ENCRYPTION_KEYRING', JSON.stringify({ '2026-07-v1': Buffer.alloc(32, 11).toString('base64') }));
  vi.stubEnv('EP_APPROVAL_PUBLIC_ORIGIN', ORIGIN);
  world.outage = false;
  world.db = db = createMemoryDatabase();
  const { rpc } = db.client;
  db.client.rpc = async (name, args) => {
    if (name !== 'complete_webauthn_registration_atomic') return rpc(name, args);
    db.insert('approver_credentials', {
      ...args.p_credential, organization_id: args.p_organization_id, approver_id: args.p_approver_id,
      valid_from: new Date(Date.now() - 1000).toISOString(), valid_to: null, revoked_at: null,
    });
    return { data: { credential_id: args.p_credential.credential_id, enrollment_basis: args.p_credential.enrollment_basis }, error: null };
  };
  for (const customer of ['acme', 'mallory']) {
    for (const [role, permissions] of [['admin', ['approver.enroll']], ['app', ['read', 'write']]] as const) {
      const key = `ep_live_${customer}_${role}`;
      world.permissions[key] = [...permissions];
      db.insert('entities', { key, entity_id: `agent:${customer}-${role}`, organization_id: `org_${customer}` });
    }
  }
  db.insert('authorities', {
    authority_id: 'authority:cfo', organization_id: 'org_acme', subject_type: 'human_approver', subject_ref: APPROVER, role: 'approver',
    assurance_class: 'A', status: 'active', action_scopes: null, valid_from: '2026-01-01T00:00:00.000Z', valid_to: null, revoked_at: null,
  });
  db.insert('tenants', { tenant_id: 'org_acme', status: 'active' });
  db.insert('tenant_api_keys', {
    key_id: 'key_acme', key_hash: crypto.createHash('sha256').update('ept_live_acme').digest('hex'),
    tenant_id: 'org_acme', environment: 'production', permissions: ['approval_request'], revoked_at: null,
  });
});
afterEach(() => { vi.unstubAllEnvs(); });

it('what the enrollment page shows is what a gate has to pin to accept this person\'s approvals', async () => {
  const { passkey, enrolled } = await enroll(APPROVER, 'ep_live_acme_admin');
  expect(enrolled.status, JSON.stringify(enrolled.body)).toBe(201);
  expect(enrolled.body).toMatchObject({ approver_id: APPROVER, credential_id: passkey.credentialId, public_key: passkey.spkiB64u });
  const pinned = shownOnPage([enrolled.body]);
  expect(pinned).toEqual({ [passkey.credentialId]: { approver_id: APPROVER, key_class: 'A', public_key: passkey.spkiB64u } });

  const receipt = await approval(passkey);
  // The approval names the passkey and does not bring its key. Nobody may take it from there.
  expect(JSON.stringify(receipt)).not.toContain(passkey.spkiB64u);
  expect(await pay(receipt, {})).toBe('assurance_too_low: assurance_proof_required');
  expect(await pay(receipt, pinned)).toBe('paid');
});

it('somebody who enrolled earlier reads the same entry, and nobody else does', async () => {
  const { passkey } = await enroll(APPROVER, 'ep_live_acme_admin');
  const mine = await read(APPROVER, 'ep_live_acme_admin');
  expect(mine).toMatchObject({ status: 200, body: { organization_id: 'org_acme' } });
  const pinned = shownOnPage(mine.body.credentials);
  expect(pinned).toEqual({ [passkey.credentialId]: { approver_id: APPROVER, key_class: 'A', public_key: passkey.spkiB64u } });
  expect(await pay(await approval(passkey), pinned)).toBe('paid');
  // Nothing of the private store goes out with it.
  expect(Object.keys(mine.body.credentials[0]).sort()).toEqual(['approver_id', 'credential_id', 'enrolled_at', 'key_class', 'public_key']);

  expect((await read(APPROVER, 'ep_live_mallory_admin')).body).toEqual({ organization_id: 'org_mallory', credentials: [] });
  expect((await read('somebody@acme.example', 'ep_live_acme_admin')).body.credentials).toEqual([]);
  expect((await read('CFO@acme.example', 'ep_live_acme_admin')).body.credentials, 'an ID counts as it is written').toEqual([]);
  expect((await read(APPROVER, 'ep_live_acme_app')).status, 'a key that may not enroll').toBe(403);
  expect((await read(APPROVER, 'ep_live_unknown')).status).toBe(401);
  expect((await read('', 'ep_live_acme_admin')).status).toBe(400);
  expect((await read('a b', 'ep_live_acme_admin')).status).toBe(400);

  const [credential] = db.table('approver_credentials');
  credential.revoked_at = new Date().toISOString();
  expect((await read(APPROVER, 'ep_live_acme_admin')).body.credentials, 'a revoked passkey').toEqual([]);
  world.outage = true;
  expect(await read(APPROVER, 'ep_live_acme_admin')).toMatchObject({ status: 503, body: { type: expect.stringContaining('auth_service_unavailable') } });
});
