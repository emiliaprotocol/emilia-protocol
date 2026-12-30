// SPDX-License-Identifier: Apache-2.0
//
// A payment approval of the hosted service, end to end, at the EMILIA Gate. Two
// customers ask for an approval through EP-APPROVAL-v1, a person approves each with a
// passkey, and the REAL routes sign them. Then each is presented to a Gate, with every
// manifest a customer is likely to use. Only the database is stood in for.
//
// The package's own tests cannot load the routes. They use the same documents from
// packages/gate/fixtures/hosted-approvals.json, which this file writes when asked to:
//   EP_WRITE_GATE_FIXTURE=1 npx vitest run tests/gate-hosted-approval.test.ts
// The signing key and the passkeys are made in memory for one run and are never written.

import crypto from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createMemoryDatabase, decideWithPasskey, enrollApprover, jsonRequest, type Approver, type MemoryDatabase,
} from './helpers/guard-approval-world.js';

const world = vi.hoisted(() => ({ db: null as any }));

vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => world.db.client }));
vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => world.db.client,
  authenticateRequest: async (request: Request) => {
    const key = request.headers.get('authorization')?.replace('Bearer ', '');
    const entity = world.db.table('entities').find((row: any) => row.key === key);
    return entity ? { entity, permissions: ['read', 'write'] } : { error: 'unknown key', status: 401 };
  },
}));
vi.mock('@/lib/rate-limit', () => ({ checkRateLimit: async () => ({ allowed: true }), getClientIP: () => '203.0.113.7' }));
vi.mock('@/lib/logger.js', () => ({ logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() } }));

import { POST as createReceipt } from '../app/api/v1/trust-receipts/route.js';
import { GET as readEvidence } from '../app/api/v1/trust-receipts/[receiptId]/evidence/route.js';
import { POST as requestSignoff } from '../app/api/v1/signoffs/request/route.js';
import { POST as options } from '../app/api/v1/signoffs/[signoffId]/webauthn-options/route.js';
import { POST as decide } from '../app/api/v1/signoffs/[signoffId]/approve-webauthn/route.js';
import { POST as acquireApproval } from '../app/api/v1/approvals/route.js';
import { GET as pollApproval } from '../app/api/v1/approvals/[requestId]/route.js';
import { APPROVAL_REQUIRED_FIELDS, buildPaymentReleaseActionIdentity } from '../lib/approval-acquisition/contract.js';
import { approvalActionHash } from '../packages/require-receipt/index.js';
import {
  createDefaultActionControlManifest, createDefaultActionRiskManifest, createGate, createTrustedActionFirewall, MemoryConsumptionStore,
} from '../packages/gate/index.js';

const FIXTURE = new URL('../packages/gate/fixtures/hosted-approvals.json', import.meta.url);
const published = (name: string) => JSON.parse(readFileSync(new URL(`../public/.well-known/${name}.json`, import.meta.url), 'utf8'));
const RP = { rp_id: 'emiliaprotocol.ai', origin: 'https://www.emiliaprotocol.ai' };
const AsyncFunction = (async () => {}).constructor as any;

/** The payment of the Gate README, for a payee that exists only here. */
const PAYMENT = {
  action_type: 'payment.release',
  amount_usd: 40_000,
  currency: 'USD',
  payment_instruction_id: 'pi_123',
  beneficiary_account_hash: `sha256:${crypto.createHash('sha256').update('acct:example-supplies').digest('hex')}`,
  counterparty_name: 'Example Supplies',
};

let db: MemoryDatabase;
let people: Record<string, Approver>;

const answer = async (response: Response): Promise<any> => ({ status: response.status, ...(await response.json()) });
const at = (receiptId: string) => ({ params: Promise.resolve({ receiptId }) });

/** Ask for an approval with a Cloud key, approve it with the passkey, and fetch what the service signed. */
async function hostedApproval(customer: string): Promise<any> {
  const identity = buildPaymentReleaseActionIdentity(PAYMENT);
  if (!identity.ok) throw new Error(identity.detail);
  const action = { ...PAYMENT, action_caid: identity.actionCaid };
  const asked = await answer(await acquireApproval(jsonRequest({
    flow: 'EP-APPROVAL-v1',
    challenge: {
      action: 'payment.release', action_hash: approvalActionHash(action),
      required_fields: [...APPROVAL_REQUIRED_FIELDS], caid_selector: { field: 'action_caid' },
    },
    action,
    approver_id: people[customer].approverId,
    idempotency_key: 'idem_0123456789abcdef',
  }, `ept_live_${customer}`) as any));
  expect(asked.status, JSON.stringify(asked)).toBe('pending');
  const signoffId = asked.approval_url.split('/').at(-1);
  expect((await decideWithPasskey(db, { options, decide }, people[customer], signoffId)).status).toBe(200);
  const polled = await answer(await pollApproval(new Request('https://www.emiliaprotocol.ai/api/v1/approvals/x', {
    headers: { authorization: `EP-Approval ${asked.poll_token}` },
  }) as any, { params: Promise.resolve({ requestId: asked.request_id }) }));
  expect(polled.status, JSON.stringify(polled)).toBe('approved');
  return polled.receipt;
}

/** The other receipt the service signs: a trust receipt, from its evidence route, with the key it names. */
async function hostedTrustReceipt(customer: string): Promise<{ document: any; key: string }> {
  const key = `ep_live_${customer}`;
  const receipt = await answer(await createReceipt(jsonRequest({
    action_type: 'large_payment_release', target_resource_id: 'wire:2026-0042', amount: 82_000, currency: 'USD',
    payment_destination_hash: PAYMENT.beneficiary_account_hash,
  }, key) as any));
  expect(receipt.status, JSON.stringify(receipt)).toBe(201);
  const asked = await answer(await requestSignoff(jsonRequest({
    receipt_id: receipt.receipt_id, approver_id: people[customer].approverId,
  }, key) as any));
  expect((await decideWithPasskey(db, { options, decide }, people[customer], asked.signoff_id)).status).toBe(200);
  const packet = await answer(await readEvidence(jsonRequest(null, key, 'GET') as any, at(receipt.receipt_id)));
  expect(packet.signed, JSON.stringify(packet)).toBe(true);
  return { document: packet.document, key: packet.public_key };
}

/** What a customer pins: who signs, for whom, and the passkey of the person who may approve. */
function trustOf(customer: string, issuer: string) {
  const { credential } = people[customer];
  return {
    trustedKeys: [issuer],
    audience: `ep:org:org_${customer}:production`,
    approverKeys: {
      [credential.credential_id]: {
        approver_id: credential.approver_id, key_class: 'A', public_key: credential.public_key_spki,
      },
    },
    rpId: RP.rp_id,
    allowedOrigins: [RP.origin],
    allowEphemeralStore: true,
  };
}

beforeEach(() => {
  // Who may start a payment is another registry question, tested elsewhere.
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', 'shadow');
  vi.stubEnv('EP_APPROVAL_TOKEN_ENCRYPTION_ACTIVE_KEY_ID', '2026-07-v1');
  vi.stubEnv('EP_APPROVAL_TOKEN_ENCRYPTION_KEYRING', JSON.stringify({ '2026-07-v1': Buffer.alloc(32, 11).toString('base64') }));
  vi.stubEnv('EP_APPROVAL_PUBLIC_ORIGIN', RP.origin);
  db = createMemoryDatabase();
  world.db = db;
  people = {};
  for (const customer of ['acme', 'mallory']) {
    const organization = `org_${customer}`;
    people[customer] = enrollApprover(db, organization, `approver:${customer}`);
    db.insert('entities', { key: `ep_live_${customer}`, entity_id: `agent:${customer}`, organization_id: organization });
    db.insert('tenants', { tenant_id: organization, status: 'active' });
    db.insert('tenant_api_keys', {
      key_id: `key_${customer}`,
      key_hash: crypto.createHash('sha256').update(`ept_live_${customer}`).digest('hex'),
      tenant_id: organization,
      environment: 'production',
      permissions: ['admin', 'approval_request'],
      revoked_at: null,
    });
  }
});
afterEach(() => vi.unstubAllEnvs());

const TOOL = { protocol: 'mcp', tool: 'release_payment' };
/** The five facts that every manifest here lists. */
const LISTED = ['action_type', 'amount_usd', 'currency', 'payment_instruction_id', 'beneficiary_account_hash'];
const pick = (action: any, names: string[]) => Object.fromEntries(names.map((name) => [name, action[name]]));

/** The manifests a customer is likely to use. `whole`: it compares the whole action, not only the list. */
const MANIFESTS: [name: string, whole: boolean, selector: object, build: () => any][] = [
  ['the default manifest', false, TOOL, () => undefined],
  ['the default action-control manifest', true, TOOL, () => createDefaultActionControlManifest()],
  ['the manifest of the README\'s Express example', false, { protocol: 'http', method: 'POST', path: '/payments' }, () => createDefaultActionRiskManifest({
    extraActions: [{
      id: 'payments.http_release', action_type: 'payment.release', risk: 'critical', receipt_required: true, assurance_class: 'class_a',
      match: { protocol: 'http', method: 'POST', path: '/payments' }, execution_binding: { required_fields: LISTED },
    }],
  })],
  ['the action-control manifest that the service publishes', true, TOOL, () => published('agent-action-control')],
  ['the same, for its web address', true, { protocol: 'http', method: 'POST', path: '/release-payment' }, () => published('agent-action-control')],
  ['the action-risk manifest that the service publishes', false, TOOL, () => published('agent-actions')],
];

/** Every way in which a payment can be another one than the approved. */
const OTHER_PAYMENTS: [string, Record<string, unknown>][] = [
  ['another amount', { amount_usd: 40_001 }],
  ['another currency', { currency: 'EUR' }],
  ['another payee', { beneficiary_account_hash: `sha256:${'b'.repeat(64)}` }],
  ['another instruction', { payment_instruction_id: 'pi_124' }],
  ['another action', { action_type: 'payment.refund' }],
];

describe('a hosted payment approval at the Gate', () => {
  it('runs the example of the page /gate as it is written', async () => {
    const page = readFileSync(new URL('../app/gate/page.tsx', import.meta.url), 'utf8');
    const code = page.slice(page.indexOf('const CODE = `') + 14).split('`;')[0]!
      .replace(/^import \{([^}]*)\} from '@emilia-protocol\/gate';$/m, 'const {$1} = gatePackage;');
    const { key } = await hostedTrustReceipt('acme');
    const { audience, approverKeys } = trustOf('acme', key);
    const run = async (receipt: any, change: object = {}) => {
      const released: any[] = [];
      const standIns = {
        gatePackage: { createTrustedActionFirewall },
        process: { env: { EMILIA_ISSUER_PUBKEY: key, EMILIA_AUDIENCE: audience } },
        enrolledApproverKeys: approverKeys,
        sharedConsumptionStore: Object.assign(new MemoryConsumptionStore(), { durable: true, ownershipFenced: true, permanentConsumption: true }),
        paymentSystem: {
          describeRelease: async () => ({ ...pick(PAYMENT, LISTED), ...change }),
          release: async (payment: any) => { released.push(payment); },
        },
        receipt,
      };
      const answered = await new AsyncFunction(...Object.keys(standIns), code)(...Object.values(standIns));
      return released.length === 1 ? answered.verdict : answered.rejected?.detail ?? answered.detail;
    };
    const approval = await hostedApproval('acme');
    expect(await run(approval)).toBe('rely');
    expect(await run(approval, { amount_usd: 1 })).toBe('different in observedAction and in the receipt: "amount_usd"');
    expect(await run(null)).toBe('receipt_required');
  });

  it.each(MANIFESTS)('%s: it runs exactly the payment it was given for', async (_name, whole, selector, build) => {
    const { key } = await hostedTrustReceipt('acme');
    const ours = await hostedApproval('acme');
    const theirs = await hostedApproval('mallory');
    expect(ours.payload).toMatchObject({ profile: 'EP-APPROVAL-v1', audience: 'ep:org:org_acme:production' });
    // The premise: the service signs the facts of the payment only inside claim.canonical_action.
    for (const field of LISTED.slice(1)) expect(ours.payload.claim).not.toHaveProperty(field);
    const action = ours.payload.claim.canonical_action;
    expect(action).toMatchObject(PAYMENT);

    const paid: any[] = [];
    const attempt = async (receipt: any, observedAction: any) => {
      const gate: any = createTrustedActionFirewall({ ...trustOf('acme', key), manifest: build() } as any);
      const before = paid.length;
      const out = await gate.run({ selector, receipt, observedAction }, async () => { paid.push(observedAction); return 'paid'; });
      expect(paid.length - before).toBe(out.ok ? 1 : 0);
      return out.ok ? `${out.result}, ${out.packet.verdict}` : out.authorization.reason;
    };

    const observed = whole ? { ...action } : pick(action, LISTED);
    expect(await attempt(ours, observed)).toBe('paid, rely');
    for (const [name, change] of OTHER_PAYMENTS) {
      expect(await attempt(ours, { ...observed, ...change }), name)
        .toBe(whole ? 'receipt_rejected:action_hash_mismatch' : 'execution_binding_failed');
    }
    expect(await attempt(theirs, observed), 'the approval of another customer').toBe('receipt_rejected:audience_mismatch');
    expect(await attempt(ours, undefined), 'no facts at all').toBe('execution_binding_failed');
    expect(paid).toEqual([observed]);
  });

  it('a gate without a manifest compares every fact it is given', async () => {
    const { key } = await hostedTrustReceipt('acme');
    const receipt = await hostedApproval('acme');
    const action = receipt.payload.claim.canonical_action;
    const attempt = async (input: object) => {
      const gate: any = createGate(trustOf('acme', key) as any);
      const out = await gate.run({ selector: { action_type: 'payment.release' }, receipt, ...input }, async () => 'paid');
      return out.ok ? out.result : out.body.rejected?.detail ?? out.authorization.reason;
    };
    expect(await attempt({ observedAction: { ...action } })).toBe('paid');
    expect(await attempt({ observedAction: pick(action, LISTED) })).toBe('paid');
    for (const [name, change] of OTHER_PAYMENTS) {
      expect(await attempt({ observedAction: { ...action, ...change } }), name).toContain(JSON.stringify(Object.keys(change)[0]));
    }
    expect(await attempt({ observedAction: { ...action, memo: 'rush' } })).toContain('not signed by the receipt: "memo"');
    expect(await attempt({ observedAction: {} })).toContain('observedAction is empty');
    expect(await attempt({}), 'without observedAction only the action type is compared').toBe('paid');
  });
});

/** The names and types of a document, without its values. */
const shape = (value: any): any => (Array.isArray(value) ? value.map(shape)
  : value && typeof value === 'object'
    ? Object.fromEntries(Object.keys(value).sort().map((name) => [name, shape(value[name])]))
    : value === null ? 'null' : typeof value);

it('the stored documents of the package tests look exactly like what the service signs today', async () => {
  const { document, key } = await hostedTrustReceipt('acme');
  const customer = async (name: string) => ({
    audience: `ep:org:org_${name}:production`,
    approver: pick(people[name].credential, ['approver_id', 'credential_id', 'public_key_spki']),
    receipt: await hostedApproval(name),
  });
  const made = {
    note: 'Two EP-APPROVAL-v1 payment approvals and one trust receipt, signed by the real route code of the hosted '
      + 'service over a stand-in for its database, with keys made for that one run. The private keys were never '
      + 'written. Written by EP_WRITE_GATE_FIXTURE=1 npx vitest run tests/gate-hosted-approval.test.ts',
    issuer_public_key: key,
    rp: RP,
    acme: await customer('acme'),
    mallory: await customer('mallory'),
    trust_receipt: document,
  };
  expect(made.acme.receipt.payload.audience).toBe(made.acme.audience);
  if (process.env.EP_WRITE_GATE_FIXTURE === '1') writeFileSync(FIXTURE, `${JSON.stringify(made, null, 2)}\n`);
  const stored = JSON.parse(readFileSync(FIXTURE, 'utf8'));
  expect(shape(stored)).toEqual(shape(made));
  expect(stored.note).toBe(made.note);
  expect(stored.acme.receipt.payload.claim.canonical_action).toEqual(made.acme.receipt.payload.claim.canonical_action);
});
