// SPDX-License-Identifier: Apache-2.0
//
// For whom a hosted receipt is, end to end. Two customers of the hosted service create
// receipts, a person approves each with a passkey, and the REAL routes sign them, all
// with the one operator key. Then they are presented to the REAL checkers that each
// customer runs. Only the database is stood in for.

import crypto from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createMemoryDatabase, decideWithPasskey, enrollApprover, jsonRequest, type Approver, type MemoryDatabase,
} from './helpers/guard-approval-world.js';

const world = vi.hoisted(() => ({ db: null as any }));

vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => world.db.client }));
vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => world.db.client,
  // An entity key: the row of its holder, as resolve_authenticated_actor answers it.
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
import { POST as signEntityReceipt } from '../app/api/receipt/route.js';
import { POST as guarded } from '../app/api/v1/guarded/route.js';
import { GET as crashReceipt } from '../app/api/demo/crash/[scenarioId]/route.js';
import { APPROVAL_REQUIRED_FIELDS, buildPaymentReleaseActionIdentity } from '../lib/approval-acquisition/contract.js';
import { getDemoReceipt } from '../lib/demo-receipt.js';
import {
  accountReceiptAudience, loadReceiptAudience, receiptAudience, recordedReceiptAudience,
} from '../lib/receipt-audience.js';
import * as requireReceipt from '../packages/require-receipt/index.js';
import * as singleFile from '../packages/require-receipt/dist/emilia-gate.mjs';
import { createReceiptRequiredEdgeHandler } from '../packages/require-receipt/dist/edge.js';
import { createGate } from '../packages/gate/index.js';
import { verifyReceipt } from '../packages/verify/index.js';

const ACTION = 'large_payment_release';
const OURS = 'ep:org:org_acme:production';
const THEIRS = 'ep:org:org_mallory:production';
const PAYMENT = {
  action_type: ACTION, target_resource_id: 'wire:2026-0042', amount: 82_000, currency: 'USD',
  payment_destination_hash: `sha256:${'d'.repeat(64)}`,
};

let db: MemoryDatabase;
let people: Record<string, Approver>;

const answer = async (response: Response): Promise<any> => ({ status: response.status, ...(await response.json()) });
const at = (receiptId: string) => ({ params: Promise.resolve({ receiptId }) });
const create = async (key: string, body: object = {}) => answer(await createReceipt(jsonRequest({ ...PAYMENT, ...body }, key) as any));
const evidence = async (key: string, receiptId: string) => (
  answer(await readEvidence(jsonRequest(null, key, 'GET') as any, at(receiptId)))
);

/** Create a receipt with this key, have the organization's approver sign, and fetch the signed document. */
async function approvedReceipt(key: string, organization: string, body: object = {}) {
  const receipt = await create(key, body);
  expect(receipt.status, JSON.stringify(receipt)).toBe(201);
  const asked = await answer(await requestSignoff(jsonRequest({
    receipt_id: receipt.receipt_id, approver_id: people[organization].approverId,
  }, key) as any));
  expect((await decideWithPasskey(db, { options, decide }, people[organization], asked.signoff_id)).status).toBe(200);
  const packet = await evidence(key, receipt.receipt_id);
  expect(packet.signed, JSON.stringify(packet)).toBe(true);
  return { receipt, packet, document: packet.document, key: packet.public_key as string };
}

/** The same through EP-APPROVAL-v1: ask with a Cloud key, approve. Returns how to poll for the receipt. */
async function approvedRequest(key: string, organization: string) {
  const material = {
    action_type: 'payment.release', amount_usd: 200, currency: 'USD', payment_instruction_id: 'payment:bike:0001',
    beneficiary_account_hash: `sha256:${'a'.repeat(64)}`, counterparty_name: 'Bicycle Shop',
  };
  const identity = buildPaymentReleaseActionIdentity(material);
  if (!identity.ok) throw new Error(identity.detail);
  const action = { ...material, action_caid: identity.actionCaid };
  const asked = await answer(await acquireApproval(jsonRequest({
    flow: 'EP-APPROVAL-v1',
    challenge: {
      action: 'payment.release', action_hash: requireReceipt.approvalActionHash(action),
      required_fields: [...APPROVAL_REQUIRED_FIELDS], caid_selector: { field: 'action_caid' },
    },
    action,
    approver_id: people[organization].approverId,
    idempotency_key: 'idem_0123456789abcdef',
  }, key) as any));
  expect(asked.status, JSON.stringify(asked)).toBe('pending');
  const signoffId = asked.approval_url.split('/').at(-1);
  expect((await decideWithPasskey(db, { options, decide }, people[organization], signoffId)).status).toBe(200);
  return async () => answer(await pollApproval(new Request('https://www.emiliaprotocol.ai/api/v1/approvals/x', {
    headers: { authorization: `EP-Approval ${asked.poll_token}` },
  }) as any, { params: Promise.resolve({ requestId: asked.request_id }) }));
}
async function acquiredReceipt(key: string, organization: string) {
  const polled = await (await approvedRequest(key, organization))();
  expect(polled.status, JSON.stringify(polled)).toBe('approved');
  return polled.receipt;
}

/** Every checker a customer can run, reduced to `accepted` or the reason it gives. */
const CHECKERS: [string, (doc: any, action: string, trust: { trustedKeys: string[]; audience?: string | string[] }) => Promise<string>][] = [
  ...([['the package', requireReceipt], ['the single-file gate', singleFile]] as [string, any][]).flatMap(([name, source]) => [
    [`verifyEmiliaReceipt (${name})`, async (doc: any, action: string, trust: object) => {
      const verdict = source.verifyEmiliaReceipt(doc, { action, ...trust });
      return verdict.ok ? 'accepted' : verdict.reason;
    }],
    [`makeReceiptGate (${name})`, async (doc: any, action: string, trust: object) => {
      let calls = 0;
      const result = await source.makeReceiptGate({ action, ...trust }).run(doc, {}, () => { calls += 1; });
      expect(calls).toBe(result.ok ? 1 : 0);
      return result.ok ? 'accepted' : result.body.rejected.reason;
    }],
    [`requireEmiliaReceipt (${name})`, async (doc: any, action: string, trust: object) => {
      let said = 'nothing';
      const response = { setHeader() {}, status: () => ({ json: (body: any) => { said = body.rejected.reason; } }) };
      source.requireEmiliaReceipt({ action, ...trust })({ headers: {}, body: { emilia_receipt: doc } }, response, () => { said = 'accepted'; });
      return said;
    }],
  ]) as any,
  ['the edge handler', async (doc, action, { trustedKeys, audience }) => {
    const result: any = await createReceiptRequiredEdgeHandler({
      action,
      actionHash: `sha256:${'a'.repeat(64)}`,
      authorization: { authorization_endpoint: 'https://approve.example.test/v1/approvals', flow: 'EP-APPROVAL-v1' },
      requiredFields: ['amount'],
      audience,
      // Looks at nothing but the signature, as many verifiers do.
      verifyReceipt: () => ({ ok: verifyReceipt(doc, trustedKeys[0]).valid, receipt_id: doc.payload.receipt_id, action }),
    } as any)({
      method: 'POST',
      url: 'https://pay.example.test/release',
      headers: { 'x-emilia-receipt': Buffer.from(JSON.stringify(doc)).toString('base64') },
    });
    return result.ok ? 'accepted' : result.body.rejected.reason;
  }],
  ['the EMILIA Gate', async (doc, action, trust) => {
    let calls = 0;
    const gate: any = createGate({ allowEphemeralStore: true, ...trust } as any);
    const result = await gate.run({ selector: { action_type: action }, receipt: doc }, async () => { calls += 1; });
    expect(calls).toBe(result.ok ? 1 : 0);
    return result.ok ? 'accepted' : result.authorization.reason.replace('receipt_rejected:', '');
  }],
];

beforeEach(() => {
  // Who may start a payment is another registry question, tested elsewhere.
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', 'shadow');
  vi.stubEnv('EP_APPROVAL_TOKEN_ENCRYPTION_ACTIVE_KEY_ID', '2026-07-v1');
  vi.stubEnv('EP_APPROVAL_TOKEN_ENCRYPTION_KEYRING', JSON.stringify({ '2026-07-v1': Buffer.alloc(32, 11).toString('base64') }));
  vi.stubEnv('EP_APPROVAL_PUBLIC_ORIGIN', 'https://www.emiliaprotocol.ai');
  db = createMemoryDatabase();
  world.db = db;
  people = {};
  for (const name of ['acme', 'mallory']) {
    const organization = `org_${name}`;
    people[organization] = enrollApprover(db, organization, `approver:${name}`);
    db.insert('entities', { key: `ep_live_${name}`, entity_id: `agent:${name}`, organization_id: organization });
    db.insert('tenants', { tenant_id: organization, status: 'active' });
    for (const [environment, prefix] of [['production', 'ept_live'], ['staging', 'ept_test']]) {
      db.insert('tenant_api_keys', {
        key_id: `key_${name}_${environment}`,
        key_hash: crypto.createHash('sha256').update(`${prefix}_${name}`).digest('hex'),
        tenant_id: organization,
        environment,
        permissions: ['admin', 'approval_request'],
        revoked_at: null,
      });
    }
  }
});
afterEach(() => vi.unstubAllEnvs());

describe('one operator key, two customers', () => {
  it('a receipt that one customer approved opens nothing at the other', async () => {
    const ours = await approvedReceipt('ep_live_acme', 'org_acme');
    const theirs = await approvedReceipt('ep_live_mallory', 'org_mallory');
    // The premise: the same key signed both, and both are authentic.
    expect(theirs.key).toBe(ours.key);
    for (const { document, key } of [ours, theirs]) expect(verifyReceipt(document, key).valid).toBe(true);
    expect(ours.document.payload.audience).toBe(OURS);
    expect(theirs.document.payload.audience).toBe(THEIRS);

    const trustedKeys = [ours.key];
    for (const [name, ask] of CHECKERS) {
      expect(await ask(ours.document, ACTION, { trustedKeys, audience: OURS }), name).toBe('accepted');
      expect(await ask(theirs.document, ACTION, { trustedKeys, audience: THEIRS }), name).toBe('accepted');
      expect(await ask(theirs.document, ACTION, { trustedKeys, audience: OURS }), name).toBe('audience_mismatch');
      expect(await ask(ours.document, ACTION, { trustedKeys, audience: THEIRS }), name).toBe('audience_mismatch');
      expect(await ask(theirs.document, ACTION, { trustedKeys }), name).toBe('audience_unpinned');
      expect(await ask(theirs.document, ACTION, { trustedKeys, audience: [OURS, THEIRS] }), name).toBe('accepted');
    }
  });

  it('the same holds for a receipt that was asked for through EP-APPROVAL-v1', async () => {
    const ours = await acquiredReceipt('ept_live_acme', 'org_acme');
    const theirs = await acquiredReceipt('ept_live_mallory', 'org_mallory');
    expect(ours.payload).toMatchObject({ profile: 'EP-APPROVAL-v1', audience: OURS });
    expect(theirs.payload).toMatchObject({ profile: 'EP-APPROVAL-v1', audience: THEIRS });
    const { key } = await approvedReceipt('ep_live_acme', 'org_acme');
    for (const document of [ours, theirs]) expect(verifyReceipt(document, key).valid).toBe(true);
    for (const [name, ask] of CHECKERS) {
      const trust = { trustedKeys: [key], audience: OURS };
      expect(await ask(ours, 'payment.release', trust), name).toBe('accepted');
      expect(await ask(theirs, 'payment.release', trust), name).toBe('audience_mismatch');
      expect(await ask(theirs, 'payment.release', { trustedKeys: [key] }), name).toBe('audience_unpinned');
    }
  });

  it('an approval from a test environment opens nothing in production', async () => {
    const staging = await approvedReceipt('ept_test_acme', 'org_acme');
    expect(staging.document.payload.audience).toBe('ep:org:org_acme:staging');
    for (const [name, ask] of CHECKERS) {
      expect(await ask(staging.document, ACTION, { trustedKeys: [staging.key], audience: OURS }), name).toBe('audience_mismatch');
    }
  });

  it('POST /api/v1/guarded asks for the audience of its own deployment', async () => {
    const ours = await approvedReceipt('ep_live_acme', 'org_acme');
    const theirs = await approvedReceipt('ep_live_mallory', 'org_mallory');
    const present = async (document: any) => {
      const response = await guarded(new Request(`https://www.emiliaprotocol.ai/api/v1/guarded?action=${ACTION}`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ emilia_receipt: document }),
      }) as any);
      return `${response.status} ${(await response.json()).rejected?.reason}`;
    };
    vi.stubEnv('EP_TRUSTED_ISSUER_KEYS', ours.key);
    vi.stubEnv('EP_PINNED_APPROVER_KEYS', JSON.stringify({ 'ep:key:ada#1': { public_key: ours.key, key_class: 'B' } }));
    vi.stubEnv('EP_WEBAUTHN_RP_ID', 'www.emiliaprotocol.ai');
    vi.stubEnv('EP_WEBAUTHN_ALLOWED_ORIGINS', 'https://www.emiliaprotocol.ai');
    expect(await present(theirs.document)).toBe('402 audience_unpinned');
    vi.stubEnv('EP_RECEIPT_AUDIENCE', OURS);
    expect(await present(theirs.document)).toBe('402 audience_mismatch');
    // Ours gets past this question to the next one: the approver's own proof.
    expect(await present(ours.document)).toBe('428 assurance_proof_required');
  });
});

describe('an operator key that is withdrawn', () => {
  it.each([
    ['is revoked', () => { db.insert('revoked_commit_keys', { kid: 'ep-signing-key-1', revoked_at: '2026-12-30T00:00:00+00:00' }); }],
    ['may be, because that cannot be read', () => {
      const from = db.client.from.bind(db.client);
      db.client.from = (table: string) => {
        if (table === 'revoked_commit_keys') throw new Error('database down');
        return from(table);
      };
    }],
  ])('signs neither kind of receipt once it %s', async (_case, withdraw) => {
    const { receipt } = await approvedReceipt('ep_live_acme', 'org_acme');
    const poll = await approvedRequest('ept_live_acme', 'org_acme');
    expect((await poll()).status).toBe('approved');

    withdraw();
    // The evidence itself is still served, as the unsigned record it is.
    expect(await evidence('ep_live_acme', receipt.receipt_id)).toMatchObject({
      status: 200, signed: false, document: null, public_key: null, receipt_id: receipt.receipt_id,
    });
    const polled = await poll();
    expect(polled.status).toBe(503);
    expect(polled).not.toHaveProperty('receipt');
  });
});

describe('the value comes from the account', () => {
  it.each([
    ['an entity key', 'ep_live_acme', OURS],
    ['a production key of the tenant', 'ept_live_acme', OURS],
    ['a staging key of the tenant', 'ept_test_acme', 'ep:org:org_acme:staging'],
  ])('%s: the answer, the record and the signed receipt all say it', async (_label, key, audience) => {
    const { receipt, packet, document } = await approvedReceipt(key, 'org_acme');
    expect(receipt.audience).toBe(audience);
    expect(packet.audience).toBe(audience);
    expect(document.payload.audience).toBe(audience);
    expect(db.events('guard.trust_receipt.created')[0].after_state.audience).toBe(audience);
  });

  it('and nothing in a request changes it', async () => {
    const claimed = {
      audience: OURS, environment: 'production', acquisition_environment: 'production', acquisition_tenant_id: 'org_acme',
      canonical_action: { audience: OURS }, metadata: { audience: OURS },
    };
    const { receipt, document } = await approvedReceipt('ep_live_mallory', 'org_mallory', claimed);
    expect(receipt.audience).toBe(THEIRS);
    expect(document.payload.audience).toBe(THEIRS);
    expect(await create('ep_live_mallory', { ...claimed, organization_id: 'org_acme' }))
      .toMatchObject({ status: 403, type: expect.stringContaining('organization_mismatch') });
  });

  it('a reader of the evidence does not become its audience', async () => {
    const { receipt } = await approvedReceipt('ept_test_acme', 'org_acme');
    const read = await evidence('ept_live_acme', receipt.receipt_id);
    expect(read.document.payload.audience).toBe('ep:org:org_acme:staging');
    expect((await evidence('ept_live_mallory', receipt.receipt_id)).status).toBe(404);
  });

  it('a record that names another organization, or no known environment, is not signed', async () => {
    const { receipt } = await approvedReceipt('ep_live_mallory', 'org_mallory');
    const { after_state: state } = db.events('guard.trust_receipt.created')[0];
    for (const audience of [OURS, 'ep:org:org_mallory:demo', 'ep:org:org_mallory', '', null, [THEIRS]]) {
      state.audience = audience;
      expect(await evidence('ep_live_mallory', receipt.receipt_id), JSON.stringify(audience))
        .toMatchObject({ signed: false, document: null, audience: null, receipt_id: receipt.receipt_id });
    }
    state.audience = THEIRS;
    expect(await evidence('ep_live_mallory', receipt.receipt_id)).toMatchObject({ signed: true, audience: THEIRS });
  });
});

describe('a receipt from before the audience was recorded', () => {
  it.each([
    ['ep_live_acme', OURS],
    ['ept_live_acme', OURS],
    ['ept_test_acme', 'ep:org:org_acme:staging'],
  ])('is signed for the account that created it (%s)', async (key, audience) => {
    const { receipt } = await approvedReceipt(key, 'org_acme');
    delete db.events('guard.trust_receipt.created')[0].after_state.audience;
    expect(await evidence(key, receipt.receipt_id)).toMatchObject({ signed: true, audience, document: { payload: { audience } } });
  });

  it.each([
    ['ep_live_acme', 'entities', 'organization_id'],
    ['ept_live_acme', 'tenant_api_keys', 'tenant_id'],
  ])('is not signed when that account cannot be read or is another one (%s)', async (key, table, column) => {
    expect((await create(key)).audience).toBe(OURS);
    const [created] = db.events('guard.trust_receipt.created') as any[];
    delete created.after_state.audience;
    const load = () => loadReceiptAudience(db.client as any, created);
    expect(await load()).toBe(OURS);
    db.outages.add(table);
    expect(await load()).toBe(null);
    db.outages.clear();
    for (const row of db.table(table)) row[column] = 'org_somebody_else';
    expect(await load()).toBe(null);
    db.table(table).length = 0;
    expect(await load()).toBe(null);
  });
});

describe('the format', () => {
  it('is ep:org:<organization id>:<environment>, and nothing else gets a value', () => {
    expect(receiptAudience('org_acme', 'production')).toBe(OURS);
    // Self-registered organizations have a colon in the id. The environment is still what follows the last one.
    expect(receiptAudience('@org:7c1e', 'development')).toBe('ep:org:@org:7c1e:development');
    for (const [organization, environment] of [
      ['', 'production'], [' ', 'production'], ['org\nacme', 'production'], ['x'.repeat(257), 'production'], [null, 'production'],
      [['org_acme'], 'production'], ['org_acme', ''], ['org_acme', 'demo'], ['org_acme', 'Production'], ['org_acme', null], ['org_acme', undefined],
    ]) expect(receiptAudience(organization, environment)).toBe(null);
  });

  it('an account without an organization, or a tenant key without an environment, has none', () => {
    expect(accountReceiptAudience({ entity: { organization_id: 'org_acme' } })).toBe(OURS);
    for (const auth of [null, {}, { entity: 'agent:acme' }, { entity: { entity_id: 'agent:acme' } },
      { entity: { organization_id: 'org_acme' }, guard_cloud: { key_id: 'k', environment: null } }]) {
      expect(accountReceiptAudience(auth)).toBe(null);
    }
  });

  it('a recorded value counts only for the organization of the receipt', () => {
    expect(recordedReceiptAudience({ organization_id: 'org_acme', audience: OURS })).toBe(OURS);
    for (const state of [null, {}, { audience: OURS }, { organization_id: 'org_mallory', audience: OURS }]) {
      expect(recordedReceiptAudience(state)).toBe(null);
    }
  });
});

describe('POST /api/receipt', () => {
  it.each([['org_acme', OURS], [null, undefined]])('organization %s: the receipt names %s', async (organizationId, audience) => {
    const pair = crypto.generateKeyPairSync('ed25519');
    db.insert('entities', {
      key: 'ep_live_own',
      entity_id: 'agent:own',
      organization_id: organizationId,
      public_key: pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
      private_key_encrypted: pair.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64url'),
    });
    const signed = await answer(await signEntityReceipt(jsonRequest({
      subject: 'payment_7', action_type: 'payment.release', outcome: 'allow', audience: THEIRS, context: { audience: THEIRS },
    }, 'ep_live_own') as any));
    expect(signed.status).toBe(201);
    expect(signed.payload.audience).toBe(audience);
    expect('audience' in signed.payload).toBe(audience !== undefined);
  });
});

describe('the public demos', () => {
  it('name an audience that no account can have', async () => {
    const example = getDemoReceipt().document;
    vi.stubEnv('EP_DEMO_SIGNING_KEY', crypto.randomBytes(32).toString('base64'));
    const crash = await answer(await crashReceipt(new Request('https://www.emiliaprotocol.ai/'), {
      params: Promise.resolve({ scenarioId: 'treasury-wire' }),
    } as any));
    const audiences = [example, crash.receipt].map((document) => document.payload.audience);
    expect(audiences).toEqual(['ep:org:org_demo_treasury:demo', 'ep:org:demo_org:demo']);
    for (const audience of audiences) expect(receiptAudience(audience.split(':')[2], 'demo')).toBe(null);
  });
});
