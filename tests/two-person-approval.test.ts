// SPDX-License-Identifier: Apache-2.0
//
// A receipt that needs more than one person, through the real routes: create,
// ask, first approval, second approval, consume. After every step the test asks
// all the places that state an approval (status, evidence, consume, the Cloud
// list, the public page), because every one of them must give the answer that
// consume gives.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  createMemoryDatabase,
  decideWithPasskey,
  enrollApprover,
  jsonRequest,
  type Approver,
  type MemoryDatabase,
} from './helpers/guard-approval-world.js';

const world = vi.hoisted(() => ({ db: null as any, reserved: vi.fn() }));

vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => world.db.client }));
vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => world.db.client,
  // The bearer key is the name of its holder.
  authenticateRequest: async (request: Request) => ({
    entity: { entity_id: request.headers.get('authorization')?.replace('Bearer ', ''), organization_id: 'org_acme' },
    permissions: ['read', 'write'],
  }),
}));
vi.mock('@/lib/cloud/auth', () => ({
  authenticateCloudRequest: async (request: Request) => (
    request.headers.get('authorization') === 'Bearer ept_live_acme'
      ? { tenantId: 'org_acme', environment: 'production', permissions: ['approval_request'], keyId: 'key_acme' }
      : null
  ),
}));
vi.mock('@/lib/approval-acquisition/store.js', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  reserveApprovalRequest: world.reserved,
}));
vi.mock('@/lib/rate-limit', () => ({ checkRateLimit: async () => ({ allowed: true }), getClientIP: () => '203.0.113.7' }));
vi.mock('@/lib/logger.js', () => ({
  logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

import { POST as createReceipt } from '../app/api/v1/trust-receipts/route.js';
import { GET as readReceipt } from '../app/api/v1/trust-receipts/[receiptId]/route.js';
import { GET as readEvidence } from '../app/api/v1/trust-receipts/[receiptId]/evidence/route.js';
import { POST as consumeReceipt } from '../app/api/v1/trust-receipts/[receiptId]/consume/route.js';
import { POST as requestSignoff } from '../app/api/v1/signoffs/request/route.js';
import { POST as options } from '../app/api/v1/signoffs/[signoffId]/webauthn-options/route.js';
import { POST as decide } from '../app/api/v1/signoffs/[signoffId]/approve-webauthn/route.js';
import { GET as listApprovals, POST as requestApproval } from '../app/api/cloud/approvals/route.js';
import { POST as consumeApproval } from '../app/api/cloud/approvals/[receiptId]/consume/route.js';
import { POST as acquireApproval } from '../app/api/v1/approvals/route.js';
import ReceiptPage from '../app/r/[receiptId]/page.js';
import SignoffPage from '../app/signoff/[signoffId]/page.js';
import { loadTenantGuardReceipts } from '../lib/cloud/guard-receipts.js';
import { approvalActionHash, verifyEmiliaReceipt } from '@emilia-protocol/require-receipt';
import { verifyReceipt } from '../packages/verify/index.js';
import { verifyReceipt as verifyReceiptInBrowser } from '../lib/verify-web.js';
import { APPROVAL_REQUIRED_FIELDS, buildPaymentReleaseActionIdentity } from '../lib/approval-acquisition/contract.js';

const AGENT = 'agent:treasury';
const FIVE_MILLION = {
  action_type: 'large_payment_release',
  target_resource_id: 'wire:2026-0042',
  amount: 5_000_000,
  currency: 'USD',
};

let db: MemoryDatabase;
let ada: Approver;
let ben: Approver;
let cleo: Approver;

const answer = async (response: Response) => ({ status: response.status, ...(await response.json()) });
const at = (receiptId: string) => ({ params: Promise.resolve({ receiptId }) });

const create = async (body: object = {}) => answer(await createReceipt(jsonRequest({ ...FIVE_MILLION, ...body }, AGENT) as any));
const ask = async (receiptId: string, body: object) => (
  answer(await requestSignoff(jsonRequest({ receipt_id: receiptId, ...body }, AGENT) as any))
);
const status = async (receiptId: string) => answer(await readReceipt(jsonRequest(null, AGENT, 'GET') as any, at(receiptId)));
const evidence = async (receiptId: string) => answer(await readEvidence(jsonRequest(null, AGENT, 'GET') as any, at(receiptId)));
const consume = async (receipt: { receipt_id: string; action_hash: string }) => answer(await consumeReceipt(
  jsonRequest({ action_hash: receipt.action_hash, executing_system: 'bank' }, AGENT) as any,
  at(receipt.receipt_id),
));
const text = (element: any) => renderToStaticMarkup(element)
  .replace(/<!-- -->/g, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
const page = async (receiptId: string) => text(await ReceiptPage(at(receiptId) as any));
const reviewPage = async (signoffId: string) => text(await SignoffPage({ params: Promise.resolve({ signoffId }) }));
/** The receipts dashboard. A trigger binds each audit event to its tenant; here the test does. */
async function dashboard() {
  db.table('guard_receipt_event_bindings').splice(0, Infinity, ...db.table('audit_events').map((row) => ({
    event_id: row.id, event_type: row.event_type, event_created_at: row.created_at,
    receipt_id: row.target_id, tenant_id: 'org_acme', environment: 'production',
  })));
  return loadTenantGuardReceipts({ supabase: db.client as any, tenantId: 'org_acme', environment: 'production' });
}
const sign = (person: Approver, signoffId: string, decision?: 'approved' | 'rejected') => (
  decideWithPasskey(db, { options, decide }, person, signoffId, decision)
);

/** A two-person receipt of which both people were asked. */
async function askBoth(body: object = {}) {
  const receipt = await create(body);
  const asked = await ask(receipt.receipt_id, { approver_ids: [ada.approverId, ben.approverId] });
  expect(asked.status, JSON.stringify(asked)).toBe('pending');
  return { receipt, id: receipt.receipt_id as string, signoffs: asked.signoffs.map((signoff: any) => signoff.signoff_id) as string[] };
}

beforeEach(() => {
  // Who may start a payment is another registry question, tested elsewhere.
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', 'shadow');
  vi.stubEnv('EP_TIER_QUORUM_ENFORCE', undefined);
  db = createMemoryDatabase();
  world.db = db;
  world.reserved.mockReset();
  [ada, ben, cleo] = ['approver:ada', 'approver:ben', 'approver:cleo'].map((name) => enrollApprover(db, 'org_acme', name));
});
afterEach(() => vi.unstubAllEnvs());

describe('a payment that needs two people', () => {
  it('is approved, signed and consumable only after the second approval', async () => {
    const receipt = await create();
    const id = receipt.receipt_id;
    expect(receipt).toMatchObject({ status: 201, signoff_required: true, signoff_tier: 'dual' });

    const asked = await ask(id, { approver_ids: [ada.approverId, ben.approverId] });
    expect(asked).toMatchObject({
      receipt_id: id,
      action_hash: receipt.action_hash,
      approvals_required: 2,
      signoffs: [{ approver_id: ada.approverId }, { approver_id: ben.approverId }],
    });
    const [first, second] = asked.signoffs.map((signoff: any) => signoff.signoff_id);
    expect(await status(id)).toMatchObject({
      receipt_status: 'pending_signoff', approvals_required: 2, approvals_counted: 0, approval_refusal: 'signoff_required',
    });
    expect(await reviewPage(first)).toContain('2 different people must sign this exact action before it can proceed.');

    // The first of two: not approved, not signed, not consumable. 1 of 2.
    expect((await sign(ada, first)).status).toBe(200);
    expect(await status(id)).toMatchObject({
      receipt_status: 'pending_signoff',
      approvals_required: 2,
      approvals_counted: 1,
      approval_refusal: 'dual_authorization_required',
      signoff_key_class: null,
    });
    expect(await evidence(id)).toMatchObject({
      schema_version: 'ep-guard-evidence-v1',
      signed: false,
      document: null,
      signoff: {
        approvals_required: 2,
        approvals_counted: 1,
        approvals: [{ approver_id: ada.approverId, approver_key_class: 'A', decision_evidence: { decision: 'approved' } }],
        approver_id: null,
        recorded_decision: null,
        decision: null,
        approved_at: null,
      },
    });
    expect(await consume(receipt)).toMatchObject({
      status: 403, detail: expect.stringContaining('1 of 2 distinct valid Class-A approvals'),
    });
    expect(await page(id)).toContain('Approvals that count: 1. Required: 2. This action is not approved.');
    expect((await dashboard()).receipts).toMatchObject([{ status: 'pending_signoff', approvals_required: 2, approvals_counted: 1 }]);

    // The second: approved, signed for both, consumable once.
    expect((await sign(ben, second)).status).toBe(200);
    expect(await status(id)).toMatchObject({
      receipt_status: 'approved_pending_consume',
      approvals_required: 2,
      approvals_counted: 2,
      approval_refusal: null,
      signoff_key_class: 'A',
    });
    const signed = await evidence(id);
    expect(signed).toMatchObject({ signed: true, signoff: { recorded_decision: 'approved', approver_id: ada.approverId } });
    const { authorization } = signed.document.payload;
    const [adaEvent, benEvent] = db.events('guard.signoff.approved');
    // What each device signed says so as well: this is one of two signatures.
    expect(adaEvent.after_state.context).toMatchObject({ approver_index: 1, required_approvals: 2 });
    expect(benEvent.after_state.context).toMatchObject({ approver_index: 2, required_approvals: 2 });
    expect(authorization).toMatchObject({
      status: 'approved_pending_consume',
      // The members that existed before describe the first approval.
      approver_id: ada.approverId,
      approved_at: adaEvent.created_at,
      approver_key_class: 'A',
      approvals_required: 2,
      approvals: [
        { approver_id: ada.approverId, approved_at: adaEvent.created_at, approver_key_class: 'A' },
        { approver_id: ben.approverId, approved_at: benEvent.created_at, approver_key_class: 'A' },
      ],
    });
    expect(authorization).not.toHaveProperty('quorum_policy');
    expect(await page(id)).toContain('Approvals that count: 2. Required: 2. The requirement is met.');
    expect((await dashboard()).receipts).toMatchObject([{ status: 'approved_pending_consume', approvals_required: 2, approvals_counted: 2 }]);

    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
    expect(await status(id)).toMatchObject({ receipt_status: 'consumed', approvals_counted: 2 });
    const consumed = await evidence(id);
    expect(consumed.document.payload.authorization).toMatchObject({ status: 'consumed', approvals_required: 2, approvals: [{}, {}] });

    // Every reader in the repository accepts the added members.
    for (const { document, public_key: key } of [signed, consumed]) {
      expect(verifyReceipt(document, key).valid).toBe(true);
      expect((await verifyReceiptInBrowser(document, key)).valid).toBe(true);
      // The used approval stays readable. Nothing that runs an action takes it again.
      const options = { trustedKeys: [key], audience: 'ep:org:org_acme:production', maxAgeSec: null } as any;
      expect(verifyEmiliaReceipt(document, options)).toMatchObject(document === consumed.document
        ? { ok: false, reason: 'approval_already_consumed' } : { ok: true });
      expect(verifyEmiliaReceipt(document, { ...options, allowConsumedApproval: true })).toMatchObject({ ok: true });
      const altered = structuredClone(document);
      altered.payload.authorization.approvals.pop();
      expect(verifyReceipt(altered, key).valid).toBe(false);
    }
  });

  it('refuses a request that names only one person, and records nothing', async () => {
    const { receipt_id: id } = await create();
    for (const body of [{}, { approver_id: ada.approverId }, { approver_ids: [] }, { approver_ids: [ada.approverId] }]) {
      const refused = await ask(id, body);
      expect(refused).toMatchObject({ status: 422, detail: expect.stringContaining('two different people') });
      expect(refused.type).toContain('two_approvers_required');
    }
    expect(db.events('guard.signoff.requested')).toEqual([]);
  });

  it.each([
    ['the same person twice', ['approver:ada', 'approver:ada'], 422, 'approvers_not_distinct'],
    ['one person in two spellings', ['approver:ada', 'Approver:ADA'], 422, 'approvers_not_distinct'],
    ['the creator of the receipt', ['approver:ada', AGENT], 422, 'self_approval_forbidden'],
    ['three people', ['approver:ada', 'approver:ben', 'approver:cleo'], 422, 'two_approvers_required'],
    ['a name that is no approver id', ['approver:ada', 'a b'], 400, 'invalid_approver_ids'],
    ['something other than a list', 'approver:ada', 400, 'invalid_approver_ids'],
  ])('refuses %s', async (_label, approverIds, code, name) => {
    const { receipt_id: id } = await create();
    const refused = await ask(id, { approver_ids: approverIds });
    expect(refused.status).toBe(code);
    expect(refused.type).toContain(name);
    expect(db.events('guard.signoff.requested')).toEqual([]);
  });

  it('refuses approver_id beside approver_ids instead of choosing one of them', async () => {
    const { receipt_id: id } = await create();
    const refused = await ask(id, { approver_id: 'approver:cleo', approver_ids: ['approver:ada', 'approver:ben'] });
    expect(refused).toMatchObject({ status: 400 });
    expect(refused.type).toContain('ambiguous_approvers');
  });

  it('records one pair of requests when two calls arrive together, whoever they name', async () => {
    const { receipt_id: id } = await create();
    const answers = await Promise.all([
      ask(id, { approver_ids: [ada.approverId, ben.approverId] }),
      ask(id, { approver_ids: [cleo.approverId, ada.approverId] }),
    ]);
    expect(answers.map(({ status: code }) => code).sort()).toEqual([409, 'pending']);
    // guard_signoff_request_once has one place for a request without a quorum
    // approver. The first of a pair always takes it, so no second call fits.
    const [first, second, ...others] = db.events('guard.signoff.requested').map((row) => row.after_state);
    expect(first.quorum).toEqual({ required: 2 });
    expect(second.quorum).toEqual({ required: 2, approver_id: second.approver_id });
    expect(others).toEqual([]);
    expect(await ask(id, { approver_ids: [ada.approverId, ben.approverId] })).toMatchObject({ status: 409 });
  });

  it('does not let the first person answer for the second', async () => {
    const { id, signoffs: [first, second] } = await askBoth();
    expect((await sign(ada, first)).status).toBe(200);
    expect((await sign(ada, second)).body.type).toContain('approver_mismatch');
    expect((await sign({ ...ada, approverId: ben.approverId }, second)).body.type).toContain('credential_not_enrolled');
    expect(await status(id)).toMatchObject({ receipt_status: 'pending_signoff', approvals_counted: 1 });
  });

  it('is rejected when either person rejects, whatever the other did', async () => {
    const { receipt, id, signoffs: [first, second] } = await askBoth();
    await sign(ada, first);
    expect((await sign(ben, second, 'rejected')).status).toBe(200);
    expect(await status(id)).toMatchObject({ receipt_status: 'rejected', approval_refusal: 'signoff_rejected', signoff_key_class: 'A' });
    expect(await evidence(id)).toMatchObject({
      signed: false, signoff: { recorded_decision: 'denied', decision: 'denied', approver_id: ben.approverId, approved_at: null },
    });
    expect((await consume(receipt)).type).toContain('signoff_rejected');
    expect(await page(id)).toContain('A named approver rejected this action.');
  });

  it.each([
    ['key', 'credential' as const],
    ['authority', 'authority' as const],
  ])('counts nobody whose %s was revoked before the consumption, and keeps them after it', async (_label, registryRow) => {
    const { receipt, id, signoffs: [first, second] } = await askBoth();
    await sign(ada, first);
    await sign(ben, second);
    ben[registryRow].revoked_at = new Date().toISOString();
    expect(await status(id)).toMatchObject({ receipt_status: 'pending_signoff', approvals_counted: 1 });
    expect(await evidence(id)).toMatchObject({ signed: false });
    expect((await consume(receipt)).type).toContain('dual_authorization_required');

    ben[registryRow].revoked_at = null;
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
    ben[registryRow].revoked_at = new Date(Date.now() + 1).toISOString();
    expect(await status(id)).toMatchObject({ receipt_status: 'consumed', approvals_counted: 2 });
    expect((await evidence(id)).document.payload.authorization.approvals).toHaveLength(2);
  });

  it('finds the authority of each person, however many grants the other one holds', async () => {
    // One new grant a day for Ada, each valid for a few hours; Ben has one old one.
    const day = 24 * 3_600_000;
    const { authority_id: _id, valid_from: _from, valid_to: _to, ...grant } = ada.authority;
    db.insert('authorities', Array.from({ length: 300 }, (_, i) => ({
      ...grant,
      authority_id: `daily:${i}`,
      valid_from: new Date(Date.now() - i * day - 3_600_000).toISOString(),
      valid_to: new Date(Date.now() - i * day + 3_600_000).toISOString(),
    })));
    const { receipt, id, signoffs: [first, second] } = await askBoth();
    await sign(ada, first);
    await sign(ben, second);
    expect(await status(id)).toMatchObject({ receipt_status: 'approved_pending_consume', approvals_counted: 2 });
    expect((await dashboard()).receipts).toMatchObject([{ status: 'approved_pending_consume', approvals_counted: 2 }]);
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
  });

  it.each(['approver_credentials', 'authorities'])('claims nothing while the registry (%s) cannot be read', async (table) => {
    const { receipt, id, signoffs: [first, second] } = await askBoth();
    await sign(ada, first);
    await sign(ben, second);
    db.outages.add(table);
    expect(await status(id)).toMatchObject({
      receipt_status: 'pending_signoff', approval_refusal: 'approver_registry_unavailable',
    });
    expect(await evidence(id)).toMatchObject({ schema_version: 'ep-guard-evidence-v1', signed: false });
    expect(await dashboard()).toMatchObject({ receipts: [], error: 'Approver registry unavailable.' });
    expect(await page(id)).toContain('The approver registry cannot be read right now');
    expect(await page(id)).not.toContain('This action is not approved');
    expect((await consume(receipt)).status).toBeGreaterThanOrEqual(403);
  });
});

describe('EP_TIER_QUORUM_ENFORCE=false', () => {
  beforeEach(() => vi.stubEnv('EP_TIER_QUORUM_ENFORCE', 'false'));

  it('lets one person be asked and consume accept one, but never calls that approved or signs it', async () => {
    const receipt = await create();
    const id = receipt.receipt_id;
    const asked = await ask(id, { approver_id: ada.approverId });
    expect(asked).toMatchObject({ status: 'pending', approver_id: ada.approverId });
    await sign(ada, asked.signoff_id);
    // The only person asked is still one of two, and that is what is signed.
    expect(db.events('guard.signoff.approved')[0].after_state.context).toMatchObject({ approver_index: 1, required_approvals: 2 });
    expect(await status(id)).toMatchObject({ receipt_status: 'pending_signoff', approvals_required: 2, approvals_counted: 1 });
    expect(await evidence(id)).toMatchObject({ signed: false, signoff: { approvals_required: 2, approvals_counted: 1 } });

    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
    // That it was consumed is a fact of the log. It is no reason to sign.
    expect(await status(id)).toMatchObject({ receipt_status: 'consumed', approvals_required: 2, approvals_counted: 1 });
    expect(await evidence(id)).toMatchObject({ signed: false, document: null });
  });

  it('still takes two people, and signs once both approved', async () => {
    const { receipt, id, signoffs: [first, second] } = await askBoth();
    await sign(ada, first);
    expect(await evidence(id)).toMatchObject({ signed: false });
    await sign(ben, second);
    expect((await evidence(id)).document.payload.authorization).toMatchObject({ approvals_required: 2, approvals: [{}, {}] });
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
  });
});

describe('a quorum', () => {
  const threeOfThree = () => ({
    mode: 'threshold',
    required: 3,
    distinct_humans: true,
    approvers: [ada, ben, cleo].map(({ approverId }) => ({ role: 'approver', approver: approverId })),
  });

  it.each([
    ['a payment above the two-person amount', {}],
    ['an action the policy alone would allow', { action_type: 'beneficiary_creation', amount: undefined, currency: undefined }],
  ])('is not approved by some of its members (%s)', async (_label, action) => {
    const policy = threeOfThree();
    const receipt = await create({ ...action, quorum_policy: policy });
    const id = receipt.receipt_id;
    // Nobody has been asked yet, let alone approved.
    expect(await status(id)).toMatchObject({ receipt_status: 'pending_signoff', approvals_required: 3, approvals_counted: 0 });
    expect(await evidence(id)).toMatchObject({ signed: false });

    const { signoffs } = await ask(id, {});
    for (const [index, person] of [ada, ben, cleo].entries()) {
      expect(await status(id)).toMatchObject({ receipt_status: 'pending_signoff', approvals_required: 3, approvals_counted: index });
      expect(await evidence(id)).toMatchObject({ signed: false, signoff: { recorded_decision: null, approvals_counted: index } });
      expect((await consume(receipt)).type).toContain('quorum_not_satisfied');
      expect((await sign(person, signoffs[index].signoff_id)).status).toBe(200);
    }
    expect(await status(id)).toMatchObject({ receipt_status: 'approved_pending_consume', approvals_counted: 3 });
    expect(db.events('guard.signoff.approved').map(({ after_state: { context } }) => context)).toMatchObject(
      [1, 2, 3].map((place) => ({ approver_index: place, required_approvals: 3 })),
    );
    const signed = await evidence(id);
    expect(signed.document.payload.authorization).toMatchObject({
      approver_id: ada.approverId,
      approvals_required: 3,
      approvals: [ada, ben, cleo].map(({ approverId }) => ({ approver_id: approverId, approver_key_class: 'A' })),
      quorum_policy: policy,
    });
    expect(verifyReceipt(signed.document, signed.public_key).valid).toBe(true);
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
  });

  it('cannot ask for fewer people than the amount requires', async () => {
    const quorumOfOne = { mode: 'threshold', required: 1, approvers: [{ role: 'approver', approver: ada.approverId }] };
    for (const policy of [quorumOfOne, { ...quorumOfOne, required: '2' }, { ...quorumOfOne, required: undefined }]) {
      const refused = await create({ quorum_policy: policy });
      expect(refused.status).toBe(422);
      expect(refused.type).toContain('quorum_policy_below_tier');
    }
    expect(db.events('guard.trust_receipt.created')).toEqual([]);
    const observed = await create({ quorum_policy: quorumOfOne, enforcement_mode: 'observe' });
    expect(observed).toMatchObject({ status: 201, decision: 'observe' });
    db.table('audit_events').length = 0;

    // A receipt that already carries one is consumed as before, but never signed.
    const receipt = await create({ quorum_policy: { ...quorumOfOne, required: 2, approvers: [...quorumOfOne.approvers, { role: 'approver', approver: ben.approverId }] } });
    db.events('guard.trust_receipt.created')[0].after_state.quorum_policy = quorumOfOne;
    const { signoffs } = await ask(receipt.receipt_id, {});
    await sign(ada, signoffs[0].signoff_id);
    expect(await status(receipt.receipt_id)).toMatchObject({ receipt_status: 'pending_signoff', approvals_required: 2, approvals_counted: 1 });
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
    expect(await evidence(receipt.receipt_id)).toMatchObject({ signed: false });
  });
});

describe('a quorum for an amount that needs two different people', () => {
  const roster = (...names: string[]) => ({
    mode: 'threshold', required: 2, approvers: names.map((approver) => ({ role: 'approver', approver })),
  });

  it.each([
    ['one person in two spellings', ['approver:ada', 'Approver:ADA']],
    ['one of three people in two spellings', ['approver:ada', 'approver:ben', 'APPROVER:ada']],
    ['the creator in another spelling', ['approver:ada', 'approver:ben', 'Agent:Treasury']],
  ])('is refused when its roster names %s', async (_label, names) => {
    const refused = await create({ quorum_policy: roster(...names) });
    expect(refused.status).toBe(422);
    expect(refused.type).toContain('approvers_not_distinct');
    expect(db.events('guard.trust_receipt.created')).toEqual([]);
  });

  it('still takes a standing roster with the creator on it, and a roster for a smaller amount', async () => {
    const standing = await create({ quorum_policy: roster('approver:ada', 'approver:ben', AGENT) });
    expect(standing.status).toBe(201);
    const { signoffs } = await ask(standing.receipt_id, {});
    await sign(ada, signoffs[0].signoff_id);
    await sign(ben, signoffs[1].signoff_id);
    expect(await consume(standing)).toMatchObject({ status: 'consumed' });
    expect(await create({ amount: 82_000, quorum_policy: roster('approver:ada', 'approver:ben') })).toMatchObject({ status: 201 });
    // Whoever asks for two people gets two people, whatever the amount is.
    expect(await create({ amount: 82_000, quorum_policy: roster('approver:ada', 'Approver:ADA') })).toMatchObject({ status: 422 });
  });

  it('does not count one person twice for a receipt that already names them twice', async () => {
    const secondEnrolment = enrollApprover(db, 'org_acme', 'Approver:ADA');
    const receipt = await create({ quorum_policy: roster('approver:ada', 'approver:ben') });
    const stored = db.events('guard.trust_receipt.created')[0].after_state;
    stored.quorum_policy = roster('approver:ada', 'Approver:ADA');
    const { signoffs } = await ask(receipt.receipt_id, {});
    await sign(ada, signoffs[0].signoff_id);
    await sign(secondEnrolment, signoffs[1].signoff_id);
    expect(await status(receipt.receipt_id)).toMatchObject({
      receipt_status: 'pending_signoff', approvals_required: 2, approvals_counted: 1, approval_refusal: 'dual_authorization_required',
    });
    expect(await evidence(receipt.receipt_id)).toMatchObject({ signed: false });
  });
});

describe('a receipt that needs one person', () => {
  it('works as before and says one of one', async () => {
    const receipt = await create({ amount: 82_000 });
    const id = receipt.receipt_id;
    expect(receipt.signoff_tier).toBe('single');
    expect((await ask(id, { approver_ids: [ada.approverId, ben.approverId] })).type).toContain('one_approver_required');
    const asked = await ask(id, { approver_id: ada.approverId });
    expect(asked).toMatchObject({ status: 'pending', approver_id: ada.approverId });
    expect(asked).not.toHaveProperty('signoffs');
    expect(await status(id)).toMatchObject({ receipt_status: 'pending_signoff', approvals_required: 1, approvals_counted: 0 });
    expect(await reviewPage(asked.signoff_id)).toContain('A named human must sign this exact action before it can proceed.');

    await sign(ada, asked.signoff_id);
    expect(db.events('guard.signoff.approved')[0].after_state.context).toMatchObject({ approver_index: 1, required_approvals: 1 });
    expect(await status(id)).toMatchObject({ receipt_status: 'approved_pending_consume', approvals_required: 1, approvals_counted: 1, signoff_key_class: 'A' });
    const signed = await evidence(id);
    expect(signed.signoff).toMatchObject({ recorded_decision: 'approved', decision: 'approved', approver_id: ada.approverId });
    expect(signed.document.payload.authorization).toMatchObject({
      approver_id: ada.approverId, approver_key_class: 'A', approvals_required: 1, approvals: [{ approver_id: ada.approverId }],
    });
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
  });

  it('is not called approved, or signed, for an approver consume would refuse', async () => {
    const receipt = await create({ amount: 82_000 });
    const { signoff_id: signoff } = await ask(receipt.receipt_id, { approver_id: ada.approverId });
    await sign(ada, signoff);
    ada.authority.revoked_at = new Date().toISOString();
    expect(await status(receipt.receipt_id)).toMatchObject({ receipt_status: 'pending_signoff', approvals_counted: 0, approval_refusal: 'authority_invalid' });
    expect(await evidence(receipt.receipt_id)).toMatchObject({ signed: false });
    expect((await consume(receipt)).type).toContain('authority_invalid');
  });
});

describe('an approver whose grant has a limit', () => {
  const limit = (person: Approver, amount: number | null, currency = 'USD') => (
    Object.assign(person.authority, { max_amount_usd: amount, currency })
  );
  /** Ada is asked alone and approves. */
  async function approvedByAda(action: object) {
    const receipt = await create(action);
    const { signoff_id: signoff } = await ask(receipt.receipt_id, { approver_id: ada.approverId });
    expect((await sign(ada, signoff)).status).toBe(200);
    return receipt;
  }

  it.each([
    { amount: 82_000, max: 82_000 },
    { amount: 82_000, max: 82_000.01 },
    { amount: 82_000.5, max: 82_000.5 },
    { amount: 82_000.5, max: 100_000 },
    { amount: 82_000.5, max: null },
    { amount: 82_000, max: 81_999, refused: 'over_ceiling' },
    { amount: 82_000, max: 81_999.99, refused: 'over_ceiling' },
    { amount: 82_000.5, max: 82_000.49, refused: 'over_ceiling' },
    // As text, "82000.5" sorts before "9000.75".
    { amount: 82_000.5, max: 9_000.75, refused: 'over_ceiling' },
    { amount: 82_000, max: 0, refused: 'over_ceiling' },
    { amount: 82_000, currency: 'EUR', max: 100_000, refused: 'currency_mismatch' },
    { amount: 82_000, currency: 'EUR', max: 100_000, limitCurrency: 'EUR' },
  ])('decides alone about $amount $currency with a limit of $max $limitCurrency: $refused', async ({ amount, currency = 'USD', max, limitCurrency = 'USD', refused }) => {
    const receipt = await approvedByAda({ amount, currency });
    limit(ada, max, limitCurrency);
    const { receipt_id: id } = receipt;
    expect(await status(id)).toMatchObject(refused
      ? { receipt_status: 'pending_signoff', approvals_counted: 0, approval_refusal: 'authority_invalid' }
      : { receipt_status: 'approved_pending_consume', approvals_counted: 1, approval_refusal: null });
    expect(await evidence(id)).toMatchObject({ signed: !refused });
    expect(await consume(receipt)).toMatchObject(refused
      ? { status: 403, detail: `Approver authority check failed: ${refused}` }
      : { status: 'consumed' });
  });

  it('does not cover an action that states no amount', async () => {
    const receipt = await approvedByAda({ action_type: 'beneficiary_creation', amount: undefined, currency: undefined, quorum_policy: undefined, risk_flags: ['new_destination'] });
    limit(ada, 1_000_000);
    expect(await consume(receipt)).toMatchObject({ status: 403, detail: expect.stringContaining('amount_or_ceiling_unprovable') });
    limit(ada, null);
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
  });

  it('is covered by any one grant that fits, and otherwise told about the one that comes closest', async () => {
    const receipt = await approvedByAda({ amount: 82_000 });
    limit(ada, 50_000);
    const { id: _id, ...grant } = ada.authority;
    const other = { ...grant, authority_id: 'authority:ada:2', valid_from: '2026-02-01T00:00:00.000Z', max_amount_usd: null };
    db.insert('authorities', { ...other, action_scopes: ['policy_rollout'] });
    expect((await consume(receipt)).detail).toContain('over_ceiling');
    db.insert('authorities', { ...other, authority_id: 'authority:ada:3', max_amount_usd: 82_000 });
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
  });

  it('does not count as the second of two people, and is named', async () => {
    const { receipt, id, signoffs: [first, second] } = await askBoth();
    await sign(ada, first);
    await sign(ben, second);
    limit(ben, 1_000_000);
    expect(await status(id)).toMatchObject({ receipt_status: 'pending_signoff', approvals_counted: 1 });
    const refused = await consume(receipt);
    expect(refused).toMatchObject({ status: 403, detail: expect.stringContaining('1 of 2') });
    expect(refused.detail).toContain('not counted: approver:ben (over_ceiling)');
    limit(ben, 5_000_000);
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
  });

  it('does not fill a seat of a quorum, which others can still fill', async () => {
    const receipt = await create({
      amount: 82_000,
      quorum_policy: {
        mode: 'threshold', required: 2, distinct_humans: true,
        approvers: [ada, ben, cleo].map(({ approverId }) => ({ role: 'approver', approver: approverId })),
      },
    });
    const { signoffs } = await ask(receipt.receipt_id, {});
    await sign(ada, signoffs[0].signoff_id);
    await sign(ben, signoffs[1].signoff_id);
    limit(ada, 250);
    const refused = await consume(receipt);
    expect(refused.type).toContain('quorum_not_satisfied');
    expect(refused.detail).toContain('not counted: approver:ada (over_ceiling)');
    expect((await sign(cleo, signoffs[2].signoff_id)).status).toBe(200);
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
  });

  it.each([
    ['alone', { amount: 82_000 }, (id: string) => ask(id, { approver_id: ada.approverId })],
    ['as one of two people', {}, (id: string) => ask(id, { approver_ids: [ada.approverId, ben.approverId] })],
    ['in a quorum', {
      amount: 82_000,
      quorum_policy: { mode: 'threshold', required: 1, approvers: [{ role: 'approver', approver: 'approver:ada' }] },
    }, (id: string) => ask(id, {})],
  ])('is told before signing, %s, and can still reject', async (_label, action, request) => {
    limit(ada, 250);
    const receipt = await create(action);
    const asked = await request(receipt.receipt_id);
    const signoff = asked.signoffs?.[0].signoff_id ?? asked.signoff_id;
    const refused = await sign(ada, signoff);
    expect(refused).toMatchObject({ status: 403, body: { detail: expect.stringContaining('(over_ceiling)') } });
    expect(refused.body.type).toContain('authority_invalid');
    expect(db.table('webauthn_challenges')).toEqual([]);
    expect(db.events('guard.signoff.approved')).toEqual([]);

    expect((await sign(ada, signoff, 'rejected')).status).toBe(200);
    expect(await status(receipt.receipt_id)).toMatchObject({ receipt_status: 'rejected' });
  });

  it('may sign while the registry cannot be read, because consume decides', async () => {
    const receipt = await create({ amount: 82_000 });
    const { signoff_id: signoff } = await ask(receipt.receipt_id, { approver_id: ada.approverId });
    db.outages.add('authorities');
    expect((await sign(ada, signoff)).status).toBe(200);
    expect(await consume(receipt)).toMatchObject({ status: 403 });
  });

  it('keeps what was consumed when the limit is lowered later', async () => {
    const { receipt, id, signoffs: [first, second] } = await askBoth();
    limit(ada, 5_000_000);
    limit(ben, 5_000_000);
    await sign(ada, first);
    await sign(ben, second);
    expect(await consume(receipt)).toMatchObject({ status: 'consumed' });
    limit(ada, 250);
    limit(ben, 250);
    expect(await status(id)).toMatchObject({ receipt_status: 'consumed', approvals_counted: 2 });
    expect((await evidence(id)).document.payload.authorization.approvals).toHaveLength(2);
  });
});

describe('the Cloud approval endpoint', () => {
  const KEY = 'ept_live_acme';
  const payment = {
    payment_reference: 'payment:invoice-1842',
    amount: 5_000_000,
    currency: 'USD',
    counterparty_name: 'Acme Medical Supply',
    payment_destination_hash: `sha256:${'d'.repeat(64)}`,
    approver_id: 'approver:ada',
  };
  const request = async (body: object) => {
    const response = await requestApproval(jsonRequest({ ...payment, ...body }, KEY) as any);
    return { boundary: response.headers.get('x-emilia-approval-boundary'), ...(await answer(response)) };
  };
  const list = async () => (await answer(await listApprovals(jsonRequest(null, KEY, 'GET') as any)));

  it('asks both people for a large payment and lists one of two as pending', async () => {
    const asked = await request({ second_approver_id: ben.approverId });
    const [first, second] = asked.reviews;
    expect(asked).toMatchObject({
      status: 'pending',
      approvals_required: 2,
      approvals_counted: 0,
      reviews: [
        { approver_id: ada.approverId, review_path: `/signoff/${first.signoff_id}` },
        { approver_id: ben.approverId, review_path: `/signoff/${second.signoff_id}` },
      ],
      // The members that existed before describe the first person.
      approver_id: ada.approverId,
      signoff_id: first.signoff_id,
      review_path: first.review_path,
    });
    expect((await list()).approvals).toMatchObject([{ status: 'pending', approvals_required: 2, approvals_counted: 0 }]);

    await sign(ada, first.signoff_id);
    const half = await list();
    expect(half.summary).toMatchObject({ pending: 1, approved: 0 });
    expect(half.approvals).toMatchObject([{
      status: 'pending',
      approvals_required: 2,
      approvals_counted: 1,
      decision_at: null,
      // The person still to decide.
      approver_id: ben.approverId,
      review_path: second.review_path,
      reviews: [{ approver_id: ada.approverId, decision: 'approved' }, { approver_id: ben.approverId, decision: null }],
    }]);
    expect(half.authority_inbox).toMatchObject([{ state: 'WAITING_FOR_APPROVER', approvals_required: 2, approvals_counted: 1 }]);
    const consumeOnce = async () => answer(await consumeApproval(
      jsonRequest({ action_hash: asked.action_hash }, KEY) as any, at(asked.receipt_id),
    ));
    expect((await consumeOnce()).type).toContain('dual_authorization_required');

    await sign(ben, second.signoff_id);
    const complete = await list();
    expect(complete.summary).toMatchObject({ pending: 0, approved: 1 });
    expect(complete.approvals).toMatchObject([{
      status: 'approved', approvals_counted: 2, decision_at: db.events('guard.signoff.approved')[1].created_at,
    }]);
    expect(await consumeOnce()).toMatchObject({ status: 'consumed' });
    expect((await list()).approvals).toMatchObject([{ status: 'consumed', approvals_counted: 2 }]);
  });

  it.each([
    ['no second person', {}, 422, 'second_approver_required'],
    ['the same person twice', { second_approver_id: 'approver:ada' }, 422, 'approvers_not_distinct'],
    ['one person in two spellings', { second_approver_id: 'APPROVER:ada' }, 422, 'approvers_not_distinct'],
    ['a second name that is no approver id', { second_approver_id: 'a b' }, 400, 'invalid_second_approver_id'],
    ['a second person for a one-person amount', { amount: 82_000, second_approver_id: 'approver:ben' }, 422, 'second_approver_not_applicable'],
  ])('refuses %s before anything is created', async (_label, body, code, name) => {
    for (const enforced of ['true', 'false']) {
      vi.stubEnv('EP_TIER_QUORUM_ENFORCE', enforced);
      expect(await request(body)).toMatchObject({ status: code, code: name, boundary: 'not-entered' });
    }
    expect(db.table('audit_events')).toEqual([]);
  });

  it('keeps asking one person for a smaller payment', async () => {
    const asked = await request({ amount: 82_000 });
    expect(asked).toMatchObject({ status: 'pending', approver_id: ada.approverId, approvals_required: 1 });
    expect(asked.reviews).toEqual([{ approver_id: ada.approverId, signoff_id: asked.signoff_id, review_path: asked.review_path }]);
    await sign(ada, asked.signoff_id);
    expect((await list()).approvals).toMatchObject([{ status: 'approved', approvals_required: 1, approvals_counted: 1 }]);
  });

  it('lists a hundred two-person payments completely', async () => {
    const asked = await request({ second_approver_id: ben.approverId });
    await sign(ada, asked.reviews[0].signoff_id);
    await sign(ben, asked.reviews[1].signoff_id);
    await answer(await consumeApproval(jsonRequest({ action_hash: asked.action_hash }, KEY) as any, at(asked.receipt_id)));
    // The transaction records one more event than the stand-in does.
    db.insert('audit_events', {
      event_type: 'guard.trust_receipt.consume_validity_checked', target_type: 'trust_receipt', target_id: asked.receipt_id, after_state: {},
    });
    const timeline = db.table('audit_events').slice();
    expect(timeline).toHaveLength(7);
    for (let copy = 1; copy < 100; copy += 1) {
      const receiptId = `tr_${String(copy).padStart(32, '0')}`;
      db.table('audit_events').push(...timeline.map((row) => ({ ...row, target_id: receiptId })));
    }
    const { approvals, summary } = await list();
    expect(summary).toEqual({ pending: 0, approved: 0, rejected: 0, expired: 0, consumed: 100 });
    expect(approvals.every((approval: any) => approval.approvals_counted === 2)).toBe(true);
  });

  it('shows no list at all while it cannot tell which approvals count', async () => {
    const asked = await request({ amount: 82_000 });
    await sign(ada, asked.signoff_id);
    db.outages.add('authorities');
    expect(await list()).toMatchObject({ status: 503 });
  });

  it('refuses a two-person payment in an acquisition request before reserving it', async () => {
    const material = {
      action_type: 'payment.release',
      amount_usd: 5_000_000,
      currency: 'USD',
      payment_instruction_id: 'payment:invoice-1842',
      beneficiary_account_hash: payment.payment_destination_hash,
      counterparty_name: 'Acme Medical Supply',
    };
    const identity = buildPaymentReleaseActionIdentity(material);
    if (!identity.ok) throw new Error(identity.detail);
    const action = { ...material, action_caid: identity.actionCaid };
    const refused = await answer(await acquireApproval(jsonRequest({
      flow: 'EP-APPROVAL-v1',
      challenge: { action: 'payment.release', action_hash: approvalActionHash(action), required_fields: [...APPROVAL_REQUIRED_FIELDS] },
      action,
      approver_id: ada.approverId,
      idempotency_key: 'idem_0123456789abcdef',
    }, KEY) as any));
    expect(refused).toMatchObject({
      status: 422, code: 'second_approver_required', detail: expect.stringContaining('POST /api/cloud/approvals'),
    });
    expect(world.reserved).not.toHaveBeenCalled();
    expect(db.table('audit_events')).toEqual([]);
  });
});
