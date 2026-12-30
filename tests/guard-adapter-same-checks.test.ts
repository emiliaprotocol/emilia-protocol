// SPDX-License-Identifier: Apache-2.0
//
// The finance and government prechecks ask what POST /api/v1/trust-receipts asks: the
// caller's authority in the registry, the organization's quorum template and a supplied
// quorum. Every adapter address is called next to the main endpoint, on the same
// database, for the same action, and has to give the same answer. Only a key that the
// server issued as a self-serve pilot may observe without an authority entry, and what
// it gets can never be approved, signed or consumed.

import crypto from 'node:crypto';
import { readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { registryWithGrant } from './helpers/authority-registry-rows.js';
import { createMemoryDatabase, decideWithPasskey, enrollApprover, type MemoryDatabase } from './helpers/guard-approval-world.js';

const world = vi.hoisted(() => ({ db: null as any }));

vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => world.db.client }));
// Whose key it is comes from the database. The key check itself is the real one.
vi.mock('@supabase/supabase-js', () => ({ createClient: () => world.db.client }));
vi.mock('@/lib/rate-limit', () => ({ checkRateLimit: async () => ({ allowed: true }), getClientIP: () => '203.0.113.7' }));
vi.mock('@/lib/logger.js', () => ({ logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() } }));

import { POST as createReceipt } from '../app/api/v1/trust-receipts/route.js';
import { POST as consumeReceipt } from '../app/api/v1/trust-receipts/[receiptId]/consume/route.js';
import { GET as readEvidence } from '../app/api/v1/trust-receipts/[receiptId]/evidence/route.js';
import { POST as attestExecution } from '../app/api/v1/trust-receipts/[receiptId]/execution/route.js';
import { POST as requestSignoff } from '../app/api/v1/signoffs/request/route.js';
import { POST as approve } from '../app/api/v1/signoffs/[signoffId]/approve/route.js';
import { POST as reject } from '../app/api/v1/signoffs/[signoffId]/reject/route.js';
import { POST as options } from '../app/api/v1/signoffs/[signoffId]/webauthn-options/route.js';
import { POST as decide } from '../app/api/v1/signoffs/[signoffId]/approve-webauthn/route.js';
import { POST as requestApproval } from '../app/api/cloud/approvals/route.js';
import { POST as consumeApproval } from '../app/api/cloud/approvals/[receiptId]/consume/route.js';
import { GET as pilotReport } from '../app/api/pilot/sandbox/report/route.js';

const ORG = 'org_1';
const AGENT = 'agent_1';
const PILOT = 'ep_entity_pilot';
const ORIGIN = 'https://www.emiliaprotocol.ai';

/** Every adapter: what it needs besides the states, and the action type it stands for. */
const ADAPTERS: Record<string, [Record<string, unknown>, string]> = {
  'fin/beneficiary-creation': [{ beneficiary_id: 'ben_1' }, 'beneficiary_creation'],
  'fin/payment-release': [{ payment_instruction_id: 'pay_1', amount: 10_000, currency: 'USD' }, 'large_payment_release'],
  'fin/vendor-bank-change': [{ vendor_id: 'vendor_1' }, 'vendor_bank_account_change'],
  'gov/benefit-address-change': [{ recipient_id: 'rec_1' }, 'benefit_address_change'],
  'gov/benefit-bank-change': [{ recipient_id: 'rec_1' }, 'benefit_bank_account_change'],
  'gov/caseworker-override': [{ case_id: 'case_1' }, 'caseworker_override'],
  'gov/disbursement-release': [{ payment_instruction_id: 'pay_1', amount: 10_000, currency: 'USD' }, 'gov.disbursement_release'],
  'gov/eligibility-override': [{ case_id: 'case_1' }, 'gov.eligibility_override'],
  'gov/grant-disbursement': [{ grant_id: 'grant_1', amount: 10_000, currency: 'USD' }, 'gov.grant_disbursement'],
  'gov/provider-enrollment-change': [{ provider_id: 'npi_1' }, 'gov.provider_enrollment_change'],
  'gov/vendor-payment-destination-change': [{ vendor_id: 'vendor_1' }, 'gov.vendor_payment_destination_change'],
};
const NAMES = Object.keys(ADAPTERS);
const STATES = { before_state: { status: 'before' }, after_state: { status: 'after' } };

let db: MemoryDatabase;

const request = (path: string, key: string | null, body?: unknown, method = 'POST') => new Request(`${ORIGIN}${path}`, {
  method,
  headers: { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) },
  ...(method === 'GET' ? {} : { body: JSON.stringify(body) }),
}) as any;
const answer = async (response: Response): Promise<any> => {
  const body = await response.json();
  return { ...body, status: response.status, code: String(body.type ?? body.code ?? '').split('/').at(-1) };
};
/** Send exactly this body. */
const toAdapter = async (name: string, body: unknown, key: string | null) => {
  const [area, adapter] = name.split('/');
  const { POST } = await import(`../app/api/v1/adapters/${area}/${adapter}/precheck/route.ts`);
  return answer(await POST(request(`/api/v1/adapters/${name}/precheck`, key, body)));
};
const toMain = async (body: unknown, key: string | null) => answer(await createReceipt(request('/api/v1/trust-receipts', key, body)));
/** Send the adapter's action, with changes, to the adapter or to the main endpoint. */
const precheck = (name: string, body: object = {}, key: string | null = 'ep_live_agent') => (
  toAdapter(name, { ...STATES, ...ADAPTERS[name][0], ...body }, key)
);
const main = (name: string, body: object = {}, key: string | null = 'ep_live_agent') => {
  const [required, actionType] = ADAPTERS[name];
  return toMain({ ...STATES, ...required, action_type: actionType, target_resource_id: Object.values(required)[0], ...body }, key);
};
/** What the two addresses have to agree on. */
const verdict = ({ status, code, detail, decision, observed_decision: observed, receipt_status: state, signoff_tier: tier, authority }: any) => (
  status < 400
    ? { status, decision, observed: observed ?? null, state, tier: tier ?? null, authority: { ...authority, authority_result_hash: undefined, policy_hash: undefined } }
    : { status, code, detail }
);
const setRegistry = (rows: Record<string, any[]>) => {
  for (const table of ['authorities', 'authority_registry_epoch']) db.table(table).splice(0, Infinity, ...(rows[table] ?? []));
};
const created = () => db.events('guard.trust_receipt.created');
const past = () => new Date(Date.now() - 60_000).toISOString();

beforeEach(() => {
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', undefined);
  vi.stubEnv('EP_TIER_QUORUM_ENFORCE', undefined);
  vi.stubEnv('EP_QUORUM_TEMPLATE_REQUIRED', undefined);
  vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', 'https://db.example.test');
  vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'service-role-key-for-tests');
  db = createMemoryDatabase();
  world.db = db;
  const keys: [string, object, string[]][] = [
    ['ep_live_agent', { entity_id: AGENT, organization_id: ORG }, ['read', 'write']],
    ['ep_live_pilot', { entity_id: PILOT, organization_id: PILOT, metadata: { pilot_sandbox: true, scope: 'observe' } }, ['observe']],
    ['ep_live_old_pilot', {
      entity_id: PILOT, organization_id: PILOT, entity_type: 'agent',
      display_name: 'Pilot · Acme', description: 'Observe-mode pilot sandbox for Acme',
    }, ['observe']],
    // The same entity with every permission: what a route itself says, behind the key's limits.
    ['ep_live_pilot_admin', { entity_id: PILOT, organization_id: PILOT }, ['read', 'write', 'admin']],
    ['ep_live_approver', { entity_id: 'approver:ada', organization_id: PILOT }, ['read', 'write']],
    ['ep_live_reader', { entity_id: AGENT, organization_id: ORG }, ['read']],
    ['ep_live_unbound', { entity_id: 'agent_3', organization_id: null }, ['read', 'write']],
    ['ep_live_revoked', { entity_id: AGENT, organization_id: ORG }, ['read', 'write']],
  ];
  for (const [key, entity, permissions] of keys) {
    db.insert('entities', { id: `id:${key}`, status: 'active', ...entity });
    db.insert('api_keys', {
      key_hash: crypto.createHash('sha256').update(key).digest('hex'), entity_id: `id:${key}`, permissions,
      revoked_at: key === 'ep_live_revoked' ? past() : null,
    });
  }
});
afterEach(() => vi.unstubAllEnvs());

it('covers every finance and government adapter there is', () => {
  const root = resolve(import.meta.dirname, '..', 'app/api/v1/adapters');
  expect(NAMES.toSorted()).toEqual(['fin', 'gov'].flatMap((area) => readdirSync(resolve(root, area)).map((name) => `${area}/${name}`)).toSorted());
});

describe('the caller needs an authority of its own', () => {
  const UNRESOLVED = 'not_admissible:authority_unresolved';
  const SITUATIONS: [string, () => void, string | null][] = [
    ['no registry for the organization', () => setRegistry({}), UNRESOLVED],
    ['a grant for somebody else only', () => setRegistry(registryWithGrant(ORG, 'agent_2')), UNRESOLVED],
    ['a grant from another organization', () => setRegistry(registryWithGrant('org_2', AGENT)), UNRESOLVED],
    ['a registry that cannot be read', () => { setRegistry(registryWithGrant(ORG, AGENT)); db.outages.add('authorities'); }, UNRESOLVED],
    ['a revoked grant', () => setRegistry(registryWithGrant(ORG, AGENT, { revoked_at: past() })), 'not_admissible:authority_revoked_authority'],
    ['an expired grant', () => setRegistry(registryWithGrant(ORG, AGENT, { valid_to: past() })), 'not_admissible:authority_expired_authority'],
    ['a grant for another action', () => setRegistry(registryWithGrant(ORG, AGENT, { action_scopes: ['policy_rollout'] })), 'not_admissible:authority_wrong_scope'],
    ['a valid grant', () => setRegistry(registryWithGrant(ORG, AGENT)), null],
  ];

  describe.each(NAMES)('%s', (name) => {
    it.each(SITUATIONS)('%s', async (_situation, arrange, refusal) => {
      arrange();
      // The mode is the caller's choice, so it opens nothing.
      for (const mode of [{}, { enforcement_mode: 'enforce' }, { enforcement_mode: 'observe' }, { enforcement_mode: 'warn' }, { mode: 'observe' }]) {
        db.table('audit_events').length = 0;
        const asked = await precheck(name, mode);
        const [denied, receipt] = [db.events('guard.authority.denied'), created()];
        if (refusal) {
          expect(asked, JSON.stringify(mode)).toMatchObject({ status: 403, code: refusal });
          expect(receipt).toEqual([]);
          expect(denied).toMatchObject([{ actor_id: AGENT, after_state: { organization_id: ORG, action_type: ADAPTERS[name][1] } }]);
        } else {
          expect(asked, JSON.stringify(asked)).toMatchObject({
            status: 201, authority: { authority_verdict: 'authorized', authority_id: `authority:${AGENT}`, admissibility: 'admissible' },
          });
          expect(denied).toEqual([]);
          // Under the action hash, so under every signature, and in the record.
          expect(asked.canonical_action.authority).toMatchObject({ authority_verdict: 'authorized', authority_id: `authority:${AGENT}` });
          expect(asked.audience).toBe(`ep:org:${ORG}:production`);
          expect(receipt[0].after_state).toMatchObject({
            audience: asked.audience,
            authority_verdict: 'authorized', authority_binding: asked.canonical_action.authority, authority_enforcement: { mode: 'enforce_default' },
          });
        }
        expect(verdict(asked), JSON.stringify(mode)).toEqual(verdict(await main(name, mode)));
      }
    });
  });

  it('a ceiling in the grant is compared with the amount', async () => {
    setRegistry(registryWithGrant(ORG, AGENT, { max_amount_usd: 9_999 }));
    for (const name of ['fin/payment-release', 'gov/disbursement-release', 'gov/grant-disbursement']) {
      expect(await precheck(name)).toMatchObject({ status: 403, code: 'not_admissible:authority_amount_exceeded' });
      expect(verdict(await precheck(name))).toEqual(verdict(await main(name)));
      expect(await precheck(name, { amount: 9_999 })).toMatchObject({ status: 201 });
    }
  });

});

describe('a request that is refused before the registry is asked', () => {
  const REFUSED: [string, number, string, { key?: string | null; body?: object; outage?: string }][] = [
    ['no key', 401, 'missing_key', { key: null }],
    ['an unknown key', 401, 'auth_failed', { key: 'ep_live_nobody' }],
    ['a revoked key', 401, 'auth_failed', { key: 'ep_live_revoked' }],
    ['a key without write permission', 403, 'insufficient_permissions', { key: 'ep_live_reader' }],
    ['an outage of the key service', 503, 'auth_service_unavailable', { outage: 'api_keys' }],
    ['a key without an organization', 403, 'entity_not_org_bound', { key: 'ep_live_unbound' }],
    ['the name of another organization', 403, 'organization_mismatch', { body: { organization_id: 'org_2' } }],
    ['the name of another actor', 403, 'actor_id_mismatch', { body: { actor_id: 'agent_2' } }],
    ['an actor that is not a name', 403, 'actor_id_mismatch', { body: { actor_id: [AGENT] } }],
  ];
  beforeEach(() => setRegistry(registryWithGrant(ORG, AGENT)));
  afterEach(() => expect([...created(), ...db.events('guard.authority.denied')]).toEqual([]));

  describe.each(NAMES)('%s', (name) => {
    it.each(REFUSED)('%s: %i %s', async (_what, status, code, { key = 'ep_live_agent', body = {}, outage }) => {
      if (outage) db.outages.add(outage);
      for (const mode of [{}, { enforcement_mode: 'observe' }]) {
        const asked = await precheck(name, { ...body, ...mode }, key);
        expect(asked, JSON.stringify(asked)).toMatchObject({ status, code });
        expect(verdict(asked)).toEqual(verdict(await main(name, { ...body, ...mode }, key)));
      }
    });

    it('a body that is not an object: 400 invalid_body', async () => {
      for (const body of [null, [], [{}], 'x', 7, true]) {
        const asked = await toAdapter(name, body, 'ep_live_agent');
        expect(asked, JSON.stringify(body)).toMatchObject({ status: 400, code: 'invalid_body' });
        expect(verdict(asked)).toEqual(verdict(await toMain(body, 'ep_live_agent')));
      }
      // Whose key it is comes first, and a missing field before a wrong actor.
      for (const ask of [(body: unknown, key: string) => toAdapter(name, body, key), toMain]) {
        expect(await ask(null, 'ep_live_reader')).toMatchObject({ status: 403, code: 'insufficient_permissions' });
        expect(await ask({ actor_id: 'agent_2' }, 'ep_live_agent')).toMatchObject({ status: 400, code: expect.stringMatching(/^missing_/) });
      }
    });
  });
});

it('a body may repeat the caller', async () => {
  setRegistry(registryWithGrant(ORG, AGENT));
  for (const name of NAMES) {
    expect(await precheck(name, { actor_id: AGENT, organization_id: ORG })).toMatchObject({ status: 201, canonical_action: { actor_id: AGENT } });
  }
});

describe('a self-serve pilot key', () => {
  it.each(NAMES)('%s: observes without a grant, and the receipt says that there is none', async (name) => {
    for (const [registry, detail, authorityVerdict] of [
      [{}, 'registry_unavailable', 'registry_unavailable'],
      [registryWithGrant(PILOT, 'agent_2'), 'no_authority_record', 'unknown_authority'],
    ] as const) {
      db.table('audit_events').length = 0;
      setRegistry(registry);
      const observed = await precheck(name, { enforcement_mode: 'observe' }, 'ep_live_pilot');
      expect(observed, JSON.stringify(observed)).toMatchObject({
        status: 201,
        decision: 'observe',
        receipt_status: 'observed',
        authority: { authority_verdict: authorityVerdict, detail, admissibility: 'observed', authority_id: null },
      });
      expect(created()).toMatchObject([{ after_state: {
        authority_verdict: authorityVerdict,
        authority_detail: detail,
        authority_binding: observed.canonical_action.authority,
        authority_enforcement: { mode: 'shadow', admissibility: 'observed', code: 'authority_unresolved' },
      } }]);
      expect(db.events('guard.authority.denied')).toEqual([]);
    }
  });

  it.each(NAMES)('%s: a grant that says no still says no, and so does a registry that cannot be read', async (name) => {
    for (const [arrange, code] of [
      [() => setRegistry(registryWithGrant(PILOT, PILOT, { revoked_at: past() })), 'not_admissible:authority_revoked_authority'],
      [() => setRegistry(registryWithGrant(PILOT, PILOT, { valid_to: past() })), 'not_admissible:authority_expired_authority'],
      [() => setRegistry(registryWithGrant(PILOT, PILOT, { action_scopes: [] })), 'not_admissible:authority_wrong_scope'],
      [() => { setRegistry({}); db.outages.add('authority_registry_epoch'); }, 'not_admissible:authority_unresolved'],
    ] as const) {
      arrange();
      expect(await precheck(name, { enforcement_mode: 'observe' }, 'ep_live_pilot')).toMatchObject({ status: 403, code });
      expect(created()).toEqual([]);
    }
  });

  it('gets the exception from the server\'s own mark, and only while it observes', async () => {
    for (const [key, body, code] of [
      ['ep_live_pilot', { enforcement_mode: 'enforce' }, 'insufficient_permissions'],
      ['ep_live_pilot', {}, 'insufficient_permissions'],
      ['ep_live_old_pilot', { enforcement_mode: 'observe' }, 'insufficient_permissions'],
      // The same organization, still without a grant: an ordinary key is refused.
      ['ep_live_pilot_admin', { enforcement_mode: 'observe', metadata: { pilot_sandbox: true, scope: 'observe' } }, 'not_admissible:authority_unresolved'],
    ] as const) {
      for (const name of ['fin/payment-release', 'gov/disbursement-release']) {
        expect(await precheck(name, body, key), `${name} ${key} ${JSON.stringify(body)}`).toMatchObject({ status: 403, code });
      }
    }
    // The main endpoint knows no exception.
    expect(await main('fin/payment-release', { enforcement_mode: 'observe' }, 'ep_live_pilot')).toMatchObject({ status: 403, code: 'insufficient_permissions' });
    expect(created()).toEqual([]);
  });

  it('fills its report', async () => {
    for (const name of NAMES) expect((await precheck(name, { enforcement_mode: 'observe' }, 'ep_live_pilot')).status).toBe(201);
    const report = await answer(await pilotReport(request('/api/pilot/sandbox/report', 'ep_live_pilot', undefined, 'GET')));
    expect(report).toMatchObject({ status: 200, mode: 'observe', summary: { total_actions: 11, would_require_signoff: 11, would_deny: 0 } });
    expect(report.samples).toHaveLength(11);
  });
});

describe('an observe receipt', () => {
  const at = (receiptId: string) => ({ params: Promise.resolve({ receiptId }) });
  const signoff = (signoffId: string) => ({ params: Promise.resolve({ signoffId }) });

  it.each([
    ['from a finance precheck, with a pilot key', precheck, 'fin/payment-release', 'ep_live_pilot', 'ep_live_pilot_admin', PILOT],
    ['from a government precheck, with a pilot key', precheck, 'gov/disbursement-release', 'ep_live_pilot', 'ep_live_pilot_admin', PILOT],
    ['from a finance precheck, with an ordinary key', precheck, 'fin/payment-release', 'ep_live_agent', 'ep_live_agent', ORG],
    ['from a government precheck, with an ordinary key', precheck, 'gov/disbursement-release', 'ep_live_agent', 'ep_live_agent', ORG],
    ['from the main endpoint', main, 'fin/payment-release', 'ep_live_agent', 'ep_live_agent', ORG],
  ])('%s, cannot be sent for approval, approved, signed, consumed or attested', async (_from, create, name, key, everyPermission, organization) => {
    setRegistry(registryWithGrant(ORG, AGENT));
    // An approver is enrolled, so the organization has a registry. The database keeps its
    // epoch with a trigger.
    const ada = enrollApprover(db, organization, 'approver:ada');
    db.insert('authority_registry_epoch', { organization_id: organization, epoch: 1 });
    const receipt = await create(name, { enforcement_mode: 'observe' }, key);
    expect(receipt, JSON.stringify(receipt)).toMatchObject({ status: 201, signoff_required: true });
    const id = receipt.receipt_id as string;
    const action = { action_hash: receipt.action_hash, executing_system: 'bank', executed_action: receipt.canonical_action };
    const ask = (asking: string) => requestSignoff(request('/api/v1/signoffs/request', asking, { receipt_id: id, approver_id: ada.approverId }));
    const consume = (asking: string) => consumeReceipt(request(`/api/v1/trust-receipts/${id}/consume`, asking, action), at(id));
    const attest = (asking: string) => attestExecution(request(`/api/v1/trust-receipts/${id}/execution`, asking, action), at(id));

    // The pilot key does not get to those routes at all.
    if (key === 'ep_live_pilot') {
      for (const call of [ask, consume, attest]) expect(await answer(await call(key))).toMatchObject({ code: 'insufficient_permissions' });
    }
    for (const call of [ask, consume, attest]) {
      expect(await answer(await call(everyPermission))).toMatchObject({ status: 409, code: 'observe_receipt_not_authority' });
    }
    expect(db.events('guard.signoff.requested')).toEqual([]);

    // Even a request that is already in the record, from before that answer, is not decided.
    const signoffId = `sig_${'a'.repeat(32)}`;
    db.insert('audit_events', {
      event_type: 'guard.signoff.requested', actor_id: created()[0].actor_id, target_type: 'trust_receipt', target_id: id,
      after_state: {
        signoff_id: signoffId, initiator_id: created()[0].actor_id, approver_id: ada.approverId, action_hash: receipt.action_hash,
        expires_at: new Date(Date.now() + 600_000).toISOString(), required_assurance: null,
      },
    });
    for (const decision of ['approved', 'rejected'] as const) {
      const passkey = await decideWithPasskey(db, { options, decide }, ada, signoffId, decision);
      expect(passkey).toMatchObject({ status: 409, body: { type: expect.stringContaining('observe_receipt_not_authority') } });
      const direct = await answer(await decide(request(`/api/v1/signoffs/${signoffId}/approve-webauthn`, 'ep_live_approver', {
        approver_id: ada.approverId, decision, assertion: { id: 'x', rawId: 'x', type: 'public-key', response: {} },
      }), signoff(signoffId)));
      expect(direct).toMatchObject({ status: 409, code: 'observe_receipt_not_authority' });
    }
    for (const [route, name] of [[approve, 'approve'], [reject, 'reject']] as const) {
      expect(await answer(await route(request(`/api/v1/signoffs/${signoffId}/${name}`, 'ep_live_approver', {
        approved_action_hash: receipt.action_hash,
      }), signoff(signoffId)))).toMatchObject({ status: 409, code: 'observe_receipt_not_authority' });
    }
    expect([...db.events('guard.signoff.approved'), ...db.events('guard.signoff.rejected')]).toEqual([]);
    const evidence = await answer(await readEvidence(request(`/api/v1/trust-receipts/${id}/evidence`, everyPermission, undefined, 'GET'), at(id)));
    expect(evidence).toMatchObject({ status: 200, signed: false, document: null });
    expect(await answer(await consume(everyPermission))).toMatchObject({ status: 409, code: 'observe_receipt_not_authority' });
    expect(db.events('guard.trust_receipt.consumed')).toEqual([]);

    // Nor through the Cloud addresses: a protocol key is no Cloud key, and a Cloud key of
    // the same organization gets the same answer.
    const payment = {
      payment_reference: 'pay_1', amount: 10_000, currency: 'USD', counterparty_name: 'Acme', approver_id: ada.approverId,
      payment_destination_hash: `sha256:${'d'.repeat(64)}`,
    };
    expect((await answer(await requestApproval(request('/api/cloud/approvals', key, payment)))).status).toBe(401);
    db.insert('tenants', { tenant_id: organization, status: 'active' });
    db.insert('tenant_api_keys', {
      key_id: 'key_1', key_hash: crypto.createHash('sha256').update('ept_live_1').digest('hex'), tenant_id: organization,
      environment: 'production', permissions: ['admin'], revoked_at: null,
    });
    const cloud = await answer(await consumeApproval(request(`/api/cloud/approvals/${id}/consume`, 'ept_live_1', { action_hash: receipt.action_hash }), at(id)));
    expect(cloud.status).toBeGreaterThanOrEqual(400);
    expect(db.events('guard.trust_receipt.consumed')).toEqual([]);
  });
});

describe('a quorum', () => {
  const seat = (approver: string) => ({ role: 'approver', approver });
  const policy = (over: object = {}) => ({
    mode: 'threshold', required: 2, distinct_humans: true, approvers: ['approver:ada', 'approver:ben', 'approver:cleo'].map(seat), ...over,
  });
  const template = (over: object = {}) => db.table('org_quorum_policies').splice(0, Infinity, ...Object.values(ADAPTERS).map(([, actionType]) => ({
    organization_id: ORG, action_type: actionType, min_required: 2, max_window_sec: null, require_distinct_humans: true,
    quorum_required: false, allowed_approvers: null, allowed_modes: null, ...over,
  })));
  beforeEach(() => setRegistry(registryWithGrant(ORG, AGENT)));

  it.each(NAMES)('%s: the organization\'s template and a supplied policy count as at the main endpoint', async (name) => {
    const expectBoth = async (body: object, expected: object) => {
      for (const mode of [{}, { enforcement_mode: 'observe' }]) {
        db.table('audit_events').length = 0;
        const asked = await precheck(name, { ...body, ...mode });
        expect(asked, JSON.stringify({ ...body, ...mode })).toMatchObject(expected);
        if (asked.status >= 400) expect(created()).toEqual([]);
        expect(verdict(asked)).toEqual(verdict(await main(name, { ...body, ...mode })));
      }
    };
    // No template: a policy that can be met is recorded with the receipt.
    await expectBoth({ quorum_policy: policy() }, { status: 201 });
    expect(created()[0].after_state.quorum_policy).toEqual(policy());
    // One that nobody could ever meet is an error, not a receipt that waits for nothing.
    for (const broken of [
      'two people', [], {}, false, policy({ mode: undefined }), policy({ mode: 'majority' }), policy({ approvers: [] }), policy({ approvers: undefined }),
      policy({ approvers: [seat('approver:ada'), { approver: 'approver:ben' }] }), policy({ approvers: [seat('approver:ada'), seat('')] }),
      // An id that cannot open the signoff can never approve.
      policy({ approvers: [seat('approver:ada'), seat('approver:ben ')] }), policy({ approvers: [seat('approver:ada'), seat('b')] }),
      policy({ required: 0 }), policy({ required: '2' }), policy({ required: undefined }), policy({ required: 4 }),
      policy({ approvers: [seat('approver:ada'), seat('approver:ada')] }), policy({ approvers: [seat('approver:ada'), seat(AGENT)] }),
      // One person in two places stays one person, even where the policy does not ask for different people.
      policy({ distinct_humans: false, approvers: [seat('approver:ada'), seat('approver:ada')] }),
    ]) await expectBoth({ quorum_policy: broken }, { status: 422, code: 'invalid_quorum_policy' });

    template();
    await expectBoth({ quorum_policy: policy() }, { status: 201 });
    await expectBoth({ quorum_policy: policy({ required: 1 }) }, { status: 422, code: 'quorum_policy_below_template' });
    await expectBoth({ quorum_policy: policy({ distinct_humans: false }) }, { status: 422, code: 'quorum_policy_below_template' });
    await expectBoth({}, { status: 201 });
    template({ quorum_required: true });
    await expectBoth({}, { status: 422, code: 'quorum_required' });
    await expectBoth({ quorum_policy: policy() }, { status: 201 });

    db.outages.add('org_quorum_policies');
    await expectBoth({ quorum_policy: policy() }, { status: 503, code: 'quorum_template_unavailable' });
    db.outages.clear();
    template({ organization_id: 'org_2' });
    vi.stubEnv('EP_QUORUM_TEMPLATE_REQUIRED', 'true');
    await expectBoth({ quorum_policy: policy() }, { status: 422, code: 'quorum_template_missing' });
  });

  it('never asks for fewer people than the amount needs', async () => {
    for (const name of ['fin/payment-release', 'gov/disbursement-release', 'gov/grant-disbursement']) {
      const large = { amount: 5_000_000, quorum_policy: policy({ required: 1 }) };
      const refused = await precheck(name, large);
      expect(refused).toMatchObject({ status: 422, code: 'quorum_policy_below_tier' });
      expect(verdict(refused)).toEqual(verdict(await main(name, large)));
      expect(await precheck(name, { ...large, quorum_policy: policy() })).toMatchObject({ status: 201, signoff_tier: 'dual' });
    }
  });

  it('counts two spellings of one name as one person, whatever the amount is', async () => {
    const seats = (...names: string[]) => names.map((approver, index) => ({ role: `role-${index}`, approver }));
    const twice = policy({ required: 2, approvers: seats('approver:ada', 'Approver:ADA', 'approver:ben') });
    template({ min_required: 2 });
    for (const asked of [
      ...['fin/payment-release', 'gov/disbursement-release', 'gov/grant-disbursement']
        .flatMap((name) => [5_000_000, 90_000].map((amount) => ({ name, body: { amount, quorum_policy: twice } }))),
      ...NAMES.map((name) => ({ name, body: { quorum_policy: twice } })),
    ]) {
      const refused = await precheck(asked.name, asked.body);
      expect(refused, JSON.stringify(asked)).toMatchObject({ status: 422, code: 'approvers_not_distinct' });
      expect(verdict(refused)).toEqual(verdict(await main(asked.name, asked.body)));
    }
  });

  it('refuses risk flags that are not a list of names', async () => {
    for (const risk_flags of [{ new_destination: true }, 'new_destination', [1], [['new_destination']]]) {
      for (const name of NAMES) {
        const refused = await precheck(name, { risk_flags });
        expect(refused, JSON.stringify({ name, risk_flags })).toMatchObject({ status: 400, code: 'invalid_risk_flags' });
        expect(verdict(refused)).toEqual(verdict(await main(name, { risk_flags })));
      }
    }
    expect(created()).toEqual([]);
  });

  it('that a precheck recorded is the one the receipt is consumed with', async () => {
    const people = ['approver:ada', 'approver:ben', 'approver:cleo'].map((name) => enrollApprover(db, ORG, name));
    const receipt = await precheck('gov/benefit-bank-change', { quorum_policy: policy() });
    expect(receipt).toMatchObject({ status: 201, next_step: expect.stringContaining('/api/v1/signoffs/request') });
    const id = receipt.receipt_id as string;
    const asked = await answer(await requestSignoff(request('/api/v1/signoffs/request', 'ep_live_agent', { receipt_id: id })));
    expect(asked.signoffs).toHaveLength(3);
    const consume = async () => answer(await consumeReceipt(request(`/api/v1/trust-receipts/${id}/consume`, 'ep_live_agent', {
      action_hash: receipt.action_hash, executing_system: 'benefits',
    }), { params: Promise.resolve({ receiptId: id }) }));
    expect((await decideWithPasskey(db, { options, decide }, people[0], asked.signoffs[0].signoff_id)).status).toBe(200);
    expect(await consume()).toMatchObject({ status: 403, code: 'quorum_not_satisfied' });
    expect((await decideWithPasskey(db, { options, decide }, people[1], asked.signoffs[1].signoff_id)).status).toBe(200);
    expect(await consume()).toMatchObject({ status: 200 });
    expect(db.events('guard.trust_receipt.consumed')).toHaveLength(1);
  });
});
