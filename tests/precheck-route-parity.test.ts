// SPDX-License-Identifier: Apache-2.0
//
// The GovGuard and FinGuard precheck routes create the same receipts as
// POST /api/v1/trust-receipts, so they must give the same caller the same
// answer. Each case sends one request to both and compares the two answers. The
// expected answer is written down as well: two wrong answers must not pass.
//
// Only the database is a stand-in. Authentication, the permission floor, the
// write guard, the pilot provisioning, the approval with a passkey and all
// routes are the real ones.

import crypto from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createSoftAuthenticator } from '@/tests/helpers/soft-webauthn-authenticator';

type Row = Record<string, any>;
type Handler = (request: any, context?: any) => Promise<Response>;

const world = vi.hoisted(() => ({ client: null as any }));
vi.mock('@supabase/supabase-js', () => ({ createClient: () => world.client }));
vi.mock('@/lib/logger.js', () => ({ logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() } }));

import { POST as mainRoute } from '@/app/api/v1/trust-receipts/route';
import { POST as consumeRoute } from '@/app/api/v1/trust-receipts/[receiptId]/consume/route';
import { POST as executionRoute } from '@/app/api/v1/trust-receipts/[receiptId]/execution/route';
import { GET as evidenceRoute } from '@/app/api/v1/trust-receipts/[receiptId]/evidence/route';
import { POST as requestRoute } from '@/app/api/v1/signoffs/request/route';
import { POST as bearerApproveRoute } from '@/app/api/v1/signoffs/[signoffId]/approve/route';
import { POST as passkeyOptionsRoute } from '@/app/api/v1/signoffs/[signoffId]/webauthn-options/route';
import { POST as passkeyApproveRoute } from '@/app/api/v1/signoffs/[signoffId]/approve-webauthn/route';
import { POST as provisionRoute } from '@/app/api/pilot/sandbox/provision/route';
import { GET as pilotReportRoute } from '@/app/api/pilot/sandbox/report/route';
import { FINANCE_LAB_SCENARIOS } from '@/app/private-equity/finance-lab-fixture';
import { computeGuardPolicyHash, hashCanonicalAction } from '@/lib/guard-policies';
import { signoffConfirmationPhrase } from '@/lib/signoff/ceremony-policy';

// ── The routes ───────────────────────────────────────────────────────────────

interface Adapter {
  path: string;
  action: string;
  /** The body field that names the target. */
  target: string;
  /** What the route fills in when the request leaves it out. */
  policy: string;
  changes: string[];
  /** Routes that release money need an amount. */
  amount?: number;
}

const ADAPTERS: Adapter[] = [
  { path: 'fin/beneficiary-creation', action: 'beneficiary_creation', target: 'beneficiary_id', policy: 'policy_fin_beneficiary_creation_v1', changes: ['bank_account', 'iban', 'swift_bic', 'beneficiary_name'] },
  { path: 'fin/payment-release', action: 'large_payment_release', target: 'payment_instruction_id', policy: 'policy_fin_payment_release_v1', changes: [], amount: 82_000 },
  { path: 'fin/vendor-bank-change', action: 'vendor_bank_account_change', target: 'vendor_id', policy: 'policy_fin_vendor_bank_change_v1', changes: ['bank_account', 'routing_number'] },
  { path: 'gov/benefit-address-change', action: 'benefit_address_change', target: 'recipient_id', policy: 'policy_gov_benefit_address_change_v1', changes: ['mailing_address'] },
  { path: 'gov/benefit-bank-change', action: 'benefit_bank_account_change', target: 'recipient_id', policy: 'policy_gov_benefit_bank_change_v1', changes: ['bank_account', 'routing_number'] },
  { path: 'gov/caseworker-override', action: 'caseworker_override', target: 'case_id', policy: 'policy_gov_caseworker_override_v1', changes: [] },
  { path: 'gov/disbursement-release', action: 'gov.disbursement_release', target: 'payment_instruction_id', policy: 'policy_gov_disbursement_release_v1', changes: [], amount: 82_000 },
  { path: 'gov/eligibility-override', action: 'gov.eligibility_override', target: 'case_id', policy: 'policy_gov_eligibility_override_v1', changes: ['eligibility_status', 'benefit_amount'] },
  { path: 'gov/grant-disbursement', action: 'gov.grant_disbursement', target: 'grant_id', policy: 'policy_gov_grant_disbursement_v1', changes: [], amount: 82_000 },
  { path: 'gov/provider-enrollment-change', action: 'gov.provider_enrollment_change', target: 'provider_id', policy: 'policy_gov_provider_enrollment_change_v1', changes: ['provider_status', 'payment_address'] },
  { path: 'gov/vendor-payment-destination-change', action: 'gov.vendor_payment_destination_change', target: 'vendor_id', policy: 'policy_gov_vendor_payment_destination_change_v1', changes: ['bank_account', 'routing_number'] },
];
const ROUTES = import.meta.glob<{ POST: Handler }>('/app/api/v1/adapters/{fin,gov}/*/precheck/route.ts');
const routeFile = (path: string) => `/app/api/v1/adapters/${path}/precheck/route.ts`;
const adapterAt = (path: string) => ADAPTERS.find((adapter) => adapter.path === path) as Adapter;
const RELEASES = ADAPTERS.filter((adapter) => adapter.amount);

// ── The database ─────────────────────────────────────────────────────────────

const read = (row: Row, path: string) => path.split(/->>?/).reduce<any>((value, part) => value?.[part], row);

function memoryDatabase() {
  const tables: Record<string, Row[]> = {};
  /** Tables that answer with an error, or cannot be reached at all. */
  const broken = new Map<string, 'answers with an error' | 'throws'>();
  const table = (name: string) => (tables[name] ??= []);
  const add = (name: string, values: Row | Row[]) => {
    const rows = [values].flat().map((row) => ({
      id: crypto.randomUUID(), created_at: new Date().toISOString(), occurred_at: new Date().toISOString(), ...structuredClone(row),
    }));
    table(name).push(...rows);
    return rows;
  };

  function from(name: string) {
    if (broken.get(name) === 'throws') throw new Error(`${name} cannot be reached`);
    const filters: ((row: Row) => boolean)[] = [];
    let added: Row | Row[] | null = null;
    let patch: Row | null = null;
    let order: { path: string; up: boolean } | null = null;
    let window: [number, number] = [0, Infinity];
    let one = false;
    const where = (keep: (row: Row) => boolean) => { filters.push(keep); return query; };
    const run = () => {
      if (broken.has(name)) return { data: null, count: null, error: { message: `${name} is unavailable` } };
      let rows = added ? add(name, added) : table(name).filter((row) => filters.every((keep) => keep(row)));
      added = null;
      if (patch) for (const row of rows) Object.assign(row, structuredClone(patch));
      const count = rows.length;
      if (order) {
        const { path, up } = order;
        rows = [...rows].sort((a, b) => (up ? 1 : -1) * String(read(a, path)).localeCompare(String(read(b, path))));
      }
      const data = structuredClone(rows.slice(...window));
      return { data: one ? data[0] ?? null : data, count, error: null };
    };
    const query: any = {
      select: () => query,
      eq: (path: string, value: unknown) => where((row) => read(row, path) === value),
      is: (path: string, value: unknown) => where((row) => (read(row, path) ?? null) === value),
      in: (path: string, values: unknown[]) => where((row) => values.includes(read(row, path))),
      gte: (path: string, value: any) => where((row) => read(row, path) >= value),
      like: (path: string, pattern: string) => where((row) => String(read(row, path)).startsWith(pattern.replace(/%$/, ''))),
      order: (path: string, options?: { ascending?: boolean }) => { order = { path, up: options?.ascending !== false }; return query; },
      limit: (count: number) => { window = [0, count]; return query; },
      range: (first: number, last: number) => { window = [first, last + 1]; return query; },
      single: () => { one = true; return query; },
      maybeSingle: () => { one = true; return query; },
      insert: (values: Row | Row[]) => { added = values; return query; },
      update: (values: Row) => { patch = values; return query; },
      then: (resolve: any, reject: any) => Promise.resolve().then(run).then(resolve, reject),
    };
    return query;
  }

  async function rpc(name: string, args: Row) {
    if (name === 'resolve_authenticated_actor') {
      if (broken.has('api_keys')) return { data: null, error: { message: 'the key service is unavailable' } };
      const found = table('api_keys').find((row) => row.key_hash === args.p_key_hash);
      const entity = found && table('entities').find((row) => row.id === found.entity_id);
      return found
        ? { data: { entity: structuredClone(entity), permissions: found.permissions, auth_strength: null }, error: null }
        : { data: { error: 'invalid_key', reason: 'unknown key' }, error: null };
    }
    if (name === 'consume_signoff_approval_velocity') return { data: { ok: true }, error: null };
    if (name === 'consume_trust_receipt_authorized') {
      // What the SQL function refuses, as far as the routes depend on it.
      const created = events('guard.trust_receipt.created').find((row) => row.target_id === args.p_receipt_id)?.after_state;
      const needed = created?.quorum_policy?.required ?? Number(created?.signoff_required === true);
      if (args.p_registry_bindings.length < needed) return { data: null, error: { message: 'trust_receipt_registry_facts_invalid' } };
      const consumedAt = new Date().toISOString();
      add('audit_events', {
        event_type: 'guard.trust_receipt.consumed', actor_id: args.p_actor_id, target_type: 'trust_receipt',
        target_id: args.p_receipt_id, after_state: { receipt_status: 'consumed', consumed_at: consumedAt, action_hash: args.p_action_hash },
      });
      return { data: { consumed_at: consumedAt }, error: null };
    }
    return { data: null, error: { message: `no function ${name}` } };
  }
  const events = (type: string) => table('audit_events').filter((row) => row.event_type === type);
  return { client: { from, rpc }, table, add, events, broken };
}

let db: ReturnType<typeof memoryDatabase>;

// ── Callers ──────────────────────────────────────────────────────────────────

const NOW = '2026-12-30T12:00:00.000Z';
const ORG = 'org_acme';
const CALLER = 'ep_entity_payables';
const LONG_AGO = '2026-01-01T00:00:00.000Z';

/** Registers a key and returns it. */
function newKey(entityId: string, { permissions = ['read', 'write'], ...entity }: Row = {}): string {
  const token = `ep_live_${crypto.randomBytes(32).toString('hex')}`;
  const [{ id }] = db.add('entities', { entity_id: entityId, organization_id: ORG, entity_type: 'agent', display_name: entityId, metadata: {}, ...entity });
  db.add('api_keys', { entity_id: id, permissions, key_hash: crypto.createHash('sha256').update(token).digest('hex') });
  return token;
}

const grant = (over: Row = {}): Row => ({
  authority_id: 'authority-1', subject_type: 'agent', subject_ref: CALLER, organization_id: ORG, role: 'initiator', assurance_class: 'A',
  status: 'active', valid_from: LONG_AGO, valid_to: null, revoked_at: null, action_scopes: null, max_amount_usd: null, currency: 'USD',
  delegation_parent: null, policy_hash: null, ...over,
});

let caller: string;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now: new Date(NOW) });
  vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', 'https://db.example');
  vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'test-only');
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', undefined); // what ships
  vi.stubEnv('EP_QUORUM_TEMPLATE_REQUIRED', undefined);
  vi.stubEnv('EP_TIER_QUORUM_ENFORCE', undefined);
  db = memoryDatabase();
  world.client = db.client;
  db.add('authority_registry_epoch', { organization_id: ORG, epoch: 7 });
  caller = newKey(CALLER);
});
afterEach(() => { vi.unstubAllEnvs(); vi.useRealTimers(); });

// ── Requests ─────────────────────────────────────────────────────────────────

interface Answer { status: number; refusal: string | null; body: any }

async function send(handler: Handler, key: string | null, body: unknown, params?: Row, path = '/api/v1/test'): Promise<Answer> {
  const method = body === undefined ? 'GET' : 'POST';
  const response = await handler(new Request(`https://www.emiliaprotocol.ai${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) },
    ...(method === 'GET' ? {} : { body: typeof body === 'string' ? body : JSON.stringify(body) }),
  }), params && { params: Promise.resolve(params) });
  const json = await response.json();
  return { status: response.status, refusal: response.ok ? null : String(json?.type).replace(/^.*\/errors\//, ''), body: json };
}

/** A pilot key is admitted to exact addresses only, so these requests carry the real one. */
async function sendTo(path: string, key: string | null, body: unknown): Promise<Answer> {
  const { POST } = await ROUTES[routeFile(path)]();
  return send(POST, key, body, undefined, `/api/v1/adapters/${path}/precheck`);
}

/** One request as a precheck route takes it. */
const requestFor = (adapter: Adapter, body: Row = {}): Row => ({
  [adapter.target]: 'target-1',
  ...(adapter.amount ? { amount: adapter.amount, currency: 'USD' } : {}),
  before_state: { state: 'before' },
  after_state: { state: 'after' },
  ...body,
});
const precheck = (adapter: Adapter, body: Row = {}, key = caller) => sendTo(adapter.path, key, requestFor(adapter, body));
/** The same request as the main endpoint takes it: what the route fills in is spelled out. */
const main = (adapter: Adapter, body: Row = {}, key = caller) => send(mainRoute, key, {
  action_type: adapter.action, target_resource_id: 'target-1', policy_id: adapter.policy,
  ...('changed_fields' in body ? {} : { target_changed_fields: adapter.changes }),
  ...requestFor(adapter, body),
});
async function both(adapter: Adapter, body: Row = {}, key = caller) {
  return { main: await main(adapter, body, key), precheck: await precheck(adapter, body, key) };
}
const outcome = ({ status, refusal }: Answer) => ({ status, refusal });

const created = (receiptId: string) => db.events('guard.trust_receipt.created').find((row) => row.target_id === receiptId)?.after_state;
const RECORDED = [
  'organization_id', 'action_type', 'policy_id', 'policy_hash', 'decision', 'observed_decision', 'reasons', 'enforcement_mode',
  'signoff_required', 'signoff_tier', 'required_assurance', 'receipt_status', 'quorum_policy',
  'authority_verdict', 'authority_detail', 'authority_binding', 'authority_enforcement',
];
/** What the audit log keeps of a receipt, for comparing one with another. */
const recorded = (answer: Answer) => {
  const state = created(answer.body.receipt_id) ?? {};
  return Object.fromEntries(RECORDED.map((name) => [name, state[name] ?? null]));
};

const MODES: [string, Row][] = [
  ['no mode', {}],
  ['enforce', { enforcement_mode: 'enforce' }],
  ['warn', { enforcement_mode: 'warn' }],
  ['observe', { enforcement_mode: 'observe' }],
  ['observe under its other name', { mode: 'observe' }],
];

// ── Who may start an action ──────────────────────────────────────────────────

const OTHER_POLICY = `sha256:${'0'.repeat(64)}`;

/** [what the registry says, how it comes to say so, the refusal] */
const WITHOUT_AUTHORITY: [string, (adapter: Adapter) => void, string][] = [
  ['no grant', () => {}, 'authority_unresolved'],
  ['a grant for somebody else', () => db.add('authorities', grant({ subject_ref: 'ep_entity_other' })), 'authority_unresolved'],
  ['a grant in another organization', () => db.add('authorities', grant({ organization_id: 'org_other' })), 'authority_unresolved'],
  ['a revoked grant', () => db.add('authorities', grant({ status: 'revoked', revoked_at: '2026-12-01T00:00:00.000Z' })), 'authority_revoked_authority'],
  ['a grant revoked by its date alone', () => db.add('authorities', grant({ revoked_at: '2026-12-01T00:00:00.000Z' })), 'authority_revoked_authority'],
  ['a suspended grant', () => db.add('authorities', grant({ status: 'suspended' })), 'authority_revoked_authority'],
  ['an expired grant', () => db.add('authorities', grant({ valid_to: '2026-12-30T11:59:59.999Z' })), 'authority_expired_authority'],
  ['a grant that starts later', () => db.add('authorities', grant({ valid_from: '2026-12-30T12:00:00.001Z' })), 'authority_not_yet_valid'],
  ['a grant for other actions', () => db.add('authorities', grant({ action_scopes: ['policy_rollout'] })), 'authority_wrong_scope'],
  ['a limit below the amount', () => db.add('authorities', grant({ max_amount_usd: 81_999 })), 'authority_amount_exceeded'],
  ['a limit in another currency', () => db.add('authorities', grant({ max_amount_usd: 1_000_000, currency: 'EUR' })), 'authority_amount_exceeded'],
  ['a grant under another policy', () => db.add('authorities', grant({ policy_hash: OTHER_POLICY })), 'authority_policy_mismatch'],
  ['a delegated grant without its parent', () => db.add('authorities', grant({ delegation_parent: 'gone' })), 'authority_delegation_broken'],
  ['a delegated grant of a revoked parent', () => db.add('authorities', [
    grant({ delegation_parent: 'parent' }), grant({ authority_id: 'parent', subject_ref: 'boss', revoked_at: '2026-12-01T00:00:00.000Z' }),
  ]), 'authority_delegation_broken'],
  ['a registry that answers with an error', () => { db.add('authorities', grant()); db.broken.set('authorities', 'answers with an error'); }, 'authority_unresolved'],
  ['a registry that cannot be reached', () => { db.add('authorities', grant()); db.broken.set('authorities', 'throws'); }, 'authority_unresolved'],
  ['a registry without a version', () => { db.add('authorities', grant()); db.table('authority_registry_epoch').length = 0; }, 'authority_unresolved'],
  ['a registry version that cannot be read', () => { db.add('authorities', grant()); db.broken.set('authority_registry_epoch', 'throws'); }, 'authority_unresolved'],
];

const WITH_AUTHORITY: [string, (adapter: Adapter) => void][] = [
  ['a grant without limits', () => db.add('authorities', grant())],
  ['a grant for exactly this action', ({ action }) => db.add('authorities', grant({ action_scopes: [action] }))],
  ['a limit of exactly the amount', () => db.add('authorities', grant({ max_amount_usd: 82_000 }))],
  ['a grant under exactly this policy', ({ policy }) => db.add('authorities', grant({ policy_hash: computeGuardPolicyHash(policy) }))],
  ['a grant that ends right now', () => db.add('authorities', grant({ valid_to: NOW }))],
  ['a delegated grant inside its parent', ({ action }) => db.add('authorities', [
    grant({ delegation_parent: 'parent', action_scopes: [action], max_amount_usd: 82_000 }),
    grant({ authority_id: 'parent', subject_ref: 'boss', max_amount_usd: 100_000 }),
  ])],
];
const AMOUNT = { amount: 82_000, currency: 'USD' };

it('covers every precheck route there is', () => {
  expect(Object.keys(ROUTES).sort()).toEqual(ADAPTERS.map((adapter) => routeFile(adapter.path)).sort());
});

describe.each(ADAPTERS)('$path: who may start an action', (adapter) => {
  it.each(WITHOUT_AUTHORITY)('refuses a caller with %s, in every mode', async (_name, arrange, refusal) => {
    arrange(adapter);
    for (const [mode, choice] of MODES) {
      const answers = await both(adapter, { ...AMOUNT, ...choice });
      expect(outcome(answers.main), `main endpoint, ${mode}`).toEqual({ status: 403, refusal: `not_admissible:${refusal}` });
      expect(outcome(answers.precheck), `precheck, ${mode}`).toEqual(outcome(answers.main));
    }
    expect(db.events('guard.trust_receipt.created')).toEqual([]);
  });

  it.each(WITH_AUTHORITY)('accepts a caller with %s, and records the same authority', async (_name, arrange) => {
    arrange(adapter);
    for (const [mode, choice] of MODES) {
      const answers = await both(adapter, { ...AMOUNT, ...choice });
      expect(outcome(answers.main), `main endpoint, ${mode}`).toEqual({ status: 201, refusal: null });
      expect(outcome(answers.precheck), `precheck, ${mode}`).toEqual({ status: 201, refusal: null });
      const { authority } = answers.precheck.body.canonical_action;
      expect(authority, mode).toMatchObject({ authority_verdict: 'authorized', authority_id: 'authority-1', authority_registry_epoch: 7 });
      expect(authority, mode).toEqual(answers.main.body.canonical_action.authority);
      expect(answers.precheck.body.action_hash, mode).toBe(hashCanonicalAction(answers.precheck.body.canonical_action));
      expect(recorded(answers.precheck), mode).toEqual(recorded(answers.main));
    }
  });

  it('leaves nothing of a refused request but the record of the refusal', async () => {
    const body = { counterparty_name: 'Acme Trading', ...AMOUNT };
    for (const [mode, choice] of MODES) {
      db.table('audit_events').length = 0;
      await main(adapter, { ...body, ...choice });
      const [{ after_state: expected }] = db.events('guard.authority.denied');
      db.table('audit_events').length = 0;

      const refused = await precheck(adapter, { ...body, ...choice });
      expect(refused.status, mode).toBe(403);
      expect(refused.body, mode).not.toHaveProperty('receipt_id');
      expect(db.table('audit_events').map((row) => row.event_type), mode).toEqual(['guard.authority.denied']);
      const [event] = db.table('audit_events');
      expect(event, mode).toMatchObject({ actor_id: CALLER, target_type: 'trust_receipt', after_state: expected });
      expect(db.table('aml_history'), `payment history, ${mode}`).toEqual([]);
    }
  });

  it('still refuses when the refusal cannot be recorded', async () => {
    db.broken.set('audit_events', 'throws');
    const answers = await both(adapter);
    expect(outcome(answers.main)).toEqual({ status: 403, refusal: 'not_admissible:authority_unresolved' });
    expect(outcome(answers.precheck)).toEqual(outcome(answers.main));
  });

  it('does not let the request talk its way past the registry', async () => {
    const claims: Row[] = [
      { authority: { authority_verdict: 'authorized' } },
      { authority_enforcement: 'shadow', authority_mode: 'shadow', EP_AUTHORITY_ENFORCEMENT: 'shadow' },
      { principal_id: 'ep_entity_boss', approver_id: 'ep_entity_boss' },
      { actor_role: 'admin', role: 'initiator', permissions: ['admin'] },
      { pilot_sandbox: true, scope: 'observe', metadata: { pilot_sandbox: true, scope: 'observe' } },
      { entity: { metadata: { pilot_sandbox: true, scope: 'observe' } } },
    ];
    db.add('authorities', grant({ subject_ref: 'ep_entity_boss' }));
    for (const claim of claims) {
      for (const [mode, choice] of MODES) {
        const answer = await precheck(adapter, { ...claim, ...choice });
        expect(outcome(answer), `${JSON.stringify(claim)}, ${mode}`).toEqual({ status: 403, refusal: 'not_admissible:authority_unresolved' });
      }
    }
  });

  it('records the authority the registry gives, not one the request claims', async () => {
    db.add('authorities', grant());
    const claimed = { authority_id: 'made-up', authority_verdict: 'authorized' };
    const answer = await precheck(adapter, { authority: claimed, authority_binding: claimed, authority_verdict: 'made-up' });
    expect(answer.status).toBe(201);
    expect(answer.body.canonical_action.authority).toMatchObject({ authority_id: 'authority-1', authority_verdict: 'authorized' });
    expect(created(answer.body.receipt_id)).toMatchObject({ authority_verdict: 'authorized', authority_binding: { authority_id: 'authority-1' } });
  });

  it('follows the server setting exactly as the main endpoint does', async () => {
    for (const setting of ['shadow', 'warn', 'enforce_critical', 'enforce_default', 'Shadow', 'off', '']) {
      vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', setting);
      for (const [mode, choice] of MODES) {
        const answers = await both(adapter, choice);
        const lenient = setting === 'shadow' || setting === 'warn';
        expect(outcome(answers.main), `main endpoint, "${setting}", ${mode}`).toEqual(lenient
          ? { status: 201, refusal: null } : { status: 403, refusal: 'not_admissible:authority_unresolved' });
        expect(outcome(answers.precheck), `precheck, "${setting}", ${mode}`).toEqual(outcome(answers.main));
        if (lenient) expect(recorded(answers.precheck), `"${setting}", ${mode}`).toEqual(recorded(answers.main));
      }
    }
  });

  it('refuses another organization and a key without one', async () => {
    db.add('authorities', [grant(), grant({ authority_id: 'authority-2', organization_id: 'org_other' })]);
    const unbound = newKey('ep_entity_unbound', { organization_id: null });
    for (const [mode, choice] of MODES) {
      const foreign = await both(adapter, { organization_id: 'org_other', ...choice });
      expect(outcome(foreign.main), mode).toEqual({ status: 403, refusal: 'organization_mismatch' });
      expect(outcome(foreign.precheck), mode).toEqual(outcome(foreign.main));
      const nobody = await both(adapter, { organization_id: ORG, ...choice }, unbound);
      expect(outcome(nobody.main), mode).toEqual({ status: 403, refusal: 'entity_not_org_bound' });
      expect(outcome(nobody.precheck), mode).toEqual(outcome(nobody.main));
    }
  });
});

it.each(ADAPTERS)('$path: measures a grant against the policy the request names', async (adapter) => {
  db.add('authorities', grant({ policy_hash: computeGuardPolicyHash('policy_of_acme') }));
  const named = await both(adapter, { policy_id: 'policy_of_acme' });
  expect(outcome(named.main)).toEqual({ status: 201, refusal: null });
  expect(outcome(named.precheck)).toEqual(outcome(named.main));
  expect(recorded(named.precheck)).toEqual(recorded(named.main));
  const usual = await both(adapter);
  expect(outcome(usual.main)).toEqual({ status: 403, refusal: 'not_admissible:authority_policy_mismatch' });
  expect(outcome(usual.precheck)).toEqual(outcome(usual.main));
});

it('under enforce_critical, lets a caller without a grant change only what needs no person', async () => {
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', 'enforce_critical');
  const rename = { target_changed_fields: ['display_name'], before_state: { display_name: 'A. Lee' }, after_state: { display_name: 'Ana Lee' } };
  const answers = await both(adapterAt('gov/benefit-address-change'), rename);
  expect(outcome(answers.main)).toEqual({ status: 201, refusal: null });
  expect(outcome(answers.precheck)).toEqual(outcome(answers.main));
  expect(recorded(answers.precheck)).toEqual(recorded(answers.main));
});

// ── The self-serve pilot ─────────────────────────────────────────────────────

const OBSERVE = { enforcement_mode: 'observe' };
const PILOT_MARK = { pilot_sandbox: true, scope: 'observe' };

async function newPilot(): Promise<{ api_key: string; organization_id: string }> {
  const answer = await send(provisionRoute, null, { vertical: 'gov', org: 'City of Example' });
  expect(answer.status).toBe(201);
  return answer.body;
}

describe('a self-serve pilot', () => {
  it.each(ADAPTERS)('$path: may observe without a grant, and the receipt says that it has none', async (adapter) => {
    const pilot = await newPilot();
    for (const setting of [undefined, 'enforce_default', 'enforce_critical', 'warn', 'shadow']) {
      vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', setting);
      for (const choice of [OBSERVE, { mode: 'observe' }]) {
        const answer = await precheck(adapter, choice, pilot.api_key);
        expect(outcome(answer), `${setting}`).toEqual({ status: 201, refusal: null });
        expect(answer.body).toMatchObject({ decision: 'observe', observed_decision: 'allow_with_signoff', receipt_status: 'observed' });
        expect(answer.body.canonical_action.authority).toMatchObject({ authority_verdict: 'registry_unavailable', authority_id: null });
        const state = created(answer.body.receipt_id);
        expect(state).toMatchObject({ authority_verdict: 'registry_unavailable', authority_binding: answer.body.canonical_action.authority });
        expect(state?.authority_enforcement?.admissibility).toBe('observed');
      }
    }
    expect(db.events('guard.authority.denied')).toEqual([]);
  });

  it.each(ADAPTERS)('$path: is refused when its grant is anything but missing', async (adapter) => {
    const pilot = await newPilot();
    const own = (over: Row = {}) => grant({ subject_ref: pilot.organization_id, organization_id: pilot.organization_id, ...over });
    const ask = async () => outcome(await precheck(adapter, OBSERVE, pilot.api_key));
    const refused = (reason: string) => ({ status: 403, refusal: `not_admissible:${reason}` });

    // Its organization has a registry now, and still no grant for this key.
    db.add('authority_registry_epoch', { organization_id: pilot.organization_id, epoch: 1 });
    const answer = await precheck(adapter, OBSERVE, pilot.api_key);
    expect(answer.status).toBe(201);
    expect(created(answer.body.receipt_id)).toMatchObject({ authority_verdict: 'unknown_authority', authority_enforcement: { admissibility: 'observed' } });

    for (const [reason, over] of [
      ['authority_revoked_authority', { revoked_at: '2026-12-01T00:00:00.000Z' }],
      ['authority_expired_authority', { valid_to: '2026-12-01T00:00:00.000Z' }],
      ['authority_wrong_scope', { action_scopes: ['policy_rollout'] }],
    ] as [string, Row][]) {
      db.table('authorities').splice(0, Infinity, own(over));
      expect(await ask(), reason).toEqual(refused(reason));
    }
    db.table('authorities').splice(0, Infinity, own());
    expect(await ask(), 'a valid grant').toEqual({ status: 201, refusal: null });

    db.table('authorities').length = 0;
    for (const [table, fault] of [['authorities', 'answers with an error'], ['authorities', 'throws'], ['authority_registry_epoch', 'throws']] as const) {
      db.broken.set(table, fault);
      expect(await ask(), `${table} ${fault}`).toEqual(refused('authority_unresolved'));
      db.broken.clear();
    }
  });

  it.each(ADAPTERS)('$path: may not do anything but observe', async (adapter) => {
    const pilot = await newPilot();
    db.add('authorities', grant({ subject_ref: pilot.organization_id, organization_id: pilot.organization_id }));
    db.add('authority_registry_epoch', { organization_id: pilot.organization_id, epoch: 1 });
    for (const choice of [{}, { enforcement_mode: 'enforce' }, { enforcement_mode: 'warn' }, { mode: 'enforce' }]) {
      expect(outcome(await precheck(adapter, choice, pilot.api_key)), JSON.stringify(choice)).toEqual({ status: 403, refusal: 'insufficient_permissions' });
    }
    expect(db.events('guard.trust_receipt.created')).toEqual([]);
  });

  it.each(ADAPTERS)('$path: is only who the server marked, with the key it was given', async (adapter) => {
    const almost: [string, string][] = [
      ['an ordinary key of the same organization', newKey('ep_entity_ordinary')],
      ['the mark without its scope', newKey('ep_entity_half_1', { metadata: { pilot_sandbox: true }, permissions: ['observe'] })],
      ['the scope without the mark', newKey('ep_entity_half_2', { metadata: { scope: 'observe' }, permissions: ['observe'] })],
      ['a mark that is text', newKey('ep_entity_text', { metadata: { pilot_sandbox: 'true', scope: 'observe' }, permissions: ['observe'] })],
      ['the mark on a key that may write but not observe', newKey('ep_entity_writer', { metadata: PILOT_MARK, permissions: ['read', 'write', 'admin'] })],
      ['a pilot from before the mark', newKey('ep_entity_old', {
        organization_id: 'ep_entity_old', display_name: 'Pilot · Old', description: 'Observe-mode pilot sandbox for Old', permissions: ['read', 'write'],
      })],
    ];
    for (const [name, key] of almost) {
      const answer = await precheck(adapter, OBSERVE, key);
      expect(answer.status, name).toBeGreaterThanOrEqual(401);
      expect(answer.status, name).toBeLessThanOrEqual(403);
    }
    expect(db.events('guard.trust_receipt.created')).toEqual([]);
  });

  it('sees the same report as before, on both self-serve pages', async () => {
    const pilot = await newPilot();
    for (const adapter of ADAPTERS) await precheck(adapter, OBSERVE, pilot.api_key);
    for (const scenario of FINANCE_LAB_SCENARIOS) {
      const answer = await sendTo('fin/payment-release', pilot.api_key, scenario.body(pilot.organization_id));
      expect(outcome(answer), scenario.id).toEqual({ status: 201, refusal: null });
    }
    const { body: report } = await send(pilotReportRoute, pilot.api_key, undefined, undefined, '/api/pilot/sandbox/report');
    expect(report.summary).toEqual({ total_actions: 14, would_allow: 0, would_require_signoff: 13, would_deny: 1 });
  });

  it('may not ask a person to approve, and loses no quorum it asks for', async () => {
    const pilot = await newPilot();
    const quorum = { mode: 'threshold', required: 2, approvers: [{ role: 'a', approver: 'approver:ada' }, { role: 'b', approver: 'approver:ben' }] };
    const answer = await precheck(adapterAt('fin/payment-release'), { ...OBSERVE, quorum_policy: quorum }, pilot.api_key);
    if (answer.status === 201) expect(created(answer.body.receipt_id)?.quorum_policy).toEqual(quorum);
    else expect(answer.status).toBe(422);
    const { body: receipt } = await precheck(adapterAt('fin/payment-release'), OBSERVE, pilot.api_key);
    const asked = await send(requestRoute, pilot.api_key, { receipt_id: receipt.receipt_id, approver_id: 'approver:ada' });
    expect(asked.status).toBe(403);
    expect(db.events('guard.signoff.requested')).toEqual([]);
  });
});

// ── Approving ────────────────────────────────────────────────────────────────

const RP_ID = 'emiliaprotocol.ai';
const ORIGIN = 'https://www.emiliaprotocol.ai';

function newApprover(approverId: string, role = 'approver') {
  const passkey = createSoftAuthenticator();
  const since = { valid_from: LONG_AGO, valid_to: null, revoked_at: null };
  db.add('approver_credentials', {
    organization_id: ORG, approver_id: approverId, approver_name: approverId, enrollment_basis: 'operator_attested', key_class: 'A',
    credential_id: passkey.credentialId, public_key_cose: passkey.cosePublicKeyB64u, public_key_spki: passkey.spkiB64u,
    sign_count: 0, transports: ['internal'], ...since,
  });
  db.add('authorities', grant({ authority_id: `authority-${approverId}`, subject_type: 'human_approver', subject_ref: approverId, role }));
  return { approverId, passkey };
}
type Approver = ReturnType<typeof newApprover>;

const requestOf = (signoffId: string) => db.events('guard.signoff.requested').find((row) => row.after_state.signoff_id === signoffId) as Row;
const ask = (receiptId: string, body: Row, key = caller) => send(requestRoute, key, { receipt_id: receiptId, ...body });

/** Asks for the challenge the passkey has to sign, ten seconds after the page was opened. */
function challenge({ approverId }: Approver, signoffId: string) {
  const state = created(requestOf(signoffId).target_id) as Row;
  db.table('signoff_metrics').splice(0, Infinity, { signoff_id: signoffId, rendered_at: new Date(Date.now() - 10_000).toISOString() });
  return send(passkeyOptionsRoute, null, {
    approver_id: approverId, decision: 'approved', confirmation_phrase: signoffConfirmationPhrase(state.action_type, state.action_hash),
  }, { signoffId });
}
const answerChallenge = ({ approverId, passkey }: Approver, signoffId: string, issued: Answer) => send(passkeyApproveRoute, null, {
  approver_id: approverId, decision: 'approved',
  assertion: passkey.assert({ challenge: issued.body.options.challenge, origin: ORIGIN, rpId: RP_ID }),
}, { signoffId });
async function approve(approver: Approver, signoffId: string): Promise<Answer> {
  const issued = await challenge(approver, signoffId);
  return issued.status === 200 ? answerChallenge(approver, signoffId, issued) : issued;
}
const consume = (receipt: Row, key = caller) => send(consumeRoute, key, { action_hash: receipt.action_hash, executing_system: 'erp' }, { receiptId: receipt.receipt_id });
const evidence = (receipt: Row, key = caller) => send(evidenceRoute, key, undefined, { receiptId: receipt.receipt_id });

/** Turns a stored receipt into what the same request would have stored in observe mode. */
function makeObserved(receiptId: string) {
  Object.assign(created(receiptId) as Row, {
    enforcement_mode: 'observe', decision: 'observe', observed_decision: 'allow_with_signoff', receipt_status: 'observed',
  });
}

describe.each(ADAPTERS)('$path: an observe receipt is a record, not a permission', (adapter) => {
  beforeEach(() => { db.add('authorities', grant()); });

  it('works from request to use in enforce mode', async () => {
    // The control: what is refused below is refused because of the mode alone.
    const ada = newApprover('approver:ada');
    const { body: receipt } = await precheck(adapter);
    const asked = await ask(receipt.receipt_id, { approver_id: ada.approverId });
    expect(outcome(asked)).toEqual({ status: 201, refusal: null });
    expect((await consume(receipt)).refusal).toBe('signoff_required');
    expect(outcome(await approve(ada, asked.body.signoff_id))).toEqual({ status: 200, refusal: null });
    expect(outcome(await consume(receipt))).toEqual({ status: 200, refusal: null });
    expect((await evidence(receipt)).body.signed).toBe(true);
  });

  it('gets no request for approval', async () => {
    for (const create of [precheck, main]) {
      const { body: receipt } = await create(adapter, OBSERVE);
      const asked = await ask(receipt.receipt_id, { approver_id: 'approver:ada' });
      expect(asked.status).toBeGreaterThanOrEqual(400);
      expect(asked.status).toBeLessThan(500);
    }
    expect(db.events('guard.signoff.requested')).toEqual([]);
  });

  it('gets neither a signing challenge nor an approval for a request that already exists', async () => {
    const ada = newApprover('approver:ada');
    const { body: receipt } = await precheck(adapter);
    const { signoff_id: signoffId } = (await ask(receipt.receipt_id, { approver_id: ada.approverId })).body;
    const issued = await challenge(ada, signoffId);
    expect(issued.status).toBe(200);
    makeObserved(receipt.receipt_id);

    const again = await challenge(ada, signoffId);
    const signed = await answerChallenge(ada, signoffId, issued);
    expect(db.events('guard.signoff.approved')).toEqual([]);
    expect(db.table('webauthn_challenges'), 'no new challenge').toHaveLength(1);
    for (const answer of [again, signed]) {
      expect(answer.status).toBeGreaterThanOrEqual(400);
      expect(answer.status).toBeLessThan(500);
    }
  });

  it('gets no approval by API key either', async () => {
    const ada = newKey('ep_entity_ada');
    const decide = async (observed: boolean) => {
      const { body: receipt } = await precheck(adapter);
      const { signoff_id: signoffId } = (await ask(receipt.receipt_id, { approver_id: 'ep_entity_ada' })).body;
      // A receipt that needs no passkey, as older ones do.
      requestOf(signoffId).after_state.required_assurance = null;
      (created(receipt.receipt_id) as Row).required_assurance = null;
      if (observed) makeObserved(receipt.receipt_id);
      return send(bearerApproveRoute, ada, { approved_action_hash: receipt.action_hash }, { signoffId });
    };
    expect((await decide(false)).status, 'the control, in enforce mode').toBe(200);
    const answer = await decide(true);
    expect(db.events('guard.signoff.approved'), 'only the control').toHaveLength(1);
    expect(answer.status).toBeGreaterThanOrEqual(400);
    expect(answer.status).toBeLessThan(500);
  });

  it('is neither consumed, nor attested as executed, nor signed as evidence', async () => {
    const { body: receipt } = await precheck(adapter, OBSERVE);
    expect(outcome(await consume(receipt))).toEqual({ status: 409, refusal: 'observe_receipt_not_authority' });
    const executed = await send(executionRoute, caller, { executing_system: 'erp', executed_action: receipt.canonical_action }, { receiptId: receipt.receipt_id });
    expect(executed.status).toBeGreaterThanOrEqual(400);
    expect((await evidence(receipt)).body.signed ?? false).toBe(false);
  });
});

// ── Several people ───────────────────────────────────────────────────────────

const ROSTER = [{ role: 'cfo', approver: 'approver:ada' }, { role: 'controller', approver: 'approver:ben' }];
const QUORUM = { mode: 'threshold', required: 2, distinct_humans: true, window_sec: 900, approvers: ROSTER };
const template = (action: string, over: Row = {}): Row => ({
  organization_id: ORG, action_type: action, min_required: 2, max_window_sec: 900, require_distinct_humans: true, quorum_required: true,
  allowed_approvers: ROSTER, allowed_modes: ['threshold'], ...over,
});

const WEAKER: [string, unknown][] = [
  ['one person instead of two', { ...QUORUM, required: 1 }],
  ['no number of people', { ...QUORUM, required: undefined }],
  ['a number of people as text', { ...QUORUM, required: '2' }],
  ['more time than allowed', { ...QUORUM, window_sec: 901 }],
  ['people who need not differ', { ...QUORUM, distinct_humans: false }],
  ['an approver from outside', { ...QUORUM, approvers: [...ROSTER, { role: 'friend', approver: 'approver:eve' }] }],
  ['another order of approval', { ...QUORUM, mode: 'ordered' }],
  ['text', 'two people'],
  ['a number', 2],
  ['true', true],
  ['an empty list', []],
  ['an empty object', {}],
];

describe.each(ADAPTERS)('$path: when several people must approve', (adapter) => {
  beforeEach(() => { db.add('authorities', grant()); });

  it('refuses a request without the quorum the organization requires', async () => {
    db.add('org_quorum_policies', template(adapter.action));
    for (const [mode, choice] of MODES) {
      for (const missing of [{}, { quorum_policy: null }, { quorum_policy: false }, { quorum_policy: '' }, { quorum_policy: 0 }]) {
        const answers = await both(adapter, { ...missing, ...choice });
        expect(outcome(answers.main), mode).toEqual({ status: 422, refusal: 'quorum_required' });
        expect(outcome(answers.precheck), `precheck, ${mode}, ${JSON.stringify(missing)}`).toEqual(outcome(answers.main));
      }
    }
    expect(db.events('guard.trust_receipt.created')).toEqual([]);
  });

  it.each(WEAKER)('refuses a quorum weaker than the organization allows: %s', async (_name, quorum) => {
    db.add('org_quorum_policies', template(adapter.action, { quorum_required: false }));
    for (const [mode, choice] of MODES) {
      const answers = await both(adapter, { quorum_policy: quorum, ...choice });
      expect(outcome(answers.main), mode).toEqual({ status: 422, refusal: 'quorum_policy_below_template' });
      expect(outcome(answers.precheck), `precheck, ${mode}`).toEqual(outcome(answers.main));
    }
    expect(db.events('guard.trust_receipt.created')).toEqual([]);
  });

  it.each(WEAKER)('treats a quorum the organization says nothing about as the main endpoint does: %s', async (_name, quorum) => {
    for (const [mode, choice] of MODES) {
      const answers = await both(adapter, { quorum_policy: quorum, ...choice });
      expect(outcome(answers.precheck), `precheck, ${mode}`).toEqual(outcome(answers.main));
      for (const answer of [answers.main, answers.precheck]) {
        // Kept as it was sent, or refused. Never dropped.
        if (answer.status === 201) expect(created(answer.body.receipt_id)?.quorum_policy, mode).toEqual(JSON.parse(JSON.stringify(quorum)));
        else expect(outcome(answer), mode).toEqual({ status: 422, refusal: 'invalid_quorum_policy' });
      }
    }
  });

  it('refuses a quorum that could never be complete', async () => {
    const [cfo, controller] = ROSTER;
    for (const [name, quorum] of [
      ['three of two people', { ...QUORUM, required: 3 }],
      ['nobody', { ...QUORUM, required: 0 }],
      ['the caller as one of the two', { ...QUORUM, approvers: [cfo, { role: 'controller', approver: CALLER }] }],
      ['one person in both places', { ...QUORUM, approvers: [cfo, { ...controller, approver: cfo.approver }] }],
      ['a place without a name', { ...QUORUM, approvers: [cfo, { role: 'controller' }] }],
    ] as [string, Row][]) {
      const answers = await both(adapter, { quorum_policy: quorum });
      expect(outcome(answers.main), `main endpoint, ${name}`).toEqual({ status: 422, refusal: 'invalid_quorum_policy' });
      expect(outcome(answers.precheck), `precheck, ${name}`).toEqual(outcome(answers.main));
    }
    expect(db.events('guard.trust_receipt.created')).toEqual([]);
  });

  it('refuses a quorum it cannot check', async () => {
    for (const fault of ['answers with an error', 'throws'] as const) {
      db.broken.set('org_quorum_policies', fault);
      for (const [mode, choice] of MODES) {
        const answers = await both(adapter, { quorum_policy: QUORUM, ...choice });
        expect(outcome(answers.main), mode).toEqual({ status: 503, refusal: 'quorum_template_unavailable' });
        expect(outcome(answers.precheck), `precheck, ${mode}`).toEqual(outcome(answers.main));
        const without = await both(adapter, choice);
        expect(outcome(without.main), mode).toEqual({ status: 201, refusal: null });
        expect(outcome(without.precheck), `precheck, ${mode}`).toEqual(outcome(without.main));
      }
    }
  });

  it('refuses a quorum without an organization rule where the server demands one', async () => {
    vi.stubEnv('EP_QUORUM_TEMPLATE_REQUIRED', 'true');
    for (const [mode, choice] of MODES) {
      const answers = await both(adapter, { quorum_policy: QUORUM, ...choice });
      expect(outcome(answers.main), mode).toEqual({ status: 422, refusal: 'quorum_template_missing' });
      expect(outcome(answers.precheck), `precheck, ${mode}`).toEqual(outcome(answers.main));
    }
  });

  it('keeps a valid quorum, asks everyone in it, and can be used only when all have approved', async () => {
    db.add('org_quorum_policies', template(adapter.action));
    const [ada, ben] = [newApprover('approver:ada', 'cfo'), newApprover('approver:ben', 'controller')];
    const { status, body: receipt } = await precheck(adapter, { quorum_policy: QUORUM });
    expect(status).toBe(201);
    expect(created(receipt.receipt_id)?.quorum_policy).toEqual(QUORUM);

    const asked = await ask(receipt.receipt_id, {});
    expect(asked.body.signoffs?.map((signoff: Row) => signoff.approver_id)).toEqual([ada.approverId, ben.approverId]);
    const [first, second] = asked.body.signoffs;
    expect(outcome(await approve(ada, first.signoff_id))).toEqual({ status: 200, refusal: null });
    expect((await consume(receipt)).status).toBe(403);
    expect(outcome(await approve(ben, second.signoff_id))).toEqual({ status: 200, refusal: null });
    expect(outcome(await consume(receipt))).toEqual({ status: 200, refusal: null });
  });
});

it.each(RELEASES)('$path: a release of a million cannot name a quorum of one', async (adapter) => {
  db.add('authorities', grant());
  for (const [mode, choice] of MODES) {
    const answers = await both(adapter, { amount: 1_000_000, quorum_policy: { ...QUORUM, required: 1 }, ...choice });
    // An observe receipt can never be used, so the amount refuses nothing there.
    const expected = mode.startsWith('observe') ? { status: 201, refusal: null } : { status: 422, refusal: 'quorum_policy_below_tier' };
    expect(outcome(answers.main), `main endpoint, ${mode}`).toEqual(expected);
    expect(outcome(answers.precheck), `precheck, ${mode}`).toEqual(expected);
    if (expected.status === 201) expect(recorded(answers.precheck), mode).toEqual(recorded(answers.main));
  }
});

// ── Ordinary use, and the rules only these routes have ───────────────────────

describe.each(ADAPTERS)('$path: ordinary use', (adapter) => {
  beforeEach(() => { db.add('authorities', grant()); });

  it('decides as the main endpoint does, whatever the request says about the change', async () => {
    const descriptions: Row[] = [{}, { target_changed_fields: [] }, { target_changed_fields: ['note'] }, { changed_fields: ['note'] }, { target_changed_fields: ['bank_account'] },
      { risk_flags: ['known_compromised_device'] }, { amount: 1_250_000, currency: 'USD' }];
    for (const description of descriptions) {
      for (const [mode, choice] of MODES) {
        const answers = await both(adapter, { ...description, ...choice });
        expect(outcome(answers.main), JSON.stringify(description)).toEqual({ status: 201, refusal: null });
        expect(outcome(answers.precheck), JSON.stringify(description)).toEqual({ status: 201, refusal: null });
        expect(recorded(answers.precheck), `${JSON.stringify(description)}, ${mode}`).toEqual(recorded(answers.main));
      }
    }
  });

  it('holds an action for a person when the request names a field nobody knows', async () => {
    for (const fields of [[], ['note'], ['Bank_Account']]) {
      const { body } = await precheck(adapter, { target_changed_fields: fields });
      expect(body, JSON.stringify(fields)).toMatchObject({ receipt_status: 'pending_signoff', signoff_required: true, required_assurance: 'A' });
    }
  });

  it('keeps its own stricter rules', async () => {
    const without = (name: string) => Object.fromEntries(Object.entries(requestFor(adapter)).filter(([key]) => key !== name));
    const answer = async (body: Row) => outcome(await sendTo(adapter.path, caller, body));
    expect(await answer(without(adapter.target))).toEqual({ status: 400, refusal: `missing_${adapter.target}` });
    expect(await answer(without('before_state'))).toEqual({ status: 400, refusal: 'missing_state' });
    expect(await answer(without('after_state'))).toEqual({ status: 400, refusal: 'missing_state' });
    expect(await answer(requestFor(adapter, { enforcement_mode: 'off' }))).toEqual({ status: 400, refusal: 'invalid_enforcement_mode' });
    expect(await answer(requestFor(adapter, { grant_hash: 'sha256:nope' }))).toEqual({ status: 400, refusal: 'invalid_grant_hash' });
    expect(db.events('guard.trust_receipt.created')).toEqual([]);

    const grantHash = `sha256:${'a'.repeat(64)}`;
    expect((await precheck(adapter, { grant_hash: grantHash })).body.canonical_action.grant_hash).toBe(grantHash);

    const blocked = await precheck(adapter, { counterparty_name: 'Blocked Person Alpha', ...AMOUNT });
    expect(blocked.body).toMatchObject({ decision: 'deny', receipt_status: 'denied' });
    db.broken.set('aml_history', 'answers with an error');
    expect(outcome(await precheck(adapter, { counterparty_name: 'Acme Trading', ...AMOUNT }))).toEqual({ status: 503, refusal: 'aml_history_unavailable' });
  });

  it('answers a body that is no object with a reason', async () => {
    const pilot = await newPilot();
    for (const text of ['null', '[]', '"text"', '5', 'true', '{', '']) {
      const expected = await send(mainRoute, caller, text);
      expect(expected.status, `main endpoint, ${text}`).toBe(400);
      expect((await sendTo(adapter.path, caller, text)).status, `precheck, ${text}`).toBe(400);
      const observed = await sendTo(adapter.path, pilot.api_key, text);
      expect(observed.status, `precheck, pilot, ${text}`).toBeGreaterThanOrEqual(400);
      expect(observed.status, `precheck, pilot, ${text}`).toBeLessThan(500);
    }
  });

  it('refuses a key that may not write, an unknown key and an outage of the key service as the main endpoint does', async () => {
    const reader = newKey('ep_entity_reader', { permissions: ['read'] });
    for (const key of [reader, `ep_live_${'0'.repeat(64)}`]) {
      const answers = await both(adapter, {}, key);
      expect(answers.main.status).toBeGreaterThanOrEqual(401);
      expect(outcome(answers.precheck)).toEqual(outcome(answers.main));
    }
    db.broken.set('api_keys', 'answers with an error');
    const answers = await both(adapter);
    expect(answers.main.status).toBe(503);
    expect(outcome(answers.precheck)).toEqual(outcome(answers.main));
  });

  it('refuses a request in the name of somebody else as the main endpoint does', async () => {
    const answers = await both(adapter, { actor_id: 'ep_entity_boss' });
    expect(outcome(answers.main)).toEqual({ status: 403, refusal: 'actor_id_mismatch' });
    expect(outcome(answers.precheck)).toEqual(outcome(answers.main));
  });
});

// ── Cents ────────────────────────────────────────────────────────────────────

describe.each(ADAPTERS)('$path: an amount with cents', (adapter) => {
  const cents = { amount: 82_000.5, currency: 'USD' };

  it('is accepted from a caller with a grant, and refused by name from one without', async () => {
    const without = await both(adapter, cents);
    expect(outcome(without.precheck), 'precheck, no grant').toEqual({ status: 403, refusal: 'not_admissible:authority_unresolved' });
    expect(outcome(without.main), 'main endpoint, no grant').toEqual({ status: 403, refusal: 'not_admissible:authority_unresolved' });
    db.add('authorities', grant());
    const answers = await both(adapter, cents);
    expect(outcome(answers.precheck), 'precheck').toEqual({ status: 201, refusal: null });
    expect(outcome(answers.main), 'main endpoint').toEqual({ status: 201, refusal: null });
    expect(recorded(answers.precheck)).toEqual(recorded(answers.main));
  });

  it('is accepted from a self-serve pilot', async () => {
    const pilot = await newPilot();
    const answer = await precheck(adapter, { ...cents, ...OBSERVE }, pilot.api_key);
    expect(outcome(answer)).toEqual({ status: 201, refusal: null });
    expect(answer.body.canonical_action.authority).toMatchObject({ authority_verdict: 'registry_unavailable' });
  });

  it('is measured against a limit with cents, which holds nobody else up', async () => {
    db.add('authorities', [grant({ max_amount_usd: 81_999.99 }), grant({ authority_id: 'authority-2', subject_ref: 'ep_entity_colleague' })]);
    const colleague = newKey('ep_entity_colleague');
    for (const [name, answer, amount, key] of [
      ['at the limit', { status: 201, refusal: null }, 81_999.99, caller],
      ['a cent above it', { status: 403, refusal: 'not_admissible:authority_amount_exceeded' }, 82_000, caller],
      ['a colleague without a limit', { status: 201, refusal: null }, 82_000, colleague],
    ] as [string, object, number, string][]) {
      const answers = await both(adapter, { amount, currency: 'USD' }, key);
      expect(outcome(answers.precheck), `precheck, ${name}`).toEqual(answer);
      expect(outcome(answers.main), `main endpoint, ${name}`).toEqual(answer);
    }
  });
});

it('a renamed recipient needs a grant but no person', async () => {
  const adapter = adapterAt('gov/benefit-address-change');
  const rename = { target_changed_fields: ['display_name'], before_state: { display_name: 'A. Lee' }, after_state: { display_name: 'Ana Lee' } };
  expect(outcome(await precheck(adapter, rename))).toEqual({ status: 403, refusal: 'not_admissible:authority_unresolved' });
  db.add('authorities', grant());
  const { body: receipt } = await precheck(adapter, rename);
  expect(receipt).toMatchObject({ receipt_status: 'issued', signoff_required: false });
  expect(outcome(await consume(receipt))).toEqual({ status: 200, refusal: null });
});
