// SPDX-License-Identifier: Apache-2.0
//
// A policy rollout with decimals in its rules, its metadata or the rollouts it
// replaces: from the request through the approver's page and passkey to the
// activation, on the real routes. With INTEGRATION_POSTGRES=1 the activation runs
// in PostgreSQL, through the function that production calls.

import { randomUUID } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  createMemoryDatabase,
  decideWithPasskey,
  enrollApprover,
  jsonRequest,
  type Approver,
  type MemoryDatabase,
} from './helpers/guard-approval-world.js';
import { createMigratedDatabase, migration, type MigratedDatabase } from './helpers/migrated-database';

const world = vi.hoisted(() => ({ db: null as any, activate: null as any }));
const KEY = 'ept_live_control_plane';
const TENANT = '11111111-1111-4111-8111-111111111111';

vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => world.db.client }));
vi.mock('@/lib/supabase', () => ({ getServiceClient: () => world.db.client, authenticateRequest: async () => null }));
vi.mock('@/lib/cloud/auth', () => ({
  authenticateCloudRequest: async () => ({
    tenantId: '11111111-1111-4111-8111-111111111111',
    environment: 'production',
    permissions: ['policy_rollout', 'receipt.read', 'receipt.evidence'],
    keyId: 'key_control_plane',
  }),
}));
vi.mock('@/lib/rate-limit', () => ({ checkRateLimit: async () => ({ allowed: true }), getClientIP: () => '203.0.113.7' }));
vi.mock('@/lib/logger.js', () => ({
  logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

import { POST as rollOutPolicy } from '../app/api/cloud/policies/[policyId]/rollout/route.js';
import { POST as createReceipt } from '../app/api/v1/trust-receipts/route.js';
import { GET as readEvidence } from '../app/api/v1/trust-receipts/[receiptId]/evidence/route.js';
import { POST as requestSignoff } from '../app/api/v1/signoffs/request/route.js';
import { POST as options } from '../app/api/v1/signoffs/[signoffId]/webauthn-options/route.js';
import { POST as decide } from '../app/api/v1/signoffs/[signoffId]/approve-webauthn/route.js';
import SignoffPage from '../app/signoff/[signoffId]/page.js';
import { canonicalize, withDecimalStrings } from '../lib/canonical-json.js';
import { hashCanonicalAction } from '../lib/guard-policies.js';
import { verifyReceipt } from '../packages/verify/index.js';

let db: MemoryDatabase;
let ada: Approver;

const answer = async (response: Response) => ({ status: response.status, ...(await response.json()) });
const policy = () => db.table('handshake_policies')[0];
const created = () => db.events('guard.trust_receipt.created').at(-1)!.after_state;
const activate = async (body: object) => answer(await rollOutPolicy(
  jsonRequest({ version: 2, environment: 'production', ...body }, KEY) as any,
  { params: Promise.resolve({ policyId: policy().policy_id }) },
));
const mint = async (request: object) => answer(await createReceipt(jsonRequest(request, KEY) as any));

/** The receipt request that the rollout route answers with, for these rules. */
async function authorizationFor(rules: object, body: object = {}) {
  policy().rules = rules;
  const asked = await activate(body);
  expect(asked.status, JSON.stringify(asked)).toBe(428);
  return asked.authorization_request;
}

/** Creates that receipt and has Ada look at it and approve it. */
async function approve(rules: object, body: object = {}) {
  const receipt = await mint(await authorizationFor(rules, body));
  expect(receipt.status, JSON.stringify(receipt)).toBe(201);
  const { signoff_id: signoffId } = await answer(await requestSignoff(
    jsonRequest({ receipt_id: receipt.receipt_id, approver_id: ada.approverId }, KEY) as any,
  ));
  const page = renderToStaticMarkup(await SignoffPage({ params: Promise.resolve({ signoffId }) })).replaceAll('&quot;', '"');
  const signed = await decideWithPasskey(db, { options, decide }, ada, signoffId);
  expect(signed.status, JSON.stringify(signed.body)).toBe(200);
  return { receipt, page, submit: () => activate({ ...body, authorization: { receipt_id: receipt.receipt_id } }) };
}

const WHOLE = { rules: { min_score: 1, limits: [1, 2], deny: ['compromised'] }, metadata: { ticket: 'CAB-42', budget: 130 } };
const DECIMAL = {
  rules: { min_score: 0.85, limits: [1, 2.5, { share: -0.1 }], note: '0.85' },
  metadata: { ticket: 'CAB-42', budget: 129.99, smallest: 0.000001 },
};
const CANARY = { strategy: 'canary', canary_pct: 10 };

beforeEach(() => {
  // Who may start a rollout is another registry question, tested elsewhere.
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', 'shadow');
  db = createMemoryDatabase();
  world.db = db;
  world.activate = vi.fn(async (args: any) => ({
    data: { rollout_id: randomUUID(), canary_pct: args.p_canary_pct, initiated_at: new Date().toISOString() }, error: null,
  }));
  const { rpc } = db.client;
  db.client.rpc = ((name: string, args: any) => (name === 'activate_policy_rollout_authorized'
    ? { single: () => world.activate(args) }
    : rpc(name, args))) as any;
  db.insert('handshake_policies', {
    policy_id: randomUUID(), tenant_id: TENANT, policy_key: `policy-${randomUUID()}`, name: 'Strict', version: 2, mode: 'mutual', status: 'active',
  });
  ada = enrollApprover(db, TENANT, 'approver:ada', 'policy_admin');
  Object.assign(ada.authority, {
    authority_id: randomUUID(), action_scopes: ['policy_rollout'], key_id: `ada:${randomUUID()}`, public_key: 'none', algorithm: 'none',
  });
});
afterEach(() => vi.unstubAllEnvs());

describe('a policy rollout', () => {
  it.each([
    ['whole numbers, at once', WHOLE, {}],
    ['whole numbers, as a canary', WHOLE, CANARY],
    ['decimals, at once', DECIMAL, {}],
    ['decimals, as a canary', DECIMAL, CANARY],
  ])('is shown, approved, signed and activated: %s', async (_label, { rules, metadata }, strategy) => {
    const { receipt, page, submit } = await approve(rules, { metadata, ...strategy });
    const { canonical_action: action, after_state_hash: afterStateHash } = created();
    // The approver, the device and every verifier hash the same bytes.
    expect(hashCanonicalAction(action)).toBe(receipt.action_hash);
    expect(() => canonicalize(action)).not.toThrow();
    expect(action).toMatchObject({
      rollout_policy_rules: withDecimalStrings(rules),
      rollout_metadata: withDecimalStrings(metadata),
      rollout_canary_pct: 'canary_pct' in strategy ? 10 : null,
    });
    expect(page).toContain(canonicalize(withDecimalStrings(rules)));

    const evidence = await answer(await readEvidence(
      jsonRequest(null, KEY, 'GET') as any, { params: Promise.resolve({ receiptId: receipt.receipt_id }) },
    ));
    expect(evidence).toMatchObject({ signed: true });
    expect(verifyReceipt(evidence.document, evidence.public_key).valid).toBe(true);

    expect(await submit()).toMatchObject({ status: 'active', authorization_action_hash: receipt.action_hash });
    // What is activated are the rules and the metadata themselves.
    const [[sent]] = world.activate.mock.calls;
    expect(sent).toMatchObject({ p_metadata: metadata, p_signed_after_state: { policy_rules: rules, metadata } });
    expect(afterStateHash).toBe(hashCanonicalAction(sent.p_signed_after_state));
  });

  it('carries whole numbers, text and structure into the action as they are', async () => {
    const rules = { ...WHOLE.rules, version: '1.50', nested: [[3, 1, 2], { b: null, a: true }, '0.85'], most: Number.MAX_SAFE_INTEGER, least: -7 };
    await mint(await authorizationFor(rules, { metadata: WHOLE.metadata }));
    expect(created().canonical_action).toMatchObject({
      rollout_policy_rules: rules,
      rollout_metadata: WHOLE.metadata,
      rollout_before_state: { active_rollouts: [] },
      rollout_after_state: { policy_rules: rules, metadata: WHOLE.metadata, canary_pct: null },
    });
  });

  it('may replace one whose metadata has decimals', async () => {
    db.insert('policy_rollouts', {
      rollout_id: randomUUID(), policy_id: policy().policy_id, tenant_id: TENANT, version: 2, environment: 'production',
      strategy: 'immediate', status: 'active', canary_pct: null, metadata: { budget: 12.5 }, authorization_receipt_id: null,
    });
    const { submit } = await approve(WHOLE.rules);
    expect(created().canonical_action.rollout_before_state.active_rollouts).toMatchObject([{ version: 2, metadata: { budget: '12.5' } }]);
    expect(await submit()).toMatchObject({ status: 'active' });
    expect(world.activate.mock.calls[0][0].p_signed_before_state.active_rollouts).toMatchObject([{ metadata: { budget: 12.5 } }]);
  });

  it.each([
    ['another value', 0.86],
    ['the same digits as text', '0.85'],
    ['a whole number', 1],
  ])('is refused when a rule became %s after the approval', async (_label, changed) => {
    const { submit } = await approve({ min_score: 0.85 });
    policy().rules = { min_score: changed };
    const refused = await submit();
    expect(refused).toMatchObject({ status: 409 });
    expect(refused.type).toContain('rollout_authorization_stale');
    expect(world.activate).not.toHaveBeenCalled();
  });

  it.each([
    ['rollout_policy_rules', '.min_score', { rules: { min_score: 0.1234567 } }],
    ['rollout_policy_rules', '.limits[1].share', { rules: { limits: [1, { share: 1e-7 }] } }],
    ['rollout_policy_rules', '.most', { rules: { most: 2 ** 53 } }],
    ['rollout_metadata', '.budget', { rules: {}, metadata: { budget: 1234567890.123456 } }],
    ['before_state', '.active_rollouts[0].metadata.share', { rules: {}, active: { share: 1 / 3 } }],
  ])('is refused at the request, with the place, for a number no signature can carry: %s%s', async (field, place, { rules, metadata, active }: any) => {
    if (active) {
      db.insert('policy_rollouts', {
        rollout_id: randomUUID(), policy_id: policy().policy_id, tenant_id: TENANT, version: 1, environment: 'production',
        strategy: 'immediate', status: 'active', canary_pct: null, metadata: active, authorization_receipt_id: null,
      });
    }
    const refused = await mint(await authorizationFor(rules, metadata ? { metadata } : {}));
    expect(refused).toMatchObject({ status: 400, detail: expect.stringContaining(`${field}${place} must be a whole number`) });
    expect(refused.type).toContain(`invalid_${field}`);
    expect(db.events('guard.trust_receipt.created')).toEqual([]);
  });
});

describe('a policy rollout and the limit of its approver', () => {
  it('states no amount, so a grant with a limit does not cover it, and another one can', async () => {
    const { receipt, submit } = await approve(WHOLE.rules);
    const evidence = async () => answer(await readEvidence(
      jsonRequest(null, KEY, 'GET') as any, { params: Promise.resolve({ receiptId: receipt.receipt_id }) },
    ));
    Object.assign(ada.authority, { max_amount_usd: 1_000_000, currency: 'USD' });
    expect(await submit()).toMatchObject({ status: 403, detail: expect.stringContaining('amount_or_ceiling_unprovable') });
    expect(await evidence()).toMatchObject({ signed: false });
    expect(world.activate).not.toHaveBeenCalled();

    const { id: _id, ...grant } = ada.authority;
    db.insert('authorities', { ...grant, authority_id: randomUUID(), max_amount_usd: null });
    expect(await evidence()).toMatchObject({ signed: true });
    expect(await submit()).toMatchObject({ status: 'active' });
  });

  it('is judged alike by the evidence and by the activation when it does state one', async () => {
    const request = await authorizationFor(WHOLE.rules);
    const receipt = await mint({ ...request, amount: 1_000, currency: 'USD' });
    const { signoff_id: signoffId } = await answer(await requestSignoff(
      jsonRequest({ receipt_id: receipt.receipt_id, approver_id: ada.approverId }, KEY) as any,
    ));
    db.insert('signoff_metrics', { signoff_id: signoffId });
    expect((await decideWithPasskey(db, { options, decide }, ada, signoffId)).status).toBe(200);
    const outcome = async () => ({
      signed: (await answer(await readEvidence(
        jsonRequest(null, KEY, 'GET') as any, { params: Promise.resolve({ receiptId: receipt.receipt_id }) },
      ))).signed,
      status: (await activate({ authorization: { receipt_id: receipt.receipt_id } })).status,
    });
    Object.assign(ada.authority, { max_amount_usd: 999.99, currency: 'USD' });
    expect(await outcome()).toEqual({ signed: false, status: 403 });
    Object.assign(ada.authority, { max_amount_usd: 1_000 });
    expect(await outcome()).toEqual({ signed: true, status: 'active' });
  });
});

const MIGRATION = '20261230113000';
const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;

suite('a policy rollout in PostgreSQL', () => {
  let database: MigratedDatabase;
  const query = async (text: string, values: unknown[] = []) => (await database.client.query(text, values)).rows;

  /** Copies the rows that the routes recorded and that are not there yet. */
  const copied = new Set<string>();
  async function copy(table: string) {
    const known = (await query('SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = $2', ['public', table]))
      .map((row) => row.column_name);
    for (const row of db.table(table).filter(({ id }) => !copied.has(id))) {
      const columns = Object.keys(row).filter((column) => known.includes(column)).join(', ');
      await query(
        `INSERT INTO public.${table} (${columns}) SELECT ${columns} FROM jsonb_populate_record(NULL::public.${table}, $1::jsonb)`,
        [JSON.stringify(row)],
      );
      copied.add(row.id);
    }
  }
  const storeRules = (rules: object) => (
    query('UPDATE handshake_policies SET rules = $1 WHERE policy_id = $2', [JSON.stringify(rules), policy().policy_id])
  );

  /** What supabase-js does for the route: the function call, as service_role. */
  async function activateInDatabase(args: Record<string, any>, rules = policy().rules) {
    for (const table of ['handshake_policies', 'approver_credentials', 'authorities', 'audit_events']) await copy(table);
    await storeRules(rules);
    const names = Object.keys(args);
    await query('SET ROLE service_role');
    try {
      const [{ data }] = await query(
        `SELECT to_jsonb(activated) AS data FROM public.activate_policy_rollout_authorized(
           ${names.map((name, index) => `${name} => $${index + 1}`).join(', ')}) AS activated`,
        names.map((name) => (args[name] && typeof args[name] === 'object' && !Array.isArray(args[name]) ? JSON.stringify(args[name]) : args[name])),
      );
      if (data.strategy === 'immediate') db.table('policy_rollouts').length = 0;
      db.insert('policy_rollouts', data);
      return { data, error: null };
    } catch (error) {
      return { data: null, error };
    } finally {
      await query('RESET ROLE');
    }
  }
  const functionNow = () => query(
    `SELECT prosrc, proowner, proacl::text, prosecdef, proconfig, provolatile FROM pg_proc
     WHERE oid::regprocedure::text LIKE 'activate_policy_rollout_authorized_state_locked_v1(%'`,
  );

  beforeAll(async () => { database = await createMigratedDatabase(MIGRATION); }, 60_000);
  afterAll(() => database?.drop());
  beforeEach(() => { world.activate = vi.fn(activateInDatabase); });

  it('needs the migration for decimals only, and until then refuses them without a trace', async () => {
    const { receipt, submit } = await approve(DECIMAL.rules, { metadata: DECIMAL.metadata });
    const refused = await submit();
    expect(refused).toMatchObject({ status: 403 });
    expect(refused.type).toContain('rollout_authorization_invalid');
    expect(await query('SELECT 1 FROM policy_rollouts WHERE authorization_receipt_id = $1', [receipt.receipt_id])).toEqual([]);
    expect(await query("SELECT 1 FROM audit_events WHERE target_id = $1 AND event_type LIKE '%consumed'", [receipt.receipt_id])).toEqual([]);

    for (const strategy of [{}, CANARY]) {
      const whole = await approve(WHOLE.rules, { metadata: WHOLE.metadata, ...strategy });
      expect(await whole.submit()).toMatchObject({ status: 'active' });
    }
  });

  it('gets four changed comparisons from the migration, and nothing else', async () => {
    const [before, ...others] = await functionNow();
    expect(others).toEqual([]);
    await query(migration(MIGRATION));
    const [after] = await functionNow();
    expect({ ...after, prosrc: null }).toEqual({ ...before, prosrc: null });
    const lines = after.prosrc.split('\n');
    const changed = before.prosrc.split('\n').flatMap((line: string, index: number) => (line === lines[index] ? [] : [lines[index]]));
    expect(changed).toHaveLength(4);
    for (const line of changed) expect(line).toContain('public.policy_rollout_signed_form(');
    expect(lines).toHaveLength(before.prosrc.split('\n').length);
    // Applying it again changes nothing.
    await query(migration(MIGRATION));
    expect(await functionNow()).toEqual([after]);
    expect(await query(
      `SELECT has_function_privilege(role, 'public.policy_rollout_signed_form(jsonb)', 'EXECUTE') AS may
       FROM unnest(ARRAY['anon', 'authenticated', 'service_role']) AS role`,
    )).toEqual([{ may: false }, { may: false }, { may: false }]);
  });

  it('is activated with decimals, and so is the next one that replaces it', async () => {
    const first = await approve(DECIMAL.rules, { metadata: DECIMAL.metadata });
    expect(await first.submit()).toMatchObject({ status: 'active', authorization_action_hash: first.receipt.action_hash });
    const again = await first.submit();
    expect(again).toMatchObject({ status: 409 });

    // The table holds the numbers, not the text that was signed.
    const metadataOf = async (receiptId: string) => (
      (await query('SELECT status, metadata FROM policy_rollouts WHERE authorization_receipt_id = $1', [receiptId]))[0]
    );
    expect(await metadataOf(first.receipt.receipt_id)).toEqual({ status: 'active', metadata: DECIMAL.metadata });

    const second = await approve({ min_score: 0.9 });
    expect(created().canonical_action.rollout_before_state.active_rollouts).toMatchObject([{ metadata: { budget: '129.99' } }]);
    expect(await second.submit()).toMatchObject({ status: 'active' });
    expect(await metadataOf(first.receipt.receipt_id)).toMatchObject({ status: 'superseded' });

    const canary = await approve({ min_score: 0.95 }, { metadata: { share: 0.5 }, ...CANARY });
    expect(await canary.submit()).toMatchObject({ status: 'active', canary_pct: 10 });
  });

  it.each([
    ['another value', 0.86],
    ['the same digits as text', '0.85'],
  ])('is refused when the stored rule becomes %s at the last moment', async (_label, changed) => {
    const { submit } = await approve({ min_score: 0.85 });
    // The route has read the rules. The database reads them again under its lock.
    world.activate = (args: any) => activateInDatabase(args, { min_score: changed });
    const refused = await submit();
    expect(refused.status).toBe(409);
    expect(refused.type).toContain('rollout_authorization_stale');
  });

  it('is refused when the signed action states another decimal than the rules', async () => {
    const { submit } = await approve({ min_score: 0.85 });
    world.activate = (args: any) => {
      created().canonical_action.rollout_policy_rules.min_score = '0.86';
      return activateInDatabase(args);
    };
    const refused = await submit();
    expect(refused.status).toBe(403);
    expect(refused.type).toContain('rollout_authorization_invalid');
  });

  it('writes every number as the application does', async () => {
    const texts = [
      '0.85', '0.850', '1', '1.0', '-0.5', '0.000001', '1e-3', '12.5e1', '129.99', '999999999.999999', '-123456789.25', '0', '-0.0',
      '9007199254740991', '"0.85"', '"text"', 'null', 'true', '[]', '{}',
      '[1, 2.5, [0.1, {"b": 0.25, "a": [3, 1.5, 2]}], "0.5"]', '{"__proto__": 0.5, "constructor": {"x": 1.25}, "": 0.75, "é": 0.1}',
    ];
    for (const text of texts) {
      const [{ signed }] = await query('SELECT public.policy_rollout_signed_form($1::jsonb)::text AS signed', [text]);
      expect(canonicalize(JSON.parse(signed)), text).toBe(canonicalize(withDecimalStrings(JSON.parse(text))));
    }
  });
});
