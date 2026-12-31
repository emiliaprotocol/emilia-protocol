// SPDX-License-Identifier: Apache-2.0
//
// A lookup that fails says nothing about the record: it may well be there. These
// tests run the real supabase-js client against a fake PostgREST that has the
// column types and relations of the production database, so the client and the
// schema, not a mock, decide what a failure looks like.

import fs from 'node:fs';
import path from 'node:path';
import { createClient } from '@supabase/supabase-js';
import { NextRequest } from 'next/server';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

type Answer = any[] | 'down' | { code: string; message: string };
let database: (table: string, url: URL, method: string) => Answer;
let auth: object;
let operator: object | null;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Columns that hold UUIDs in production. Postgres refuses any other text there. */
const UUID_COLUMNS: Record<string, string[]> = {
  receipts: ['entity_id', 'submitted_by'],
  handshakes: ['handshake_id'],
  handshake_parties: ['handshake_id'],
  tenant_members: ['tenant_id'],
  signoff_consumptions: ['signoff_id'],
};

/** What PostgREST or Postgres refuses before it looks at any row. */
function refused(table: string, url: URL): Answer | null {
  // Production has no foreign key from continuity_decisions to continuity_claims.
  if (/continuity_decisions\s*\(/.test(url.searchParams.get('select') ?? '')) {
    return { code: 'PGRST200', message: "Could not find a relationship between 'continuity_claims' and 'continuity_decisions' in the schema cache" };
  }
  // Nor does signoff_challenges have an `id`: its key is challenge_id.
  if (table === 'signoff_challenges' && url.searchParams.get('select') === 'id') return { code: '42703', message: 'column signoff_challenges.id does not exist' };
  for (const [column, filter] of url.searchParams) {
    const values = filter.replace(/^[a-z]+\./, '').replace(/^\((.*)\)$/, '$1').split(',').map((value) => value.replace(/^"|"$/g, ''));
    if (values.some((value) => value.includes('\u0000'))) return { code: '22021', message: 'invalid byte sequence for encoding "UTF8": 0x00' };
    const wrong = UUID_COLUMNS[table]?.includes(column) && values.find((value) => !UUID.test(value));
    if (wrong) return { code: '22P02', message: `invalid input syntax for type uuid: "${wrong}"` };
  }
  return null;
}

async function fakePostgrest(input: any, init: RequestInit = {}): Promise<Response> {
  const url = new URL(String(input));
  const table = url.pathname.replace('/rest/v1/', '');
  const answer = refused(table, url) ?? database(table, url, init.method ?? 'GET');
  if (answer === 'down') {
    throw new TypeError('fetch failed', { cause: Object.assign(new Error('connect ECONNREFUSED 10.0.0.1:443'), { code: 'ECONNREFUSED' }) });
  }
  if (!Array.isArray(answer)) return Response.json({ details: null, hint: null, ...answer }, { status: 400 });
  const headers = { 'content-range': `*/${answer.length}` };
  if (init.method === 'HEAD') return new Response(null, { headers });
  if (!new Headers(init.headers).get('accept')?.includes('vnd.pgrst.object')) return Response.json(answer, { headers });
  if (answer.length === 1) return Response.json(answer[0]);
  return Response.json({ code: 'PGRST116', message: 'Cannot coerce the result to a single JSON object', details: 'The result contains 0 rows', hint: null }, { status: 406 });
}

const client = createClient('http://db.test', 'key', { auth: { persistSession: false }, db: { retry: false }, global: { fetch: fakePostgrest } });

const ENTITY = { id: '00000000-0000-4000-8000-000000000001', entity_id: 'acme-bot', display_name: 'Acme Bot', status: 'active', emilia_score: 80 };
const HANDSHAKE = '00000000-0000-4000-8000-0000000000c1';
const TENANT = '00000000-0000-4000-8000-0000000000d1';
const SIGNOFF = '00000000-0000-4000-8000-0000000000e1';

vi.mock('@/lib/supabase', async (importOriginal) => ({
  ...await importOriginal<object>(),
  getServiceClient: () => client,
  authenticateRequest: async () => auth,
}));
vi.mock('@/lib/operator-auth', async (importOriginal) => {
  const original = await importOriginal<typeof import('@/lib/operator-auth')>();
  return { ...original, authenticateOperator: async (...args: Parameters<typeof original.authenticateOperator>) => operator ?? original.authenticateOperator(...args) };
});
vi.mock('@/lib/cloud/auth', () => ({ authenticateCloudRequest: async () => ({ tenantId: TENANT, permissions: ['read'] }) }));
// The menu and the footer need a browser and a router; these tests read the page's own words.
vi.mock('@/components/SiteNav', () => ({ default: () => null }));
vi.mock('@/components/SiteFooter', () => ({ default: () => null }));

const get = (url: string) => new NextRequest(`https://ep.test${url}`);
const post = (url: string, body: object = {}) => new NextRequest(`https://ep.test${url}`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: 'Bearer ep_live_test' },
  body: JSON.stringify(body),
});
const at = <T extends object>(params: T) => ({ params: Promise.resolve(params) });
const route = (file: string): Promise<any> => import(/* @vite-ignore */ `../app/api/${file}/route`);

type Lookup = {
  call: () => Promise<Response>;
  /** Which queries fail in the outage; all of them when left out. */
  down?: (table: string, url: URL) => boolean;
  /** Status and error code when the lookup fails. */
  fails: [number, string];
  /** Status and error code when there is no such record, which must stay as it was. */
  missing: [number, string] | null;
};

const LOOKUPS: Record<string, Lookup> = {
  'GET /api/verify/{receiptId}': { call: async () => (await route('verify/[receiptId]')).GET(get('/api/verify/ep_r_1'), at({ receiptId: 'ep_r_1' })), fails: [503, 'receipt_lookup_failed'], missing: [404, 'receipt_not_found'] },
  'POST /api/receipt': { call: async () => (await route('receipt')).POST(post('/api/receipt', { subject: 'someone' })), fails: [503, 'issuer_lookup_failed'], missing: [404, 'issuer_not_found'] },
  'GET /api/trust': { call: async () => (await route('trust')).GET(get('/api/trust?entity_id=acme-bot')), fails: [503, 'entity_lookup_failed'], missing: [404, 'entity_not_found'] },
  'GET /api/disputes/{disputeId}': { call: async () => (await route('disputes/[disputeId]')).GET(get('/api/disputes/ep_disp_1'), at({ disputeId: 'ep_disp_1' })), fails: [503, 'dispute_lookup_failed'], missing: [404, 'dispute_not_found'] },
  'POST /api/disputes/{disputeId}/adjudicate': { call: async () => (await route('disputes/[disputeId]/adjudicate')).POST(post('/api/disputes/ep_disp_1/adjudicate'), at({ disputeId: 'ep_disp_1' })), fails: [503, 'dispute_lookup_failed'], missing: [404, 'not_found'] },
  'POST /api/disputes/resolve': { call: async () => (await route('disputes/resolve')).POST(post('/api/disputes/resolve', { dispute_id: 'ep_disp_1', resolution: 'upheld' })), fails: [503, 'dispute_lookup_failed'], missing: [404, 'not_found'] },
  'POST /api/disputes/appeal/resolve': { call: async () => (await route('disputes/appeal/resolve')).POST(post('/api/disputes/appeal/resolve', { dispute_id: 'ep_disp_1', resolution: 'appeal_upheld' })), fails: [503, 'dispute_lookup_failed'], missing: [404, 'not_found'] },
  'POST /api/disputes/file': { call: async () => (await route('disputes/file')).POST(post('/api/disputes/file', { receipt_id: 'ep_r_1', reason: 'other' })), down: (table, url) => table === 'receipts' && url.searchParams.get('select')!.startsWith('receipt_id'), fails: [503, 'dispute_filing_failed'], missing: [404, 'dispute_filing_failed'] },
  'POST /api/disputes/respond': { call: async () => (await route('disputes/respond')).POST(post('/api/disputes/respond', { dispute_id: 'ep_disp_1', response: 'It was delivered.' })), fails: [503, ''], missing: [404, ''] },
  'POST /api/disputes/withdraw': { call: async () => (await route('disputes/withdraw')).POST(post('/api/disputes/withdraw', { dispute_id: 'ep_disp_1' })), fails: [503, ''], missing: [404, ''] },
  'POST /api/disputes/appeal': { call: async () => (await route('disputes/appeal')).POST(post('/api/disputes/appeal', { dispute_id: 'ep_disp_1', reason: 'The evidence was not read.' })), fails: [503, 'appeal_failed'], missing: [404, 'appeal_failed'] },
  'POST /api/disputes/report': { call: async () => (await route('disputes/report')).POST(post('/api/disputes/report', { entity_id: 'acme-bot', report_type: 'other', description: 'x' })), down: (table, url) => table === 'entities' && url.searchParams.get('select')!.includes('display_name'), fails: [503, 'report_failed'], missing: [404, 'report_failed'] },
  'POST /api/commit/{commitId}/dispute': { call: async () => (await route('commit/[commitId]/dispute')).POST(post('/api/commit/epc_1/dispute', { reason: 'context_mismatch' }), at({ commitId: 'epc_1' })), fails: [503, 'commit_lookup_failed'], missing: [404, 'commit_not_found'] },
  'POST /api/commit/issue, with a delegation': { call: async () => (await route('commit/issue')).POST(post('/api/commit/issue', { entity_id: 'someone-else', action_type: 'install', delegation_id: 'ep_dlg_1' })), fails: [503, 'delegation_lookup_failed'], missing: [403, 'not_authorized'] },
  'POST /api/needs/{id}/complete': { call: async () => (await route('needs/[id]/complete')).POST(post('/api/needs/need_1/complete'), at({ id: 'need_1' })), fails: [503, 'need_lookup_failed'], missing: [404, 'need_not_found'] },
  'POST /api/needs/{id}/rate': { call: async () => (await route('needs/[id]/rate')).POST(post('/api/needs/need_1/rate'), at({ id: 'need_1' })), fails: [503, 'need_lookup_failed'], missing: [404, 'need_not_found'] },
  'GET /api/handshake/{handshakeId}': { call: async () => (await route('handshake/[handshakeId]')).GET(get(`/api/handshake/${HANDSHAKE}`), at({ handshakeId: HANDSHAKE })), fails: [503, 'EP-9002'], missing: [403, 'EP-1002'] },
  'GET /api/handshake': { call: async () => (await route('handshake')).GET(get('/api/handshake')), fails: [503, 'EP-9002'], missing: [200, ''] },
  'POST /api/handshake/{handshakeId}/revoke': { call: async () => (await route('handshake/[handshakeId]/revoke')).POST(post(`/api/handshake/${HANDSHAKE}/revoke`, { reason: 'No longer needed.' }), at({ handshakeId: HANDSHAKE })), fails: [503, 'handshake_party_lookup_failed'], missing: [403, 'not_party'] },
  'GET /api/delegations/{delegationId}/verify': { call: async () => (await route('delegations/[delegationId]/verify')).GET(get('/api/delegations/ep_dlg_1/verify'), at({ delegationId: 'ep_dlg_1' })), fails: [503, 'delegation_lookup_failed'], missing: [200, ''] },
  'POST /api/delegations/create': { call: async () => (await route('delegations/create')).POST(post('/api/delegations/create', { agent_entity_id: 'agent-1', scope: ['transact'] })), fails: [503, 'entity_lookup_failed'], missing: [404, 'entity_not_found'] },
  'POST /api/identity/bind': { call: async () => (await route('identity/bind')).POST(post('/api/identity/bind', { principal_id: 'acme-bot', binding_type: 'domain', binding_target: 'acme.example' })), fails: [503, 'identity_bind_failed'], missing: [404, ''] },
  'GET /api/identity/principal/{principalId}': { call: async () => (await route('identity/principal/[principalId]')).GET(get('/api/identity/principal/acme-bot'), at({ principalId: 'acme-bot' })), fails: [503, 'principal_lookup_failed'], missing: [404, 'not_found'] },
  'GET /api/identity/principal/{principalId}/agents': { call: async () => (await route('identity/principal/[principalId]/agents')).GET(get('/api/identity/principal/acme-bot/agents'), at({ principalId: 'acme-bot' })), fails: [503, 'principal_lookup_failed'], missing: [404, 'not_found'] },
  'GET /api/identity/principal/{principalId}/delegation-judgment': { call: async () => (await route('identity/principal/[principalId]/delegation-judgment')).GET(get('/api/identity/principal/acme-bot/delegation-judgment'), at({ principalId: 'acme-bot' })), fails: [503, 'principal_lookup_failed'], missing: [404, 'not_found'] },
  'GET /api/identity/lineage/{entityId}': { call: async () => (await route('identity/lineage/[entityId]')).GET(get('/api/identity/lineage/acme-bot'), at({ entityId: 'acme-bot' })), fails: [503, 'lineage_lookup_failed'], missing: [200, ''] },
  'POST /api/cloud/tenants/{tenantId}/panic': { call: async () => (await route('cloud/tenants/[tenantId]/panic')).POST(post(`/api/cloud/tenants/${TENANT}/panic`, { confirmation: `SUSPEND ${TENANT}`, reason: 'A key leaked.' }), at({ tenantId: TENANT })), fails: [503, 'tenant_membership_unavailable'], missing: [403, 'tenant_admin_required'] },
  'GET /api/trust/zk-proof': { call: async () => (await route('trust/zk-proof')).GET(get('/api/trust/zk-proof?proof_id=ep_zkp_1')), fails: [503, 'trust_evaluation_unavailable'], missing: [404, 'not_found'] },
  'POST /api/trust/zk-proof': { call: async () => (await route('trust/zk-proof')).POST(post('/api/trust/zk-proof', { entity_id: 'acme-bot', claim: { type: 'receipt_count_above', threshold: 1 } })), fails: [503, 'trust_evaluation_unavailable'], missing: null },
  'GET /api/trust/domain-score/{entityId}': { call: async () => (await route('trust/domain-score/[entityId]')).GET(get('/api/trust/domain-score/acme-bot'), at({ entityId: 'acme-bot' })), fails: [503, 'trust_evaluation_unavailable'], missing: [200, ''] },
  'GET /api/discovery/keys': { call: async () => (await route('discovery/keys')).GET(), fails: [503, 'keys_lookup_failed'], missing: [200, ''] },
  'GET /api/cloud/signoff/dashboard': { call: async () => (await route('cloud/signoff/dashboard')).GET(get('/api/cloud/signoff/dashboard')), fails: [503, 'signoff_dashboard_query_failed'], missing: [200, ''] },
};

/** The error code of an answer, in either of the two error formats the API has. */
const codeOf = (text: string): string => {
  const body = JSON.parse(text);
  return typeof body.type === 'string' ? body.type.split('/errors/')[1] : body.error?.code ?? '';
};

let logged: () => string;
beforeEach(() => {
  database = () => [];
  auth = { entity: { id: ENTITY.id, entity_id: ENTITY.entity_id, emilia_score: 80 }, permissions: ['read', 'write', 'admin'] };
  operator = { valid: true, operator_id: 'op_1', role: 'operator' };
  const sinks = (['error', 'warn'] as const).map((level) => vi.spyOn(console, level).mockImplementation(() => {}));
  logged = () => JSON.stringify(sinks.flatMap((sink) => sink.mock.calls));
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('a lookup that fails', () => {
  it.each(Object.entries(LOOKUPS))('%s answers that it could not look, and logs the reason', async (name, { call, down, fails: [status, code] }) => {
    if (name.includes('adjudicate')) operator = null; // the filer asks, as an entity
    database = (table, url) => (!down || down(table, url) ? 'down' : []);

    const response = await call();
    const text = await response.text();

    expect([response.status, codeOf(text)]).toEqual([status, code]);
    expect(text).not.toMatch(/not.?found|no such|does not exist|ECONNREFUSED/i);
    expect(logged()).toContain('ECONNREFUSED');
  });
});

describe('a record that is not there', () => {
  const judged = Object.entries(LOOKUPS).filter(([, lookup]) => lookup.missing);

  it.each(judged)('%s answers as it did before', async (name, { call, missing }) => {
    if (name.includes('adjudicate')) operator = null;

    const response = await call();

    expect([response.status, codeOf(await response.text())]).toEqual(missing);
    expect(logged()).not.toMatch(/lookup failed|datastore error/);
  });
});

describe('a failure after the first lookup', () => {
  const DISPUTE = { id: 'd1', dispute_id: 'ep_disp_1', receipt_id: 'ep_r_1', entity_id: ENTITY.id, filed_by: ENTITY.id, status: 'open', created_at: '2026-01-01T00:00:00Z', response_deadline: null, adjudication_result: null, adjudicated_at: null };
  /** A healthy database with these rows, and with the named tables unreachable. */
  const withRows = (rows: Record<string, any[]>, ...down: string[]) => {
    const writes: string[] = [];
    database = (table, _url, method) => {
      if (method !== 'GET' && method !== 'HEAD') writes.push(`${method} ${table}`);
      return down.includes(table) ? 'down' : rows[table] ?? [];
    };
    return writes;
  };

  it('does not call a receipt unanchored when its anchor cannot be read', async () => {
    withRows({ receipts: [{ receipt_id: 'ep_r_1', entity_id: ENTITY.id, submitted_by: ENTITY.id, receipt_hash: 'h', previous_hash: null, anchor_batch_id: 'batch-1', merkle_proof: [], created_at: '2026-01-01T00:00:00Z' }] }, 'anchor_batches');

    const response = await LOOKUPS['GET /api/verify/{receiptId}'].call();

    expect([response.status, codeOf(await response.text())]).toEqual([503, 'anchor_lookup_failed']);
  });

  it('does not rate a need twice when the earlier rating cannot be read', async () => {
    const writes = withRows({ needs: [{ id: 'n1', need_id: 'need_1', status: 'completed', from_entity_id: ENTITY.id, claimed_by: 'someone' }] }, 'receipts');

    const response = await (await route('needs/[id]/rate')).POST(post('/api/needs/need_1/rate', { agent_behavior: 'completed' }), at({ id: 'need_1' }));

    expect([response.status, codeOf(await response.text()), writes]).toEqual([503, 'rating_lookup_failed', []]);
  });

  it('does not file a second dispute when the open ones cannot be read', async () => {
    const writes = withRows({ receipts: [{ receipt_id: 'ep_r_1', entity_id: ENTITY.id, submitted_by: 'someone' }] });
    const healthy = database;
    // Only the question "is there an open dispute on this receipt?" fails.
    database = (table, url, method) => (table === 'disputes' && url.searchParams.has('receipt_id') ? 'down' : healthy(table, url, method));

    const response = await LOOKUPS['POST /api/disputes/file'].call();

    expect([response.status, codeOf(await response.text())]).toEqual([503, 'dispute_filing_failed']);
    expect(writes.filter((write) => write.endsWith(' disputes'))).toEqual([]);
  });

  it('stores no recommendation for a dispute when the shared history cannot be read', async () => {
    operator = null;
    const writes = withRows({ disputes: [DISPUTE] }, 'receipts');

    const response = await LOOKUPS['POST /api/disputes/{disputeId}/adjudicate'].call();
    const text = await response.text();

    expect([response.status, codeOf(text), writes]).toEqual([503, 'trust_evaluation_unavailable', []]);
    expect(text).not.toMatch(/inconclusive|No high-confidence vouchers/);
  });

  it('gives no verdict on a proof, and does not mark it invalid, when the receipts cannot be read', async () => {
    const proof = { proof_id: 'ep_zkp_1', entity_id: ENTITY.entity_id, claim_type: 'receipt_count_above', claim_threshold: 1, claim_domain: null, expires_at: '2999-01-01T00:00:00Z' };
    const writes = withRows({ zk_proofs: [proof], entities: [ENTITY] }, 'receipts');

    const response = await LOOKUPS['GET /api/trust/zk-proof'].call();
    const text = await response.text();

    expect([response.status, codeOf(text), writes]).toEqual([503, 'trust_evaluation_unavailable', []]);
    expect(text).not.toMatch(/"valid"/);
  });

  it.each([
    ['agents', 'entities'], ['agents', 'principal_delegation_signals'],
    ['delegation-judgment', 'delegations'], ['delegation-judgment', 'entities'],
  ])('does not report a principal as having no agents or scores (%s, %s unreadable)', async (name, table) => {
    withRows({ principals: [{ id: ENTITY.id, principal_id: ENTITY.entity_id }], delegations: [{ agent_entity_id: 'agent-1', status: 'active', scope: [] }] });
    const healthy = database;
    // The principal is read first, with its own entities; only what the answer is built from fails.
    database = (asked, url, method) => (asked === table && !url.searchParams.has('principal_id') || asked === table && url.searchParams.get('select')!.startsWith('agent_entity_id') ? 'down' : healthy(asked, url, method));

    const response = await LOOKUPS[`GET /api/identity/principal/{principalId}/${name}`].call();

    expect([response.status, codeOf(await response.text())]).toEqual([503, 'principal_lookup_failed']);
  });

  it.each(['handshake_parties', 'handshake_bindings'])('does not show a handshake without its parts when %s cannot be read', async (table) => {
    const { getHandshake, listHandshakes } = await import('@/lib/handshake');
    withRows({ handshakes: [{ handshake_id: HANDSHAKE, status: 'initiated' }] }, table);

    await expect(getHandshake(HANDSHAKE, 'system')).rejects.toMatchObject({ code: 'DB_ERROR' });
    if (table === 'handshake_parties') await expect(listHandshakes({}, ENTITY.entity_id)).rejects.toMatchObject({ code: 'DB_ERROR' });
  });

  const PARTY = { id: 'p1', handshake_id: HANDSHAKE, entity_ref: ENTITY.entity_id };
  const HANDSHAKE_ROWS = { handshake_parties: [PARTY], handshakes: [{ handshake_id: HANDSHAKE, status: 'initiated' }] };

  it.each(['handshakes', 'handshake_presentations', 'handshake_bindings', 'handshake_results'])('answers 503 for a handshake when %s cannot be read', async (table) => {
    withRows(HANDSHAKE_ROWS, table);

    const response = await LOOKUPS['GET /api/handshake/{handshakeId}'].call();

    expect([response.status, codeOf(await response.text())]).toEqual([503, 'EP-9002']);
    expect(logged()).toContain('ECONNREFUSED');
  });

  it('answers 503 for the handshake list when the handshakes cannot be read', async () => {
    withRows(HANDSHAKE_ROWS, 'handshakes');

    const response = await LOOKUPS['GET /api/handshake'].call();

    expect([response.status, codeOf(await response.text())]).toEqual([503, 'EP-9002']);
    expect(logged()).toContain('ECONNREFUSED');
  });

  it.each([
    ['the handshake', 'handshakes', 1],
    // The route reads the parties first; this is the second read, inside the write.
    ['its parties', 'handshake_parties', 2],
  ])('answers 503, and revokes nothing, when %s cannot be read', async (_what, table, failing) => {
    const writes = withRows(HANDSHAKE_ROWS);
    const healthy = database;
    let reads = 0;
    database = (asked, url, method) => (asked === table && ++reads === failing ? 'down' : healthy(asked, url, method));

    const response = await LOOKUPS['POST /api/handshake/{handshakeId}/revoke'].call();
    const text = await response.text();

    expect([response.status, codeOf(text), writes]).toEqual([503, 'handshake_lookup_failed', []]);
    expect(text).not.toMatch(/ECONNREFUSED|fetch failed/);
    expect(logged()).toContain('ECONNREFUSED');
  });

  it.each([
    ['the entity', 'entities'],
    ['the earlier reports', 'trust_reports'],
  ])('answers 503, and files no report, when the abuse check cannot read %s', async (_what, table) => {
    const writes = withRows({ entities: [ENTITY] }, table);

    const response = await LOOKUPS['POST /api/disputes/report'].call();
    const text = await response.text();

    expect([response.status, codeOf(text), writes]).toEqual([503, 'report_failed', []]);
    expect(text).not.toMatch(/ECONNREFUSED|fetch failed/);
    expect(logged()).toContain('ECONNREFUSED');
  });

  it('does not report a signoff as unused when that cannot be read', async () => {
    const { isSignoffConsumed } = await import('@/lib/signoff');
    database = () => 'down';

    await expect(isSignoffConsumed(SIGNOFF)).rejects.toMatchObject({ code: 'DB_ERROR' });
  });

  it('does not call a webhook endpoint missing, or a tenant inactive, when it cannot be read', async () => {
    const { deliverWebhook } = await import('@/lib/cloud/webhooks');
    const { resolveApiKey } = await import('@/lib/cloud/tenant-manager');
    withRows({ tenant_api_keys: [{ key_id: 'k1', tenant_id: TENANT, environment: 'production', permissions: [], expires_at: null, revoked_at: null }] }, 'webhook_endpoints', 'tenants');

    expect(await deliverWebhook('00000000-0000-4000-8000-0000000000f1', 'receipt.created', {})).toEqual({ error: 'Webhook endpoint could not be loaded', status: 503 });
    expect(await resolveApiKey('hash')).toEqual({ error: 'Key resolution failed', status: 500 });
  });

  it('answers a dispute without evidence', async () => {
    const writes = withRows({ disputes: [{ ...DISPUTE, receipt: { submitted_by: ENTITY.id }, response_deadline: '2999-01-01T00:00:00Z' }] });

    const response = await LOOKUPS['POST /api/disputes/respond'].call();

    expect([response.status, (await response.json()).status]).toEqual([200, 'under_review']);
    expect(writes).toContain('PATCH disputes');
  });
});

describe('the Cloud signoff dashboard', () => {
  it('counts the challenges of the tenant by the statuses the table allows', async () => {
    const migration = fs.readFileSync(path.resolve(import.meta.dirname, '../supabase/migrations/049_accountable_signoff.sql'), 'utf8');
    const allowed = [...migration.match(/CHECK \(status IN \(([^)]*)\)\)/)![1].matchAll(/'(\w+)'/g)].map((match) => match[1]);
    // One challenge of the tenant in every status.
    database = (_table, url) => {
      expect(url.searchParams.get('tenant_id')).toBe(`eq.${TENANT}`);
      const filter = url.searchParams.get('status');
      const wanted = filter ? filter.replace(/^(eq|in)\./, '').replace(/[()"]/g, '').split(',') : allowed;
      return allowed.filter((status) => wanted.includes(status)).map((status) => ({ challenge_id: status }));
    };

    const response = await LOOKUPS['GET /api/cloud/signoff/dashboard'].call();

    expect(allowed).toHaveLength(7);
    expect((await response.json()).summary).toEqual({ pending: 2, completed: 2, expired: 1, total: 7 });
  });
});

describe('a dispute change that cannot be saved', () => {
  const dispute = (id: string, status: string) => ({
    id: 'd1', dispute_id: id, receipt_id: 'ep_r_1', entity_id: ENTITY.id, filed_by: ENTITY.id, status,
    response_deadline: '2999-01-01T00:00:00Z', receipt: { submitted_by: ENTITY.id },
  });
  const CHANGES: [string, string, object, string][] = [
    ['respond', 'open', { response: 'It was delivered.' }, ''],
    ['resolve', 'under_review', { resolution: 'upheld', rationale: 'The receipt holds.' }, 'resolution_failed'],
    ['withdraw', 'open', {}, ''],
    ['appeal/resolve', 'appealed', { resolution: 'appeal_upheld', rationale: 'The first ruling stands.' }, 'appeal_resolution_failed'],
  ];

  it.each(CHANGES)('POST /api/disputes/%s answers 503, changes nothing else, and can be sent again', async (name, status, body, code) => {
    const id = `ep_disp_unsaved_${name}`;
    const writes: string[] = [];
    let saving = false;
    database = (table, _url, method) => {
      if (method !== 'GET' && method !== 'HEAD') writes.push(`${method} ${table}`);
      if (table !== 'disputes') return [];
      return method === 'PATCH' && !saving ? { code: '57014', message: 'canceling statement due to statement timeout' } : [dispute(id, status)];
    };
    const send = async () => (await route(`disputes/${name}`)).POST(post(`/api/disputes/${name}`, { dispute_id: id, ...body }));

    const failed = await send();
    const text = await failed.text();

    expect([failed.status, codeOf(text), writes]).toEqual([503, code, ['PATCH disputes']]);
    expect(text).not.toMatch(/statement timeout/);
    expect(logged()).toContain('statement timeout');

    saving = true;
    expect((await send()).status).toBe(200);
  });
});

describe('a receipt that cannot be updated after its dispute was saved', () => {
  it('is logged with the receipt and the dispute, and the answer stays', async () => {
    database = (table, _url, method) => {
      if (table === 'receipts' && method === 'PATCH') return { code: '57014', message: 'canceling statement due to statement timeout' };
      if (table !== 'disputes') return [];
      return [{ id: 'd1', dispute_id: 'ep_disp_kept', receipt_id: 'ep_r_kept', entity_id: ENTITY.id, filed_by: ENTITY.id, status: 'open' }];
    };

    const response = await (await route('disputes/withdraw')).POST(post('/api/disputes/withdraw', { dispute_id: 'ep_disp_kept' }));
    const text = await response.text();

    expect(response.status).toBe(200);
    expect(text).not.toMatch(/statement timeout/);
    for (const part of ['receipt not updated', 'ep_r_kept', 'ep_disp_kept', 'statement timeout']) expect(logged()).toContain(part);
  });
});

describe('an id that cannot exist', () => {
  it('is refused as a handshake id, and is no outage', async () => {
    const response = await (await route('handshake/[handshakeId]')).GET(get('/api/handshake/not-a-uuid'), at({ handshakeId: 'not-a-uuid' }));

    expect([response.status, codeOf(await response.text())]).toEqual([400, 'EP-2001']);
    expect(logged()).toBe('[]');
  });

  it('is no tenant the caller administers, and no outage', async () => {
    const response = await (await route('cloud/tenants/[tenantId]/panic')).POST(post('/api/cloud/tenants/acme/panic', { confirmation: 'SUSPEND acme', reason: 'A key leaked.' }), at({ tenantId: 'acme' }));

    expect([response.status, codeOf(await response.text())]).toEqual([403, 'tenant_admin_required']);
    expect(logged()).toBe('[]');
  });

  it('is no receipt, and no outage', async () => {
    const response = await (await route('verify/[receiptId]')).GET(get('/api/verify/x'), at({ receiptId: 'ep_r_\u0000' }));

    expect(response.status).toBe(404);
    expect(logged()).toBe('[]');
  });

  it('is no signoff that was used', async () => {
    const { isSignoffConsumed } = await import('@/lib/signoff');

    expect(await isSignoffConsumed('not-a-uuid')).toBe(false);
  });
});

describe('with the column types and relations of production', () => {
  const RECEIPTS = ['r1', 'r2'].map((id) => ({ id, entity_id: ENTITY.id, created_at: '2026-12-01T00:00:00Z', agent_behavior: 'completed', graph_weight: 1, provenance_tier: 'bilateral', context: { task_type: 'financial' } }));
  /** Receipts name their entity by its database id: asked by name, production answers with an error. */
  const ledger = (rows: Record<string, any[]> = {}) => (table: string): Answer => rows[table] ?? (table === 'receipts' ? RECEIPTS : table === 'entities' ? [ENTITY] : []);

  it('shows a lineage, with the date of each decision', async () => {
    const claim = { continuity_id: 'ep_ix_1', old_entity_id: 'acme-old', new_entity_id: ENTITY.entity_id, reason: 'rebrand', status: 'approved_full', transfer_policy: 'full' };
    database = ledger({ continuity_claims: [claim], continuity_decisions: [{ continuity_id: 'ep_ix_1', decided_at: '2026-11-01T00:00:00Z' }] });

    const response = await LOOKUPS['GET /api/identity/lineage/{entityId}'].call();

    expect(response.status).toBe(200);
    expect((await response.json()).predecessors).toEqual([{ from: 'acme-old', reason: 'rebrand', status: 'approved_full', transfer_policy: 'full', decided_at: '2026-11-01T00:00:00Z' }]);
  });

  it('scores the domains of an entity from its receipts', async () => {
    database = ledger();

    const response = await LOOKUPS['GET /api/trust/domain-score/{entityId}'].call();

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ entity_id: ENTITY.entity_id, domains: { financial: { evidence_count: 2, completion_rate: 100 } } });
  });

  it('counts the receipts of an entity for a proof, and verifies the proof', async () => {
    const { generateCommitmentProof, verifyCommitmentProof } = await import('@/lib/zk-proofs');
    database = ledger();
    const proof = await generateCommitmentProof(ENTITY.entity_id, { type: 'receipt_count_above', threshold: 1 }, client);
    expect(proof.receipt_count).toBe(2);

    database = ledger({ zk_proofs: [{ proof_id: proof.proof_id, entity_id: ENTITY.entity_id, claim_type: 'receipt_count_above', claim_threshold: 1, claim_domain: null, receipt_count: 2, expires_at: proof.expires_at }] });

    expect(await verifyCommitmentProof(proof.proof_id, client)).toMatchObject({ valid: true, receipt_count: 2 });
  });
});

describe('the public key directory', () => {
  it('is not replaced by an empty one, and no cache keeps the failure', async () => {
    database = () => 'down';

    const response = await LOOKUPS['GET /api/discovery/keys'].call();
    const text = await response.text();

    expect([response.status, response.headers.get('cache-control')]).toEqual([503, 'no-store']);
    expect(text).not.toMatch(/"keys"|historical_keys/);
  });

  it('lists no rotations where the history table does not exist yet', async () => {
    database = (table) => (table === 'entities' ? [{ entity_id: 'acme-bot', public_key: 'key-1' }] : { code: 'PGRST205', message: "Could not find the table 'public.entity_signing_key_history' in the schema cache" });

    const response = await LOOKUPS['GET /api/discovery/keys'].call();

    expect(await response.json()).toMatchObject({ keys: { 'acme-bot': { public_key: 'key-1' } }, historical_keys: {} });
  });
});

describe('the public pages', () => {
  const RECEIPT = `tr_${'a'.repeat(32)}`;
  const SIGNOFF_LINK = `sig_${'a'.repeat(32)}`;
  const page = async (file: string, params: object) => (await import(/* @vite-ignore */ `../app/${file}/page`)).default({ params: Promise.resolve(params) });

  it('do not say that a receipt does not exist when it cannot be looked up', async () => {
    database = () => 'down';

    const html = renderToStaticMarkup(await page('r/[receiptId]', { receiptId: RECEIPT }));

    expect(html).toContain('This receipt cannot be checked right now');
    expect(html).toContain('says nothing about whether the receipt is genuine');
    expect(logged()).toContain('ECONNREFUSED');
  });

  it('still say so when it does not exist', async () => {
    await expect(page('r/[receiptId]', { receiptId: RECEIPT })).rejects.toMatchObject({ digest: expect.stringContaining('404') });
  });

  it('do not say that a signoff link is dead when it cannot be looked up', async () => {
    const { SIGNOFF_ID_PATTERN } = await import('@/lib/webauthn');
    expect(SIGNOFF_LINK).toMatch(SIGNOFF_ID_PATTERN);
    database = () => 'down';

    const html = renderToStaticMarkup(await page('signoff/[signoffId]', { signoffId: SIGNOFF_LINK }));

    expect(html).toContain('This signoff cannot be loaded right now');
    expect(html).not.toMatch(/not found/i);
    expect(logged()).toContain('ECONNREFUSED');
  });
});

it('no lookup in app/ or lib/ answers a failure and a missing row alike', () => {
  const ROOT = path.resolve(import.meta.dirname, '..');
  // These two answer alike on purpose, so that nobody can find out which tenants exist.
  const ALIKE_ON_PURPOSE = ['app/api/sso/oidc/login/route.ts', 'app/api/sso/saml/acs/route.ts'];
  const sources = (dir: string): string[] => fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap((entry) => {
    const file = `${dir}/${entry.name}`;
    if (entry.isDirectory()) return sources(file);
    return /\.tsx?$/.test(entry.name) && !entry.name.endsWith('.d.ts') ? [file] : [];
  });
  const alike: string[] = [];
  for (const file of [...sources('app'), ...sources('lib')]) {
    const lines = fs.readFileSync(path.join(ROOT, file), 'utf8').split('\n');
    lines.forEach((line, index) => {
      if (!/if \(\s*\w*(err|error)\w*\s*\|\|\s*!/i.test(line)) return;
      if (/\b404\b|NOT_FOUND|not.?found/i.test(lines.slice(index, index + 4).join('\n'))) alike.push(`${file}:${index + 1}`);
    });
  }

  expect(alike.filter((place) => !ALIKE_ON_PURPOSE.some((file) => place.startsWith(file)))).toEqual([]);
  expect(alike.map((place) => place.split(':')[0])).toEqual(ALIKE_ON_PURPOSE);
});
