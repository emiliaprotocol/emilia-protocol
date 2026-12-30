// SPDX-License-Identifier: Apache-2.0
//
// A database outage must be reported as one. supabase-js puts a failed query in
// `error` and does not throw, so these tests run the real client against a fake
// PostgREST: the client, not a mock, decides what an outage looks like.

import { createClient } from '@supabase/supabase-js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

type Answer = any[] | 'down' | { code: string; message: string };
let database: (table: string, url: URL, method: string) => Answer;
let auth: object;

async function fakePostgrest(input: any, init: RequestInit = {}): Promise<Response> {
  const url = new URL(String(input));
  const answer = database(url.pathname.replace('/rest/v1/', ''), url, init.method ?? 'GET');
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

vi.mock('@/lib/supabase', async (importOriginal) => ({
  ...await importOriginal<object>(),
  getServiceClient: () => client,
  authenticateRequest: async () => auth,
}));
vi.mock('@/lib/providers/embeddings', () => ({ generateEmbedding: async () => [0.1] }));

const ENTITY = {
  id: '00000000-0000-4000-8000-000000000001',
  entity_id: 'acme-bot',
  display_name: 'Acme Bot',
  entity_type: 'github_app',
  status: 'active',
  principal_id: '00000000-0000-4000-8000-0000000000aa',
  software_meta: { publisher_verified: true, permission_class: 'read_only', install_scope: 'selected_repos' },
};
/** A profile computed minutes ago: good evidence, so only the disputes can stop it. */
const SNAPSHOT = {
  trust_materialized_at: new Date().toISOString(),
  trust_snapshot: { score: 95, confidence: 'confident', effectiveEvidence: 80, receiptCount: 60, uniqueSubmitters: 20, profile: { behavioral: { dispute_rate: 0 } }, anomaly: null },
};

/** A healthy database, with the given tables answering something else. */
const healthy = (overrides: Record<string, Answer> = {}) => (table: string): Answer => overrides[table] ?? ({
  entities: [ENTITY],
  'rpc/is_entity_established': [{ established: true, unique_submitters: 20, effective_evidence: 80, total_receipts: 60 }],
  principals: [{ principal_id: 'p_1', principal_type: 'organization', display_name: 'Acme', status: 'active' }],
} as Record<string, any[]>)[table] ?? [];

const post = (path: string, body: object) => new Request(`https://ep.test${path}`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ep_live_test' }, body: JSON.stringify(body) }) as any;
const get = async (path: string) => new (await import('next/server')).NextRequest(`https://ep.test${path}`);
const NEED = { id: 'n1', need_id: 'need_1', status: 'open', from_entity_id: 'someone-else', trust_policy: 'standard' };

const CALLERS: Record<string, () => Promise<Response>> = {
  'POST /api/trust/gate': async () => (await import('@/app/api/trust/gate/route')).POST(post('/api/trust/gate', { entity_id: ENTITY.entity_id, action: 'transact' })),
  'POST /api/trust/evaluate': async () => (await import('@/app/api/trust/evaluate/route')).POST(post('/api/trust/evaluate', { entity_id: ENTITY.entity_id })),
  'POST /api/trust/install-preflight': async () => (await import('@/app/api/trust/install-preflight/route')).POST(post('/api/trust/install-preflight', { entity_id: ENTITY.entity_id, policy: 'github_private_repo_safe_v1' })),
  'GET /api/trust/profile/{entityId}': async () => (await import('@/app/api/trust/profile/[entityId]/route')).GET(await get(`/api/trust/profile/${ENTITY.entity_id}`), { params: Promise.resolve({ entityId: ENTITY.entity_id }) }),
  'POST /api/commit/issue': async () => (await import('@/app/api/commit/issue/route')).POST(post('/api/commit/issue', { entity_id: ENTITY.entity_id, action_type: 'install' })),
  'POST /api/needs/{id}/claim': async () => (await import('@/app/api/needs/[id]/claim/route')).POST(post('/api/needs/need_1/claim', {}), { params: Promise.resolve({ id: 'need_1' }) }),
  'POST /api/needs/broadcast': async () => (await import('@/app/api/needs/broadcast/route')).POST(post('/api/needs/broadcast', { capability_needed: 'translation' })),
  'GET /api/badge/{entity}?format=json': async () => (await import('@/app/api/badge/[entity]/route')).GET(await get(`/api/badge/${ENTITY.entity_id}?format=json`), { params: Promise.resolve({ entity: ENTITY.entity_id }) }),
};

let logged: () => string;
beforeEach(() => {
  database = healthy();
  auth = { entity: { id: ENTITY.id, entity_id: ENTITY.entity_id, emilia_score: 50 }, permissions: ['read', 'write'] };
  const sinks = (['error', 'warn'] as const).map((level) => vi.spyOn(console, level).mockImplementation(() => {}));
  logged = () => JSON.stringify(sinks.flatMap((sink) => sink.mock.calls));
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('an unreachable database', () => {
  // The broadcast route answers for its candidates one by one; see below.
  it.each(Object.entries(CALLERS).filter(([name]) => !name.includes('broadcast')))('%s answers 503 and logs the reason', async (_name, call) => {
    // The claim route reads the need first; let that succeed to reach the evaluation.
    database = (table) => (table === 'needs' ? [NEED] : 'down');

    const response = await call();
    const text = await response.text();

    expect(response.status).toBe(503);
    expect(JSON.parse(text)).toMatchObject({ type: 'https://emiliaprotocol.ai/errors/trust_evaluation_unavailable', status: 503 });
    expect(text).not.toMatch(/ECONNREFUSED|not found|decision/);
    expect(logged()).toContain('ECONNREFUSED');
  });

  it.each([
    ['cannot be looked up', () => 'down', 'need_lookup_failed'],
    ['cannot be claimed', (_table: string, _url: URL, method: string) => (method === 'PATCH' ? 'down' : [{ ...NEED, trust_policy: null }]), 'need_claim_failed'],
  ] as const)('does not call a need missing or taken when it %s', async (_label, answer, code) => {
    database = answer as typeof database;

    const response = await CALLERS['POST /api/needs/{id}/claim']();

    expect(response.status).toBe(503);
    expect((await response.json()).type).toContain(code);
    expect(logged()).toContain('ECONNREFUSED');
  });

  it('shows a neutral badge that no cache keeps and that does not say "not found"', async () => {
    database = () => 'down';
    const { GET } = await import('@/app/api/badge/[entity]/route');

    const response = await GET(await get('/api/badge/acme-bot'), { params: Promise.resolve({ entity: 'acme-bot' }) });
    const svg = await response.text();

    expect([response.status, response.headers.get('cache-control')]).toEqual([200, 'no-store']);
    expect(svg).toContain('temporarily unavailable');
    expect(svg).not.toMatch(/not found|no verifiable/);
  });

  it('still reports a need as stored, and allows no candidate it could not check', async () => {
    let stored = 0;
    database = (table, _url, method) => {
      if (table === 'needs' && method === 'POST') stored += 1;
      if (table === 'needs') return [NEED];
      return table === 'rpc/match_entities_to_need' ? [{ entity_id: 'acme-bot', display_name: 'Acme Bot', match_score: 0.9 }] : 'down';
    };

    const response = await CALLERS['POST /api/needs/broadcast']();

    expect([response.status, stored]).toEqual([201, 1]);
    expect((await response.json()).suggested_entities).toMatchObject([{ entity_id: 'acme-bot', decision: 'deny', trust_pass: false, failures: ['trust_evaluation_unavailable'] }]);
    expect(logged()).toContain('ECONNREFUSED');
  });
});

describe('the key check, which fails first in a total outage', () => {
  const authenticated = Object.entries(CALLERS).filter(([name]) => !name.includes('/badge/'));

  it.each(authenticated)('%s does not call the key invalid', async (_name, call) => {
    auth = { error: 'Authentication service unavailable', code: 'auth_service_unavailable', status: 503 };

    const response = await call();

    expect(response.status).toBe(503);
    expect((await response.json()).type).toBe('https://emiliaprotocol.ai/errors/auth_service_unavailable');
  });

  it('reports the outage and logs the reason', async () => {
    vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', 'http://db.test');
    vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'key');
    vi.stubGlobal('fetch', fakePostgrest);
    database = () => 'down';
    const { authenticateRequest } = await vi.importActual<typeof import('@/lib/supabase')>('@/lib/supabase');

    expect(await authenticateRequest(post('/', {}))).toMatchObject({ code: 'auth_service_unavailable', status: 503 });
    expect(logged()).toContain('ECONNREFUSED');
  });

  it.each(authenticated)('%s still answers 401 to an invalid key', async (_name, call) => {
    auth = { error: 'Authentication failed', code: 'key_not_found', status: 401 };

    expect((await call()).status).toBe(401);
  });
});

describe('a missing entity is still reported as missing', () => {
  it.each([
    ['POST /api/trust/evaluate', 404, 'not_found'],
    ['POST /api/trust/install-preflight', 404, 'not_found'],
    ['GET /api/trust/profile/{entityId}', 404, 'not_found'],
    ['POST /api/commit/issue', 404, 'evaluation_failed'],
    ['POST /api/needs/{id}/claim', 404, 'trust_evaluation_failed'],
    ['POST /api/trust/gate', 200, 'Entity not found in EP registry'],
    ['GET /api/badge/{entity}?format=json', 200, '"capability_on":false'],
  ])('%s', async (name, status, text) => {
    database = healthy({ entities: [], needs: [NEED] });

    const response = await CALLERS[name]();

    expect(response.status).toBe(status);
    expect(await response.text()).toContain(text);
  });
});

describe('every lookup a decision rests on', () => {
  const evaluate = async (options = {}) => (await import('@/lib/canonical-evaluator')).canonicalEvaluate(ENTITY.entity_id, options);
  const selects = (column: string) => (url: URL) => url.searchParams.get('select') === column;

  it.each([
    ['the entity', 'entities', undefined, 'ENTITY_LOOKUP_FAILED'],
    ['its receipts', 'receipts', undefined, 'RECEIPTS_LOOKUP_FAILED'],
    ['the receipts under dispute', 'disputes', selects('receipt_id,filed_by_type'), 'DISPUTES_LOOKUP_FAILED'],
    ['the dispute counts', 'disputes', selects('id'), 'DISPUTES_LOOKUP_FAILED'],
    ['the latest disputes', 'disputes', selects('dispute_id,status,reason'), 'DISPUTES_LOOKUP_FAILED'],
    ['the history', 'rpc/is_entity_established', undefined, 'ESTABLISHMENT_LOOKUP_FAILED'],
    ['the principal', 'principals', undefined, 'CONTINUITY_LOOKUP_FAILED'],
    ['the predecessors', 'continuity_claims', undefined, 'CONTINUITY_LOOKUP_FAILED'],
  ])('refuses to evaluate without %s', async (_label, failing, when, code) => {
    database = (table, url) => (table === failing && (when?.(url) ?? true) ? 'down' : healthy()(table));

    await expect(evaluate()).rejects.toMatchObject({ name: 'TrustEvaluationError', status: 503, code });
  });

  // The shipped policy for private repositories allows no active dispute, and a
  // recent profile skips every other look at the disputes. A dispute of a party
  // counts when its receipt comes from an established submitter.
  const DISPUTED = [{ receipt_id: 'ep_rcpt_1' }];
  it.each([
    ['is met without disputes', [], [], 200, 'allow', []],
    ['is met when no dispute counts', DISPUTED, [], 200, 'allow', []],
    ['is broken by one that counts', DISPUTED, DISPUTED, 200, 'deny', ['active_disputes: 1 exceeds max 0']],
    ['is not taken as met when nobody can tell', 'down', [], 503, undefined, undefined],
    ['is not taken as met when nobody can tell which disputes count', DISPUTED, 'down', 503, undefined, undefined],
  ] as const)('the limit on active disputes %s', async (_label, disputes, receipts, status, decision, failed) => {
    database = healthy({
      entities: [{ ...ENTITY, principal_id: null, ...SNAPSHOT }], disputes: disputes as Answer, receipts: receipts as Answer,
    });

    const response = await CALLERS['POST /api/trust/install-preflight']();

    const body = await response.json();

    expect(response.status).toBe(status);
    expect([body.decision, body.software_checks?.failed]).toEqual([decision, failed]);
  });

  it('counts the open disputes of a predecessor by its database id', async () => {
    const OLD = '00000000-0000-4000-8000-0000000000bb';
    database = (table, url) => {
      const filter = url.searchParams.get('entity_id') ?? '';
      // disputes.entity_id is a UUID column, and PostgreSQL refuses to compare it with a name.
      if (table === 'disputes' && filter.includes('acme-v1')) return { code: '22P02', message: 'invalid input syntax for type uuid: "acme-v1"' };
      if (table === 'disputes') return filter.includes(OLD) ? [{ id: 'd1' }, { id: 'd2' }] : [];
      if (table === 'entities' && filter.includes('acme-v1')) return [{ id: OLD }];
      if (table === 'continuity_claims') return url.searchParams.has('new_entity_id') && url.searchParams.get('select') !== 'id' ? [{ old_entity_id: 'acme-v1', reason: 'rename', status: 'approved_full', transfer_policy: 'full' }] : [];
      return healthy()(table);
    };

    expect((await evaluate()).continuity).toMatchObject({ mode: 'successor', inherits_unresolved_disputes: true, inherited_dispute_count: 2 });
  });

  it('still evaluates where the identity continuity tables are not deployed', async () => {
    database = healthy({ principals: { code: 'PGRST205', message: "Could not find the table 'public.principals' in the schema cache" } });

    expect((await evaluate()).continuity).toEqual({ _unavailable: true, reason: 'ep_ix_tables_not_deployed' });
  });
});
