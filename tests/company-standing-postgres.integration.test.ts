// SPDX-License-Identifier: Apache-2.0
/**
 * The hosted standing service from sign-up to answer: a supplier proves its
 * domain, connects its directory and names Dana; a buyer accepts the link and
 * asks. Real PostgreSQL, the real route handlers, the real authentication and
 * write guard, and the asking side a buyer would run.
 *
 * Skipped unless INTEGRATION_POSTGRES=1. EP_SCHEMA_PRELOADED=1 uses the
 * database as it is, for a run against a full migration replay.
 */
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { pretendDirectories, type PretendPerson } from './helpers/pretend-directories.js';

const connection = {
  host: process.env.PGHOST ?? 'localhost', port: Number.parseInt(process.env.PGPORT ?? '5433', 10),
  user: process.env.PGUSER ?? 'ep_test', password: process.env.PGPASSWORD ?? 'ep_test',
};
const controlDatabase = process.env.PGDATABASE ?? 'ep_test';
const preloaded = process.env.EP_SCHEMA_PRELOADED === '1';
const DATABASE = preloaded ? controlDatabase : 'ep_company_standing_test';
const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;

let client: pg.Client;
let queue: Promise<unknown> = Promise.resolve();
const plain = (value: unknown): unknown => (value instanceof Date ? value.toISOString() : value);
function sql(text: string, params: unknown[] = [], role: 'service_role' | null = null): Promise<any[]> {
  const next = queue.then(async () => {
    await client.query(role ? `SET ROLE ${role}` : 'RESET ROLE');
    const result: any = await client.query(text, params);
    const rows: any[] = (Array.isArray(result) ? result.at(-1) : result).rows ?? [];
    return rows.map((row) => Object.fromEntries(Object.entries(row).map(([k, v]) => [k, plain(v)])));
  });
  queue = next.catch(() => undefined);
  return next;
}

/** The part of the Supabase client these routes use, over the same database. */
let beforeRead: ((table: string) => Promise<void>) | null = null;
let rowCap = 1000; // The database API stops here without saying so.
class Table implements PromiseLike<{ data: any; error: any }> {
  private filters: [string, unknown][] = [];
  private columns = '*';
  private counted = false;
  private tail = '';
  constructor(private readonly name: string) {}
  select(columns: string, options?: { count?: string }) { this.columns = columns.replace(/(\w+):(\w+)/g, '$2 AS $1'); this.counted = options?.count === 'exact'; return this; }
  order(column: string) { this.tail = ` ORDER BY ${column}`; return this; }
  range(from: number, to: number) { this.tail += ` OFFSET ${from} LIMIT ${to - from + 1}`; return this; }
  eq(column: string, value: unknown) { this.filters.push([column, value]); return this; }
  limit() { return this; }
  private async run() {
    const params: unknown[] = [];
    const where = this.filters.map(([k, v]) => `${k} = $${params.push(v)}`).join(' AND ');
    try {
      await beforeRead?.(this.name);
      const data = (await sql(`SELECT ${this.columns} FROM public.${this.name} WHERE ${where}${this.tail}`, params, 'service_role')).slice(0, rowCap);
      const [{ n }] = this.counted ? await sql(`SELECT count(*)::int AS n FROM public.${this.name} WHERE ${where}`, params, 'service_role') : [{ n: null }];
      return { data, count: n, error: null };
    } catch (error) { return { data: null, error }; }
  }
  async maybeSingle() { const { data, error } = await this.run(); return { data: data?.[0] ?? null, error }; }
  then(ok: any, bad?: any): any { return this.run().then(ok, bad); }
}
vi.mock('@supabase/supabase-js', () => ({
  createClient: () => ({
    from: (name: string) => new Table(name),
    async rpc(name: string, args: Record<string, unknown>) {
      const params: unknown[] = [];
      const list = Object.entries(args).map(([k, v]) => `${k} => $${params.push(v !== null && typeof v === 'object' ? JSON.stringify(v) : v)}`);
      try { return { data: (await sql(`SELECT public.${name}(${list.join(', ')}) AS r`, params, 'service_role'))[0].r, error: null }; } catch (error) { return { data: null, error }; }
    },
  }),
}));

const dns = new Map<string, string[][] | string>();
vi.mock('node:dns/promises', async (original) => ({ ...await original<object>(), Resolver: class {
  async resolveTxt(host: string) {
    const found = dns.get(host) ?? 'ENOTFOUND';
    if (typeof found === 'string') throw Object.assign(new Error(found), { code: found });
    return found;
  }
} }));

const BASE = 'https://www.emiliaprotocol.ai';
const ACTION = 'supplier.bank_account.change';
process.env.SUPABASE_URL = process.env.NEXT_PUBLIC_SUPABASE_URL = 'https://db.example';
process.env.SUPABASE_SERVICE_ROLE_KEY = 'test-only';
process.env.EP_SECRET_KEY = '0'.repeat(64);
const SIGNING_KEY = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');

const world = pretendDirectories((url) => web('GET', url.replace(BASE, '')));
vi.mock('../lib/sso/pinned-fetch.js', () => ({ safePinnedFetch: (...args: [any, any]) => world.fetch(...args) }));

const routes: Record<string, () => Promise<any>> = {
  '/companies': () => import('../app/api/v1/standing/companies/route.js'),
  '/keys': () => import('../app/api/v1/standing/keys/route.js'),
  '/directories': () => import('../app/api/v1/standing/directories/route.js'),
  '/directories/connect': () => import('../app/api/v1/standing/directories/connect/route.js'),
  '/directories/[id]/jwks': () => import('../app/api/v1/standing/directories/[id]/jwks/route.js'),
  '/directories/[id]/.well-known/openid-configuration': () => import('../app/api/v1/standing/directories/[id]/.well-known/openid-configuration/route.js'),
  '/people': () => import('../app/api/v1/standing/people/route.js'),
  '/people/end': () => import('../app/api/v1/standing/people/end/route.js'),
  '/agents': () => import('../app/api/v1/standing/agents/route.js'),
  '/links': () => import('../app/api/v1/standing/links/route.js'),
  '/links/accept': () => import('../app/api/v1/standing/links/accept/route.js'),
  '/links/end': () => import('../app/api/v1/standing/links/end/route.js'),
  '/introspect': () => import('../app/api/v1/standing/introspect/route.js'),
  '/jwks': () => import('../app/api/v1/standing/jwks/route.js'),
};
const { askStanding } = await import('../lib/authority/standing.js');
const { RATE_LIMITS } = await import('../lib/rate-limit.js');

async function web(method: string, path: string, body?: unknown, key?: string): Promise<Response> {
  const [, id] = /^\/api\/v1\/standing\/directories\/([0-9a-f-]{36})\//.exec(path) ?? [];
  const handler = (await routes[path.replace('/api/v1/standing', '').replace(id ?? '\n', '[id]')]())[method];
  const form = body instanceof URLSearchParams;
  const request = new Request(`${BASE}${path}`, { method,
    headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...(body ? { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json' } : {}) },
    body: body ? (form ? body.toString() : JSON.stringify(body)) : undefined });
  return handler(request, { params: Promise.resolve({ id }) });
}
const everything: string[] = []; // Every body the service returned, to look for leaks.
async function post(path: string, body: unknown, key?: string): Promise<{ status: number; body: any }> {
  const response = await web('POST', `/api/v1/standing${path}`, body, key);
  const text = await response.text();
  everything.push(text);
  return { status: response.status, body: JSON.parse(text) };
}
const refusal = (r: { status: number; body: any }) => [r.status, String(r.body.type ?? '').split('/').at(-1)];

/** Adds a TXT record, split the way DNS splits long ones, beside those already there. */
const publish = (host: string, value: string) => { dns.set(host, [...(dns.get(host) as string[][] ?? [['v=other']]), [value.slice(0, 20), value.slice(20)]]); };

let n = 0;
interface Company { key: string; id: string; domain: string }
async function signUp(name: string, domain = `${name.toLowerCase()}${n += 1}${crypto.randomBytes(3).toString('hex')}.example`): Promise<Company> {
  const { body: { secret, record } } = await post('/companies', { domain });
  publish(record.host, record.value);
  const { status, body } = await post('/companies', { name, domain, secret });
  expect(status).toBe(201);
  return { key: body.api_key, id: body.company.id, domain };
}
const person = (company: Company, login: string, name: string): PretendPerson =>
  ({ id: crypto.randomUUID(), login: `${login}@${company.domain}`, name, status: 'ACTIVE' });

/** The administrator's side: make the app exactly as our setup page says. */
async function connect(company: Company, provider: 'okta' | 'entra', people: PretendPerson[]) {
  const host = provider === 'okta' ? `org-${crypto.randomBytes(4).toString('hex')}.okta.com` : crypto.randomUUID();
  const { body: { directory_id: id, address, record } } = await post('/directories', { provider, host: provider === 'okta' ? `https://${host}/` : host }, company.key);
  publish(record.host, record.value);
  const clientId = provider === 'okta' ? `0oa${crypto.randomBytes(8).toString('hex')}` : crypto.randomUUID();
  const app: any = provider === 'okta' ? { keyAddress: address.jwksUri, scopes: ['okta.users.read'], role: true, dpop: false }
    : { issuer: address.issuer, subject: address.subject, audience: address.audience, consented: true };
  world[provider].set(host, { apps: new Map([[clientId, app]]), people });
  const finish = () => post('/directories/connect', { directory_id: id, client_id: clientId, test_email: people[0].login }, company.key);
  return { id, record, host, clientId, app, people, finish };
}
async function askAs(buyer: Company, accepted: any, change: Record<string, unknown> = {}) {
  return (await askStanding({
    endpoint: accepted.ask.endpoint, issuer: accepted.ask.issuer, alg: accepted.ask.alg, clientId: accepted.ask.client_id,
    key: crypto.createPublicKey({ key: accepted.ask.key, format: 'jwk' }), handle: accepted.ask.handle, expected: accepted.ask.expected,
    maxAgeSeconds: 60, authorization: `Bearer ${buyer.key}`,
    fetch: ((url: string, init: any) => web('POST', new URL(url).pathname, new URLSearchParams(init.body), init.headers.authorization.slice(7))) as any,
    ...change,
  })).standing;
}

let supplier: Company; let buyer: Company; let dana: PretendPerson; let directory: Awaited<ReturnType<typeof connect>>;
const name = async (who: PretendPerson) => post('/people', { directory_id: directory.id, email: who.login, action: ACTION }, supplier.key);
const link = async (authorityId: string, to = buyer) => (await post('/links', { authority_id: authorityId, asker_domain: to.domain }, supplier.key)).body.url.split('#')[1] as string;
const accept = async (token: string, by = buyer, domain = supplier.domain) => post('/links/accept', { link: token, supplier_domain: domain }, by.key);

suite('the hosted standing service', () => {
  beforeAll(async () => {
    if (!preloaded) {
      const admin = new pg.Client({ ...connection, database: controlDatabase });
      await admin.connect();
      await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
      await admin.query(`CREATE DATABASE ${DATABASE} TEMPLATE template0`);
      await admin.end();
    }
    client = new pg.Client({ ...connection, database: DATABASE });
    await client.connect();
    const migration = (file: string) => readFileSync(new URL(`../supabase/migrations/${file}`, import.meta.url), 'utf8');
    if (!preloaded) {
      for (const role of ['anon', 'authenticated', 'service_role']) {
        await sql(`DO $r$ BEGIN CREATE ROLE ${role} NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $r$`);
      }
      await sql(`
        CREATE TABLE public.entities (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), entity_id TEXT NOT NULL UNIQUE, organization_id TEXT, owner_id TEXT NOT NULL,
          display_name TEXT NOT NULL, entity_type TEXT NOT NULL, description TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active');
        CREATE TABLE public.api_keys (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), entity_id UUID NOT NULL REFERENCES public.entities (id), key_hash TEXT NOT NULL UNIQUE,
          key_prefix TEXT NOT NULL, label TEXT, permissions JSONB NOT NULL DEFAULT '["read", "write"]', last_used_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), revoked_at TIMESTAMPTZ, auth_strength TEXT NOT NULL DEFAULT 'password');
        CREATE TABLE public.audit_events (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), event_type TEXT NOT NULL, actor_id TEXT NOT NULL,
          actor_type TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, action TEXT NOT NULL, before_state JSONB, after_state JSONB, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
        CREATE TABLE public.authority_registry_epoch (organization_id TEXT PRIMARY KEY, epoch BIGINT NOT NULL, updated_at TIMESTAMPTZ)`);
      await sql(migration('20260629224358_create_authorities_table.sql'));
      await sql(`ALTER TABLE public.authorities ADD COLUMN action_scopes TEXT[], ADD COLUMN max_amount_usd NUMERIC,
        ADD COLUMN currency TEXT DEFAULT 'USD', ADD COLUMN delegation_parent TEXT, ADD COLUMN policy_hash TEXT`);
      const statement = (file: string, start: string) => {
        const text = migration(file);
        const from = text.indexOf(start);
        const end = /\n\$(?:\w+)?\$;/g;
        end.lastIndex = from;
        if (from < 0 || !end.exec(text)) throw new Error(`${start} not found in ${file}`);
        return text.slice(from, end.lastIndex);
      };
      await sql(statement('20260725180000_reconcile_unjournaled_security_invariants.sql', 'CREATE OR REPLACE FUNCTION public.bump_authority_registry_epoch('));
      await sql(`CREATE TRIGGER trg_bump_authority_registry_epoch AFTER INSERT OR UPDATE OR DELETE ON public.authorities
        FOR EACH ROW EXECUTE FUNCTION public.bump_authority_registry_epoch()`);
      await sql(statement('20260718231537_explicit_api_key_auth_strength.sql', 'CREATE OR REPLACE FUNCTION public.resolve_authenticated_actor('));
      await sql('GRANT USAGE ON SCHEMA public TO service_role; GRANT SELECT ON ALL TABLES IN SCHEMA public TO service_role');
    }
    await sql(migration('20261222210000_company_standing_service.sql'));
    await sql(migration('20261222220000_company_standing_fortress_db_security_invariants.sql'));
  }, 60_000);
  afterAll(async () => { await queue; await client?.end(); });

  beforeEach(async () => {
    process.env.EP_STANDING_SIGNING_KEY = SIGNING_KEY;
    world.state.fail = null;
    beforeRead = null;
    rowCap = 1000;
    dns.clear();
    supplier = await signUp('Northwind');
    buyer = await signUp('Acme');
    dana = person(supplier, 'dana', 'Dana Reyes');
    directory = await connect(supplier, 'okta', [dana]);
  });

  describe('opening an account', () => {
    it('needs the DNS record, and one record opens one account', async () => {
      const domain = 'fresh.example';
      const { body: { secret, record } } = await post('/companies', { domain });
      const open = (s = secret) => post('/companies', { name: 'Fresh', domain, secret: s });
      expect(refusal(await open())).toEqual([409, 'record_not_found']);
      dns.set(record.host, [['emilia-domain-proof=somebody-else']]);
      expect(refusal(await open())).toEqual([409, 'record_not_found']);
      dns.set(record.host, 'ESERVFAIL');
      expect(refusal(await open())).toEqual([503, 'temporarily_unavailable']);
      dns.set(record.host, [[record.value]]);
      // The record is public. Reading it does not let somebody else use it.
      expect(refusal(await open(crypto.randomBytes(32).toString('base64url')))).toEqual([409, 'record_not_found']);
      dns.set('_emilia.other.example', [[record.value]]);
      expect(refusal(await post('/companies', { name: 'Fresh', domain: 'other.example', secret }))).toEqual([409, 'record_not_found']);
      expect((await open()).status).toBe(201);
      expect(refusal(await open())).toEqual([409, 'proof_already_used']);
    });
    it.each(['', 'localhost', 'a.b', '10.0.0.1', 'a b.com', 'https://acme.com', '-x.com', 'acmé.com', 7])('refuses %s as a domain', async (domain) => {
      expect(refusal(await post('/companies', { domain }))).toEqual([400, 'invalid_domain']);
    });
    it('takes www.acme.com to mean acme.com, and shows a name without hidden characters', async () => {
      const { body } = await post('/companies', { domain: 'WWW.Plain.example.' });
      expect(body.domain).toBe('plain.example');
      publish(body.record.host, body.record.value);
      const open = (name: string) => post('/companies', { name, domain: body.domain, secret: body.secret });
      expect(refusal(await open('\u202e\u200b '))).toEqual([400, 'invalid_name']);
      expect((await open(' Pl\u200bain\u202e Ltd ')).body.company.name).toBe('Plain Ltd');
    });
    it('never hands a new owner of the domain the old account', async () => {
      const again = await signUp('Northwind', supplier.domain);
      expect(again.id).not.toBe(supplier.id);
      expect(refusal(await post('/directories/connect', { directory_id: directory.id, client_id: directory.clientId, test_email: dana.login }, again.key)))
        .toEqual([409, 'directory_not_connected']);
    });
  });

  describe.each(['okta', 'entra'] as const)('a company on %s', (provider) => {
    let accepted: any;
    beforeEach(async () => {
      directory = await connect(supplier, provider, [dana]);
      expect((await directory.finish()).body).toEqual({ connected: true, tested_with: { name: 'Dana Reyes', email: dana.login, enabled: true } });
      const { body: { authority_id: id } } = await name(dana);
      accepted = (await accept(await link(id))).body;
    });

    it('answers yes while Dana is enabled, and tells the buyer who and which company', async () => {
      expect(accepted.supplier).toMatchObject({ name: 'Northwind', domain: supplier.domain });
      expect(accepted.person).toEqual({ name: 'Dana Reyes', email: dana.login });
      expect(await askAs(buyer, accepted)).toBe('may_act');
      // Asked by the directory's permanent id, never by an address that can be given to somebody else.
      expect(world.asked.at(-1)).toMatch(new RegExp(`/users/${dana.id}$`));
    });
    it('answers no when the directory describes somebody else', async () => {
      const id = crypto.randomUUID();
      world.state.fail = { match: /users/, status: 200, body: provider === 'okta' ? { id, status: 'ACTIVE', profile: { login: dana.login } }
        : { id, userPrincipalName: dana.login, displayName: 'Dana Reyes', accountEnabled: true, userType: 'Member' } };
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
    });
    it('does not mind capital letters in the directory', async () => {
      dana.login = dana.login.replace('dana', 'Dana');
      expect(await askAs(buyer, accepted)).toBe('may_act');
    });
    it('does not guess when nobody vouches for the person any more', async () => {
      await sql('DELETE FROM public.company_people WHERE organization_id = $1', [supplier.id]);
      expect(await askAs(buyer, accepted)).toBe('unknown');
    });
    it('answers no as soon as the account is shut off', async () => {
      dana.status = provider === 'okta' ? 'SUSPENDED' : 'OFF';
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
    });
    it('answers no when the person is deleted', async () => {
      directory.people.length = 0;
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
    });
    it('answers no when a new hire gets the same address', async () => {
      directory.people[0] = { ...dana, id: crypto.randomUUID(), name: 'Dana Smith' };
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
    });
    it('answers no when the person now signs in with another address', async () => {
      dana.login = `dana.lee@${supplier.domain}`;
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
    });
    it.each([[/token/, 500], [/users/, 500], [/users/, 429], [/users/, 404], [/users/, 302]] as const)('does not guess when %s answers %i', async (match, status) => {
      world.state.fail = { match, status };
      expect(await askAs(buyer, accepted)).toBe('unknown');
    });
    it('does not guess when the company has removed the app', async () => {
      world[provider].get(directory.host)!.apps.clear();
      expect(await askAs(buyer, accepted)).toBe('unknown');
    });
    it('cannot be borrowed by another company that knows its public details', async () => {
      const thief = await signUp('Thief');
      const { body: { directory_id: id, record } } = await post('/directories', { provider, host: directory.host }, thief.key);
      publish(record.host, record.value);
      const stolen = await post('/directories/connect', { directory_id: id, client_id: directory.clientId, test_email: dana.login }, thief.key);
      expect(refusal(stolen)).toEqual([409, provider === 'okta' ? 'okta_client' : 'entra_credential']);
      expect(refusal(await post('/people', { directory_id: id, email: dana.login, action: ACTION }, thief.key))).toEqual([409, 'directory_not_connected']);
      expect(refusal(await post('/people', { directory_id: directory.id, email: dana.login, action: ACTION }, thief.key))).toEqual([409, 'directory_not_connected']);
    });
    it('answers no once the domain stops naming the directory, and yes again when it does', async () => {
      const records = dns.get(directory.record.host)!;
      dns.set(directory.record.host, 'ENODATA');
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
      dns.set(directory.record.host, 'ESERVFAIL');
      expect(await askAs(buyer, accepted)).toBe('unknown');
      dns.set(directory.record.host, records);
      expect(await askAs(buyer, accepted)).toBe('may_act');
    });
    it('cannot be replaced by somebody who has only the company key', async () => {
      const invented = person(supplier, 'cfo', 'Invented Person');
      const { host, finish, record } = await connect(supplier, provider, [invented]);
      dns.set(record.host, (dns.get(record.host) as string[][]).filter((chunks) => !chunks.join('').includes(host)));
      expect(refusal(await finish())).toEqual([409, 'record_not_found']);
      expect(refusal(await post('/people', { directory_id: directory.id, email: invented.login, action: ACTION }, supplier.key))).toEqual([409, 'person_not_found']);
    });
    it('cannot be pointed at a different directory afterwards', async () => {
      expect(refusal(await directory.finish())).toEqual([409, 'directory_not_waiting']);
    });
  });

  it.each(['LOCKED_OUT', 'PASSWORD_EXPIRED', 'RECOVERY', 'STAGED', 'PROVISIONED', 'SOMETHING_NEW'])('does not guess about an Okta account that is %s', async (status) => {
    await directory.finish();
    const accepted = (await accept(await link((await name(dana)).body.authority_id))).body;
    dana.status = status;
    expect(await askAs(buyer, accepted)).toBe('unknown');
  });

  describe('setup says what to fix', () => {
    it('for Okta', async () => {
      const step = async (change: object, email = dana.login) => {
        Object.assign(directory.app, { scopes: ['okta.users.read'], role: true, dpop: false }, change);
        return refusal(await post('/directories/connect', { directory_id: directory.id, client_id: directory.clientId, test_email: email }, supplier.key));
      };
      expect(await step({ dpop: true })).toEqual([409, 'okta_dpop']);
      expect(await step({ scopes: [] })).toEqual([409, 'okta_scope']);
      expect(await step({ role: false })).toEqual([409, 'okta_role']);
      expect(await step({}, `nobody@${supplier.domain}`)).toEqual([409, 'person_not_found']);
      directory.people.push({ ...person(supplier, 'x', 'Pat Doe'), login: 'pat@elsewhere.example' });
      expect(await step({}, 'pat@elsewhere.example')).toEqual([400, 'person_outside_domain']);
      expect((await directory.finish()).status).toBe(200);
    });
    it('for Microsoft', async () => {
      const entra = await connect(supplier, 'entra', [dana]);
      entra.app.consented = false;
      expect(refusal(await entra.finish())).toEqual([409, 'entra_permission']);
      entra.app.consented = true;
      entra.app.subject = 'directory:typo';
      expect(refusal(await entra.finish())).toEqual([409, 'entra_credential']);
    });
    it.each(['evil.example', 'acme.okta.com.evil.example', 'acme.okta.com/x', 'acme.okta.com:8443', 'user@acme.okta.com', '169.254.169.254', 'okta.com'])('never contacts %s', async (host) => {
      const before = world.asked.length;
      expect(refusal(await post('/directories', { provider: 'okta', host }, supplier.key))).toEqual([400, 'invalid_host']);
      expect(world.asked.length).toBe(before);
    });
  });

  describe('naming a person', () => {
    beforeEach(async () => { await directory.finish(); });
    it('refuses somebody who is shut off, a guest, unknown, or outside the proven domain', async () => {
      const outside = { ...person(supplier, 'pat', 'Pat Doe'), login: 'pat@elsewhere.example' };
      const off = { ...person(supplier, 'sam', 'Sam Hill'), status: 'SUSPENDED' };
      directory.people.push(outside, off);
      expect(refusal(await name(outside))).toEqual([400, 'person_outside_domain']);
      expect(refusal(await name(off))).toEqual([409, 'person_shut_off']);
      expect(refusal(await name({ ...off, login: `nobody@${supplier.domain}` }))).toEqual([409, 'person_not_found']);
      const guest = { ...person(supplier, 'guest', 'Gil Guest'), status: 'GUEST' };
      const entra = await connect(supplier, 'entra', [dana, guest]);
      await entra.finish();
      expect(refusal(await post('/people', { directory_id: entra.id, email: guest.login, action: ACTION }, supplier.key))).toEqual([409, 'person_shut_off']);
    });
    it('refuses when the directory answers about a different address', async () => {
      world.state.fail = { match: /users/, status: 200, body: { id: 'x', status: 'ACTIVE', profile: { login: `dana.lee@${supplier.domain}` } } };
      expect(refusal(await name(dana))).toEqual([409, 'person_not_found']);
    });
    it('sends an odd address as one path segment', async () => {
      expect(refusal(await name({ ...dana, login: `me?x=1#%2e@${supplier.domain}` }))).toEqual([409, 'person_not_found']);
      expect(world.asked.at(-1)).toBe(`GET ${directory.host}/api/v1/users/me%3Fx%3D1%23%252e%40${supplier.domain}`);
    });
    it('is limited by the database too', async () => {
      const grant = (organization: string, days: number) => sql('SELECT public.grant_company_authority($1, $2, $3, $4, $5, $6, $7)', [organization, directory.id, dana.id,
        organization === buyer.id ? `dana@${buyer.domain}` : dana.login, 'Dana', ACTION, new Date(Date.now() + days * 86_400_000).toISOString()], 'service_role');
      await expect(grant(buyer.id, 10)).rejects.toThrow('directory_not_connected');
      await expect(grant(supplier.id, 400)).rejects.toThrow('invalid_request');
      await expect(sql('SELECT public.connect_company_directory($1, $2, $3)', [supplier.id, directory.id, 'x'], 'service_role')).rejects.toThrow('directory_not_waiting');
      expect((await grant(supplier.id, 10)).length).toBe(1);
    });
    it('refuses kinds of action that are not offered', async () => {
      expect(refusal(await post('/people', { directory_id: directory.id, email: dana.login, action: 'toString' }, supplier.key))).toEqual([400, 'invalid_request']);
    });
    it('does not carry authority over when the address passes to somebody else', async () => {
      const first = (await accept(await link((await name(dana)).body.authority_id))).body;
      expect(refusal(await name(dana))).toEqual([409, 'already_granted']);
      directory.people[0] = { ...dana, id: crypto.randomUUID(), name: 'Dana Smith' };
      const second = (await accept(await link((await name(dana)).body.authority_id))).body;
      expect(await askAs(buyer, first)).toBe('may_not_act');
      expect(await askAs(buyer, second)).toBe('may_act');
      expect(second.person.name).toBe('Dana Smith');
    });
  });

  describe('links', () => {
    let authority: string;
    beforeEach(async () => { await directory.finish(); authority = (await name(dana)).body.authority_id; });

    it('work once, only for the company they are addressed to', async () => {
      const token = await link(authority);
      const other = await signUp('Other');
      expect(refusal(await accept(token, other))).toEqual([404, 'link_not_found']);
      expect(refusal(await accept(token, supplier))).toEqual([404, 'link_not_found']);
      const accepted = await accept(token);
      expect(accepted.status).toBe(201);
      expect(refusal(await accept(token))).toEqual([410, 'link_not_usable']);
      // The handle is useless in anybody else's hands.
      expect(await askAs(other, accepted.body, { clientId: other.id })).toBe('may_not_act');
    });
    it('are refused when the supplier is not the one the buyer has on file', async () => {
      const token = await link(authority);
      expect(refusal(await accept(token, buyer, `northwind-${supplier.domain}`))).toEqual([409, 'different_supplier']);
      expect((await accept(token)).status).toBe(201);
    });
    it('are refused from a new account for a domain the buyer already deals with', async () => {
      const held = (await accept(await link(authority))).body;
      const [old, oldDirectory] = [supplier, directory];
      supplier = await signUp('Northwind', old.domain);
      directory = await connect(supplier, 'okta', [person(supplier, 'mallory', 'Mallory Gray')]);
      await directory.finish();
      const token = await link((await name(directory.people[0])).body.authority_id);
      expect(refusal(await accept(token))).toEqual([409, 'supplier_account_changed']);
      // The earlier account ending the link is no sign that the buyer knows.
      expect((await post('/links/end', { link_id: held.link_id }, old.key)).body).toEqual({ ended: true });
      expect(refusal(await post('/links/end', { link_id: held.link_id }, old.key))).toEqual([404, 'link_not_found']);
      expect(refusal(await accept(token))).toEqual([409, 'supplier_account_changed']);
      const shown = async () => (await (await web('GET', '/api/v1/standing/companies', undefined, buyer.key)).json()).links_held;
      expect(await shown()).toMatchObject([{ link_id: held.link_id, supplier_domain: old.domain, person_name: 'Dana Reyes' }]);
      expect((await post('/links/end', { link_id: held.link_id }, buyer.key)).body).toEqual({ ended: true });
      expect(await shown()).toEqual([]);
      expect((await accept(token)).status).toBe(201);
      [supplier, directory] = [old, oldDirectory];
      expect(await askAs(buyer, held)).toBe('may_not_act');
    });
    it('are only for whoever holds the buyer\'s domain today', async () => {
      const token = await link(authority);
      const records = dns.get(`_emilia.${buyer.domain}`)!;
      dns.delete(`_emilia.${buyer.domain}`);
      expect(refusal(await accept(token))).toEqual([409, 'own_record_missing']);
      dns.set(`_emilia.${buyer.domain}`, records);
      expect((await accept(token)).status).toBe(201);
    });
    it('say which supplier the answer is about', async () => {
      const accepted = (await accept(await link(authority))).body;
      expect(accepted.ask).toMatchObject({ supplier: supplier.domain, person: dana.login, expected: { company: supplier.domain } });
      expect(await askAs(buyer, accepted, { expected: { ...accepted.ask.expected, company: 'another-vendor.example' } })).toBe('unknown');
    });
    it('stop working when they expire', async () => {
      const token = await link(authority);
      await sql("UPDATE public.company_links SET expires_at = now() WHERE organization_id = $1", [supplier.id]);
      expect(refusal(await accept(token))).toEqual([410, 'link_not_usable']);
    });
    it('cannot be accepted after the supplier has ended them', async () => {
      const { body: made } = await post('/links', { authority_id: authority, asker_domain: buyer.domain }, supplier.key);
      expect(refusal(await post('/links/end', { link_id: made.link_id }, buyer.key))).toEqual([404, 'link_not_found']);
      await post('/links/end', { link_id: made.link_id }, supplier.key);
      expect(refusal(await accept(made.url.split('#')[1]))).toEqual([410, 'link_not_usable']);
    });
    it.each(['the agent', 'the person'])('about an agent cannot be accepted after %s has been ended', async (who) => {
      const { authority_id: agent } = (await post('/agents', { person_authority_id: authority, agent: 'billing agent' }, supplier.key)).body;
      const token = await link(agent);
      await post('/people/end', { authority_id: who === 'the agent' ? agent : authority }, supplier.key);
      expect(refusal(await accept(token))).toEqual([409, 'authority_not_active']);
    });
    it.each(['supplier', 'buyer'])('can be ended by the %s', async (side) => {
      const accepted = (await accept(await link(authority))).body;
      const stranger = await signUp('Stranger');
      expect(refusal(await post('/links/end', { link_id: accepted.link_id }, stranger.key))).toEqual([404, 'link_not_found']);
      expect(await askAs(buyer, accepted)).toBe('may_act');
      await post('/links/end', { link_id: accepted.link_id }, side === 'buyer' ? buyer.key : supplier.key);
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
    });
    it('do not come back to life when authority is granted again', async () => {
      const accepted = (await accept(await link(authority))).body;
      const waiting = await link(authority);
      expect(refusal(await post('/people/end', { authority_id: authority }, buyer.key))).toEqual([409, 'authority_not_active']);
      expect((await post('/people/end', { authority_id: authority }, supplier.key)).body).toEqual({ ended: true });
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
      expect((await name(dana)).status).toBe(201);
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
      expect(refusal(await accept(waiting))).toEqual([409, 'authority_not_active']);
    });
    it('cannot be made for another company\'s person', async () => {
      expect(refusal(await post('/links', { authority_id: authority, asker_domain: 'x.example' }, buyer.key))).toEqual([409, 'authority_not_active']);
    });
    it('answer no when authority ends while the directory is being asked', async () => {
      const accepted = (await accept(await link(authority))).body;
      let reads = 0;
      beforeRead = async (table) => {
        if (table === 'company_directories' && (reads += 1) === 1) {
          await sql("UPDATE public.authorities SET status = 'revoked' WHERE authority_id = $1", [authority]);
        }
      };
      expect(await askAs(buyer, accepted)).toBe('may_not_act');
      expect(reads).toBeGreaterThan(0);
    });
  });

  it('lets an agent act for Dana, only for as long as Dana can', async () => {
    await directory.finish();
    const authority = (await name(dana)).body.authority_id;
    expect(refusal(await post('/agents', { person_authority_id: authority, agent: 'billing agent' }, buyer.key))).toEqual([409, 'authority_not_active']);
    const { authority_id: agentId } = (await post('/agents', { person_authority_id: authority, agent: 'billing agent' }, supplier.key)).body;
    const agent = (await accept(await link(agentId))).body;
    const herself = (await accept(await link(authority))).body;
    expect(agent).toMatchObject({ agent: 'billing agent', person: { email: dana.login }, ask: { expected: { actor: 'billing agent' } } });
    expect(await askAs(buyer, agent)).toBe('may_act');
    // An answer about the agent is not an answer about Dana.
    expect(await askAs(buyer, agent, { expected: { ...agent.ask.expected, actor: null } })).toBe('unknown');
    dana.status = 'DEPROVISIONED';
    expect(await askAs(buyer, agent)).toBe('may_not_act');
    dana.status = 'ACTIVE';
    await post('/people/end', { authority_id: agentId }, supplier.key);
    expect([await askAs(buyer, agent), await askAs(buyer, herself)]).toEqual(['may_not_act', 'may_act']);
    const { authority_id: next } = (await post('/agents', { person_authority_id: authority, agent: 'second agent' }, supplier.key)).body;
    const token = await link(next);
    const second = (await accept(token)).body;
    await post('/people/end', { authority_id: authority }, supplier.key);
    expect(await askAs(buyer, second)).toBe('may_not_act');
    expect(refusal(await post('/agents', { person_authority_id: authority, agent: 'third' }, supplier.key))).toEqual([409, 'authority_not_active']);
  });

  it('needs a company key with the right permission', async () => {
    const paths = ['/keys', '/directories', '/directories/connect', '/people', '/people/end', '/agents', '/links', '/links/accept', '/links/end'];
    const [{ id }] = await sql('SELECT id FROM public.entities WHERE organization_id = $1', [supplier.id]);
    const keyWith = async (permissions: string[]) => {
      const key = `ep_live_${crypto.randomBytes(32).toString('hex')}`;
      await sql('INSERT INTO public.api_keys (entity_id, key_hash, key_prefix, permissions) VALUES ($1, $2, $3, $4)',
        [id, crypto.createHash('sha256').update(key).digest('hex'), 'x', JSON.stringify(permissions)]);
      return key;
    };
    const [ordinary, askOnly] = [await keyWith(['read', 'write']), await keyWith(['company.ask'])];
    for (const path of paths) {
      expect((await post(path, { x: 1 })).status, path).toBe(401);
      expect((await post(path, { x: 1 }, ordinary)).status, path).toBe(403);
      expect((await post(path, { x: 1 }, askOnly)).status, path).toBe(403);
    }
    const introspect = (key?: string) => web('POST', '/api/v1/standing/introspect', new URLSearchParams({ token: 'x' }), key);
    expect([(await introspect()).status, (await introspect(ordinary)).status, (await introspect(askOnly)).status]).toEqual([401, 403, 200]);
    expect((await web('GET', '/api/v1/standing/companies', undefined, askOnly)).status).toBe(403);
  });

  it('replaces a key, and gives a payment system one that can only ask', async () => {
    await directory.finish();
    const accepted = (await accept(await link((await name(dana)).body.authority_id))).body;
    const make = async (kind: string, by = buyer.key) => post('/keys', { kind }, by);
    const kinds = async () => (await (await web('GET', '/api/v1/standing/companies', undefined, buyer.key)).json()).keys.map((k: any) => k.kind).sort();
    expect(refusal(await make('admin'))).toEqual([400, 'invalid_request']);
    expect(await kinds()).toEqual(['company']);
    const first = (await make('payment_system')).body.api_key;
    expect(await kinds()).toEqual(['company', 'payment_system']);
    expect(await askAs({ ...buyer, key: first }, accepted)).toBe('may_act');
    expect(refusal(await make('company', first))[0]).toBe(403);
    const second = (await make('payment_system')).body.api_key;
    expect(await askAs({ ...buyer, key: first }, accepted)).toBe('unknown');
    expect(await askAs({ ...buyer, key: second }, accepted)).toBe('may_act');
    const old = buyer.key;
    buyer.key = (await make('company')).body.api_key;
    expect((await make('company', old)).status).toBe(401);
    expect(await askAs(buyer, accepted)).toBe('may_act');
    expect(await askAs({ ...buyer, key: second }, accepted)).toBe('may_act');
    expect(await kinds()).toEqual(['company', 'payment_system']);
  });

  it('opens no other door in this application', async () => {
    const { authenticateRequest } = await import('../lib/supabase.js');
    const status = async (path: string, method = 'GET') => ((await authenticateRequest(new Request(`${BASE}${path}`, { method, headers: { authorization: `Bearer ${supplier.key}` } }))) as any).status ?? 200;
    for (const path of ['/api/feed', '/api/leaderboard', '/api/entities/search', '/api/stats', '/api/policies', '/api/v1/standingx']) expect(await status(path), path).toBe(403);
    expect(await status('/api/receipts/submit', 'POST')).toBe(403);
    expect(await status('/api/v1/standing/companies')).toBe(200);
  });

  it('limits how often one buyer can ask, and how often one directory is asked', async () => {
    await directory.finish();
    const accepted = (await accept(await link((await name(dana)).body.authority_id))).body;
    const before = world.asked.length;
    const said = [];
    for (let i = 0; i < 62; i += 1) said.push(await askAs(buyer, accepted));
    expect(said.lastIndexOf('may_act')).toBe(59);
    expect(said.slice(60)).toEqual(['unknown', 'unknown']);
    expect(world.asked.length - before).toBe(120);

    const other = await signUp('Second');
    const theirs = (await accept(await link((await sql('SELECT authority_id FROM public.authorities WHERE organization_id = $1', [supplier.id]))[0].authority_id, other), other)).body;
    const normal = RATE_LIMITS.standing_directory.max;
    RATE_LIMITS.standing_directory.max = 61;
    try { expect([await askAs(other, theirs), await askAs(other, theirs)]).toEqual(['may_act', 'unknown']); } finally { RATE_LIMITS.standing_directory.max = normal; }
  });

  it('finds the permission in a company with more records than one read returns', async () => {
    await directory.finish();
    const accepted = (await accept(await link((await name(dana)).body.authority_id))).body;
    for (let i = 0; i < 7; i += 1) {
      const who = person(supplier, `p${i}`, `Person ${i}`);
      directory.people.push(who);
      await name(who);
    }
    rowCap = 3;
    expect(await askAs(buyer, accepted)).toBe('may_act');
    await post('/people/end', { authority_id: (await sql("SELECT authority_id FROM public.authorities WHERE organization_id = $1 AND subject_ref = $2", [supplier.id, dana.login]))[0].authority_id }, supplier.key);
    expect(await askAs(buyer, accepted)).toBe('may_not_act');
  });

  it('is off, not unsigned, without a signing key', async () => {
    await directory.finish();
    const token = await link((await name(dana)).body.authority_id);
    delete process.env.EP_STANDING_SIGNING_KEY;
    expect((await accept(token)).status).toBe(503);
    expect((await web('GET', '/api/v1/standing/jwks')).status).toBe(503);
    expect((await web('POST', '/api/v1/standing/introspect', new URLSearchParams({ token: 'x' }), buyer.key)).status).toBe(503);
    process.env.EP_STANDING_SIGNING_KEY = SIGNING_KEY;
    expect((await accept(token)).status).toBe(201); // The link was not used up.
  });

  it('shows each company its own records and nobody else\'s', async () => {
    await directory.finish();
    await accept(await link((await name(dana)).body.authority_id));
    const own = await (await web('GET', '/api/v1/standing/companies', undefined, supplier.key)).json();
    const theirs = await (await web('GET', '/api/v1/standing/companies', undefined, buyer.key)).json();
    expect(own).toMatchObject({ company: { domain: supplier.domain }, people: [{ subject_ref: dana.login }], links_given: [{ asker_domain: buyer.domain }], links_held: [] });
    expect(theirs).toMatchObject({ directories: [], people: [], authorities: [], links_given: [], links_held: [{ action_type: ACTION }] });
    everything.push(JSON.stringify([own, theirs]));
  });

  it('keeps every private key sealed and out of every answer', async () => {
    const sealed = (await sql('SELECT signing_key FROM public.company_directories')).map((row) => row.signing_key);
    expect(sealed.length).toBeGreaterThan(0);
    expect(sealed.every((value) => value.startsWith('epenc:v1:'))).toBe(true);
    const said = everything.join('\n');
    expect(said).not.toMatch(/PRIVATE KEY|epenc:v1:|"signing_key"|"(?:d|dp|dq|qi)":/);
    const stored = JSON.stringify([await sql('SELECT * FROM public.company_links'), await sql('SELECT * FROM public.api_keys'), await sql('SELECT * FROM public.audit_events')]);
    for (const [secret] of said.matchAll(/(?<=accept#|"handle":"|"api_key":")[A-Za-z0-9_-]{40,}/g)) expect(stored).not.toContain(secret);
  });

  it('gives the application no way to write these tables directly', async () => {
    for (const table of ['company_accounts', 'company_directories', 'company_people', 'company_links', 'authorities']) {
      await expect(sql(`DELETE FROM public.${table}`, [], 'service_role'), table).rejects.toThrow(/permission denied/);
    }
    await expect(sql("SELECT public.company_audit('a.b.c', 'x', 'y', 'z', '{}')", [], 'service_role')).rejects.toThrow(/permission denied/);
    const open = await sql(`SELECT proname FROM pg_proc WHERE pronamespace = 'public'::regnamespace AND proname LIKE '%company%'
      AND (has_function_privilege('anon', oid, 'EXECUTE') OR has_function_privilege('authenticated', oid, 'EXECUTE'))`);
    expect(open).toEqual([]);
  });

  it('writes down who did what', async () => {
    await directory.finish();
    const authority = (await name(dana)).body.authority_id;
    const accepted = (await accept(await link(authority))).body;
    await post('/people/end', { authority_id: authority }, supplier.key);
    await post('/links/end', { link_id: accepted.link_id }, buyer.key);
    const events = await sql('SELECT event_type, actor_id FROM public.audit_events WHERE actor_id = ANY ($1) ORDER BY created_at, event_type', [[supplier.id, buyer.id]]);
    expect(events.map((e) => `${e.actor_id === buyer.id ? 'buyer' : 'supplier'} ${e.event_type}`).sort()).toEqual([
      'buyer company.account.opened', 'buyer company.link.accepted', 'buyer company.link.ended',
      'supplier company.account.opened', 'supplier company.authority.ended', 'supplier company.authority.granted',
      'supplier company.directory.added', 'supplier company.directory.connected', 'supplier company.link.created']);
  });
});
