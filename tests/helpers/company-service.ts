// SPDX-License-Identifier: Apache-2.0
/**
 * Two or more companies on the hosted service: real PostgreSQL, the real route
 * handlers, the real authentication and write guard, a stand-in DNS and
 * stand-in Okta and Microsoft directories.
 *
 * Needs INTEGRATION_POSTGRES=1. EP_SCHEMA_PRELOADED=1 uses the database as it
 * is, for a run against a full migration replay.
 */
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { inject, describe, expect, vi } from 'vitest';
import { pretendDirectories, type PretendPerson } from './pretend-directories.js';

declare module 'vitest' { interface ProvidedContext { orderTestSocket?: string } }
const socket = inject('orderTestSocket');
const connection = socket ? { host: socket, port: 54829, user: 'ep_test' } : {
  host: process.env.PGHOST ?? 'localhost', port: Number.parseInt(process.env.PGPORT ?? '5433', 10),
  user: process.env.PGUSER ?? 'ep_test', password: process.env.PGPASSWORD ?? 'ep_test',
};
const controlDatabase = socket ? 'postgres' : process.env.PGDATABASE ?? 'ep_test';
const preloaded = !socket && process.env.EP_SCHEMA_PRELOADED === '1';
export const suite = socket || process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;

let client: pg.Client;
let opened: string;
/** Another connection to the same database, for two requests at the same moment. */
export async function beside(): Promise<pg.Client> { const other = new pg.Client({ ...connection, database: opened }); await other.connect(); return other; }
let queue: Promise<unknown> = Promise.resolve();
const plain = (value: unknown): unknown => (value instanceof Date ? value.toISOString() : value);
export function sql(text: string, params: unknown[] = [], role: 'service_role' | null = null): Promise<any[]> {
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
export const knobs = {
  beforeRead: null as ((table: string) => Promise<void>) | null,
  rowCap: 1000, // The database API stops here without saying so.
};
class Table implements PromiseLike<{ data: any; error: any }> {
  private filters: [string, unknown][] = [];
  private empty: string[] = [];
  private lists: [string, unknown[]][] = [];
  private columns = '*';
  private counted = false;
  private tail = '';
  private added: Record<string, unknown> | null = null;
  constructor(private readonly name: string) {}
  insert(row: Record<string, unknown>) { this.added = row; return this; }
  select(columns: string, options?: { count?: string }) { this.columns = columns.replace(/(\w+):(\w+)/g, '$2 AS $1'); this.counted = options?.count === 'exact'; return this; }
  order(column: string, { ascending = true } = {}) { this.tail = ` ORDER BY ${column}${ascending ? '' : ' DESC'}`; return this; }
  range(from: number, to: number) { this.tail += ` OFFSET ${from} LIMIT ${to - from + 1}`; return this; }
  eq(column: string, value: unknown) { this.filters.push([column, value]); return this; }
  is(column: string, _value: null) { this.empty.push(column); return this; }
  in(column: string, values: unknown[]) { this.lists.push([column, values]); return this; }
  limit() { return this; }
  private async run() {
    const params: unknown[] = [];
    const where = [...this.filters.map(([k, v]) => `${k} = $${params.push(v)}`), ...this.empty.map((k) => `${k} IS NULL`), ...this.lists.map(([k, v]) => `${k} = ANY ($${params.push(v)})`)].join(' AND ');
    try {
      if (this.added) {
        const names = Object.keys(this.added);
        await sql(`INSERT INTO public.${this.name} (${names.join(', ')}) VALUES (${names.map((_, i) => `$${i + 1}`).join(', ')})`,
          Object.values(this.added).map((v) => (v !== null && typeof v === 'object' ? JSON.stringify(v) : v)), 'service_role');
        return { data: null, count: null, error: null };
      }
      await knobs.beforeRead?.(this.name);
      const data = (await sql(`SELECT ${this.columns} FROM public.${this.name} WHERE ${where}${this.tail}`, params, 'service_role')).slice(0, knobs.rowCap);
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
      try { return { data: (await sql(`SELECT public.${name}(${list.join(', ')}) AS r`, params, 'service_role'))[0].r, error: null }; } catch (error) {
        // The Data API looks a function up before it calls it, and answers PGRST202 for one it does not know.
        const unknown = (error as any).code === '42883' && String((error as Error).message).startsWith(`function public.${name}(`);
        return { data: null, error: unknown ? { code: 'PGRST202', message: `Could not find the function public.${name}` } : error };
      }
    },
  }),
}));

export const dns = new Map<string, string[][] | string>();
vi.mock('node:dns/promises', async (original) => ({ ...await original<object>(), Resolver: class {
  async resolveTxt(host: string) {
    const found = dns.get(host) ?? 'ENOTFOUND';
    if (typeof found === 'string') throw Object.assign(new Error(found), { code: found });
    return found;
  }
} }));

export const BASE = 'https://www.emiliaprotocol.ai';
export const ACTION = 'supplier.bank_account.change';
process.env.SUPABASE_URL = process.env.NEXT_PUBLIC_SUPABASE_URL = 'https://db.example';
process.env.SUPABASE_SERVICE_ROLE_KEY = 'test-only';
process.env.EP_SECRET_KEY = '0'.repeat(64);
export const SIGNING_KEY = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');

export const world = pretendDirectories((url) => web('GET', url.replace(BASE, '')));
vi.mock('../../lib/sso/pinned-fetch.js', () => ({ safePinnedFetch: (...args: [any, any]) => world.fetch(...args) }));

const routes = import.meta.glob<Record<string, any>>(['../../app/api/v1/{standing,exchange,clearing}/**/route.ts', '../../app/api/v1/standing/**/.well-known/**/route.ts']);
export const { askStanding } = await import('../../lib/authority/standing.js');
export const { RATE_LIMITS } = await import('../../lib/rate-limit.js');

export async function web(method: string, path: string, body?: unknown, key?: string): Promise<Response> {
  const [, id] = /^\/api\/v1\/standing\/directories\/([0-9a-f-]{36})\//.exec(path) ?? [];
  const handler = (await routes[`../../app${path.split('?')[0].replace(id ?? '\n', '[id]')}/route.ts`]())[method];
  const form = body instanceof URLSearchParams;
  const request = new Request(`${BASE}${path}`, { method,
    headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...(body ? { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json' } : {}) },
    body: body ? (form ? body.toString() : JSON.stringify(body)) : undefined });
  return handler(request, { params: Promise.resolve({ id }) });
}
export const everything: string[] = []; // Every body the service returned, to look for leaks.
export async function post(path: string, body: unknown, key?: string, service = 'standing'): Promise<{ status: number; body: any }> {
  const response = await web('POST', `/api/v1/${service}${path}`, body, key);
  const text = await response.text();
  everything.push(text);
  return { status: response.status, body: JSON.parse(text) };
}
export const refusal = (r: { status: number; body: any }) => [r.status, String(r.body.type ?? '').split('/').at(-1)];

/** Adds a TXT record, split the way DNS splits long ones, beside those already there. */
export const publish = (host: string, value: string) => { dns.set(host, [...(dns.get(host) as string[][] ?? [['v=other']]), [value.slice(0, 20), value.slice(20)]]); };
/** The company deletes one of its own records and keeps the rest. */
export const unpublish = (host: string, start: string) => { dns.set(host, (dns.get(host) as string[][]).filter((chunks) => !chunks.join('').startsWith(start))); };

let n = 0;
export interface Company { key: string; id: string; domain: string }
export async function signUp(name: string, domain = `${name.toLowerCase()}${n += 1}${crypto.randomBytes(3).toString('hex')}.example`): Promise<Company> {
  const { body: { secret, record } } = await post('/companies', { domain });
  publish(record.host, record.value);
  const { status, body } = await post('/companies', { name, domain, secret });
  expect(status).toBe(201);
  return { key: body.api_key, id: body.company.id, domain };
}
export const person = (company: Company, login: string, name: string): PretendPerson =>
  ({ id: crypto.randomUUID(), login: `${login}@${company.domain}`, name, status: 'ACTIVE' });

/** The administrator's side: make the app exactly as our setup page says. */
export async function connect(company: Company, provider: 'okta' | 'entra', people: PretendPerson[]) {
  const host = provider === 'okta' ? `org-${crypto.randomBytes(4).toString('hex')}.okta.com` : crypto.randomUUID();
  const { body: { directory_id: id, address, record } } = await post('/directories', { provider, host: provider === 'okta' ? `https://${host}/` : host }, company.key);
  publish(record.host, record.value);
  const clientId = provider === 'okta' ? `0oa${crypto.randomBytes(8).toString('hex')}` : crypto.randomUUID();
  const app: any = provider === 'okta' ? { keyAddress: address.jwksUri, scopes: ['okta.users.read'], role: true, dpop: true }
    : { issuer: address.issuer, subject: address.subject, audience: address.audience, consented: true };
  world[provider].set(host, { apps: new Map([[clientId, app]]), people });
  const finish = () => post('/directories/connect', { directory_id: id, client_id: clientId, test_email: people[0].login }, company.key);
  return { id, record, host, clientId, app, people, finish };
}
export async function askAs(buyer: Company, accepted: any, change: Record<string, unknown> = {}) {
  return (await askStanding({
    endpoint: accepted.ask.endpoint, issuer: accepted.ask.issuer, alg: accepted.ask.alg, clientId: accepted.ask.client_id,
    key: crypto.createPublicKey({ key: accepted.ask.key, format: 'jwk' }), handle: accepted.ask.handle, expected: accepted.ask.expected,
    maxAgeSeconds: 60, authorization: `Bearer ${buyer.key}`,
    fetch: ((url: string, init: any) => web('POST', new URL(url).pathname, new URLSearchParams(init.body), init.headers.authorization.slice(7))) as any,
    ...change,
  })).standing;
}

const migration = (file: string) => readFileSync(new URL(`../../supabase/migrations/${file}`, import.meta.url), 'utf8');

/**
 * Pending: the database's half of what stands behind a new passkey. The service
 * works without it too. Only the exchange's part is applied here: the rest is
 * about tables that these suites do not have.
 */
export const PASSKEY_MIGRATION = '20261230130000_passkey_confirmation.sql';
export const migratePasskeys = () => sql(migration(PASSKEY_MIGRATION).split('-- The policy engine:')[0]);

/**
 * Each test file gets a database of its own name, so files can run side by side.
 * EP_PENDING_MIGRATIONS=1 applies the pending migration as well, to run a whole
 * suite on the database of afterwards.
 */
export async function openDatabase(name: string): Promise<void> {
  const DATABASE = opened = preloaded ? controlDatabase : name;
  if (!preloaded) {
    const admin = new pg.Client({ ...connection, database: controlDatabase });
    await admin.connect();
    await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
    await admin.query(`CREATE DATABASE ${DATABASE} TEMPLATE template0`);
    await admin.end();
  }
  client = new pg.Client({ ...connection, database: DATABASE });
  await client.connect();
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
    await sql('GRANT USAGE ON SCHEMA public TO service_role; GRANT SELECT ON ALL TABLES IN SCHEMA public TO service_role; GRANT INSERT ON public.audit_events TO service_role');
  }
  await sql(migration('20261222210000_company_standing_service.sql'));
  await sql(migration('20261222220000_company_standing_fortress_db_security_invariants.sql'));
  await sql(migration('20261222230000_company_exchange.sql'));
  await sql(migration('20261222233000_company_exchange_fortress_db_security_invariants.sql'));
  await sql(migration('20261223000000_exchange_orders.sql'));
  await sql(migration('20261223001000_exchange_orders_fortress_db_security_invariants.sql'));
  await sql(migration('20261223100000_exchange_commitments.sql'));
  await sql(migration('20261225100000_clearing_entries.sql'));
  await sql(migration('20261225101000_clearing_entries_fortress_db_security_invariants.sql'));
  if (process.env.EP_PENDING_MIGRATIONS === '1') await migratePasskeys();
}
export async function closeDatabase(): Promise<void> { await queue; await client?.end(); }

/** Every test starts with working services and an empty DNS. */
export function fresh(): void {
  process.env.EP_STANDING_SIGNING_KEY = SIGNING_KEY;
  world.state.fail = null;
  knobs.beforeRead = null;
  knobs.rowCap = 1000;
  dns.clear();
}
