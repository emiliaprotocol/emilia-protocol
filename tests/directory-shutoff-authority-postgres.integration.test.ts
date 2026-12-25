// SPDX-License-Identifier: Apache-2.0
/**
 * When a company turns off somebody's work account, does their authority end?
 *
 * Real PostgreSQL, the real SCIM route handler, the current SQL text of the
 * functions it calls, the real authority store and the real live-standing
 * answer. The test plays the company's login system and sends the messages Okta
 * and Microsoft Entra document.
 *
 * Skipped unless INTEGRATION_POSTGRES=1, which the integration-postgres CI job
 * sets. EP_SCHEMA_PRELOADED=1 uses the database as it is, for a run against a
 * full migration replay.
 */
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { inject, afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

declare module 'vitest' { interface ProvidedContext { orderTestSocket?: string } }
const socket = inject('orderTestSocket');
const connection = socket ? { host: socket, port: 54829, user: 'ep_test' } : {
  host: process.env.PGHOST ?? 'localhost',
  port: Number.parseInt(process.env.PGPORT ?? '5433', 10),
  user: process.env.PGUSER ?? 'ep_test',
  password: process.env.PGPASSWORD ?? 'ep_test',
};
const controlDatabase = socket ? 'postgres' : process.env.PGDATABASE ?? 'ep_test';
const preloaded = !socket && process.env.EP_SCHEMA_PRELOADED === '1';
const DATABASE = preloaded ? controlDatabase : 'ep_directory_shutoff_test';
const suite = socket || process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;

let client: pg.Client;
let queue: Promise<unknown> = Promise.resolve();
const plain = (value: unknown): unknown => (value instanceof Date ? value.toISOString() : value);
/** One statement at a time, as the role the product uses or as the owner. */
function sql(text: string, params: unknown[] = [], role: 'service_role' | null = null): Promise<any[]> {
  const next = queue.then(async () => {
    await client.query(role ? `SET ROLE ${role}` : 'RESET ROLE');
    // Several statements in one string come back as a list of results.
    const result: any = await client.query(text, params);
    const rows: any[] = (Array.isArray(result) ? result.at(-1) : result).rows ?? [];
    return rows.map((row) => Object.fromEntries(Object.entries(row).map(([k, v]) => [k, plain(v)])));
  });
  queue = next.catch(() => undefined);
  return next;
}

/** The part of the Supabase client these paths use, over the same database. */
class Table implements PromiseLike<{ data: any; error: any }> {
  private filters: [string, unknown][] = [];
  private columns = '*';
  private patch: Record<string, unknown> | null = null;
  constructor(private readonly name: string) {}
  select(columns: string) { this.columns = columns; return this; }
  update(patch: Record<string, unknown>) { this.patch = patch; return this; }
  eq(column: string, value: unknown) { this.filters.push([column, value]); return this; }
  is(column: string, value: unknown) { this.filters.push([column, value]); return this; }
  limit() { return this; }
  private async run() {
    const params: unknown[] = [];
    const bind = (value: unknown) => `$${params.push(value)}`;
    const set = this.patch && Object.entries(this.patch).map(([k, v]) => `${k} = ${bind(v)}`).join(', ');
    const where = this.filters.map(([k, v]) => (v === null ? `${k} IS NULL` : `${k} = ${bind(v)}`)).join(' AND ');
    const text = set ? `UPDATE public.${this.name} SET ${set} WHERE ${where}`
      : `SELECT ${this.columns} FROM public.${this.name} WHERE ${where}`;
    try { return { data: await sql(text, params, 'service_role'), error: null }; } catch (error) { return { data: null, error }; }
  }
  async maybeSingle() { const { data, error } = await this.run(); return { data: data?.[0] ?? null, error }; }
  then(ok: any, bad?: any): any { return this.run().then(ok, bad); }
}
const supabase = {
  from: (name: string) => new Table(name),
  async rpc(name: string, args: Record<string, unknown>) {
    const params: unknown[] = [];
    const list = Object.entries(args).map(([k, v]) => `${k} => $${params.push(v !== null && typeof v === 'object' ? JSON.stringify(v) : v)}`);
    try { return { data: (await sql(`SELECT public.${name}(${list.join(', ')}) AS r`, params, 'service_role'))[0].r, error: null }; } catch (error) { return { data: null, error }; }
  },
};
vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => supabase }));

const { hashScimToken } = await import('../lib/scim/auth.js');
const UserById = await import('../app/api/scim/v2/Users/[id]/route.ts');
const { supabaseAuthorityStore } = await import('../lib/authority/store.js');
const { answerStanding, newStandingHandle } = await import('../lib/authority/standing.js');

const migration = (file: string) => readFileSync(new URL(`../supabase/migrations/${file}`, import.meta.url), 'utf8');
function statement(file: string, start: string): string {
  const text = migration(file);
  const from = text.indexOf(start);
  const end = /\n\$(?:function)?\$;/g;
  end.lastIndex = from;
  const match = end.exec(text);
  if (from < 0 || !match) throw new Error(`${start} not found in ${file}`);
  return text.slice(from, end.lastIndex);
}

async function buildMinimalSchema() {
  for (const role of ['anon', 'authenticated', 'service_role']) {
    await sql(`DO $r$ BEGIN CREATE ROLE ${role} NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $r$`);
  }
  await sql(`
    CREATE TABLE public.entities (entity_id TEXT PRIMARY KEY, organization_id TEXT, status TEXT NOT NULL DEFAULT 'active');
    CREATE TABLE public.audit_events (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), event_type TEXT NOT NULL, actor_id TEXT NOT NULL,
      actor_type TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, action TEXT NOT NULL, before_state JSONB, after_state JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now());
    CREATE TABLE public.approver_credentials (organization_id TEXT NOT NULL, approver_id TEXT NOT NULL, credential_id TEXT NOT NULL UNIQUE, revoked_at TIMESTAMPTZ);
    CREATE TABLE public.authority_registry_epoch (organization_id TEXT PRIMARY KEY, epoch BIGINT NOT NULL, updated_at TIMESTAMPTZ);
  `);
  await sql(migration('20260612061152_095_scim_provisioning.sql'));
  await sql('ALTER TABLE public.scim_provisioning_tokens ADD COLUMN organization_id TEXT');
  await sql(migration('20260629224358_create_authorities_table.sql'));
  await sql(`ALTER TABLE public.authorities ADD COLUMN action_scopes TEXT[], ADD COLUMN max_amount_usd NUMERIC,
    ADD COLUMN currency TEXT DEFAULT 'USD', ADD COLUMN delegation_parent TEXT, ADD COLUMN policy_hash TEXT`);
  await sql(statement('20260725180000_reconcile_unjournaled_security_invariants.sql', 'CREATE OR REPLACE FUNCTION public.bump_authority_registry_epoch('));
  await sql(`CREATE TRIGGER trg_bump_authority_registry_epoch AFTER INSERT OR UPDATE OR DELETE ON public.authorities
    FOR EACH ROW EXECUTE FUNCTION public.bump_authority_registry_epoch()`);
  await sql(statement('20260826150000_identity_proof_and_mobile_pairing_closure.sql', 'CREATE OR REPLACE FUNCTION public.apply_scim_user_and_authority_atomic('));
  const runtime = '20260826170000_identity_runtime_residual_closure.sql';
  await sql(statement(runtime, 'CREATE OR REPLACE FUNCTION public.scim_mutation_token_is_active('));
  await sql(statement(runtime, 'CREATE OR REPLACE FUNCTION public.apply_scim_user_and_authority_atomic('));
  // Supabase's service role bypasses row rules. A plain test role does not.
  for (const table of ['scim_provisioning_tokens', 'scim_users', 'scim_groups']) {
    await sql(`CREATE POLICY service_role_all ON public.${table} FOR ALL TO service_role USING (true) WITH CHECK (true)`);
  }
  await sql('GRANT USAGE ON SCHEMA public TO service_role; GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA public TO service_role; REVOKE UPDATE ON public.authorities FROM service_role');
}

const PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
const ACTION = 'supplier.bank_account.change';
const BUYER = 'https://acme.example';
let world: { token: string; tenant: string; organization: string; user: string; dana: string; danaHandle: string; agentHandle: string; handles: Map<string, any> };

async function addEntity(tenant: string, organization: string) {
  await sql(preloaded
    ? `INSERT INTO public.entities (entity_id, organization_id, owner_id, status, display_name, entity_type, description) VALUES ($1, $2, 'test', 'active', 'Northwind', 'agent', 'test')`
    : 'INSERT INTO public.entities (entity_id, organization_id) VALUES ($1, $2)', [tenant, organization]);
}
const addUser = async (tenant: string, name: string, active = true): Promise<string> => (await sql(
  'INSERT INTO public.scim_users (tenant_id, user_name, active) VALUES ($1, $2, $3) RETURNING id', [tenant, name, active]))[0].id;
const triggers = (state: 'ENABLE' | 'DISABLE') => sql(`ALTER TABLE public.scim_users ${state} TRIGGER directory_change_ends_authority`);
async function grant(organization: string, type: string, ref: string, parent: string | null = null): Promise<string> {
  const [{ authority_id: id }] = await sql(`INSERT INTO public.authorities
      (key_id, public_key, role, organization_id, subject_type, subject_ref, assurance_class, action_scopes, delegation_parent, valid_from)
    VALUES ($1, 'test', 'controller', $2, $3, $4, 'A', ARRAY[$5], $6, '2026-01-01T00:00:00Z') RETURNING authority_id`,
  [crypto.randomUUID(), organization, type, ref, ACTION, parent]);
  return id;
}
function handleFor(organization: string, authorityId: string, actor: string | null = null): string {
  const { handle, handleHash } = newStandingHandle();
  world.handles.set(handleHash, { audience: BUYER, organization_id: organization, authority_id: authorityId, action_type: ACTION, subject: 'approver-1', actor });
  return handle;
}
/** The directory still says yes, so a "no" can only come from the database. */
const standing = async (handle: string) => (await answerStanding({
  handle, clientId: BUYER, issuer: 'https://authority.example', handles: { find: async (h: string) => world.handles.get(h) ?? null },
  store: supabaseAuthorityStore(supabase), directory: { confirm: async () => ({ enabled: true, at: Date.now() }) },
})).outcome;
function send(method: 'PATCH' | 'PUT' | 'DELETE', body?: unknown) {
  const request = new Request(`https://x/api/scim/v2/Users/${world.user}`, { method,
    headers: { authorization: `Bearer ${world.token}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  return (UserById as any)[method](request, { params: Promise.resolve({ id: world.user }) }) as Promise<Response>;
}

suite('turning off a work account ends that person\'s authority', () => {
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
    if (!preloaded) {
      await buildMinimalSchema();
      await sql(migration('20261222200000_directory_shutoff_ends_authority.sql'));
    }
  }, 60_000);
  afterAll(async () => { await client?.end(); });

  beforeEach(async () => {
    const tag = crypto.randomUUID();
    const [tenant, organization] = [`ep_entity_${tag}`, `@org:${tag}`];
    const token = `ep_scim_${crypto.randomBytes(32).toString('hex')}`;
    await addEntity(tenant, organization);
    await sql('INSERT INTO public.scim_provisioning_tokens (tenant_id, organization_id, token_hash, token_prefix) VALUES ($1, $2, $3, $4)',
      [tenant, organization, hashScimToken(token), token.slice(0, 12)]);
    const user = await addUser(tenant, 'dana@northwind.example');
    world = { token, tenant, organization, user, dana: '', danaHandle: '', agentHandle: '', handles: new Map() };
    world.dana = await grant(organization, 'human_approver', 'dana@northwind.example');
    world.danaHandle = handleFor(organization, world.dana);
    world.agentHandle = handleFor(organization, await grant(organization, 'agent', 'agent-7', world.dana), 'agent-7');
    expect(await standing(world.danaHandle)).toBe('active');
    expect(await standing(world.agentHandle)).toBe('active');
  });

  it.each([
    ['Okta, PATCH', 'PATCH', { schemas: [PATCH], Operations: [{ op: 'replace', value: { active: false } }] }],
    ['Okta custom app, PUT', 'PUT', { schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'], userName: 'dana@northwind.example', active: false }],
    ['Entra default, the text "False"', 'PATCH', { schemas: [PATCH], Operations: [{ op: 'Replace', path: 'active', value: 'False' }] }],
    ['Entra with its SCIM flag, a boolean', 'PATCH', { schemas: [PATCH], Operations: [{ op: 'replace', path: 'active', value: false }] }],
    ['deleted', 'DELETE', undefined],
  ] as const)('%s', async (_name, method, body) => {
    const response = await send(method, body);
    expect(response.status).toBe(method === 'DELETE' ? 204 : 200);
    expect(await standing(world.danaHandle)).toBe('inactive');
    expect(await standing(world.agentHandle)).toBe('inactive'); // Dana's agent stops too.
    const events = await sql("SELECT after_state FROM public.audit_events WHERE actor_id = $1 AND event_type = 'scim.authority.ended'", [world.tenant]);
    expect(events).toHaveLength(1);
    expect(events[0].after_state).toMatchObject({ authorities_ended: 1, organization_id: world.organization });
  });

  it('a new user name ends the authority held under the old one', async () => {
    const response = await send('PATCH', { schemas: [PATCH], Operations: [{ op: 'replace', path: 'userName', value: 'dana.lee@northwind.example' }] });
    expect(response.status).toBe(200);
    expect(await standing(world.danaHandle)).toBe('inactive');
  });

  it('turning the account back on does not bring authority back', async () => {
    const turn = (active: boolean) => send('PATCH', { schemas: [PATCH], Operations: [{ op: 'replace', path: 'active', value: active }] });
    expect((await turn(false)).status).toBe(200);
    expect((await turn(true)).status).toBe(200);
    expect(await standing(world.danaHandle)).toBe('inactive');
    const again = await grant(world.organization, 'human_approver', 'dana@northwind.example');
    expect(await standing(world.danaHandle)).toBe('inactive'); // The old handle stays dead.
    expect(await standing(handleFor(world.organization, again))).toBe('active');
  });

  it('changes nothing for an ordinary edit, a colleague, a signer key or another company', async () => {
    const colleague = handleFor(world.organization, await grant(world.organization, 'human_approver', 'sam@northwind.example'));
    const elsewhere = handleFor('@org:other', await grant('@org:other', 'human_approver', 'dana@northwind.example'));
    expect((await send('PATCH', { schemas: [PATCH], Operations: [{ op: 'replace', path: 'title', value: 'CFO' }] })).status).toBe(200);
    expect(await standing(world.danaHandle)).toBe('active');
    const signer = await grant(world.organization, 'protocol_signer', 'dana@northwind.example');
    expect((await send('DELETE')).status).toBe(204);
    expect(await standing(colleague)).toBe('active');
    expect(await standing(elsewhere)).toBe('active');
    expect((await sql('SELECT status FROM public.authorities WHERE authority_id = $1', [signer]))[0].status).toBe('active');
  });

  it('ends together with the account or not at all', async () => {
    await sql(`CREATE FUNCTION public.fail_test() RETURNS TRIGGER LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'test'; END $f$;
      CREATE TRIGGER fail_test BEFORE UPDATE ON public.authorities FOR EACH ROW EXECUTE FUNCTION public.fail_test()`);
    try {
      const response = await send('PATCH', { schemas: [PATCH], Operations: [{ op: 'replace', path: 'active', value: false }] });
      expect(response.status).toBe(503); // The login system will retry.
      expect((await sql('SELECT active FROM public.scim_users WHERE id = $1', [world.user]))[0].active).toBe(true);
    } finally {
      await sql('DROP TRIGGER fail_test ON public.authorities; DROP FUNCTION public.fail_test()');
    }
  });

  it('a change of capitals or an edit of an account that is already off is not a new shut-off', async () => {
    await triggers('DISABLE');
    await sql("UPDATE public.scim_users SET user_name = 'Dana@Northwind.example' WHERE id = $1", [world.user]);
    await triggers('ENABLE');
    expect((await send('PATCH', { schemas: [PATCH], Operations: [{ op: 'replace', path: 'userName', value: 'dana@northwind.example' }] })).status).toBe(200);
    expect(await standing(world.danaHandle)).toBe('active');
    const second = `ep_entity_${crypto.randomUUID()}`;
    await addEntity(second, world.organization);
    const stale = await addUser(second, 'dana@northwind.example', false); // Off in an old directory, active in this one.
    await sql("UPDATE public.scim_users SET title = 'x', active = false WHERE id = $1", [stale]);
    await sql('DELETE FROM public.scim_users WHERE id = $1', [stale]);
    expect(await standing(world.danaHandle)).toBe('active');
  });

  it('any of the company\'s directories can turn a person off', async () => {
    const second = `ep_entity_${crypto.randomUUID()}`;
    await addEntity(second, world.organization);
    const other = await addUser(second, 'dana@northwind.example');
    await sql('UPDATE public.scim_users SET active = false WHERE id = $1', [other]);
    expect(await standing(world.danaHandle)).toBe('inactive');
  });

  it('a person who arrives already off has no authority left', async () => {
    const sam = handleFor(world.organization, await grant(world.organization, 'human_approver', 'sam@northwind.example'));
    await addUser(world.tenant, 'sam@northwind.example', false);
    expect(await standing(sam)).toBe('inactive');
  });

  it('locks the credential before it ends authority, the order a grant uses', async () => {
    const credential = crypto.randomUUID();
    await sql(`INSERT INTO public.approver_credentials (organization_id, approver_id, credential_id${preloaded ? ', public_key_cose, public_key_spki' : ''})
      VALUES ($1, 'dana@northwind.example', $2${preloaded ? ", 'test', 'test'" : ''})`, [world.organization, credential]);
    await sql(`CREATE TABLE public.lock_seen (locked BOOLEAN);
      CREATE FUNCTION public.see_lock() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $f$ BEGIN
        INSERT INTO public.lock_seen SELECT c.xmax::text <> '0' FROM public.approver_credentials c WHERE c.credential_id = '${credential}'; RETURN NEW; END $f$;
      CREATE TRIGGER see_lock BEFORE UPDATE ON public.authorities FOR EACH ROW EXECUTE FUNCTION public.see_lock()`);
    try {
      expect((await sql('SELECT xmax::text AS x FROM public.approver_credentials WHERE credential_id = $1', [credential]))[0].x).toBe('0');
      expect((await send('PATCH', { schemas: [PATCH], Operations: [{ op: 'replace', path: 'active', value: false }] })).status).toBe(200);
      expect(await sql('SELECT locked FROM public.lock_seen')).toEqual([{ locked: true }]);
    } finally {
      await sql('DROP TRIGGER see_lock ON public.authorities; DROP FUNCTION public.see_lock(); DROP TABLE public.lock_seen');
    }
  });

  it('cleans up people who were shut off, deleted or renamed before this rule existed, and only them', async () => {
    const file = migration('20261222200000_directory_shutoff_ends_authority.sql');
    const person = async (name: string) => ({ name, id: await addUser(world.tenant, name), handle: handleFor(world.organization, await grant(world.organization, 'human_approver', name)) });
    const [deleted, renamed, colleague, elsewhere] = [await person('del@n.example'), await person('old@n.example'), await person('sam@n.example'), await person('two@n.example')];
    const second = `ep_entity_${crypto.randomUUID()}`;
    await addEntity(second, world.organization);
    await addUser(second, elsewhere.name);
    const gone = (name: string, reason: string) => sql(`INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state)
      VALUES ('scim.approver.deprovisioned', $1, 'system', 'approver', $2, 'deprovision', jsonb_build_object('reason', $3::text))`, [world.tenant, name, reason]);
    await triggers('DISABLE');
    await sql('UPDATE public.scim_users SET active = false WHERE id = ANY($1)', [[world.user, elsewhere.id]]);
    await sql('DELETE FROM public.scim_users WHERE id = $1', [deleted.id]);
    await sql("UPDATE public.scim_users SET user_name = 'new@n.example' WHERE id = $1", [renamed.id]);
    await gone(deleted.name, 'scim_delete');
    await gone(renamed.name, 'scim_username_changed');
    await gone('later@n.example', 'scim_delete');
    await triggers('ENABLE');
    const later = handleFor(world.organization, await grant(world.organization, 'human_approver', 'later@n.example')); // Granted after leaving once.
    await sql("UPDATE public.authorities SET created_at = created_at + interval '1 minute' WHERE organization_id = $1 AND subject_ref = 'later@n.example'", [world.organization]);
    for (const handle of [world.danaHandle, deleted.handle, renamed.handle]) expect(await standing(handle)).toBe('active'); // The old behavior.
    await sql(file);
    for (const handle of [world.danaHandle, world.agentHandle, deleted.handle, renamed.handle]) expect(await standing(handle)).toBe('inactive');
    for (const handle of [colleague.handle, elsewhere.handle, later]) expect(await standing(handle)).toBe('active');
    const events = await sql("SELECT target_id FROM public.audit_events WHERE event_type = 'scim.authority.ended' AND actor_id = $1 ORDER BY target_id", [world.organization]);
    expect(events.map((e) => e.target_id)).toEqual(['dana@northwind.example', 'del@n.example', 'old@n.example']);
  });
});
