// SPDX-License-Identifier: Apache-2.0
/**
 * The database's half of what has to stand behind a new passkey of an approver:
 * the function of migration 20261230130000 on real PostgreSQL, with the tables,
 * the trigger and the earlier function text of the migrations before it. Whether
 * a signature is good is the service's half: ./approver-passkey-confirmation.test.ts.
 *
 * Skipped unless INTEGRATION_POSTGRES=1 or a coverage run starts a database.
 */
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, inject, it } from 'vitest';

declare module 'vitest' { interface ProvidedContext { orderTestSocket?: string } }
const socket = inject('orderTestSocket');
const connection = socket ? { host: socket, port: 54829, user: 'ep_test' } : {
  host: process.env.PGHOST ?? 'localhost', port: Number.parseInt(process.env.PGPORT ?? '5433', 10),
  user: process.env.PGUSER ?? 'ep_test', password: process.env.PGPASSWORD ?? 'ep_test',
};
const controlDatabase = socket ? 'postgres' : process.env.PGDATABASE ?? 'ep_test';
const DATABASE = 'ep_approver_passkey_confirmation_test';
const suite = socket || process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;

const migration = (file: string) => readFileSync(new URL(`../supabase/migrations/${file}`, import.meta.url), 'utf8');
/** From this start to the end of the function body, and what `until` still belongs to it. */
function statement(file: string, start: string, until = '') {
  const text = migration(file);
  const from = text.indexOf(start);
  const end = /\n\$\w*\$;/g;
  end.lastIndex = from;
  if (from < 0 || !end.exec(text)) throw new Error(`${start} not found in ${file}`);
  return text.slice(from, until ? text.indexOf(until, end.lastIndex) + until.length : end.lastIndex);
}
const HOUR = 60 * 60 * 1000;
const FUNCTION = 'CREATE OR REPLACE FUNCTION public.complete_webauthn_registration_atomic(';
const GRANTS = 'TO service_role;';

suite('an approver\'s new passkey, in the database', () => {
  let client: pg.Client;
  const sql = async (text: string, params: unknown[] = [], by = client): Promise<any[]> => (await by.query(text, params)).rows ?? [];
  let organization: string;

  beforeAll(async () => {
    const admin = new pg.Client({ ...connection, database: controlDatabase });
    await admin.connect();
    await admin.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
    await admin.query(`CREATE DATABASE ${DATABASE} TEMPLATE template0`);
    await admin.end();
    client = new pg.Client({ ...connection, database: DATABASE });
    await client.connect();
    for (const role of ['anon', 'authenticated', 'service_role']) {
      await sql(`DO $r$ BEGIN CREATE ROLE ${role} NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $r$`);
    }
    await sql(`CREATE TABLE public.audit_events (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), event_type TEXT NOT NULL, actor_id TEXT NOT NULL,
      actor_type TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, action TEXT NOT NULL, before_state JSONB, after_state JSONB, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    await sql(migration('093_webauthn_signoff.sql'));
    await sql(migration('20260612061152_095_scim_provisioning.sql'));
    await sql(migration('20260629224358_create_authorities_table.sql'));
    await sql(`ALTER TABLE approver_credentials ADD COLUMN organization_id TEXT, ADD COLUMN enrollment_basis TEXT NOT NULL DEFAULT 'operator_attested', ADD COLUMN directory_user_id UUID;
      ALTER TABLE webauthn_challenges ADD COLUMN organization_id TEXT; ALTER TABLE scim_provisioning_tokens ADD COLUMN organization_id TEXT`);
    await sql(statement('20260826150000_identity_proof_and_mobile_pairing_closure.sql', 'CREATE OR REPLACE FUNCTION public.revoke_operator_credentials_on_directory_enable()',
      'EXECUTE FUNCTION public.revoke_operator_credentials_on_directory_enable();'));
    await sql(statement('20260826150000_identity_proof_and_mobile_pairing_closure.sql', FUNCTION));
    // The function as it is after the pending migration, with its grants.
    await sql(statement('20261230130000_passkey_confirmation.sql', FUNCTION, GRANTS));
  }, 60_000);
  afterAll(async () => { await client?.end(); });
  beforeEach(() => { organization = `org-${crypto.randomUUID()}`; });

  const challenge = async (approver: string): Promise<string> => (await sql(
    `INSERT INTO webauthn_challenges (kind, organization_id, approver_id, challenge, expires_at) VALUES ('registration', $1, $2, 'c', clock_timestamp() + interval '5 minutes') RETURNING id`, [organization, approver]))[0].id;
  const enroll = async (at: string, approver: string, credential: string, more: object = {}, by = client) => (await sql(
    'SELECT public.complete_webauthn_registration_atomic($1, $2, $3, $4) AS r',
    [at, organization, approver, JSON.stringify({ credential_id: credential, public_key_cose: 'k', public_key_spki: 's', key_class: 'A', ...more })], by))[0].r;
  const note = (at: string, credential: string, said: object, { of = organization, event = 'approver.passkey.vouched' } = {}) => sql(
    `INSERT INTO audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state) VALUES ($1, 'e', 'principal', 'approver_credential', $2, 'vouched', $3)`,
    [event, credential, JSON.stringify({ organization_id: of, challenge_id: at, ...said })]);
  /** In how many hours it counts. 0: now. */
  const waits = async (credential: string) => {
    const [row] = await sql('SELECT valid_from FROM approver_credentials WHERE credential_id = $1', [credential]);
    return Math.round(Math.max(0, row.valid_from.getTime() - Date.now()) / HOUR);
  };
  const id = () => `cred-${crypto.randomUUID()}`;
  const authority = (approver: string, of = organization) => sql(
    `INSERT INTO authorities (key_id, public_key, role, organization_id, subject_type, subject_ref, assurance_class) VALUES ($1, 'x', 'approver', $2, 'human_approver', $3, 'A') RETURNING authority_id`, [crypto.randomUUID(), of, approver]);
  /**
   * A new passkey for this approver, with this note about it. `said` gets the
   * enrollment and the passkey right unless `about` changes them. Nobody is ever
   * refused, so the answer is in how many hours it counts.
   */
  async function enrolled(approver: string, said: object | null, { about = {}, more = {} }: { about?: { at?: string; credential?: string; of?: string; event?: string }; more?: object } = {}) {
    const [at, credential] = [await challenge(approver), id()];
    if (said) await note(about.at ?? at, about.credential ?? credential, said, about);
    expect(await enroll(at, approver, credential, more)).toMatchObject({ credential_id: credential, consumed: true });
    return { credential, hours: await waits(credential) };
  }
  const first = async (approver = 'cfo') => { const mine = await enrolled(approver, null); expect(mine.hours).toBe(0); return mine.credential; };
  const own = (credential: string) => ({ by: 'own_passkey', confirming_credential_id: credential });
  const colleague = (credential: string) => ({ by: 'colleague', confirming_credential_id: credential });

  it('counts at once only for the very first of an organization, and refuses nobody', async () => {
    await first();
    const [at, other] = [await challenge('ceo'), id()];
    const answer = await enroll(at, 'ceo', other);
    expect(await waits(other)).toBe(72);
    expect(Date.parse(answer.valid_from) - Date.now()).toBeGreaterThan(71 * HOUR);
    // It decides that itself. A start that is sent along is not read.
    expect((await enrolled('coo', null, { more: { valid_from: new Date().toISOString() } })).hours).toBe(72);
  });

  it('lets an approver who has one confirm the next with it, and with nothing else', async () => {
    const mine = await first();
    await authority('cfo');
    const theirs = (await enrolled('ceo', colleague(mine))).credential;
    const next = async (said: object | null, about = {}) => (await enrolled('cfo', said, { about })).hours;
    expect(await next(null)).toBe(72);
    expect(await next(own(mine), { at: await challenge('cfo') })).toBe(72); // about another enrollment
    expect(await next(own(mine), { credential: id() })).toBe(72); // about another passkey
    expect(await next(own(mine), { of: 'org-elsewhere' })).toBe(72);
    expect(await next(own(mine), { event: 'something.else' })).toBe(72);
    for (const said of [{}, { by: 'enrollment_key' }, { by: 'own_passkey' }, own('unknown'), own(theirs), colleague(mine), colleague(theirs), { by: 'before_directory', confirming_credential_id: mine }]) expect(await next(said), JSON.stringify(said)).toBe(72);
    expect(await next(own(mine))).toBe(0);
  });

  it('lets another approver confirm for somebody who never had one, if that passkey works and they hold an authority', async () => {
    const mine = await first();
    expect((await enrolled('new-0', colleague(mine))).hours).toBe(72); // A passkey alone does not say that they may approve anything.
    const [{ authority_id: grant }] = await authority('cfo');
    expect((await enrolled('new-1', colleague(mine))).hours).toBe(0);
    const without = async (table: string, key: string, value: string, set: string) => {
      const [before] = await sql(`SELECT * FROM ${table} WHERE ${key} = $1`, [value]);
      await sql(`UPDATE ${table} SET ${set} WHERE ${key} = $1`, [value]);
      // Somebody new each time. Otherwise they would be somebody who has one, and wait for that reason.
      expect((await enrolled(`somebody-${id()}`, colleague(mine))).hours, set).toBe(72);
      const names = Object.keys(before).filter((name) => name !== key);
      await sql(`UPDATE ${table} SET ${names.map((name, i) => `${name} = $${i + 2}`).join(', ')} WHERE ${key} = $1`, [value, ...names.map((name) => before[name])]);
    };
    for (const set of ['revoked_at = now()', `valid_to = now() - interval '1 second'`, `valid_from = now() + interval '1 hour'`, `key_class = 'C'`, `organization_id = 'org-elsewhere'`]) await without('approver_credentials', 'credential_id', mine, set);
    for (const set of [`status = 'revoked'`, 'revoked_at = now()', `valid_to = now() - interval '1 second'`, `valid_from = now() + interval '1 hour'`, `organization_id = 'org-elsewhere'`, `subject_type = 'agent'`, `subject_ref = 'somebody-else'`]) await without('authorities', 'authority_id', grant, set);
    for (const said of [colleague('unknown'), own(mine), { by: 'before_directory', confirming_credential_id: mine }, { by: 'colleague' }]) expect((await enrolled(`somebody-${id()}`, said)).hours, JSON.stringify(said)).toBe(72);
    expect((await enrolled('new-2', colleague(mine))).hours).toBe(0);
  });

  it('does not start over when the only passkey is taken away', async () => {
    const mine = await first();
    await authority('cfo');
    const theirs = (await enrolled('ceo', colleague(mine))).credential;
    await authority('ceo');
    await sql('UPDATE approver_credentials SET revoked_at = now() WHERE credential_id = $1', [mine]);
    for (const said of [null, own(mine), colleague(theirs), { by: 'before_directory', confirming_credential_id: mine }]) expect((await enrolled('cfo', said)).hours).toBe(72);
    // The one that waits is theirs now, and confirms nothing either.
    const waiting = (await enrolled('cfo', null)).credential;
    expect((await enrolled('cfo', own(waiting))).hours).toBe(72);
  });

  it('lets a passkey from before the directory confirm its owner\'s next one, and the first one after the change', async () => {
    const mail = (name: string) => `${name}@${organization}.example`;
    const taken = await first(mail('old'));
    await sql(`UPDATE approver_credentials SET revoked_at = now() - interval '1 day' WHERE credential_id = $1`, [taken]);
    const mine = (await enrolled(mail('cfo'), null)).credential;
    await sql('UPDATE approver_credentials SET valid_from = now() WHERE credential_id = $1', [mine]); // 72 hours later.
    await authority(mail('cfo'));
    await sql(`INSERT INTO scim_provisioning_tokens (tenant_id, organization_id, token_hash, token_prefix) VALUES ('t', $1, $2, 'p')`, [organization, id()]);
    expect((await sql('SELECT revoked_at IS NOT NULL AS ended FROM approver_credentials WHERE credential_id = $1', [mine]))[0].ended).toBe(true);
    const inDirectory = async (name: string) => ({ enrollment_basis: 'directory', directory_user_id: (await sql(`INSERT INTO scim_users (tenant_id, user_name) VALUES ('t', $1) ON CONFLICT (tenant_id, user_name) DO UPDATE SET active = true RETURNING id`, [mail(name)]))[0].id });
    const next = async (name: string, said: object | null) => enrolled(mail(name), said, { more: await inDirectory(name) });
    const before = (credential: string) => ({ by: 'before_directory', confirming_credential_id: credential });

    expect((await next('a', before(taken))).hours).toBe(72); // That one was taken away earlier, for another reason.
    expect((await next('b', colleague(mine))).hours).toBe(72); // It is from before, and says so or does not count.
    expect((await next('c', null)).hours).toBe(72); // That the directory knows somebody confirms nothing.
    const { credential: theirs, hours } = await next('d', before(mine));
    expect(hours).toBe(0);
    // Somebody has one that works now. For those who never had one, the old ones are done.
    expect((await next('e', before(mine))).hours).toBe(72);
    await authority(mail('d'));
    expect((await next('f', colleague(theirs))).hours).toBe(0);
    // Their own next one is another matter: the one they had confirms it, whoever came first.
    expect((await next('cfo', colleague(theirs))).hours).toBe(72);
    expect((await next('old', own(taken))).hours).toBe(72);
    // One of theirs waits by now, but none works. So the one from before still confirms.
    const second = await next('cfo', own(mine));
    expect(second.hours).toBe(0);
    // With one that works, the old one is done.
    expect((await next('cfo', own(mine))).hours).toBe(72);
    expect((await next('cfo', own(second.credential))).hours).toBe(0);
  });

  it('takes none from before the directory that could approve nothing when it ended', async () => {
    const mail = (name: string) => `${name}@${organization}.example`;
    const passkey = async (name: string, counts: string) => {
      const { credential } = await enrolled(mail(name), null);
      await sql(`UPDATE approver_credentials SET valid_from = ${counts} WHERE credential_id = $1`, [credential]);
      return credential;
    };
    const [gone, nobody, late, lost] = [await passkey('gone', 'now()'), await passkey('nobody', 'now()'), await passkey('late', `now() + interval '1 hour'`), await passkey('lost', 'now()')];
    for (const name of ['gone', 'late', 'lost']) await authority(mail(name));
    await sql(`UPDATE authorities SET status = 'revoked', revoked_at = now() WHERE organization_id = $1 AND subject_ref = $2`, [organization, mail('gone')]);
    await sql(`INSERT INTO scim_provisioning_tokens (tenant_id, organization_id, token_hash, token_prefix) VALUES ('t', $1, $2, 'p')`, [organization, id()]);
    // Later: the waiting one would count by now, "nobody" got an authority that is dated back, and "lost" has none any more.
    await sql(`UPDATE approver_credentials SET valid_from = now(), revoked_at = now() - interval '1 microsecond' WHERE credential_id = $1`, [late]);
    await sql(`UPDATE scim_provisioning_tokens SET created_at = now() - interval '1 minute' WHERE organization_id = $1`, [organization]);
    await sql(`UPDATE authorities SET valid_from = now() - interval '1 year' WHERE authority_id = $1`, [(await authority(mail('nobody')))[0].authority_id]);
    await sql(`UPDATE authorities SET status = 'revoked', revoked_at = now() WHERE organization_id = $1 AND subject_ref = $2`, [organization, mail('lost')]);
    const next = async (name: string, said: object) => (await enrolled(mail(name), said, { more: { enrollment_basis: 'directory',
      directory_user_id: (await sql(`INSERT INTO scim_users (tenant_id, user_name) VALUES ('t', $1) ON CONFLICT (tenant_id, user_name) DO UPDATE SET active = true RETURNING id`, [mail(name)]))[0].id } })).hours;
    const before = (credential: string) => ({ by: 'before_directory', confirming_credential_id: credential });
    for (const [name, credential] of [['a', gone], ['b', nobody], ['c', late], ['d', lost]]) expect([name, await next(name, before(credential))]).toEqual([name, 72]);
    expect(await next('nobody', own(nobody))).toBe(72); // Not even their own next one.
    await authority(mail('lost')); // Granted again, after the change: the one they held then has ended.
    expect(await next('e', before(lost))).toBe(72);
    expect(await next('lost', own(lost))).toBe(72);
  });

  it('asks for a grant of Class A that was held at the change and is still in force', async () => {
    const mail = (name: string) => `${name}@${organization}.example`;
    const held = (name: string) => [`UPDATE authorities SET %s WHERE organization_id = $1 AND subject_ref = $2`, [organization, mail(name)]] as const;
    const set = (name: string, change: string) => sql(held(name)[0].replace('%s', change), [...held(name)[1]]);
    const counted = async (name: string) => {
      const { credential } = await enrolled(mail(name), null);
      await sql('UPDATE approver_credentials SET valid_from = now() WHERE credential_id = $1', [credential]);
      await authority(mail(name));
      return credential;
    };
    const credentials: Record<string, string> = {};
    for (const name of ['class-c', 'agent', 'elsewhere', 'retired', 'expired', 'not-yet', 'ends-later']) credentials[name] = await counted(name);
    await set('class-c', `assurance_class = 'C'`);
    await set('agent', `subject_type = 'agent'`);
    await set('elsewhere', `organization_id = organization_id || '-other'`);
    await sql(`INSERT INTO scim_provisioning_tokens (tenant_id, organization_id, token_hash, token_prefix) VALUES ('t', $1, $2, 'p')`, [organization, id()]);
    await set('retired', `status = 'retired'`);
    await set('expired', 'valid_to = now()');
    await set('not-yet', `valid_from = now() + interval '1 second'`);
    await set('ends-later', `valid_to = now() + interval '1 hour'`);
    const next = async (name: string, said: object) => (await enrolled(mail(name), said, { more: { enrollment_basis: 'directory',
      directory_user_id: (await sql(`INSERT INTO scim_users (tenant_id, user_name) VALUES ('t', $1) ON CONFLICT (tenant_id, user_name) DO UPDATE SET active = true RETURNING id`, [mail(name)]))[0].id } })).hours;
    const before = (name: string) => ({ by: 'before_directory', confirming_credential_id: credentials[name] });
    for (const name of ['class-c', 'agent', 'elsewhere', 'retired', 'expired', 'not-yet']) expect([name, await next(`new-${name}`, before(name))]).toEqual([name, 72]);
    expect(await next('new', before('ends-later'))).toBe(0);
  });

  it('enrolls one after the other, so two cannot both pass as the first', async () => {
    const [cfos, ceos] = [await challenge('cfo'), await challenge('ceo')];
    const [one, two] = await Promise.all([0, 1].map(async () => { const other = new pg.Client({ ...connection, database: DATABASE }); await other.connect(); return other; }));
    try {
      const [a, b] = [id(), id()];
      await one.query('BEGIN');
      await enroll(cfos, 'cfo', a, {}, one);
      const late = enroll(ceos, 'ceo', b, {}, two);
      expect(await Promise.race([late, new Promise((done) => { setTimeout(done, 300, 'waits'); })])).toBe('waits');
      await one.query('COMMIT');
      await late;
      expect([await waits(a), await waits(b)]).toEqual([0, 72]);
    } finally { await one.end(); await two.end(); }
  });

  it('uses an enrollment once, and is still for the service only', async () => {
    const [at, credential] = [await challenge('cfo'), id()];
    await enroll(at, 'cfo', credential);
    expect(await enroll(at, 'cfo', id())).toEqual({ error: 'challenge_consumed' });
    expect(await enroll(await challenge('cfo'), 'cfo', credential)).toEqual({ error: 'credential_exists' });
    expect(await sql(`SELECT has_function_privilege('service_role', oid, 'EXECUTE') AS app, has_function_privilege('anon', oid, 'EXECUTE') OR has_function_privilege('authenticated', oid, 'EXECUTE') AS others,
      prosecdef AND proconfig @> ARRAY['search_path=""'] AS pinned FROM pg_proc WHERE proname = 'complete_webauthn_registration_atomic'`)).toEqual([{ app: true, others: false, pinned: true }]);
  });
});
