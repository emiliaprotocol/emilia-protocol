// SPDX-License-Identifier: Apache-2.0
//
// The rule for an approver's new passkey on a PostgreSQL with every migration:
// the real route handlers from enrollment to the consumed receipt, the approver's
// page, and the real database client. A stand-in database takes any column, any
// value and any write. This one has the tables, checks, triggers and grants that
// the service meets.
//
// What the rule is, case by case: ./approver-passkey-confirmation.test.ts. The
// database's own half: ./approver-passkey-confirmation-postgres.integration.test.ts.
// Every case here runs before migration 20261230130000, and again after it.
import { randomBytes } from 'node:crypto';

import { renderToStaticMarkup } from 'react-dom/server';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('@/lib/rate-limit', () => ({ checkRateLimit: async () => ({ allowed: true }), getClientIP: () => '203.0.113.7' }));

import { POST as registerOptions } from '../app/api/v1/approvers/webauthn/register-options/route.js';
import { POST as registerVerify } from '../app/api/v1/approvers/webauthn/register-verify/route.js';
import { POST as decide } from '../app/api/v1/signoffs/[signoffId]/approve-webauthn/route.js';
import { POST as removePasskey } from '../app/api/v1/signoffs/[signoffId]/remove-passkey/route.js';
import { POST as signingOptions } from '../app/api/v1/signoffs/[signoffId]/webauthn-options/route.js';
import { POST as requestSignoff } from '../app/api/v1/signoffs/request/route.js';
import { POST as consumeReceipt } from '../app/api/v1/trust-receipts/[receiptId]/consume/route.js';
import { POST as createReceipt } from '../app/api/v1/trust-receipts/route.js';
import { removalChallenge, UNCONFIRMED_WAIT_MS } from '../lib/approver-passkeys.js';
import { signoffConfirmationPhrase } from '../lib/signoff/ceremony-policy.js';
import { createTestOrganization } from '../scripts/lib/test-organization.mjs';
import { databaseApi } from './helpers/database-api';
import { createMigratedDatabase, migration, MIGRATIONS, type MigratedDatabase } from './helpers/migrated-database';
import { createSoftAuthenticator } from './helpers/soft-webauthn-authenticator.js';

const { default: SignoffPage } = await import('../app/signoff/[signoffId]/page.js');

const suite = process.env.INTEGRATION_POSTGRES === '1' ? describe : describe.skip;
const PASSKEY_MIGRATION = '20261230130000';
const RP = { rpId: 'emiliaprotocol.ai', origin: 'https://www.emiliaprotocol.ai' };
const HOUR = 60 * 60 * 1000;
type Passkey = ReturnType<typeof createSoftAuthenticator>;

let database: MigratedDatabase;
const refusals: string[] = [];

/** As the database's owner, which the service is not. */
async function sql(text: string, values: unknown[] = []): Promise<any[]> {
  await database.client.query('RESET ROLE');
  try { return (await database.client.query(text, values)).rows; } finally { await database.client.query('SET ROLE service_role'); }
}

/** The routes by their paths: the key check goes by the path as well. */
const ROUTES: [RegExp, any][] = [
  [/^\/api\/v1\/approvers\/webauthn\/register-options$/, registerOptions],
  [/^\/api\/v1\/approvers\/webauthn\/register-verify$/, registerVerify],
  [/^\/api\/v1\/trust-receipts$/, createReceipt],
  [/^\/api\/v1\/trust-receipts\/(?<receiptId>[^/]+)\/consume$/, consumeReceipt],
  [/^\/api\/v1\/signoffs\/request$/, requestSignoff],
  [/^\/api\/v1\/signoffs\/(?<signoffId>[^/]+)\/webauthn-options$/, signingOptions],
  [/^\/api\/v1\/signoffs\/(?<signoffId>[^/]+)\/approve-webauthn$/, decide],
  [/^\/api\/v1\/signoffs\/(?<signoffId>[^/]+)\/remove-passkey$/, removePasskey],
];

async function post(path: string, body: unknown, key?: string): Promise<{ status: number; body: any; code: string }> {
  const [found, route] = ROUTES.map(([pattern, handler]) => [pattern.exec(path), handler] as const).find(([match]) => match)!;
  const params = { ...found!.groups };
  const response = await route(new Request(`${RP.origin}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) },
    body: JSON.stringify(body),
  }), { params: Promise.resolve(params) });
  const answer = await response.json();
  return { status: response.status, body: answer, code: String(answer.type ?? '').split('/').at(-1)! };
}

/** An organization as the approval tools make one: an agent, a key that enrolls, and approvers who hold an authority. */
async function organization(...roles: string[]) {
  const run = randomBytes(5).toString('hex');
  const seats = roles.map((role) => ({ role, approver: `ep:approver:${role}-${run}` }));
  const made = await createTestOrganization(`passkeys-${run}`, seats);
  return { ...made, run, approvers: seats.map((seat) => seat.approver) };
}
type Organization = Awaited<ReturnType<typeof organization>>;

/** Opens an enrollment and makes a passkey for it. `send` stores it, with whatever else is sent. */
async function enrollment({ enrollerKey }: Organization, approverId: string, passkey: Passkey = createSoftAuthenticator()) {
  const opened = await post('/api/v1/approvers/webauthn/register-options', { approver_id: approverId }, enrollerKey);
  expect(opened.status, JSON.stringify(opened.body)).toBe(200);
  const attestation = passkey.register({ challenge: opened.body.options.challenge, ...RP });
  const send = (more: object = {}) => post('/api/v1/approvers/webauthn/register-verify', { approver_id: approverId, attestation, ...more }, enrollerKey);
  /** What the service says is missing, signed by this passkey. */
  const confirmedBy = async (by: Passkey) => by.assert({ challenge: (await send()).body.confirm.challenge, ...RP });
  return { approverId, passkey, confirm: opened.body.confirm, send, confirmedBy };
}
type Enrollment = Awaited<ReturnType<typeof enrollment>>;
const stored = async ({ passkey }: Pick<Enrollment, 'passkey'>) => (await sql(
  `SELECT key_class, revoked_at, valid_from, valid_from <= now() AS counts FROM public.approver_credentials WHERE credential_id = $1`, [passkey.credentialId]))[0];
const notes = (type: string, { passkey }: Pick<Enrollment, 'passkey'>) => sql(
  `SELECT actor_type, after_state FROM public.audit_events WHERE event_type = $1 AND target_type = 'approver_credential' AND target_id = $2`, [type, passkey.credentialId]);

/** The agent asks for a payment that these approvers have to release. */
async function payment({ organizationId, agentKey, run }: Organization, more: object) {
  const receipt = await post('/api/v1/trust-receipts', {
    organization_id: organizationId, action_type: 'large_payment_release', target_resource_id: `wire/${run}-${randomBytes(3).toString('hex')}`,
    amount: 82000, currency: 'USD', target_changed_fields: ['bank_account'], risk_flags: ['new_destination'], ...more,
  }, agentKey);
  expect(receipt.status, JSON.stringify(receipt.body)).toBe(201);
  const consume = () => post(`/api/v1/trust-receipts/${receipt.body.receipt_id}/consume`, { action_hash: receipt.body.action_hash, executing_system: 'bank' }, agentKey);
  return { receiptId: receipt.body.receipt_id as string, actionHash: receipt.body.action_hash as string, consume };
}

/** The approver opens the page, reads, types the phrase and answers with this passkey. */
async function signing(signoffId: string, approverId: string, actionHash: string) {
  const page = renderToStaticMarkup(await SignoffPage({ params: Promise.resolve({ signoffId }) }));
  // The service takes no approval prepared in the first seconds after the page was opened.
  await sql(`UPDATE public.signoff_metrics SET rendered_at = now() - interval '10 seconds' WHERE signoff_id = $1`, [signoffId]);
  const options = () => post(`/api/v1/signoffs/${signoffId}/webauthn-options`, {
    approver_id: approverId, decision: 'approved', confirmation_phrase: signoffConfirmationPhrase('large_payment_release', actionHash),
  });
  const answer = async (passkey: Passkey) => {
    const asked = await options();
    if (asked.status !== 200) return asked;
    return post(`/api/v1/signoffs/${signoffId}/approve-webauthn`, { approver_id: approverId, decision: 'approved', assertion: passkey.assert({ challenge: asked.body.options.challenge, ...RP }) });
  };
  const remove = (waiting: Pick<Enrollment, 'passkey'>, by: Passkey, more: object = {}) => post(`/api/v1/signoffs/${signoffId}/remove-passkey`, {
    approver_id: approverId, credential_id: waiting.passkey.credentialId,
    assertion: { ...by.assert({ challenge: removalChallenge(organizationOf[signoffId], waiting.passkey.credentialId), ...RP }), ...more },
  });
  return { page, options, answer, remove };
}
const organizationOf: Record<string, string> = {};
async function signoffFor(org: Organization, approverId: string) {
  const asked = await payment(org, {});
  const requested = await post('/api/v1/signoffs/request', { receipt_id: asked.receiptId, approver_id: approverId }, org.agentKey);
  expect(requested.status, JSON.stringify(requested.body)).toBe(201);
  organizationOf[requested.body.signoff_id] = org.organizationId;
  return { ...asked, signoffId: requested.body.signoff_id as string };
}

suite('an approver\'s new passkey, through the routes and a migrated database', () => {
  beforeAll(async () => {
    database = await createMigratedDatabase(PASSKEY_MIGRATION);
    for (const file of MIGRATIONS) {
      const version = file.split('_')[0];
      if (version > PASSKEY_MIGRATION) await database.client.query(migration(version));
    }
    await database.client.query('RESET ROLE');
    const { host, port, user, password, database: name } = database.client as any;
    vi.stubEnv('EP_TEST_DATABASE_URL', `postgres://${user}:${encodeURIComponent(password ?? '')}@${host}:${port}/${name}`);
    vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', 'https://database.test');
    vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'test-only');
    await database.client.query('SET ROLE service_role');
    vi.stubGlobal('fetch', databaseApi(database.client, (refusal) => refusals.push(refusal)));
  }, 180_000);

  afterAll(async () => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    await database?.drop();
  });

  // The database refuses nothing that the service asks of it on these ways.
  afterEach(() => { expect(refusals.splice(0)).toEqual([]); });

  describe.each([[`before migration ${PASSKEY_MIGRATION}`, false], ['after it', true]])('%s', (_which, migrated) => {
    beforeAll(async () => { if (migrated) await sql(migration(PASSKEY_MIGRATION)); }, 60_000);

    it('takes three approvers on three devices to a consumed payment, as e2e/multi-party-quorum.spec.ts does', async () => {
      const org = await organization('program_officer', 'authorizing_official', 'inspector_general');
      const [po, ao, ig] = org.approvers;

      // The first passkey of the organization counts at once. It confirms the other two.
      const first = await enrollment(org, po);
      expect(first.confirm).toBeNull();
      expect(await first.send()).toMatchObject({ status: 201, body: { vouched_by: 'enrollment_key', counts_from: null } });
      const others: Enrollment[] = [];
      for (const approver of [ao, ig]) {
        const next = await enrollment(org, approver);
        expect(next.confirm).toMatchObject({ by: 'colleague', nobody: false });
        const asked = await next.send();
        expect([asked.status, asked.code, asked.body.confirm.credential_ids]).toEqual([409, 'passkey_needs_confirmation', expect.arrayContaining([first.passkey.credentialId])]);
        expect(await stored(next)).toBeUndefined();
        expect(await next.send({ confirmation: await next.confirmedBy(first.passkey) })).toMatchObject({ status: 201, body: { vouched_by: 'colleague', counts_from: null } });
        expect(await stored(next)).toMatchObject({ key_class: 'A', revoked_at: null, counts: true });
        expect(await notes('approver.passkey.vouched', next)).toEqual([{ actor_type: 'principal', after_state: expect.objectContaining({
          organization_id: org.organizationId, approver_id: approver, by: 'colleague', confirmed_by: po, confirming_credential_id: first.passkey.credentialId,
        }) }]);
        others.push(next);
      }
      expect(await notes('approver.passkey.vouched', first)).toEqual([{ actor_type: 'principal', after_state: expect.objectContaining({ by: 'enrollment_key' }) }]);

      // An ordered quorum: nothing is consumed before the third of them has signed.
      const asked = await payment(org, { quorum_policy: {
        mode: 'ordered', required: 3, distinct_humans: true, window_sec: 3600,
        approvers: [['program_officer', po], ['authorizing_official', ao], ['inspector_general', ig]].map(([role, approver]) => ({ role, approver })),
      } });
      const requested = await post('/api/v1/signoffs/request', { receipt_id: asked.receiptId }, org.agentKey);
      expect(requested.status, JSON.stringify(requested.body)).toBe(201);
      const signoffs: Record<string, string> = Object.fromEntries(requested.body.signoffs.map((s: any) => [s.approver_id, s.signoff_id]));
      const outcomes: number[] = [];
      for (const { approverId, passkey } of [first, ...others]) {
        const answered = await (await signing(signoffs[approverId], approverId, asked.actionHash)).answer(passkey);
        expect(answered.status, JSON.stringify(answered.body)).toBe(200);
        outcomes.push((await asked.consume()).status);
      }
      expect(outcomes).toEqual([403, 403, 200]);
    }, 60_000);

    it('lets a passkey that nobody confirmed wait, shows it to its approver, and lets a colleague take it away', async () => {
      const org = await organization('controller', 'treasurer');
      const [controller, treasurer] = org.approvers;
      const own = await enrollment(org, controller);
      expect((await own.send()).status).toBe(201);

      const theirs = await enrollment(org, treasurer);
      const before = Date.now();
      const waits = await theirs.send({ wait: true });
      expect(waits).toMatchObject({ status: 201, body: { vouched_by: 'enrollment_key', counts_from: expect.any(String) } });
      const from = Date.parse(waits.body.counts_from);
      expect(from - before).toBeGreaterThan(UNCONFIRMED_WAIT_MS - HOUR / 60);
      expect(from - before).toBeLessThan(UNCONFIRMED_WAIT_MS + HOUR / 60);
      // Stored as a passkey of Class A that starts later. Until then it is good for nothing.
      const row = await stored(theirs);
      expect(row).toMatchObject({ key_class: 'A', revoked_at: null, counts: false });
      expect(Math.abs(Date.parse(row.valid_from) - from)).toBeLessThan(HOUR / 60);
      expect(await notes('approver.passkey.vouched', theirs)).toEqual([{ actor_type: 'principal', after_state: expect.objectContaining({ by: 'enrollment_key', approver_id: treasurer }) }]);

      const asked = await signoffFor(org, treasurer);
      const open = await signing(asked.signoffId, treasurer, asked.actionHash);
      expect(open.page).toContain('A new passkey was set up in your name');
      const refused = await open.answer(theirs.passkey);
      expect([refused.status, refused.code]).toEqual([409, 'passkey_counts_later']);
      expect(refused.body.waiting).toEqual([expect.objectContaining({ credential_id: theirs.passkey.credentialId })]);
      expect(Date.parse(refused.body.waiting[0].counts_from)).toBe(new Date(row.valid_from).getTime());
      expect((await asked.consume()).status).toBe(403);

      // It cannot take itself away, and a passkey from nowhere cannot. A colleague's can.
      for (const by of [theirs.passkey, createSoftAuthenticator()]) expect((await open.remove(theirs, by)).status).toBe(403);
      expect(await stored(theirs)).toMatchObject({ revoked_at: null });
      expect(await open.remove(theirs, own.passkey)).toMatchObject({ status: 200, body: { removed: true } });
      expect((await stored(theirs)).revoked_at).not.toBeNull();
      expect(await notes('approver.passkey.removed', theirs)).toEqual([{ actor_type: 'principal', after_state: expect.objectContaining({ removed_by: controller, approver_id: treasurer }) }]);
      expect((await signing(asked.signoffId, treasurer, asked.actionHash)).page).not.toContain('set up in your name');

      // One that was taken away still counts as one they had: a colleague no longer stands in.
      const next = await enrollment(org, treasurer);
      expect(next.confirm).toMatchObject({ by: 'own_passkey', nobody: true });
      expect((await next.send({ confirmation: await next.confirmedBy(own.passkey) })).status).toBe(409);
      expect(await stored(next)).toBeUndefined();
    }, 60_000);

    it('refuses a signature that could not be written down, and stores nothing', async () => {
      const org = await organization('controller', 'treasurer');
      const [controller, treasurer] = org.approvers;
      const own = await enrollment(org, controller);
      expect((await own.send()).status).toBe(201);
      const theirs = await enrollment(org, treasurer);
      // A good signature with one member more, that PostgreSQL cannot store in JSON.
      const good = await theirs.confirmedBy(own.passkey);
      for (const more of [{ note: 'a\u0000b' }, { extra: [{ '\u0000': 1 }] }]) {
        expect(await theirs.send({ confirmation: { ...good, ...more } })).toMatchObject({ status: 409, code: 'passkey_cannot_confirm' });
      }
      expect(await stored(theirs)).toBeUndefined();
      expect(await notes('approver.passkey.vouched', theirs)).toEqual([]);

      expect((await theirs.send({ wait: true })).status).toBe(201);
      const asked = await signoffFor(org, treasurer);
      const open = await signing(asked.signoffId, treasurer, asked.actionHash);
      expect(await open.remove(theirs, own.passkey, { note: 'a\u0000b' })).toMatchObject({ status: 403, code: 'passkey_cannot_remove' });
      expect(await stored(theirs)).toMatchObject({ revoked_at: null });
      expect(await notes('approver.passkey.removed', theirs)).toEqual([]);
    }, 60_000);

    it('lets an approver confirm their next passkey with the one they have, and sign with either', async () => {
      const org = await organization('controller');
      const [controller] = org.approvers;
      const own = await enrollment(org, controller);
      expect((await own.send()).status).toBe(201);
      const next = await enrollment(org, controller);
      expect(next.confirm).toMatchObject({ by: 'own_passkey', nobody: false });
      expect(await next.send({ confirmation: await next.confirmedBy(createSoftAuthenticator()) })).toMatchObject({ status: 409, code: 'passkey_cannot_confirm' });
      expect(await next.send({ confirmation: await next.confirmedBy(own.passkey) })).toMatchObject({ status: 201, body: { vouched_by: 'own_passkey', counts_from: null } });
      expect(await stored(next)).toMatchObject({ key_class: 'A', counts: true });
      // The older one is still there.
      expect(await stored(own)).toMatchObject({ key_class: 'A', revoked_at: null, counts: true });

      for (const passkey of [next.passkey, own.passkey]) {
        const asked = await signoffFor(org, controller);
        const answered = await (await signing(asked.signoffId, controller, asked.actionHash)).answer(passkey);
        expect(answered.status, JSON.stringify(answered.body)).toBe(200);
        expect((await asked.consume()).status).toBe(200);
      }
    }, 60_000);

    it('lets a passkey from before a directory confirm, but not one whose owner was shut off since', async () => {
      const org = await organization('controller', 'director');
      const [controller, director] = org.approvers;
      const own = await enrollment(org, controller);
      expect((await own.send()).status).toBe(201);
      const theirs = await enrollment(org, director);
      expect((await theirs.send({ confirmation: await theirs.confirmedBy(own.passkey) })).status).toBe(201);

      const newcomer = `ep:approver:newcomer-${org.run}`;
      const [{ entity_id: tenant }] = await sql(`SELECT entity_id FROM public.entities WHERE organization_id = $1 AND status = 'active' LIMIT 1`, [org.organizationId]);
      await sql(`INSERT INTO public.scim_provisioning_tokens (tenant_id, organization_id, token_hash, token_prefix) VALUES ($1, $2, $3, 'p')`,
        [tenant, org.organizationId, randomBytes(32).toString('hex')]);
      for (const approver of [controller, director, newcomer]) await sql('INSERT INTO public.scim_users (tenant_id, user_name, active) VALUES ($1, $2, true)', [tenant, approver]);
      await sql('UPDATE public.scim_users SET active = false WHERE tenant_id = $1 AND user_name = $2', [tenant, director]);

      const next = await enrollment(org, newcomer);
      expect(next.confirm).toMatchObject({ by: 'colleague', before_directory: true, nobody: false });
      expect((await next.send()).body.confirm.credential_ids).toEqual([own.passkey.credentialId]);
      expect(await next.send({ confirmation: await next.confirmedBy(theirs.passkey) })).toMatchObject({ status: 409, code: 'passkey_cannot_confirm' });
      expect(await next.send({ confirmation: await next.confirmedBy(own.passkey) })).toMatchObject({ status: 201, body: { vouched_by: 'before_directory', counts_from: null } });
      expect(await stored(next)).toMatchObject({ key_class: 'A', counts: true });
    }, 60_000);
  });
});
