// SPDX-License-Identifier: Apache-2.0
/**
 * What has to stand behind a new passkey, and what others see of it. A company
 * key speaks for the company, and only a person's own passkey speaks for that
 * person: so whoever holds the key of a company must not be able to approve in
 * the name of its people.
 *
 * Real PostgreSQL. The service holds these rules by itself, on the database as
 * it is today. The pending migration 20261230130000 holds them in the database
 * as well, and every case runs before it and after it.
 *
 * Skipped unless INTEGRATION_POSTGRES=1. See ./helpers/company-service.
 */
import crypto from 'node:crypto';
import { decodeJwt } from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  BASE, beside, closeDatabase, connect, dns, fresh, knobs, migratePasskeys, openDatabase, person, post, publish, refusal, signUp, sql, suite, unpublish, web, world, type Company,
} from './helpers/company-service.js';
import type { PretendPerson } from './helpers/pretend-directories.js';
import { clearInstruction, signInstruction } from '../lib/exchange/instruction.js';
import { enrollingPasskey } from './helpers/enrolling-passkey.js';

const BANK = 'supplier.bank_account.change';
const FIELDS = { bank_account: { type: 'text', label: 'Bank account' } } as const;
const FREE = { amount: '0', currency: 'USD' };
process.env.WEBAUTHN_ORIGIN = BASE;
process.env.WEBAUTHN_RP_ID = new URL(BASE).hostname;
type Passkey = ReturnType<typeof enrollingPasskey>;

const exchange = (path: string, body: unknown, key?: string) => post(path, body, key, 'exchange');
let northwind: Company; let acme: Company; let directory: any; let signingKey: any;
let dana: PretendPerson; let kim: PretendPerson; let lee: PretendPerson;
const agents = new Map<string, { id: string; key: any }>();

/** The company names a person and sends an agent for them. Its key is all it takes. */
async function name(who: PretendPerson, of = northwind, at = directory) {
  const { status, body } = await post('/people', { directory_id: at.id, email: who.login, action: BANK }, of.key);
  expect(status, JSON.stringify(body)).toBe(201);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const { body: made } = await exchange('/agents', { person_authority_id: body.authority_id, agent: `Agent of ${who.name}`, public_key: publicKey.export({ format: 'jwk' }), person: 'never' }, of.key);
  agents.set(who.login, { id: made.agent_id, key: privateKey.export({ format: 'jwk' }) });
  return body.authority_id as string;
}
/** A new passkey made with a link. Nothing is stored yet. */
async function madeWith(invite: string, passkey = enrollingPasskey()) {
  const { body: shown } = await exchange('/passkeys/show', { invite });
  const response = passkey.create({ challenge: shown.options.challenge, rpId: shown.options.rp.id, origin: BASE });
  const register = (confirmation?: unknown, change: object = {}) => exchange('/passkeys/register', { invite, response, confirmation, ...change });
  const asked = async () => (await register()).body.confirm;
  /** What the service says is missing, signed by this passkey. */
  const confirmedBy = async (by: Passkey, change: { challenge?: string; [k: string]: any } = {}) => {
    const { challenge = (await asked()).challenge, ...rest } = change;
    return by.sign({ challenge, rpId: process.env.WEBAUTHN_RP_ID! }, { origin: BASE, ...rest });
  };
  return { invite, shown, passkey, id: passkey.credential().id, response, register, asked, confirmedBy };
}
/** The same with a new link for this person. `confirm` is what the company is told about it. */
async function made(who: PretendPerson, of = northwind) {
  const { body: { url, confirm } } = await exchange('/passkeys/invite', { email: who.login }, of.key);
  return { confirm, ...await madeWith(url.split('#')[1]) };
}
type Made = Awaited<ReturnType<typeof madeWith>>;
const isStored = async ({ id }: Made) => (await sql('SELECT count(*)::int AS n FROM public.company_passkeys WHERE credential_id = $1 AND ended_at IS NULL', [id]))[0].n === 1;
const ok = { registered: true };
/** Refused, stored nowhere, and the link still works. */
async function refused(tried: Made, confirmation?: unknown, code = confirmation === undefined || confirmation === null ? 'passkey_needs_confirmation' : 'passkey_cannot_confirm') {
  expect(refusal(await tried.register(confirmation))).toEqual([409, code]);
  expect(await isStored(tried)).toBe(false);
  expect((await exchange('/passkeys/show', { invite: tried.invite })).status).toBe(200);
}
/** The first passkey of the company, on the day it opened its account. */
async function first(who = dana, of = northwind) {
  const mine = await made(who, of);
  expect((await mine.register()).body).toEqual(ok);
  return mine;
}
/** Another one, confirmed by this passkey. */
async function confirmed(who: PretendPerson, by: Made) {
  const mine = await made(who);
  expect((await mine.register(await mine.confirmedBy(by.passkey))).body).toEqual(ok);
  return mine;
}
const end = (tried: Made, by = northwind) => exchange('/passkeys/end', { credential_id: tried.id }, by.key);
/** The tables the service reads while this runs. */
async function reading(run: () => Promise<unknown>): Promise<string[]> {
  const tables: string[] = [];
  knobs.beforeRead = async (table) => { tables.push(table); };
  try { await run(); } finally { knobs.beforeRead = null; }
  return tables;
}
const accountIs = (hours: number) => sql(`UPDATE public.company_accounts SET verified_at = now() - $2 * interval '1 hour' WHERE organization_id = $1`, [northwind.id, hours]);

/** Asks Acme to pay into another account, answered with this passkey in this person's name. Not cleared yet. */
let job = 0;
async function asks(who: PretendPerson, passkey?: Passkey) {
  const { id, key } = agents.get(who.login)!;
  const instruction = await signInstruction({ key, agentId: id, from: northwind.domain, to: acme.domain, action: BANK, job: `BANK-${job += 1}`, fields: FIELDS, details: { bank_account: 'DE89 3704 0044 0532 0130 00' }, total: FREE });
  const state = () => exchange('/approvals', { instruction, from: northwind.domain });
  const approval = (await state()).body.page.split('#')[1];
  const { body: shown } = await exchange('/approvals/show', { approval_id: approval });
  const answer = (by: Passkey) => exchange('/approvals/answer', { approval_id: approval, decision: 'yes', response: by.sign({ challenge: shown.passkey?.yes ?? 'AAAA', rpId: process.env.WEBAUTHN_RP_ID! }, { origin: BASE }) });
  const said = passkey && await answer(passkey);
  const clear = async () => {
    const result: any = await clearInstruction({
      exchange: `${BASE}/api/v1/exchange`, key: signingKey, authorization: `Bearer ${acme.key}`, me: acme.domain, from: northwind.domain, instruction, action: BANK,
      fetch: (async (url: string, init: any) => web('POST', new URL(url).pathname, JSON.parse(init.body), init.headers.authorization.slice(7))) as any,
    });
    return { outcome: result.outcome === 'stop' ? result.code : result.outcome, clearing: result.clearing, evidence: result.evidence };
  };
  return { said, shown, answer, state, clear };
}
const bankChange = async (who: PretendPerson, passkey: Passkey) => { const asked = await asks(who, passkey); return { said: asked.said!, ...await asked.clear() }; };
const recordOf = async (tried: Made, who = dana) => ({ type: 'TXT', host: `_emilia.${northwind.domain}`, value: `emilia-passkey=${who.login}:${(await tried.asked()).challenge}` });

suite('a new passkey', () => {
  beforeAll(() => openDatabase('ep_company_passkeys_test'), 60_000);
  afterAll(closeDatabase);
  // The service holds every rule by itself. So each case runs on the database as
  // it is today, and again with the pending migration, where the database holds
  // the rules too.
  describe.each([['on the database of today', false], ['with migration 20261230130000', true]])('%s', (_which, migrated) => {
    beforeAll(async () => { if (migrated) await migratePasskeys(); });
    beforeEach(async () => {
      fresh();
      [northwind, acme] = [await signUp('Northwind'), await signUp('Acme')];
      [dana, kim, lee] = [person(northwind, 'dana', 'Dana Reyes'), person(northwind, 'kim', 'Kim Osei'), person(northwind, 'lee', 'Lee Park')];
      directory = await connect(northwind, 'okta', [dana, kim, lee]);
      await directory.finish();
      for (const who of [dana, kim]) await name(who);
      await exchange('/terms', { action: BANK, fields: FIELDS, person: 'always' }, acme.key);
      signingKey = (await (await web('GET', '/api/v1/standing/jwks')).json()).keys[0];
    });

    describe('the very first of a company', () => {
      it('needs only the link on the first day of the account, and the other company is told so', async () => {
        const own = await made(dana);
        expect([own.confirm, own.shown.confirm]).toEqual([null, null]);
        expect((await own.register()).body).toEqual(ok);
        const { clearing } = await bankChange(dana, own.passkey);
        expect(clearing.passkey).toEqual({ since: expect.any(Number), vouchedBy: 'company_key', confirmedBy: null });
        expect(Math.abs(clearing.passkey.since - Date.now() / 1000)).toBeLessThan(10);
        const { body } = await exchange('/record', { clearing_id: clearing.id }, acme.key);
        expect(decodeJwt(body.record)).toMatchObject({ approved_at: expect.any(Number), passkey: { since: clearing.passkey.since, vouched_by: 'company_key' } });
      });
      it('needs the web domain after that day', async () => {
        await accountIs(23.9);
        const early = await made(dana);
        expect(early.confirm).toBeNull();
        await accountIs(24.1);
        const late = await made(dana);
        expect([late.confirm, late.shown.confirm]).toEqual([{ by: 'domain' }, { by: 'domain' }]);
        // The link was made in time. What counts is when it is used.
        for (const tried of [early, late]) {
          expect(await tried.asked()).toMatchObject({ by: 'domain', credential_ids: [] });
          await refused(tried);
          await refused(tried, await tried.confirmedBy(tried.passkey));
        }
        const { host, value } = await recordOf(late);
        publish(host, value);
        expect((await late.register()).body).toEqual(ok);
        expect((await bankChange(dana, late.passkey)).clearing.passkey).toMatchObject({ vouchedBy: 'domain' });
      });
      it('is the first only once: whatever became of the others, they were there', async () => {
        const old = await made(kim); // A link from before.
        const own = await first();
        await end(own);
        const nobody = async () => { for (const tried of [old, await made(kim), await made(dana)]) expect(await tried.asked()).toMatchObject({ by: 'domain' }); };
        await nobody();
        await sql('UPDATE public.company_passkeys SET ended_at = now() WHERE organization_id = $1', [northwind.id]);
        await nobody();
        // Naming everybody again through another directory brings that day back for nobody.
        const second = await connect(northwind, 'okta', [{ ...dana, id: crypto.randomUUID() }, { ...kim, id: crypto.randomUUID() }]);
        await second.finish();
        for (const who of second.people) await name(who, northwind, second);
        for (const who of [dana, kim]) expect(await (await made(who)).asked()).toMatchObject({ by: 'domain' });
      });
    });

    describe('for somebody who has one, or had one', () => {
      it('needs that one, and the company key alone changes nothing', async () => {
        const own = await first();
        const other = await made(dana);
        expect(other.confirm).toEqual({ by: 'own_passkey' });
        expect(other.shown).toMatchObject({ person: { name: 'Dana Reyes' }, confirm: { by: 'own_passkey' } });
        const answer = await other.register();
        expect(refusal(answer)).toEqual([409, 'passkey_needs_confirmation']);
        expect(answer.body.confirm).toEqual({ by: 'own_passkey', challenge: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/), rpId: process.env.WEBAUTHN_RP_ID, credential_ids: [own.id], record: await recordOf(other) });
        await refused(other, null);
        // Dana notices nothing: hers goes on working, and the other one answers for nobody.
        expect(await bankChange(dana, own.passkey)).toMatchObject({ outcome: 'go' });
        const tried = await bankChange(dana, other.passkey);
        expect([refusal(tried.said), tried.outcome]).toEqual([[409, 'passkey_not_usable'], 'person_must_approve']);
      });
      it('takes its place once that one has confirmed it', async () => {
        const own = await first();
        const next = await confirmed(dana, own);
        expect([await isStored(own), await isStored(next)]).toEqual([false, true]);
        expect((await bankChange(dana, next.passkey)).clearing.passkey).toEqual({ since: expect.any(Number), vouchedBy: 'own_passkey', confirmedBy: null });
        expect((await bankChange(dana, own.passkey)).said.status).toBe(409);
        // The one that was replaced confirms nothing any more.
        const third = await made(dana);
        await refused(third, await third.confirmedBy(own.passkey));
      });
      it('takes nothing else for it', async () => {
        const own = await first();
        const colleague = await confirmed(kim, own);
        const [other, another] = [await made(dana), await made(dana)];
        const forged = other.passkey.sign({ challenge: (await other.asked()).challenge, rpId: process.env.WEBAUTHN_RP_ID! }, { origin: BASE });
        const { id } = own;
        for (const confirmation of [
          await other.confirmedBy(other.passkey), // the new one itself
          await other.confirmedBy(enrollingPasskey()), // one nobody knows
          await other.confirmedBy(colleague.passkey), // a colleague does not decide about somebody who has one
          { ...forged, id, rawId: id }, // Dana's id over somebody else's signature
          await another.confirmedBy(own.passkey), // Dana's yes to another new passkey
          await other.confirmedBy(own.passkey, { challenge: other.shown.options.challenge }), // to something else
          await other.confirmedBy(own.passkey, { origin: 'https://evil.example' }),
          await other.confirmedBy(own.passkey, { rpId: 'evil.example' }),
          await other.confirmedBy(own.passkey, { flags: 0x01 }), // nobody was asked for a finger or a code
          await other.confirmedBy(own.passkey, { client: { crossOrigin: true } }),
          {}, { id }, { id: 7 }, 'yes', true,
        ]) await refused(other, confirmation);
        // This yes is no use with another passkey, not even one with the same id or the same key, nor with another link.
        const yes = await other.confirmedBy(own.passkey);
        const at = { challenge: other.shown.options.challenge, rpId: other.shown.options.rp.id, origin: BASE };
        for (const response of [enrollingPasskey().create(at), enrollingPasskey().create({ ...at, id: other.id }), other.passkey.create({ ...at, id: another.id })]) {
          expect(refusal(await other.register(yes, { response }))).toEqual([409, 'passkey_cannot_confirm']);
        }
        await refused(await madeWith(another.invite, other.passkey), yes);
        expect((await other.register(yes)).body).toEqual(ok);
      });
      it('can be confirmed in the web domain when it is lost: this very passkey, by this account', async () => {
        const own = await first();
        const lost = await made(dana);
        // Somebody else opens the link first and makes a passkey of their own.
        const thief = await madeWith(lost.invite);
        const { host, value } = await recordOf(lost);
        expect(value).toContain(dana.login); // Whoever adds it sees whose passkey it is.
        publish(host, value.slice(0, -1)); publish(host, value.replace(dana.login, kim.login)); publish(host, value.replace('=', '= '));
        await refused(lost);
        publish(host, value);
        await refused(thief);
        // Without the account's own proof beside it, the record may be about another account of this domain.
        const records = dns.get(host)!;
        unpublish(host, 'emilia-domain-proof=');
        await refused(lost);
        for (const silence of ['ETIMEOUT', 'ESERVFAIL']) { dns.set(host, silence); await refused(lost); }
        dns.set(host, records);
        expect((await lost.register()).body).toEqual(ok);
        expect(await isStored(own)).toBe(false);
        expect(refusal(await thief.register())).toEqual([410, 'invite_not_usable']);
        const { clearing, evidence } = await bankChange(dana, lost.passkey);
        expect(clearing.passkey).toEqual({ since: expect.any(Number), vouchedBy: 'domain', confirmedBy: null });
        expect(decodeJwt(evidence).passkey).toEqual({ since: clearing.passkey.since, vouched_by: 'domain' });
        // The record stays there and helps nobody.
        const next = await made(dana);
        await refused(next);
      });
      it('needs the web domain when theirs was ended. A colleague cannot stand in then', async () => {
        const own = await first();
        const colleague = await confirmed(kim, own);
        await end(own);
        const next = await made(dana);
        expect(next.confirm).toEqual({ by: 'domain' });
        for (const by of [own, colleague]) await refused(next, await next.confirmedBy(by.passkey));
        const { host, value } = await recordOf(next);
        publish(host, value);
        expect((await next.register()).body).toEqual(ok);
      });
      it('knows the person by the directory, so a new address changes nothing', async () => {
        const own = await first();
        const colleague = await confirmed(kim, own);
        directory.people[0] = dana = { ...dana, login: `dana.reyes@${northwind.domain}` };
        await name(dana);
        const next = await made(dana);
        expect(next.confirm).toEqual({ by: 'own_passkey' });
        await refused(next, await next.confirmedBy(colleague.passkey));
        expect((await next.register(await next.confirmedBy(own.passkey))).body).toEqual(ok);
        expect((await bankChange(dana, next.passkey)).outcome).toBe('go');
        // The other way round, the old one is not what ended itself.
        const before = { ...dana, login: `dana@${northwind.domain}` };
        const open = await asks(before, own.passkey);
        await confirmed(before, next);
        expect((await open.clear()).outcome).toBe('approval_ended');
      });
    });

    describe('for somebody who never had one', () => {
      it('needs a colleague once somebody had one, and says who that was', async () => {
        const own = await first();
        const kims = await made(kim);
        expect(kims.confirm).toEqual({ by: 'colleague' });
        const { body } = await kims.register();
        expect(body.confirm).toEqual({ by: 'colleague', challenge: expect.any(String), rpId: process.env.WEBAUTHN_RP_ID, credential_ids: [own.id], record: await recordOf(kims, kim) });
        expect(body.detail).not.toContain('Dana'); // Whoever has the link need not know who could confirm it.
        await refused(kims);
        await refused(kims, await kims.confirmedBy(kims.passkey));
        // Somebody the company named a moment ago is no way round.
        await name(lee);
        await refused(await made(lee));
        expect((await kims.register(await kims.confirmedBy(own.passkey))).body).toEqual(ok);
        const { clearing, evidence } = await bankChange(kim, kims.passkey);
        const who = { name: 'Dana Reyes', email: dana.login };
        expect(clearing.passkey).toEqual({ since: expect.any(Number), vouchedBy: 'colleague', confirmedBy: who });
        expect(decodeJwt(evidence).passkey).toEqual({ since: clearing.passkey.since, vouched_by: 'colleague', confirmed_by: who });
        expect((decodeJwt((await exchange('/record', { clearing_id: clearing.id }, acme.key)).body.record) as any).passkey).toEqual({ since: clearing.passkey.since, vouched_by: 'colleague', confirmed_by: who });
        expect(await isStored(own)).toBe(true);
      });
      it('takes a yes for the person it was given for', async () => {
        const own = await first();
        await name(lee);
        const [kims, lees] = [await made(kim), await made(lee)];
        const yes = await kims.confirmedBy(own.passkey);
        // Kim's new passkey, made once more with Lee's link.
        const response = kims.passkey.create({ challenge: lees.shown.options.challenge, rpId: lees.shown.options.rp.id, origin: BASE });
        expect(refusal(await lees.register(yes, { response }))).toEqual([409, 'passkey_cannot_confirm']);
        expect((await kims.register(yes)).body).toEqual(ok);
      });
      it('takes the web domain instead of a colleague', async () => {
        await first();
        const kims = await made(kim);
        const { host, value } = await recordOf(kims, kim);
        publish(host, value);
        expect((await kims.register()).body).toEqual(ok);
        expect((await bankChange(kim, kims.passkey)).clearing.passkey).toMatchObject({ vouchedBy: 'domain' });
      });
      it('does not take a colleague who has left, may approve nothing, is somebody else now, or whose passkey was ended', async () => {
        const own = await first();
        const kims = await made(kim);
        const yes = await kims.confirmedBy(own.passkey);
        // Dismissed, with a copy of the company key and the old phone.
        dana.status = 'SUSPENDED';
        await refused(kims, yes);
        dana.status = 'ACTIVE';
        world.state.fail = { match: /okta\.com\/api/, status: 503 };
        expect(refusal(await kims.register(yes))).toEqual([503, 'temporarily_unavailable']);
        world.state.fail = null;
        const user = (await sql('SELECT directory_user_id AS id FROM public.company_people WHERE organization_id = $1 AND subject_ref = $2', [northwind.id, dana.login]))[0].id;
        const becomes = (id: string) => sql('UPDATE public.company_people SET directory_user_id = $3 WHERE organization_id = $1 AND subject_ref = $2', [northwind.id, dana.login, id]);
        await becomes('somebody-new');
        await refused(kims, yes);
        await becomes(user);
        const until = (when: string) => sql(`UPDATE public.authorities SET valid_to = now() + $3::interval WHERE organization_id = $1 AND subject_ref = $2`, [northwind.id, dana.login, when]);
        await until('-1 second');
        await refused(kims, yes);
        await until('1 day');
        await end(own);
        await refused(kims, yes);
        expect(await kims.asked()).toMatchObject({ by: 'domain', credential_ids: [] });
      });
      it('does not take one that was ended, also while others work', async () => {
        const own = await first();
        const kims = await confirmed(kim, own);
        await end(own);
        await name(lee);
        const lees = await made(lee);
        expect((await lees.asked()).credential_ids).toEqual([kims.id]);
        await refused(lees, await lees.confirmedBy(own.passkey));
        expect((await lees.register(await lees.confirmedBy(kims.passkey))).body).toEqual(ok);
      });
      it('does not take somebody from another company', async () => {
        await first();
        const theirs = person(acme, 'sam', 'Sam Lee');
        const at = await connect(acme, 'okta', [theirs]); await at.finish();
        await name(theirs, acme, at);
        const sams = await first(theirs, acme);
        const kims = await made(kim);
        await refused(kims, await kims.confirmedBy(sams.passkey));
      });
      it('counts somebody new at an address of before as somebody who never had one', async () => {
        const own = await first();
        const kims = await confirmed(kim, own);
        const stale = await made(dana);
        directory.people[0] = dana = { ...dana, id: crypto.randomUUID(), name: 'Dana Smith' };
        await name(dana);
        expect(refusal(await stale.register())).toEqual([410, 'invite_not_usable']); // It was made for the earlier Dana.
        const smiths = await made(dana);
        expect(smiths.confirm.by).toBe('colleague');
        expect((await smiths.asked()).credential_ids).toEqual([kims.id]);
        await refused(smiths, await smiths.confirmedBy(own.passkey)); // The earlier Dana says nothing for this one,
        await name(lee);
        const lees = await made(lee);
        await refused(lees, await lees.confirmedBy(own.passkey)); // nor for a colleague.
        expect((await smiths.register(await smiths.confirmedBy(kims.passkey))).body).toEqual(ok);
      });
      it('locks somebody out whose id in the directory changed, and lets nobody in', async () => {
        const own = await first();
        const kims = await confirmed(kim, own);
        // The same person at the same address, as a second directory would know them.
        directory.people[0] = dana = { ...dana, id: crypto.randomUUID() };
        await name(dana);
        const tried = await bankChange(dana, own.passkey);
        expect([refusal(tried.said), tried.outcome]).toEqual([[409, 'passkey_not_usable'], 'person_must_approve']);
        const next = await made(dana);
        expect((await next.asked()).credential_ids).toEqual([kims.id]);
        // The passkey of before is none of those that may confirm. So nobody is even asked whether its owner may.
        const before = await next.confirmedBy(own.passkey);
        expect(await reading(() => refused(next, before))).not.toContain('authorities');
        // The same with too many colleagues to list: then it is any that works, at another address.
        for (let i = 0; i < 50; i += 1) {
          await sql(`INSERT INTO public.company_people (organization_id, subject_ref, directory_id, directory_user_id, display_name) VALUES ($1, $2, $3, $2, 'x')`, [northwind.id, `p${i}@${northwind.domain}`, directory.id]);
          await sql(`INSERT INTO public.company_passkeys (credential_id, organization_id, subject_ref, directory_user_id, public_key, counter) VALUES ($1, $2, $3, $3, 'k', 0)`, [crypto.randomUUID(), northwind.id, `p${i}@${northwind.domain}`]);
        }
        expect((await next.asked()).credential_ids).toEqual([]);
        expect(await reading(() => refused(next, before))).not.toContain('authorities');
        // A colleague is asked about, and confirms it.
        const byKim = await next.confirmedBy(kims.passkey);
        let answer: any;
        expect(await reading(async () => { answer = await next.register(byKim); })).toContain('authorities');
        expect(answer.body).toEqual(ok);
        expect((await bankChange(dana, next.passkey)).outcome).toBe('go');
      });
      it('leaves the choice to the browser when there are too many colleagues to list', async () => {
        const own = await first();
        for (let i = 0; i < 50; i += 1) {
          await sql(`INSERT INTO public.company_people (organization_id, subject_ref, directory_id, directory_user_id, display_name) VALUES ($1, $2, $3, $2, 'x')`, [northwind.id, `p${i}@${northwind.domain}`, directory.id]);
          await sql(`INSERT INTO public.company_passkeys (credential_id, organization_id, subject_ref, directory_user_id, public_key, counter) VALUES ($1, $2, $3, $3, 'k', 0)`, [crypto.randomUUID(), northwind.id, `p${i}@${northwind.domain}`]);
        }
        const kims = await made(kim);
        expect(await kims.asked()).toMatchObject({ by: 'colleague', credential_ids: [] });
        expect((await kims.register(await kims.confirmedBy(own.passkey))).body).toEqual(ok);
      });
    });

    describe('once it was ended', () => {
      const list = async (of = northwind) => (await (await web('GET', '/api/v1/exchange/account', undefined, of.key)).json()).passkeys;
      it('shows the company every passkey: whose, since when, and who confirmed it', async () => {
        const own = await first();
        const kims = await confirmed(kim, own);
        const next = await confirmed(dana, own);
        expect(await list()).toEqual([
          { credential_id: next.id, subject_ref: dana.login, name: 'Dana Reyes', created_at: expect.any(String), vouched_by: 'own_passkey', confirmed_by: null, ended_at: null },
          { credential_id: kims.id, subject_ref: kim.login, name: 'Kim Osei', created_at: expect.any(String), vouched_by: 'colleague', confirmed_by: { name: 'Dana Reyes', email: dana.login }, ended_at: null },
          { credential_id: own.id, subject_ref: dana.login, name: 'Dana Reyes', created_at: expect.any(String), vouched_by: 'company_key', confirmed_by: null, ended_at: expect.any(String) },
        ]);
        // Also of somebody without an agent: here a shared mailbox that a stolen key took.
        await name(lee);
        await post('/people/end', { authority_id: agents.get(lee.login)!.id }, northwind.key);
        const lees = await confirmed(lee, kims);
        expect((await list())[0]).toMatchObject({ credential_id: lees.id, name: 'Lee Park' });
        expect(await list(acme)).toEqual([]);
      });
      it('answers for nobody. Only its own company can end it, and that can be repeated', async () => {
        const own = await first();
        const open = await asks(dana);
        expect(open.shown.passkey).toMatchObject({ credential_id: own.id });
        expect(refusal(await end(own, acme))).toEqual([404, 'passkey_not_found']);
        for (const id of [undefined, 7, 'unknown']) expect(refusal(await exchange('/passkeys/end', { credential_id: id }, northwind.key))).toEqual([404, 'passkey_not_found']);
        const { body: { api_key: system } } = await post('/keys', { kind: 'payment_system' }, northwind.key);
        expect((await exchange('/passkeys/end', { credential_id: own.id }, system)).status).toBe(403);
        expect((await list())[0].ended_at).toBeNull();
        for (let i = 0; i < 2; i += 1) expect(await end(own)).toEqual({ status: 200, body: { ended: true } });
        expect((await list())[0].ended_at).toEqual(expect.any(String));
        expect(await sql(`SELECT count(*)::int AS n FROM public.audit_events WHERE event_type = 'company.passkey.ended' AND target_id = $1`, [own.id])).toEqual([{ n: 1 }]);
        expect(refusal(await open.answer(own.passkey))).toEqual([409, 'passkey_not_usable']);
        expect((await asks(dana)).shown.passkey).toBeNull();
      });
      it('no longer stands behind what it approved, and the agent hears what to do', async () => {
        const own = await first();
        const [open, before] = [await asks(dana, own.passkey), await bankChange(dana, own.passkey)];
        expect([(await open.state()).body.state, before.outcome]).toEqual(['yes', 'go']);
        await end(own);
        expect(await open.clear()).toMatchObject({ outcome: 'approval_ended' });
        const said = await open.state();
        expect(refusal(said)).toEqual([409, 'approval_ended']);
        expect(said.body.detail).toContain('sign a new instruction');
        // What was cleared before stays as it is. Its record says what happened since.
        const { body } = await exchange('/record', { clearing_id: before.clearing.id }, acme.key);
        expect(decodeJwt(body.record)).toMatchObject({ outcome: 'open', passkey: { vouched_by: 'company_key', ended_at: expect.any(Number) } });
      });
      it('still stands behind it when its owner replaced it with it, for as long as the next one stands', async () => {
        const own = await first();
        const [one, two] = [await asks(dana, own.passkey), await asks(dana, own.passkey)];
        const next = await confirmed(dana, own);
        const last = await confirmed(dana, next);
        const cleared = await one.clear();
        expect(cleared).toMatchObject({ outcome: 'go', clearing: { passkey: { vouchedBy: 'company_key' } } });
        expect((decodeJwt(cleared.evidence) as any).passkey).not.toHaveProperty('ended_at');
        // Whoever had the first one could have made the others with it.
        await end(last);
        expect((await two.clear()).outcome).toBe('approval_ended');
      });
      it('does not stand behind it when the web domain replaced it: then it was lost', async () => {
        const own = await first();
        const open = await asks(dana, own.passkey);
        const next = await made(dana);
        const { host, value } = await recordOf(next);
        publish(host, value);
        // A try with the old one that came to nothing changes that as little.
        await sql(`INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state) VALUES ('company.passkey.vouched', $1, 'principal', 'passkey', 'never-stored', 'vouched', $2)`,
          [northwind.id, JSON.stringify({ by: 'own_passkey', credential_id: own.id })]);
        expect((await next.register()).body).toEqual(ok);
        expect((await open.clear()).outcome).toBe('approval_ended');
      });
    });

    it('keeps its origin, also when somebody stores it once more to give it a better one', async () => {
      const own = await first();
      const { body: { url } } = await exchange('/passkeys/invite', { email: dana.login }, northwind.key);
      const again = await madeWith(url.split('#')[1], own.passkey);
      expect(refusal(await again.register(await again.confirmedBy(own.passkey)))).toEqual([503, 'temporarily_unavailable']);
      expect((await bankChange(dana, own.passkey)).clearing.passkey).toMatchObject({ vouchedBy: 'company_key' });
      // Nor does a note about somebody else's try with the same passkey count.
      const kims = await made(kim);
      await sql(`INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state, created_at) VALUES ('company.passkey.vouched', $1, 'principal', 'passkey', $2, 'vouched', $3, now() - interval '1 minute')`,
        [northwind.id, kims.id, JSON.stringify({ subject_ref: dana.login, by: 'own_passkey', credential_id: own.id })]);
      expect((await kims.register(await kims.confirmedBy(own.passkey))).body).toEqual(ok);
      await sql(`DELETE FROM public.audit_events WHERE event_type = 'company.passkey.vouched' AND target_id = $1 AND after_state ->> 'subject_ref' = $2`, [kims.id, kim.login]);
      expect((await bankChange(kim, kims.passkey)).clearing.passkey).toMatchObject({ vouchedBy: 'not_recorded' });
    });
    it('says when it was not written down, as for one from before this rule', async () => {
      const own = await first();
      await sql(`DELETE FROM public.audit_events WHERE event_type = 'company.passkey.vouched' AND target_id = $1`, [own.id]);
      expect((await bankChange(dana, own.passkey)).clearing.passkey).toEqual({ since: expect.any(Number), vouchedBy: 'not_recorded', confirmedBy: null });
    });
    it('counts for nothing while what was written down about passkeys cannot be read', async () => {
      const own = await first();
      const [open, approved] = [await asks(dana), await asks(dana, own.passkey)];
      const kims = await made(kim);
      const yes = await kims.confirmedBy(own.passkey);
      const unknown = [503, 'temporarily_unavailable'];
      await sql('REVOKE SELECT ON public.audit_events FROM service_role');
      try {
        expect(refusal(await open.answer(own.passkey))).toEqual(unknown);
        expect((await approved.clear()).outcome).toBe('unknown'); // Its passkey may have been ended.
        expect(refusal(await approved.state())).toEqual(unknown);
        expect(refusal(await kims.register(yes))).toEqual(unknown);
        expect(refusal(await kims.register())).toEqual(unknown);
        expect(refusal(await end(own))).toEqual(unknown);
        expect((await web('GET', '/api/v1/exchange/account', undefined, northwind.key)).status).toBe(503);
      } finally { await sql('GRANT SELECT ON public.audit_events TO service_role'); }
      expect(await sql('SELECT decision FROM public.exchange_approvals WHERE organization_id = $1 ORDER BY created_at', [northwind.id])).toEqual([{ decision: null }, { decision: 'yes' }]);
      expect(await isStored(kims)).toBe(false);
      expect((await approved.clear()).outcome).toBe('go');
      expect((await kims.register(yes)).body).toEqual(ok);
    });
    it('is not stored when what stands behind it cannot be written down', async () => {
      await sql('REVOKE INSERT ON public.audit_events FROM service_role');
      const own = await made(dana);
      try { expect(refusal(await own.register())).toEqual([503, 'temporarily_unavailable']); } finally { await sql('GRANT INSERT ON public.audit_events TO service_role'); }
      expect(await isStored(own)).toBe(false);
      expect((await own.register()).body).toEqual(ok);
    });
    it('keeps what confirmed it, for later', async () => {
      const own = await first();
      const kims = await made(kim);
      const confirmation = await kims.confirmedBy(own.passkey);
      await kims.register(confirmation);
      const notes = await sql(`SELECT after_state FROM public.audit_events WHERE event_type = 'company.passkey.vouched' AND actor_id = $1 ORDER BY created_at`, [northwind.id]);
      const about = (who: PretendPerson) => ({ organization_id: northwind.id, subject_ref: who.login, token_hash: expect.stringMatching(/^sha256:/) });
      expect(notes.map((n) => n.after_state)).toEqual([
        { ...about(dana), by: 'company_key' },
        { ...about(kim), by: 'colleague', confirmed_by: { name: 'Dana Reyes', email: dana.login }, credential_id: own.id, assertion: confirmation },
      ]);
    });

    it(migrated ? 'is stored and ended by the database\'s own functions' : 'is stored and ended without them', async () => {
      const own = await first();
      await end(own);
      const pending = process.env.EP_PENDING_MIGRATIONS === '1' || migrated;
      const [{ after_state: stored }] = await sql(`SELECT after_state FROM public.audit_events WHERE event_type = 'company.passkey.registered' AND actor_id = $1`, [northwind.id]);
      expect(stored.vouched_by).toBe(pending ? 'company_key' : undefined);
      expect(await sql('SELECT ended_at IS NOT NULL AS ended FROM public.company_passkeys WHERE credential_id = $1', [own.id])).toEqual([{ ended: pending }]);
    });
  });

  // The service checks all of this first. The database holds it for a way in that forgets to.
  describe('in the database, with migration 20261230130000', () => {
    beforeAll(migratePasskeys);
    // Passkey ids are unique in the whole database, so each test gets its own.
    let tag = '';
    const k = (id: string) => `${id}-${tag}`;
    beforeEach(async () => {
      fresh();
      tag = crypto.randomBytes(4).toString('hex');
      northwind = await signUp('Northwind');
      [dana, kim, lee] = [person(northwind, 'dana', 'Dana Reyes'), person(northwind, 'kim', 'Kim Osei'), person(northwind, 'lee', 'Lee Park')];
      directory = await connect(northwind, 'okta', [dana, kim, lee]);
      await directory.finish();
      for (const who of [dana, kim]) await name(who);
    });
    const hash = (secret: string) => `sha256:${crypto.createHash('sha256').update(secret).digest('hex')}`;
    const link = async (who: PretendPerson) => (await exchange('/passkeys/invite', { email: who.login }, northwind.key)).body.url.split('#')[1] as string;
    const store = (secret: string, id: string) => sql(`SELECT public.register_company_passkey_confirmed($1, $2, 'k', 0)`, [hash(secret), k(id)], 'service_role');
    const note = (id: string, secret: string, said: { credential_id?: string; [key: string]: unknown }, { company = northwind.id, event = 'company.passkey.vouched' } = {}) => sql(
      `INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state) VALUES ($1, $2, 'principal', 'passkey', $3, 'vouched', $4)`,
      [event, company, k(id), JSON.stringify({ token_hash: hash(secret), ...said, ...(said.credential_id ? { credential_id: k(said.credential_id) } : {}) })]);
    /** A passkey stored with this note. */
    const stored = async (who: PretendPerson, id: string, said: { credential_id?: string; [key: string]: unknown }) => { const secret = await link(who); await note(id, secret, { subject_ref: who.login, ...said }); await store(secret, id); return id; };
    const NO = 'passkey_needs_confirmation';
    const working = async () => (await sql('SELECT credential_id FROM public.company_passkeys WHERE organization_id = $1 AND ended_at IS NULL ORDER BY created_at', [northwind.id])).map((row) => row.credential_id.replace(`-${tag}`, ''));

    it('stores the first passkey of a company only with its note, and only on the first day', async () => {
      const [secret, other] = [await link(dana), await link(dana)];
      const no = () => expect(store(secret, 'first')).rejects.toThrow(NO);
      await no();
      await note('first', other, { by: 'company_key' }); await no(); // about another link
      await note('another', secret, { by: 'company_key' }); await no(); // about another passkey
      await note('first', secret, { by: 'company_key' }, { company: '@org:somebody-else' }); await no();
      await note('first', secret, { by: 'company_key' }, { event: 'company.passkey.registered' }); await no();
      await note('first', secret, { by: 'own_passkey', credential_id: 'first' }); await no();
      await note('first', secret, { by: 'company_key' });
      await sql(`UPDATE public.company_accounts SET verified_at = now() - interval '25 hours' WHERE organization_id = $1`, [northwind.id]);
      await expect(store(secret, 'first')).rejects.toThrow(NO);
      // Refused, not used up. The web domain can still confirm it.
      await note('first', secret, { by: 'domain' });
      await store(secret, 'first');
      expect(await working()).toEqual(['first']);
      await expect(store(secret, 'again')).rejects.toThrow('invite_not_usable');
    });
    it('uses the links of a company one after the other, so two of them cannot both be the first', async () => {
      const [danas, kims] = [await link(dana), await link(kim)];
      await note('first', danas, { by: 'company_key' }); await note('second', kims, { by: 'company_key' });
      const [one, two] = [await beside(), await beside()];
      const at = (by: typeof one, secret: string, id: string) => by.query(`SELECT public.register_company_passkey_confirmed($1, $2, 'k', 0)`, [hash(secret), k(id)]);
      try {
        await one.query('BEGIN');
        await at(one, danas, 'first');
        const late = at(two, kims, 'second').then(() => 'stored', (error: Error) => error.message);
        expect(await Promise.race([late, new Promise((done) => { setTimeout(done, 300, 'waits'); })])).toBe('waits');
        await one.query('COMMIT');
        expect(await late).toBe(NO);
      } finally { await one.end(); await two.end(); }
      expect(await working()).toEqual(['first']);
    });
    it('takes for somebody who has one, or had one, only one of their own that works', async () => {
      await stored(dana, 'dana-1', { by: 'company_key' });
      await stored(kim, 'kim-1', { by: 'colleague', credential_id: 'dana-1' });
      const secret = await link(dana);
      const no = () => expect(store(secret, 'dana-2')).rejects.toThrow(NO);
      for (const said of [{ by: 'colleague', credential_id: 'kim-1' }, { by: 'own_passkey', credential_id: 'kim-1' }, { by: 'own_passkey', credential_id: 'dana-2' }, { by: 'own_passkey' }, { by: 'company_key' }, { by: 'anything', credential_id: 'dana-1' }]) {
        await note('dana-2', secret, said); await no();
      }
      await note('dana-2', secret, { by: 'own_passkey', credential_id: 'dana-1' });
      await sql('SELECT public.end_company_passkey($1, $2)', [northwind.id, k('dana-1')], 'service_role');
      await no(); // It was ended, and still counts as one they had: a colleague cannot stand in.
      await note('dana-2', secret, { by: 'colleague', credential_id: 'kim-1' }); await no();
      await note('dana-2', secret, { by: 'domain' });
      await store(secret, 'dana-2');
      expect(await working()).toEqual(['kim-1', 'dana-2']);
    });
    it('takes for somebody who never had one a colleague who is still that person and may approve something', async () => {
      await stored(dana, 'dana-1', { by: 'company_key' });
      await name(lee);
      const secret = await link(lee);
      const no = () => expect(store(secret, 'lee-1')).rejects.toThrow(NO);
      for (const said of [{ by: 'own_passkey', credential_id: 'dana-1' }, { by: 'colleague', credential_id: 'unknown' }, { by: 'colleague' }, { by: 'company_key' }]) { await note('lee-1', secret, said); await no(); }
      await note('lee-1', secret, { by: 'colleague', credential_id: 'dana-1' });
      const person = (set: string) => sql(`UPDATE public.company_people SET ${set} WHERE organization_id = $1 AND subject_ref = $2`, [northwind.id, dana.login]);
      await person(`directory_user_id = 'new-' || directory_user_id`); await no();
      await person(`directory_user_id = replace(directory_user_id, 'new-', '')`);
      const until = (when: string) => sql(`UPDATE public.authorities SET valid_to = now() + $3::interval WHERE organization_id = $1 AND subject_ref = $2`, [northwind.id, dana.login, when]);
      await until('-1 second'); await no();
      await until('1 day');
      await sql(`INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state) VALUES ('company.passkey.ended', $1, 'principal', 'passkey', $2, 'ended', '{}')`, [northwind.id, k('dana-1')]);
      await no(); // Ended by a note alone, as before this migration.
      await sql(`DELETE FROM public.audit_events WHERE event_type = 'company.passkey.ended' AND target_id = $1`, [k('dana-1')]);
      await store(secret, 'lee-1');
      expect(await working()).toEqual(['dana-1', 'lee-1']);
    });
    it('ends a passkey once, for its own company only, and sets what a note alone had ended', async () => {
      await stored(dana, 'dana-1', { by: 'company_key' });
      await stored(kim, 'kim-1', { by: 'colleague', credential_id: 'dana-1' });
      const ended = (id: string, company = northwind.id) => sql('SELECT public.end_company_passkey($1, $2)', [company, k(id)], 'service_role');
      await expect(ended('dana-1', '@org:somebody-else')).rejects.toThrow('passkey_not_found');
      await expect(ended('unknown')).rejects.toThrow('passkey_not_found');
      const when = async () => (await sql('SELECT ended_at FROM public.company_passkeys WHERE credential_id = $1', [k('dana-1')]))[0].ended_at;
      await ended('dana-1');
      const at = await when();
      await ended('dana-1');
      expect(await when()).toBe(at);
      expect(await sql(`SELECT count(*)::int AS n, min(after_state ->> 'subject_ref') AS whose FROM public.audit_events WHERE event_type = 'company.passkey.ended' AND target_id = $2 AND actor_id = $1`, [northwind.id, k('dana-1')])).toEqual([{ n: 1, whose: dana.login }]);
      expect(await working()).toEqual(['kim-1']);
      // The service of before the migration wrote the note and nothing else. Applying the migration catches up, and can be repeated.
      await sql(`INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state, created_at) VALUES ('company.passkey.ended', $1, 'principal', 'passkey', $2, 'ended', '{}', now() - interval '1 hour')`, [northwind.id, k('kim-1')]);
      expect(await working()).toEqual(['kim-1']);
      await migratePasskeys();
      expect(await working()).toEqual([]);
      const [{ ended_at: before }] = await sql('SELECT ended_at FROM public.company_passkeys WHERE credential_id = $1', [k('kim-1')]);
      expect(Date.now() - Date.parse(before)).toBeGreaterThan(59 * 60 * 1000);
    });
    it('knows whether a passkey still stands behind what it approved, and takes no job on one that does not', async () => {
      const stands = async (id: string) => (await sql('SELECT public.company_passkey_stands($1) AS yes', [k(id)]))[0].yes;
      await stored(dana, 'dana-1', { by: 'company_key' });
      expect([await stands('dana-1'), await stands('unknown')]).toEqual([true, false]);
      await stored(dana, 'dana-2', { by: 'own_passkey', credential_id: 'dana-1' });
      await stored(dana, 'dana-3', { by: 'own_passkey', credential_id: 'dana-2' });
      expect([await stands('dana-1'), await stands('dana-2'), await stands('dana-3')]).toEqual([true, true, true]);
      // Replaced through the web domain: the one before it was lost, so nobody knows who used it last.
      await stored(dana, 'dana-4', { by: 'domain' });
      expect([await stands('dana-1'), await stands('dana-2'), await stands('dana-3'), await stands('dana-4')]).toEqual([false, false, false, true]);
      await stored(dana, 'dana-5', { by: 'own_passkey', credential_id: 'dana-4' });
      expect(await stands('dana-4')).toBe(true);
      // Ending one that was replaced already leaves it as it is.
      await sql('SELECT public.end_company_passkey($1, $2)', [northwind.id, k('dana-4')], 'service_role');
      expect(await stands('dana-4')).toBe(true);
      await sql('SELECT public.end_company_passkey($1, $2)', [northwind.id, k('dana-5')], 'service_role');
      expect([await stands('dana-4'), await stands('dana-5')]).toEqual([false, false]);
      // Ended by a note alone, as the service does while the database does not know the function yet.
      await stored(kim, 'kim-0', { by: 'domain' });
      expect(await stands('kim-0')).toBe(true);
      await sql(`INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state) VALUES ('company.passkey.ended', $1, 'principal', 'passkey', $2, 'ended', '{}')`, [northwind.id, k('kim-0')]);
      expect(await stands('kim-0')).toBe(false);
      // Replaced by one that another passkey of theirs confirmed: this one may have been lost.
      const row = (id: string, minutes: number, ended: boolean) => sql(`INSERT INTO public.company_passkeys (credential_id, organization_id, subject_ref, directory_user_id, public_key, counter, created_at, ended_at)
        SELECT $1, organization_id, subject_ref, directory_user_id, 'k', 0, now() + $2 * interval '1 minute', CASE WHEN $3 THEN now() + $2 * interval '1 minute' + interval '30 seconds' END FROM public.company_people WHERE organization_id = $4 AND subject_ref = $5`, [k(id), minutes, ended, northwind.id, lee.login]);
      await name(lee);
      await row('lee-a', 1, true);
      await sql(`INSERT INTO public.audit_events (event_type, actor_id, actor_type, target_type, target_id, action, after_state, created_at) VALUES ('company.passkey.vouched', $1, 'principal', 'passkey', $2, 'vouched', $3, now() + interval '90 seconds')`,
        [northwind.id, k('lee-c'), JSON.stringify({ subject_ref: lee.login, by: 'own_passkey', credential_id: k('lee-b') })]);
      await row('lee-c', 2, false);
      expect([await stands('lee-a'), await stands('lee-c')]).toEqual([false, true]);

      // A job row as clear_exchange_job writes it, with the time the person approved.
      acme = await signUp('Acme');
      const agent = agents.get(kim.login)!.id;
      const approval = (id: string, passkey: string) => sql(`INSERT INTO public.exchange_approvals (organization_id, authority_id, subject_ref, instruction_hash, instruction, fields, yes_challenge, no_challenge, expires_at, decision, decided_at, credential_id, assertion)
        VALUES ($1, $2, $3, $4, 'x', '{}', 'y', 'n', now() + interval '1 day', 'yes', now(), $5, '{}')`, [northwind.id, agent, dana.login, k(id), k(passkey)]);
      const job = (id: string) => sql(`INSERT INTO public.exchange_jobs (organization_id, sender_domain, receiver_id, receiver_domain, authority_id, agent, person_name, person_email, action_type, job, fields, details, details_hash, instruction, instruction_hash, approved_at, confirmed_at)
        VALUES ($1, $2, $3, $4, $5, 'Agent', 'Dana Reyes', $6, $7, $8, '{}', '{}', 'x', 'x', $8, now(), now())`, [northwind.id, northwind.domain, acme.id, acme.domain, agent, dana.login, BANK, k(id)]);
      await stored(kim, 'kim-1', { by: 'domain' });
      await approval('sha256:stands', 'kim-1'); await approval('sha256:ended', 'dana-5');
      await job('sha256:stands');
      await expect(job('sha256:ended')).rejects.toThrow('approval_ended');
      await expect(job('sha256:nobody-approved')).rejects.toThrow('approval_ended');
    });
    it('leaves all of this to the service', async () => {
      const may = async (role: string, name: string) => (await sql(`SELECT bool_or(has_function_privilege($1, oid, 'EXECUTE')) AS yes, bool_and(prosecdef AND proconfig @> ARRAY['search_path=""']) AS pinned FROM pg_proc WHERE proname = $2`, [role, name]))[0];
      for (const name of ['register_company_passkey_confirmed', 'end_company_passkey']) {
        expect(await may('service_role', name)).toEqual({ yes: true, pinned: true });
        for (const role of ['anon', 'authenticated']) expect((await may(role, name)).yes).toBe(false);
      }
      for (const name of ['company_passkey_stands', 'exchange_job_approval_stands']) {
        for (const role of ['anon', 'authenticated', 'service_role']) expect(await may(role, name)).toEqual({ yes: false, pinned: true });
      }
    });
  });
});
