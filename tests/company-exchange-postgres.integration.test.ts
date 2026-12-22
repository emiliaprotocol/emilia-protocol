// SPDX-License-Identifier: Apache-2.0
/**
 * The exchange: agents of Northwind bring signed orders to two distributors,
 * Acme and Borealis. Real PostgreSQL, the real route handlers and the side a
 * receiving company would run.
 *
 * Skipped unless INTEGRATION_POSTGRES=1. See ./helpers/company-service.
 */
import crypto from 'node:crypto';
import { createLocalJWKSet, decodeJwt, jwtVerify, SignJWT, importJWK } from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  BASE, closeDatabase, connect, dns, everything, fresh, knobs, openDatabase, person, post, RATE_LIMITS, refusal, signUp, sql, suite, web, world, type Company,
} from './helpers/company-service.js';
import type { PretendPerson } from './helpers/pretend-directories.js';
import { clearInstruction, readInstruction, signInstruction } from '../lib/exchange/instruction.js';
import { createBuyingAgent, readTerms } from '../examples/agent-exchange/agent.mjs';
import { createOrderDesk, memoryBook } from '../examples/agent-exchange/seller.mjs';
import { enrollingPasskey } from './helpers/enrolling-passkey.js';

const ACTION = 'order.place';
const FIELDS = { items: { type: 'text', label: 'Items' }, total: { type: 'money', label: 'Total' }, deliver_by: { type: 'date', label: 'Deliver by' } };
const DETAILS = { items: '12 × oak chair', total: { amount: '1200.00', currency: 'USD' }, deliver_by: '2027-02-01' };
const BIG = { ...DETAILS, total: { amount: '5000.01', currency: 'USD' } };
const UNDER_5000 = { over: { amount: '5000', currency: 'USD' } };
process.env.WEBAUTHN_ORIGIN = BASE;
process.env.WEBAUTHN_RP_ID = new URL(BASE).hostname;

const exchange = (path: string, body: unknown, key?: string) => post(path, body, key, 'exchange');
const newKey = () => { const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519'); return { pub: publicKey.export({ format: 'jwk' }), key: privateKey.export({ format: 'jwk' }) as any }; };

let northwind: Company; let acme: Company; let borealis: Company; let dana: PretendPerson; let directory: Awaited<ReturnType<typeof connect>>;
let danaCan: string; let signingKey: any;
interface Agent { id: string; key: any }
let agent: Agent;

async function addAgent(name: string, rule: unknown = UNDER_5000, of = danaCan): Promise<Agent> {
  const { pub, key } = newKey();
  const { status, body } = await exchange('/agents', { person_authority_id: of, agent: name, public_key: pub, person: rule }, northwind.key);
  expect(status).toBe(201);
  return { id: body.agent_id, key };
}
const sign = (over: Record<string, any> = {}, by = agent) =>
  signInstruction({ key: by.key, agentId: by.id, from: northwind.domain, to: acme.domain, action: ACTION, job: 'PO-1001', details: DETAILS, ...over } as any);
/** What a receiving company runs, against the real route. */
const clearAs = async (receiver: Company, instruction: string, over: Record<string, any> = {}) => clearInstruction({
  exchange: `${BASE}/api/v1/exchange`, key: signingKey, authorization: `Bearer ${receiver.key}`, me: receiver.domain, from: northwind.domain, instruction, action: ACTION,
  fetch: (async (url: string, init: any) => web('POST', new URL(url).pathname, JSON.parse(init.body), init.headers.authorization.slice(7))) as any, ...over,
});
const outcomeOf = async (result: Promise<any> | any) => { const r = await result; return r.outcome === 'stop' ? r.code : r.outcome; };
const go = async (receiver: Company, instruction: string) => { const r: any = await clearAs(receiver, instruction); expect(r).toMatchObject({ outcome: 'go' }); return r.clearing; };
const report = (receiver: Company, id: string, outcome: string, reference?: string) => exchange('/outcome', { clearing_id: id, outcome, reference }, receiver.key);
const setTerms = (company: Company, person: unknown = 'never', fields: unknown = FIELDS, action = ACTION) => exchange('/terms', { action, fields, person }, company.key);

async function setUpPasskey(who = dana, change: Record<string, any> = {}) {
  const { body: { url } } = await exchange('/passkeys/invite', { email: who.login }, northwind.key);
  const invite = url.split('#')[1];
  const { body: shown } = await exchange('/passkeys/show', { invite });
  const passkey = enrollingPasskey();
  const response = passkey.create({ challenge: shown.options.challenge, rpId: shown.options.rp.id, origin: BASE, ...change });
  return { invite, shown, passkey, response, result: await exchange('/passkeys/register', { invite, response }) };
}
/** Opens the page the agent was given and answers as the person would. */
async function decide(instruction: string, passkey: any, decision: 'yes' | 'no', change: { sign?: 'yes' | 'no'; [k: string]: any } = {}) {
  const asked = await exchange('/approvals', { instruction, from: northwind.domain });
  const id = asked.body.page.split('#')[1];
  const { body: shown } = await exchange('/approvals/show', { approval_id: id });
  const { sign: signed = decision, ...rest } = change;
  const response = passkey.sign({ challenge: shown.passkey[signed], rpId: shown.passkey.rpId }, { origin: BASE, ...rest });
  return { asked, id, shown, response, result: await exchange('/approvals/answer', { approval_id: id, decision, response }) };
}

suite('the exchange', () => {
  beforeAll(() => openDatabase('ep_company_exchange_test'), 60_000);
  afterAll(closeDatabase);

  beforeEach(async () => {
    fresh();
    [northwind, acme, borealis] = [await signUp('Northwind'), await signUp('Acme'), await signUp('Borealis')];
    dana = person(northwind, 'dana', 'Dana Reyes');
    directory = await connect(northwind, 'okta', [dana]);
    await directory.finish();
    danaCan = (await post('/people', { directory_id: directory.id, email: dana.login, action: ACTION }, northwind.key)).body.authority_id;
    agent = await addAgent('Buying agent');
    await setTerms(acme); await setTerms(borealis);
    signingKey = (await (await web('GET', '/api/v1/standing/jwks')).json()).keys[0];
  });

  describe('one instruction, one call', () => {
    it('answers who, what, whether it still holds, and who answers for it', async () => {
      const instruction = await sign();
      const result: any = await clearAs(acme, instruction);
      expect(result.clearing).toEqual({
        id: expect.any(String), job: 'PO-1001', action: ACTION, details: DETAILS, approvedAt: null, similar: [], expiresAt: expect.any(Number),
        from: { company: northwind.domain, person: { name: 'Dana Reyes', email: dana.login }, agent: 'Buying agent' },
      });
      // Anyone with the exchange's public key can check it later.
      const { payload } = await jwtVerify(result.evidence, createLocalJWKSet({ keys: [signingKey] }), { issuer: `${BASE}/api/v1/exchange`, audience: acme.domain });
      expect(payload.exp! - payload.iat!).toBe(300);
      expect(Math.abs((payload.confirmed_at as number) - Date.now() / 1000)).toBeLessThan(10);
    });
    it('lets a P-256 key sign too', async () => {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const { body } = await exchange('/agents', { person_authority_id: danaCan, agent: 'EC', public_key: publicKey.export({ format: 'jwk' }), person: 'never' }, northwind.key);
      expect(await outcomeOf(clearAs(acme, await sign({}, { id: body.agent_id, key: privateKey.export({ format: 'jwk' }) })))).toBe('go');
    });
    it('refuses an instruction for somebody else, from somebody else, changed, or out of date', async () => {
      const instruction = await sign();
      expect(await outcomeOf(clearAs(borealis, instruction))).toBe('instruction_not_valid');
      expect(await outcomeOf(clearAs(acme, instruction, { from: borealis.domain }))).toBe('different_company');
      const [h, p, s] = instruction.split('.');
      const changed = Buffer.from(JSON.stringify({ ...decodeJwt(instruction), details: { ...DETAILS, total: { amount: '1.00', currency: 'USD' } } })).toString('base64url');
      expect(await outcomeOf(clearAs(acme, [h, changed, s].join('.')))).toBe('instruction_not_valid');
      expect(await outcomeOf(clearAs(acme, [h, p, ''].join('.')))).toBe('instruction_not_valid');
      expect(await outcomeOf(clearAs(acme, await sign({}, { id: agent.id, key: newKey().key })))).toBe('instruction_not_valid');
      expect(await outcomeOf(clearAs(acme, await sign({}, { id: crypto.randomUUID(), key: agent.key })))).toBe('instruction_not_valid');
      expect(await outcomeOf(clearAs(acme, await sign({ now: () => Date.now() - 86_400_000, lifetimeSeconds: 3600 })))).toBe('instruction_not_valid');
      expect(await outcomeOf(clearAs(acme, await sign({ now: () => Date.now() + 3_600_000 })))).toBe('instruction_not_valid');
      expect(await outcomeOf(clearAs(acme, await sign({ lifetimeSeconds: 8 * 86_400 })))).toBe('instruction_not_valid');
      expect(await outcomeOf(clearAs(acme, 'not a token'))).toBe('instruction_not_valid');
      expect(await sql('SELECT count(*)::int AS n FROM public.exchange_jobs WHERE sender_domain = $1', [northwind.domain])).toEqual([{ n: 0 }]);
      expect(await outcomeOf(clearAs(acme, instruction))).toBe('go');
    });
    it('refuses another kind of signed statement made with the same key', async () => {
      const token = await new SignJWT({ action: ACTION, job: 'PO-1', details: DETAILS }).setProtectedHeader({ alg: 'EdDSA', typ: 'JWT', kid: agent.id })
        .setIssuer(northwind.domain).setAudience(acme.domain).setIssuedAt().setExpirationTime('1h').setJti('x').sign(await importJWK(agent.key, 'EdDSA'));
      expect(await outcomeOf(clearAs(acme, token))).toBe('instruction_not_valid');
    });
    it('needs a company key that may ask', async () => {
      const instruction = await sign();
      expect(refusal(await exchange('/clear', { instruction, from: northwind.domain }, 'ep_live_wrong'))[0]).toBe(401);
      const { body } = await post('/keys', { kind: 'payment_system' }, acme.key);
      expect(await outcomeOf(clearAs(acme, instruction, { authorization: `Bearer ${body.api_key}` }))).toBe('go');
      expect(refusal(await exchange('/terms', { action: ACTION, fields: FIELDS, person: 'never' }, body.api_key))[0]).toBe(403);
    });
    it('is off, and says so, without a signing key', async () => {
      delete process.env.EP_STANDING_SIGNING_KEY;
      expect(await outcomeOf(clearAs(acme, await sign()))).toBe('unknown');
    });
    it('stops a flood from one receiving company', async () => {
      const normal = RATE_LIMITS.standing_ask.max;
      RATE_LIMITS.standing_ask.max = 1;
      try { expect([await outcomeOf(clearAs(borealis, 'x')), await outcomeOf(clearAs(borealis, 'x'))]).toEqual(['instruction_not_valid', 'unknown']); } finally { RATE_LIMITS.standing_ask.max = normal; }
    });
  });

  describe('whether it still holds', () => {
    it.each([
      ['Dana was shut off', () => { dana.status = 'SUSPENDED'; }],
      ['Dana was deleted', () => { directory.people.length = 0; }],
      ['the DNS record for the directory was removed', () => { dns.set(`_emilia.${northwind.domain}`, [['v=other']]); }],
      ['the agent was ended', () => post('/people/end', { authority_id: agent.id }, northwind.key)],
      ['Dana’s permission was ended', () => post('/people/end', { authority_id: danaCan }, northwind.key)],
      ['the permission ran out', () => sql(`UPDATE public.authorities SET valid_to = now() - interval '1 second' WHERE authority_id = $1`, [danaCan])],
    ])('stops when %s', async (_why, change) => {
      const instruction = await sign();
      await change();
      expect(await outcomeOf(clearAs(acme, instruction))).toBe('may_not_act');
      expect(await sql('SELECT count(*)::int AS n FROM public.exchange_jobs WHERE sender_domain = $1', [northwind.domain])).toEqual([{ n: 0 }]);
    });
    it('does not guess when the directory or DNS gives no answer, and takes nothing', async () => {
      const instruction = await sign();
      world.state.fail = { match: /users/, status: 500 };
      expect(await outcomeOf(clearAs(acme, instruction))).toBe('unknown');
      world.state.fail = null;
      const records = dns.get(`_emilia.${northwind.domain}`)!;
      dns.set(`_emilia.${northwind.domain}`, 'ESERVFAIL');
      expect(await outcomeOf(clearAs(acme, instruction))).toBe('unknown');
      dns.set(`_emilia.${northwind.domain}`, records);
      expect(await outcomeOf(clearAs(acme, instruction))).toBe('go');
    });
    it('notices a permission ended between the check and the clearing', async () => {
      const instruction = await sign();
      let asks = 0;
      knobs.beforeRead = async (table) => { if (table === 'authorities' && (asks += 1) === 3) await sql(`UPDATE public.authorities SET status = 'revoked', revoked_at = now() WHERE authority_id = $1`, [danaCan]); };
      expect(await outcomeOf(clearAs(acme, instruction))).toBe('may_not_act');
      for (const id of [danaCan, agent.id]) {
        await sql(`UPDATE public.authorities SET status = CASE authority_id WHEN $1 THEN 'revoked' ELSE 'active' END, revoked_at = NULL WHERE authority_id = ANY ($2)`, [id, [danaCan, agent.id]]);
        await expect(sql(`SELECT public.clear_exchange_job($1, $2, $3, 'X', '{}', 'h', 'i', $4, false, now())`, [acme.id, agent.id, ACTION, id])).rejects.toThrow('may_not_act');
      }
    });
    it('stops a receiving company that no longer controls its domain', async () => {
      const instruction = await sign();
      dns.delete(`_emilia.${acme.domain}`);
      expect(await outcomeOf(clearAs(acme, instruction))).toBe('own_record_missing');
    });
    it('does not let a company clear its own agent', async () => {
      await setTerms(northwind);
      const result = await exchange('/clear', { instruction: await sign({ to: northwind.domain }), from: northwind.domain }, northwind.key);
      expect(refusal(result)).toEqual([400, 'invalid_request']);
    });
    it('does only the kind of thing the person can do', async () => {
      await setTerms(acme, 'never', FIELDS, 'order.cancel');
      expect(await outcomeOf(clearAs(acme, await sign({ action: 'order.cancel' }), { action: 'order.cancel' }))).toBe('may_not_act');
    });
    it('does not take an agent that was only named for standing questions', async () => {
      const { body } = await post('/agents', { person_authority_id: danaCan, agent: 'No key' }, northwind.key);
      expect(await outcomeOf(clearAs(acme, await sign({}, { id: body.authority_id, key: agent.key })))).toBe('instruction_not_valid');
    });
  });

  describe('one job is done once', () => {
    it('stops a second agent at the same company, and at another one', async () => {
      const second = await addAgent('Helpdesk agent');
      const clearing = await go(acme, await sign());
      expect(await outcomeOf(clearAs(acme, await sign({}, second)))).toBe('job_already_taken');
      const elsewhere = await exchange('/clear', { instruction: await sign({ to: borealis.domain, job: 'po-1001' }, second), from: northwind.domain }, borealis.key);
      expect(refusal(elsewhere)).toEqual([409, 'job_already_taken']);
      // Borealis learns that it is taken, and nothing about Acme.
      expect(JSON.stringify(elsewhere.body)).not.toMatch(new RegExp(`${acme.domain}|${clearing.id}|clearing_id|cleared_at`));
      await report(acme, clearing.id, 'done');
      expect(await outcomeOf(clearAs(borealis, await sign({ to: borealis.domain }, second)))).toBe('job_already_taken');
      expect(await outcomeOf(clearAs(borealis, await sign({ to: borealis.domain, job: 'PO-1002' }, second)))).toBe('go');
    });
    it('lets exactly one of many through at the same moment', async () => {
      const agents = await Promise.all(Array.from({ length: 6 }, (_, i) => addAgent(`Agent ${i}`)));
      const results = await Promise.all(agents.map(async (a, i) => { const to = i % 2 ? acme : borealis; return outcomeOf(clearAs(to, await sign({ to: to.domain, job: 'PO-7' }, a))); }));
      expect(results.sort()).toEqual(['go', ...Array(5).fill('job_already_taken')]);
    });
    it('does not clear the same job again after a lost answer, and says what is known', async () => {
      const instruction = await sign();
      const { id } = await go(acme, instruction);
      const again = await exchange('/clear', { instruction, from: northwind.domain }, acme.key);
      expect(again.body).toMatchObject({ status: 409, clearing_id: id, state: 'open', same_instruction: true });
      expect((await exchange('/clear', { instruction: await sign(), from: northwind.domain }, acme.key)).body).toMatchObject({ clearing_id: id, same_instruction: false });
    });
    it('gives the number back only when the company says it was not done', async () => {
      const instruction = await sign();
      const { id } = await go(acme, instruction);
      await report(acme, id, 'unknown');
      expect(await outcomeOf(clearAs(borealis, await sign({ to: borealis.domain })))).toBe('job_already_taken');
      await report(acme, id, 'not_done', 'Out of stock');
      expect(await outcomeOf(clearAs(borealis, await sign({ to: borealis.domain })))).toBe('go');
      expect(await outcomeOf(clearAs(acme, instruction))).toBe('job_already_taken');
    });
    it('counts by company, so a second account at the same domain is no way round', async () => {
      await go(acme, await sign());
      const other = await signUp('Northwind', northwind.domain);
      const again = await connect(other, 'okta', [dana]);
      await again.finish();
      const { body } = await post('/people', { directory_id: again.id, email: dana.login, action: ACTION }, other.key);
      const { pub, key } = newKey();
      const { body: made } = await exchange('/agents', { person_authority_id: body.authority_id, agent: 'Other', public_key: pub, person: 'never' }, other.key);
      expect(await outcomeOf(clearAs(acme, await sign({}, { id: made.agent_id, key })))).toBe('job_already_taken');
    });
    it('keeps two companies and two kinds of action apart', async () => {
      await go(acme, await sign());
      const { body } = await post('/people', { directory_id: directory.id, email: dana.login, action: 'order.change' }, northwind.key);
      await setTerms(acme, 'never', FIELDS, 'order.change');
      const changer = await addAgent('Changer', 'never', body.authority_id);
      expect(await outcomeOf(clearAs(acme, await sign({ action: 'order.change' }, changer), { action: 'order.change' }))).toBe('go');
    });
    it('points out the same details under another number', async () => {
      await go(acme, await sign());
      const { similar } = await go(acme, await sign({ job: 'PO-1001-B' }));
      expect(similar).toEqual([{ job: 'PO-1001', at: expect.any(Number) }]);
      expect((await go(acme, await sign({ job: 'PO-3', details: { ...DETAILS, items: 'a desk' } }))).similar).toEqual([]);
      // Another company is not told what was ordered elsewhere.
      expect((await go(borealis, await sign({ to: borealis.domain, job: 'PO-4' }))).similar).toEqual([]);
    });
    it.each(['', ' PO-1', 'PO 1', 'x'.repeat(65), 'PO\u200b1', 7])('refuses %j as a job number', async (job) => {
      expect(await outcomeOf(clearAs(acme, await sign({ job })))).toBe('instruction_not_valid');
    });
  });

  describe('what happened', () => {
    it('gives both companies the same signed record, with the agent’s own signature inside', async () => {
      const instruction = await sign();
      const { id } = await go(acme, instruction);
      const said = decodeJwt((await report(acme, id, 'done', 'SO-88')).body.record) as any;
      expect(said).toMatchObject({ sub: id, job: 'PO-1001', details: DETAILS, to: acme.domain, outcome: 'done', reference: 'SO-88', from: { company: northwind.domain, agent: 'Buying agent', person: { email: dana.login } } });
      const { body } = await exchange('/record', { clearing_id: id }, northwind.key);
      const { payload } = await jwtVerify(body.record, createLocalJWKSet({ keys: [signingKey] }), { issuer: `${BASE}/api/v1/exchange`, typ: 'emilia-record+jwt' });
      expect(payload).toMatchObject({ outcome: 'done', signed_instruction: instruction });
      expect(await readInstruction(payload.signed_instruction as string, payload.agent_key as any, { from: northwind.domain, to: acme.domain })).toMatchObject({ job: 'PO-1001' });
    });
    it('is for the two companies only, and only the receiving one can report', async () => {
      const { id } = await go(acme, await sign());
      expect(refusal(await exchange('/record', { clearing_id: id }, borealis.key))).toEqual([404, 'job_not_found']);
      for (const other of [northwind, borealis]) expect(refusal(await report(other, id, 'not_done'))).toEqual([404, 'job_not_found']);
      expect((await exchange('/record', { clearing_id: id }, acme.key)).status).toBe(200);
    });
    it('does not let a report change once it is definite', async () => {
      const { id } = await go(acme, await sign());
      expect((await report(acme, id, 'unknown')).status).toBe(200);
      expect((await report(acme, id, 'done', 'SO-1')).status).toBe(200);
      expect((await report(acme, id, 'done', 'SO-1')).status).toBe(200);
      for (const [state, ref] of [['not_done'], ['unknown'], ['done', 'SO-2']]) expect(refusal(await report(acme, id, state, ref))).toEqual([409, 'outcome_already_reported']);
      expect(refusal(await report(acme, id, 'open'))).toEqual([400, 'invalid_request']);
      expect(refusal(await report(acme, id, 'done', 'x'.repeat(201)))).toEqual([400, 'invalid_request']);
    });
    it('lets the sending company free a number nobody answered for, but not too soon and never when done', async () => {
      const { id } = await go(acme, await sign());
      const release = (by = northwind) => exchange('/jobs/release', { action: ACTION, job: 'po-1001' }, by.key);
      expect(refusal(await release())).toEqual([409, 'job_too_recent']);
      await sql(`UPDATE public.exchange_jobs SET cleared_at = now() - interval '11 minutes' WHERE clearing_id = $1`, [id]);
      expect(refusal(await release(acme))).toEqual([404, 'job_not_found']);
      const records = dns.get(`_emilia.${northwind.domain}`)!;
      dns.set(`_emilia.${northwind.domain}`, [['v=other']]);
      expect(refusal(await release())).toEqual([409, 'own_record_missing']);
      dns.set(`_emilia.${northwind.domain}`, records);
      expect((await release()).body).toEqual({ released: true });
      const next = await go(borealis, await sign({ to: borealis.domain }));
      // Acme can still say later that it had done it, and that stays on record.
      expect((await report(acme, id, 'done')).status).toBe(200);
      await report(borealis, next.id, 'done');
      await sql(`UPDATE public.exchange_jobs SET cleared_at = now() - interval '11 minutes' WHERE clearing_id = $1`, [next.id]);
      expect(refusal(await release())).toEqual([409, 'job_done']);
    });
  });

  describe('what a company accepts', () => {
    it('is public, and tells an agent what to bring', async () => {
      const read = async (company: string) => (await web('GET', `/api/v1/exchange/terms?company=${company}`)).json();
      const said = await read(acme.domain);
      expect(said).toMatchObject({ company: acme.domain, accepts: [{ action: ACTION, means: 'place an order', fields: FIELDS, person: 'never' }], how: { claims: { aud: acme.domain } } });
      expect(JSON.stringify(said)).not.toContain(acme.id);
      await setTerms(acme, UNDER_5000);
      expect((await read(acme.domain)).accepts).toMatchObject([{ person: UNDER_5000 }]);
      await exchange('/terms/end', { action: ACTION }, acme.key);
      expect((await read(acme.domain)).accepts).toEqual([]);
      expect(await outcomeOf(clearAs(acme, await sign()))).toBe('no_terms');
      expect(refusal(await exchange('/terms/end', { action: ACTION }, acme.key))).toEqual([409, 'no_terms']);
      expect((await web('GET', '/api/v1/exchange/terms?company=x')).status).toBe(400);
    });
    it('comes only from whoever holds the domain now', async () => {
      const [first] = [dns.get(`_emilia.${acme.domain}`)!];
      const later = await signUp('Acme', acme.domain);
      await setTerms(later, 'always');
      const read = async () => (await (await web('GET', `/api/v1/exchange/terms?company=${acme.domain}`)).json()).accepts;
      expect(await read()).toMatchObject([{ person: 'always' }]);
      dns.set(`_emilia.${acme.domain}`, first);
      expect(await read()).toMatchObject([{ person: 'never' }]);
      dns.set(`_emilia.${acme.domain}`, 'ESERVFAIL');
      expect((await web('GET', `/api/v1/exchange/terms?company=${acme.domain}`)).status).toBe(503);
      dns.delete(`_emilia.${acme.domain}`);
      expect(await read()).toEqual([]);
      expect(refusal(await setTerms(acme))).toEqual([409, 'own_record_missing']);
    });
    it.each([
      ['a field missing', { items: 'x', total: DETAILS.total }, 'deliver_by'],
      ['a field nobody asked for', { ...DETAILS, note: 'also ship a sofa' }, 'note'],
      ['an amount as a number', { ...DETAILS, total: 1200 }, 'total'],
      ['a negative amount', { ...DETAILS, total: { amount: '-5', currency: 'USD' } }, 'total'],
      ['something extra inside an amount', { ...DETAILS, total: { ...DETAILS.total, plus: '900' } }, 'total'],
      ['a date that does not exist', { ...DETAILS, deliver_by: '2027-02-30' }, 'deliver_by'],
      ['text with hidden characters', { ...DETAILS, items: '12 chairs\u202e' }, 'items'],
      ['text with a space at the end', { ...DETAILS, items: '12 chairs ' }, 'items'],
    ])('refuses %s', async (_what, details, field) => {
      const result = await exchange('/clear', { instruction: await sign({ details }), from: northwind.domain }, acme.key);
      expect([...refusal(result), result.body.field]).toEqual([409, 'details_do_not_fit', field]);
    });
    it.each([
      [{ action: 'made.up' }], [{ fields: {} }], [{ fields: { Items: FIELDS.items } }], [{ fields: { items: { type: 'html', label: 'x' } } }], [{ fields: { items: { type: 'text', label: '\u202e' } } }], [{ fields: { items: { ...FIELDS.items, optional: true } } }],
      [{ person: 'sometimes' }], [{ person: { over: { amount: '5,000', currency: 'USD' } } }], [{ person: { over: { amount: '5000', currency: 'usd' } } }], [{ person: undefined }],
    ])('does not store terms like %j', async (change) => {
      expect(refusal(await exchange('/terms', { action: ACTION, fields: FIELDS, person: 'never', ...change }, acme.key))).toEqual([400, 'invalid_request']);
    });
    it('does not take a private or unknown kind of key for an agent', async () => {
      const { pub, key } = newKey();
      const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
      for (const bad of [key, rsa, { ...pub, x: 'AAAA' }, null, 'key']) {
        expect(refusal(await exchange('/agents', { person_authority_id: danaCan, agent: 'A', public_key: bad, person: 'never' }, northwind.key))).toEqual([400, 'invalid_key']);
      }
      expect(refusal(await exchange('/agents', { person_authority_id: danaCan, agent: 'A', public_key: pub, person: 'never' }, acme.key))).toEqual([409, 'authority_not_active']);
    });
  });

  describe('when a person has to approve', () => {
    it.each([
      ['within the agent’s limit', { ...DETAILS, total: { amount: '5000.00', currency: 'USD' } }, 'go'],
      ['one cent over it', BIG, 'person_must_approve'],
      ['a small sum in another currency', { ...DETAILS, total: { amount: '1', currency: 'KWD' } }, 'person_must_approve'],
    ])('%s', async (_what, details, expected) => {
      expect(await outcomeOf(clearAs(acme, await sign({ details })))).toBe(expected);
    });
    it('is asked for by either company', async () => {
      await setTerms(acme, 'always');
      expect(await outcomeOf(clearAs(acme, await sign()))).toBe('person_must_approve');
      await setTerms(acme, 'never', { note: { type: 'text', label: 'Note' } });
      expect(await outcomeOf(clearAs(acme, await sign({ details: { note: 'no amount to compare' } })))).toBe('person_must_approve');
      const free = await addAgent('Free agent', 'never');
      expect(await outcomeOf(clearAs(acme, await sign({ details: { note: 'x' } }, free)))).toBe('go');
    });
    it('goes ahead once Dana has approved exactly this, and only this', async () => {
      const { passkey, result } = await setUpPasskey();
      expect(result.body).toEqual({ registered: true });
      const instruction = await sign({ details: BIG });
      const asked = await exchange('/approvals', { instruction, from: northwind.domain });
      expect(asked.body).toMatchObject({ state: 'waiting', page: expect.stringMatching(/^https:\/\/www\.emiliaprotocol\.ai\/company\/approve#[0-9a-f-]{36}$/) });
      const { shown, result: said } = await decide(instruction, passkey, 'yes');
      expect(shown).toMatchObject({ person: 'Dana Reyes', agent: 'Buying agent', to: acme.domain, action: ACTION, job: 'PO-1001',
        details: [{ label: 'Items', value: BIG.items }, { label: 'Total', value: BIG.total }, { label: 'Deliver by', value: BIG.deliver_by }] });
      expect(said.body).toEqual({ decision: 'yes' });
      expect((await exchange('/approvals', { instruction, from: northwind.domain })).body.state).toBe('yes');
      expect(await outcomeOf(clearAs(acme, await sign({ details: { ...BIG, total: { amount: '9000', currency: 'USD' } } })))).toBe('person_must_approve');
      const clearing = await go(acme, instruction);
      expect(Math.abs(clearing.approvedAt - Date.now() / 1000)).toBeLessThan(10);
    });
    it('stops for good when Dana says no, even below the limit', async () => {
      const { passkey } = await setUpPasskey();
      const instruction = await sign();
      expect((await decide(instruction, passkey, 'no')).result.body).toEqual({ decision: 'no' });
      expect(await outcomeOf(clearAs(acme, instruction))).toBe('person_refused');
      const big = await sign({ details: BIG });
      await decide(big, passkey, 'no');
      expect(await outcomeOf(clearAs(acme, big))).toBe('person_refused');
    });
    it('cannot turn a signed no into a yes, or change an answer', async () => {
      const { passkey } = await setUpPasskey();
      const instruction = await sign({ details: BIG });
      expect(refusal((await decide(instruction, passkey, 'yes', { sign: 'no' })).result)).toEqual([409, 'passkey_not_usable']);
      const { id, response } = await decide(instruction, passkey, 'no');
      for (const decision of ['yes', 'no']) expect(refusal(await exchange('/approvals/answer', { approval_id: id, decision, response }))).toEqual([409, 'approval_already_answered']);
      expect(refusal(await exchange('/approvals/answer', { approval_id: id, decision: 'maybe', response }))).toEqual([400, 'invalid_request']);
    });
    it.each([
      ['another passkey', { stranger: true }], ['another key under the same id', { forged: true }], ['another site', { origin: 'https://evil.example' }], ['no user check', { flags: 0x01 }],
      ['a page inside another page', { client: { crossOrigin: true } }], ['another service', { rpId: 'evil.example' }],
    ])('does not take an answer from %s', async (_what, { stranger, forged, ...change }: any) => {
      const { passkey } = await setUpPasskey();
      const other = enrollingPasskey();
      const { id } = passkey.credential();
      const signer = stranger ? other : forged ? { sign: (...of: [any, any]) => ({ ...other.sign(...of), id, rawId: id }) } : passkey;
      expect(refusal((await decide(await sign({ details: BIG }), signer, 'yes', change)).result)).toEqual([409, 'passkey_not_usable']);
    });
    it('does not carry an old passkey over to somebody new at the same address', async () => {
      const { passkey } = await setUpPasskey();
      const instruction = await sign({ details: BIG });
      directory.people[0] = { ...dana, id: crypto.randomUUID(), name: 'Dana Smith' };
      const again = await post('/people', { directory_id: directory.id, email: dana.login, action: ACTION }, northwind.key);
      expect(again.status).toBe(201);
      expect(refusal(await exchange('/approvals', { instruction, from: northwind.domain }))).toEqual([409, 'authority_not_active']);
      const newer = await addAgent('Newer', UNDER_5000, again.body.authority_id);
      expect(refusal((await decide(await sign({ details: BIG }, newer), passkey, 'yes')).result)).toEqual([409, 'passkey_not_usable']);
    });
    it('uses a passkey link once, for the person it names, and replaces the old passkey', async () => {
      const first = await setUpPasskey();
      expect(first.shown).toMatchObject({ company: northwind.domain, person: { name: 'Dana Reyes', email: dana.login } });
      expect(refusal(await exchange('/passkeys/register', { invite: first.invite, response: first.response }))).toEqual([410, 'invite_not_usable']);
      for (const invite of ['x', first.invite]) expect(refusal(await exchange('/passkeys/show', { invite }))).toEqual([410, 'invite_not_usable']);
      expect(refusal((await setUpPasskey(dana, { challenge: 'AAAA' })).result)).toEqual([409, 'passkey_not_usable']);
      expect(refusal((await setUpPasskey(dana, { origin: 'https://evil.example' })).result)).toEqual([409, 'passkey_not_usable']);
      const second = await setUpPasskey();
      expect((await (await web('GET', '/api/v1/exchange/account', undefined, northwind.key)).json()).passkeys).toMatchObject([{ subject_ref: dana.login, ended_at: null }]);
      expect(refusal((await decide(await sign({ details: BIG }), first.passkey, 'yes')).result)).toEqual([409, 'passkey_not_usable']);
      expect((await decide(await sign({ details: BIG, job: 'PO-2' }), second.passkey, 'yes')).result.status).toBe(200);
      expect(refusal(await exchange('/passkeys/invite', { email: `nobody@${northwind.domain}` }, northwind.key))).toEqual([409, 'person_not_named']);
      expect(refusal(await exchange('/passkeys/invite', { email: dana.login }, acme.key))).toEqual([409, 'person_not_named']);
      const late = await exchange('/passkeys/invite', { email: dana.login }, northwind.key);
      await sql(`UPDATE public.company_passkey_invites SET expires_at = now() - interval '1 second' WHERE organization_id = $1 AND used_at IS NULL`, [northwind.id]);
      expect(refusal(await exchange('/passkeys/show', { invite: late.body.url.split('#')[1] }))).toEqual([410, 'invite_not_usable']);
    });
    it('lets only the agent’s signature ask, and not without end', async () => {
      expect(refusal(await exchange('/approvals', { instruction: await sign({}, { id: agent.id, key: newKey().key }), from: northwind.domain }))).toEqual([400, 'instruction_not_valid']);
      expect(refusal(await exchange('/approvals', { instruction: await sign({ to: northwind.domain }), from: northwind.domain }))).toEqual([409, 'no_terms']);
      expect(refusal(await exchange('/approvals', { instruction: await sign({ details: { ...DETAILS, note: 'x' } }), from: northwind.domain }))).toEqual([409, 'details_do_not_fit']);
      expect(refusal(await exchange('/approvals/show', { approval_id: crypto.randomUUID() }))).toEqual([410, 'approval_not_open']);
      const normal = RATE_LIMITS.exchange_approval.max;
      RATE_LIMITS.exchange_approval.max = 1;
      const other = await signUp('Other');
      const theirs = await connect(other, 'okta', [person(other, 'sam', 'Sam Lee')]); await theirs.finish();
      const { body } = await post('/people', { directory_id: theirs.id, email: `sam@${other.domain}`, action: ACTION }, other.key);
      const { pub, key } = newKey();
      const { body: made } = await exchange('/agents', { person_authority_id: body.authority_id, agent: 'Loop', public_key: pub, person: 'always' }, other.key);
      const ask = async () => exchange('/approvals', { instruction: await sign({ from: other.domain }, { id: made.agent_id, key }), from: other.domain });
      try { expect([(await ask()).status, (await ask()).status]).toEqual([200, 429]); } finally { RATE_LIMITS.exchange_approval.max = normal; }
    });
    it('says when Dana has no passkey yet', async () => {
      const { body } = await exchange('/approvals', { instruction: await sign({ details: BIG }), from: northwind.domain });
      expect((await exchange('/approvals/show', { approval_id: body.page.split('#')[1] })).body.passkey).toBeNull();
    });
    it('closes the question when the instruction runs out', async () => {
      const { passkey } = await setUpPasskey();
      const instruction = await sign({ details: BIG });
      const { body } = await exchange('/approvals', { instruction, from: northwind.domain });
      const id = body.page.split('#')[1];
      const { body: shown } = await exchange('/approvals/show', { approval_id: id });
      await sql(`UPDATE public.exchange_approvals SET expires_at = now() - interval '1 second' WHERE approval_id = $1`, [id]);
      const response = passkey.sign({ challenge: shown.passkey.yes, rpId: shown.passkey.rpId }, { origin: BASE });
      expect(refusal(await exchange('/approvals/answer', { approval_id: id, decision: 'yes', response }))).toEqual([410, 'approval_not_open']);
      await expect(sql(`SELECT public.answer_exchange_approval($1, 'yes', $2, 1, '{}')`, [id, response.id])).rejects.toThrow('approval_not_open');
    });
  });

  describe('the receiving side trusts nothing but the signature', () => {
    const answering = (status: number, body: unknown) => (async () => Response.json(body, { status })) as any;
    it('does not act on an answer that is not signed, not for it, old, or about something else', async () => {
      const instruction = await sign();
      const real = await exchange('/clear', { instruction, from: northwind.domain }, acme.key);
      const replay = (over: object) => outcomeOf(clearAs(acme, instruction, { fetch: answering(200, real.body), ...over }));
      expect(await replay({})).toBe('go');
      expect(await replay({ me: borealis.domain })).toBe('unknown');
      expect(await replay({ from: borealis.domain })).toBe('unknown');
      expect(await replay({ action: 'order.cancel' })).toBe('unknown');
      expect(await replay({ instruction: await sign() })).toBe('unknown');
      expect(await replay({ now: () => Date.now() + 120_000 })).toBe('unknown');
      expect(await replay({ key: newKey().pub })).toBe('unknown');
      expect(await replay({ fetch: answering(200, { clearing: 'x' }) })).toBe('unknown');
      expect(await replay({ fetch: answering(500, { type: 'x/go' }) })).toBe('unknown');
      expect(await replay({ fetch: answering(429, { type: 'x/too_many_requests' }) })).toBe('unknown');
      expect(await replay({ fetch: async () => { throw new Error('offline'); } })).toBe('unknown');
      // A signed record looks alike but is not permission to act.
      const { body } = await exchange('/record', { clearing_id: decodeJwt(real.body.clearing).jti }, acme.key);
      expect(await replay({ fetch: answering(200, { clearing: body.record }) })).toBe('unknown');
    });
  });

  describe('the example', () => {
    /** The network between the example and the service. `lose` drops the answer to the next call whose address ends so. */
    const network = { lose: '', calls: [] as string[] };
    const over = (async (url: string, init: any = {}) => {
      const { pathname, search } = new URL(url);
      network.calls.push(pathname);
      const response = await web(init.method ?? 'GET', pathname + search, init.body ? JSON.parse(init.body) : undefined, init.headers?.authorization?.slice(7));
      if (network.lose && pathname.endsWith(network.lose)) { network.lose = ''; throw new Error('connection lost'); }
      return response;
    }) as any;
    const EX = `${BASE}/api/v1/exchange`;
    const ORDER = { items: '12 × oak chair', total: { amount: '1200.00', currency: 'USD' }, deliver_by: '2027-02-01' };
    const desk = async (company: Company, prefix: string) => {
      const book = memoryBook(prefix);
      const { body } = await post('/keys', { kind: 'payment_system' }, company.key);
      return { book, place: createOrderDesk({ exchange: EX, key: signingKey, systemKey: body.api_key, me: company.domain, customers: new Map([['northwind-key', northwind.domain]]), book, fetch: over }) };
    };
    const buyer = (from: Agent, askPerson: (page: string) => Promise<void> = async () => { throw new Error('nobody should be asked'); }) =>
      createBuyingAgent({ exchange: EX, agentId: from.id, key: from.key, me: northwind.domain, askPerson, fetch: over, pollMs: 1 });

    it('places one order, however many agents try, at however many sellers', async () => {
      const [a, b] = [await desk(acme, 'A'), await desk(borealis, 'B')];
      const second = await addAgent('Helpdesk agent');
      expect(await readTerms({ exchange: EX, company: acme.domain, fetch: over })).toMatchObject([{ action: ACTION, fields: FIELDS }]);
      const sendTo = (d: typeof a) => (instruction: string) => d.place('northwind-key', instruction);
      expect(await buyer(agent)({ to: acme.domain, job: 'PO-1', details: ORDER, send: sendTo(a) })).toEqual({ status: 201, order: 'A-1' });
      expect(await buyer(second)({ to: acme.domain, job: 'PO-1', details: ORDER, send: sendTo(a) })).toEqual({ status: 200, order: 'A-1' });
      expect(await buyer(second)({ to: borealis.domain, job: 'PO-1', details: ORDER, send: sendTo(b) })).toMatchObject({ status: 409, error: 'job_already_taken' });
      expect([a.book.orders.length, b.book.orders.length]).toEqual([1, 0]);
      expect(a.book.orders[0]).toMatchObject({ purchaseOrder: 'PO-1', items: ORDER.items, orderedBy: 'Buying agent for Dana Reyes' });
      expect(await a.place('stranger', 'x')).toEqual({ status: 401, error: 'unknown_customer' });
    });
    it.each(['/clear', '/outcome'])('still has one order after the answer to %s is lost', async (lose) => {
      const a = await desk(acme, 'A');
      const instruction = await sign({ details: ORDER });
      network.lose = lose;
      const first = await a.place('northwind-key', instruction);
      expect(first).toEqual(lose === '/clear' ? { status: 503, error: 'ask_again' } : { status: 201, order: 'A-1' });
      expect(await a.place('northwind-key', instruction)).toMatchObject(lose === '/clear' ? { status: 409, error: 'job_already_taken' } : { status: 200, order: 'A-1' });
      expect(a.book.orders.length).toBe(lose === '/clear' ? 0 : 1);
    });
    it('recovers by itself from a lost answer, once the clearing is surely over', async () => {
      const a = await desk(acme, 'A');
      const instruction = await sign({ details: ORDER });
      const ago = (minutes: number) => sql(`UPDATE public.exchange_jobs SET cleared_at = now() - make_interval(mins => $2) WHERE receiver_id = $1`, [acme.id, minutes]);
      network.lose = '/clear';
      await a.place('northwind-key', instruction);
      await ago(9);
      expect(await a.place('northwind-key', instruction)).toMatchObject({ status: 409 });
      await ago(11);
      expect(await a.place('northwind-key', instruction)).toEqual({ status: 503, error: 'ask_again' });
      expect(await a.place('northwind-key', instruction)).toEqual({ status: 201, order: 'A-1' });
      await ago(11);
      expect(await a.place('northwind-key', instruction)).toEqual({ status: 200, order: 'A-1' });
      expect(a.book.orders.length).toBe(1);
    });
    it('does not start an order after the clearing ran out', async () => {
      const book = memoryBook();
      let late = 0;
      const { body } = await post('/keys', { kind: 'payment_system' }, acme.key);
      const place = createOrderDesk({ exchange: EX, key: signingKey, systemKey: body.api_key, me: acme.domain, customers: new Map([['k', northwind.domain]]), book, fetch: over,
        // The machine sleeps between the answer and the order: every look at the clock after the check is later.
        now: () => Date.now() + (network.calls.at(-1)?.endsWith('/clear') && (late += 1) > 1 ? 400_000 : 0) });
      network.calls.length = 0;
      expect(await place('k', await sign({ details: ORDER }))).toEqual({ status: 503, error: 'order_state_unknown' });
      expect(book.orders).toEqual([]);
    });
    it('gets a person to approve, then sends the very same instruction', async () => {
      const a = await desk(acme, 'A');
      const { passkey } = await setUpPasskey();
      const big = { ...ORDER, total: { amount: '9000.00', currency: 'USD' } };
      const answers = (decision: 'yes' | 'no') => async (page: string) => {
        const id = page.split('#')[1];
        const { body: shown } = await exchange('/approvals/show', { approval_id: id });
        expect(shown.means).toBe('place an order');
        await exchange('/approvals/answer', { approval_id: id, decision, response: passkey.sign({ challenge: shown.passkey[decision], rpId: shown.passkey.rpId }, { origin: BASE }) });
      };
      const send = (instruction: string) => a.place('northwind-key', instruction);
      expect(await buyer(agent, answers('yes'))({ to: acme.domain, job: 'PO-1', details: big, send })).toEqual({ status: 201, order: 'A-1' });
      expect(await buyer(agent, answers('no'))({ to: acme.domain, job: 'PO-2', details: big, send })).toMatchObject({ error: 'person_refused' });
      expect(a.book.orders.length).toBe(1);
    });
    it('writes nothing after Dana has left', async () => {
      const a = await desk(acme, 'A');
      dana.status = 'DEPROVISIONED';
      expect(await a.place('northwind-key', await sign({ details: ORDER }))).toMatchObject({ status: 409, error: 'may_not_act' });
      expect(a.book.orders).toEqual([]);
    });
    it('says it does not know when its own order book fails, and frees nothing', async () => {
      const a = await desk(acme, 'A');
      a.book.write = async () => { throw new Error('disk full'); };
      expect(await a.place('northwind-key', await sign({ details: ORDER }))).toEqual({ status: 503, error: 'order_state_unknown' });
      expect(await sql('SELECT state FROM public.exchange_jobs WHERE receiver_id = $1', [acme.id])).toEqual([{ state: 'unknown' }]);
      expect(await outcomeOf(clearAs(borealis, await sign({ to: borealis.domain })))).toBe('job_already_taken');
    });
  });

  describe('storage', () => {
    it('keeps other companies out of the account view', async () => {
      const { id } = await go(acme, await sign());
      const view = async (c: Company) => (await web('GET', '/api/v1/exchange/account', undefined, c.key)).json();
      const [mine, theirs, neither] = [await view(northwind), await view(acme), await view(borealis)];
      expect([mine.sent.length, mine.received.length, mine.agents.length]).toEqual([1, 0, 1]);
      expect([theirs.sent.length, theirs.received[0].clearing_id, theirs.agents.length]).toEqual([0, id, 0]);
      expect([neither.sent.length, neither.received.length]).toEqual([0, 0]);
    });
    it('lets the application read the tables and change nothing directly', async () => {
      for (const table of ['exchange_terms', 'exchange_agents', 'company_passkey_invites', 'company_passkeys', 'exchange_approvals', 'exchange_jobs']) {
        expect(await sql(`SELECT has_table_privilege('service_role', 'public.${table}', 'SELECT') AS r, has_table_privilege('service_role', 'public.${table}', 'INSERT, UPDATE, DELETE, TRUNCATE') AS w,
          has_table_privilege('anon', 'public.${table}', 'SELECT') OR has_table_privilege('authenticated', 'public.${table}', 'SELECT') AS o`)).toEqual([{ r: true, w: false, o: false }]);
      }
      const names = ['set_exchange_terms', 'end_exchange_terms', 'add_exchange_agent', 'invite_company_passkey', 'register_company_passkey', 'ask_exchange_approval', 'answer_exchange_approval', 'clear_exchange_job', 'report_exchange_job', 'release_exchange_job'];
      expect(await sql(`SELECT count(*)::int AS n, bool_and(has_function_privilege('service_role', oid, 'EXECUTE')) AS app, bool_or(has_function_privilege('anon', oid, 'EXECUTE') OR has_function_privilege('authenticated', oid, 'EXECUTE')) AS other,
        bool_and(prosecdef AND proconfig @> ARRAY['search_path=""']) AS pinned FROM pg_proc WHERE proname = ANY ($1) AND pronamespace = 'public'::regnamespace`, [names])).toEqual([{ n: 10, app: true, other: false, pinned: true }]);
    });
    // The routes check these first. The database has to hold them too, for two requests at the same moment.
    it('holds every rule in the database as well', async () => {
      const clear = (over: Record<string, unknown> = {}) => {
        const at = { action: ACTION, job: 'DB-1', hash: 'sha256:none', person: false, ...over };
        return sql(`SELECT public.clear_exchange_job($1, $2, $3, $4, '{}', 'h', 'i', $5, $6, now()) AS r`, [acme.id, agent.id, at.action, at.job, at.hash, at.person]);
      };
      await expect(clear({ action: 'order.cancel' })).rejects.toThrow('may_not_act');
      await expect(clear({ person: true })).rejects.toThrow('person_must_approve');
      expect((await clear())[0].r.taken).toBe(false);

      const hash = (secret: string) => `sha256:${crypto.createHash('sha256').update(secret).digest('hex')}`;
      const enrol = (secret: string, id: string) => sql(`SELECT public.register_company_passkey($1, $2, 'k', 0)`, [hash(secret), id]);
      const invite = async () => (await exchange('/passkeys/invite', { email: dana.login }, northwind.key)).body.url.split('#')[1] as string;
      const [one, two, three] = [await invite(), await invite(), await invite()];
      await enrol(one, `${one}-id`);
      await expect(enrol(one, `${one}-again`)).rejects.toThrow('invite_not_usable');
      const asked = (await exchange('/approvals', { instruction: await sign({ details: BIG }), from: northwind.domain })).body.page.split('#')[1];
      const say = (decision: string, id: string) => sql(`SELECT public.answer_exchange_approval($1, $2, $3, 1, '{}')`, [asked, decision, id]);
      await enrol(two, `${two}-id`);
      await expect(say('yes', `${one}-id`)).rejects.toThrow('passkey_not_usable');
      await say('no', `${two}-id`);
      await expect(say('yes', `${two}-id`)).rejects.toThrow('approval_already_answered');
      // Somebody new has the address now. The link that was made for Dana must not enrol them.
      await sql(`UPDATE public.company_people SET directory_user_id = 'somebody-new' WHERE organization_id = $1 AND subject_ref = $2`, [northwind.id, dana.login]);
      await expect(enrol(three, `${three}-id`)).rejects.toThrow('invite_not_usable');
    });
    it('writes down every step', async () => {
      const { passkey } = await setUpPasskey();
      const instruction = await sign();
      await decide(instruction, passkey, 'yes');
      await report(acme, (await go(acme, instruction)).id, 'done');
      const events = (await sql(`SELECT event_type FROM public.audit_events WHERE actor_id = ANY ($1) AND (event_type LIKE 'exchange.%' OR event_type LIKE 'company.passkey.%')`, [[northwind.id, acme.id]])).map((r) => r.event_type);
      expect(new Set(events)).toEqual(new Set(['exchange.terms.set', 'exchange.agent.added', 'company.passkey.invited', 'company.passkey.registered', 'exchange.approval.asked', 'exchange.approval.answered', 'exchange.job.cleared', 'exchange.job.reported']));
    });
    it('never returns a private key', () => { expect(everything.join('\n')).not.toMatch(/"d":|epenc:|PRIVATE KEY/); });
  });
});
