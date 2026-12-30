// SPDX-License-Identifier: Apache-2.0
/**
 * Orders sent as a link. Northwind's agent orders from Arden and Birch, two
 * suppliers that have no account here. Real PostgreSQL and the real routes.
 *
 * Skipped unless INTEGRATION_POSTGRES=1. See ./helpers/company-service.
 */
import crypto from 'node:crypto';
import { createLocalJWKSet, decodeJwt, jwtVerify } from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  BASE, closeDatabase, connect, knobs, dns, fresh, openDatabase, person, post, publish, RATE_LIMITS, refusal, signUp, sql, suite, unpublish, web, world, type Company,
} from './helpers/company-service.js';
import type { PretendPerson } from './helpers/pretend-directories.js';
import { readInstruction, signInstruction } from '../lib/exchange/instruction.js';
import { createOrderLinks } from '../examples/agent-exchange/agent.mjs';
import { enrollingPasskey } from './helpers/enrolling-passkey.js';

const FIELDS = { items: { type: 'text', label: 'Items' }, deliver_by: { type: 'date', label: 'Deliver by' } } as const;
const DETAILS = { items: '40 × oak chair', deliver_by: '2027-02-01' };
const usd = (amount: string) => ({ amount, currency: 'USD' });
process.env.WEBAUTHN_ORIGIN = BASE;
process.env.WEBAUTHN_RP_ID = new URL(BASE).hostname;

const exchange = (path: string, body: unknown, key?: string) => post(path, body, key, 'exchange');
let northwind: Company; let dana: PretendPerson; let danaCan: string; let connected: any;
let arden: string; let birch: string;
interface Agent { id: string; key: any; of: Company }
let agent: Agent;

async function addAgent(of: Company, authority: string, rule: unknown = { over: usd('5000') }): Promise<Agent> {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const { status, body } = await exchange('/agents', { person_authority_id: authority, agent: 'Buying agent', public_key: publicKey.export({ format: 'jwk' }), person: rule }, of.key);
  expect(status).toBe(201);
  return { id: body.agent_id, key: privateKey.export({ format: 'jwk' }), of };
}
/** A company with one connected person and one agent. */
async function buyer(name: string, domain?: string) {
  const company = await signUp(name, domain);
  const who = person(company, 'dana', 'Dana Reyes');
  const connected = await connect(company, 'okta', [who]);
  await connected.finish();
  const authority = (await post('/people', { directory_id: connected.id, email: who.login, action: 'order.place' }, company.key)).body.authority_id;
  return { company, who, connected, authority, agent: await addAgent(company, authority) };
}
const sign = (over: Record<string, any> = {}, by = agent) => signInstruction({
  key: by.key, agentId: by.id, from: by.of.domain, to: arden, action: 'order.place', job: 'PO-7', details: DETAILS, fields: FIELDS, total: usd('1200'), link: true, ...over,
} as any);
const ask = (instruction: string, by = agent, fields: unknown = FIELDS) => exchange('/orders', { instruction, fields, from: by.of.domain });
/** Offers an order and returns what the supplier gets: the part after the #. */
async function offered(over: Record<string, any> = {}, by = agent) {
  const instruction = await sign(over, by);
  const { status, body } = await ask(instruction, by);
  expect([status, body.state]).toEqual([200, 'waiting']);
  expect(body.page.startsWith(`${BASE}/order#`)).toBe(true);
  return { instruction, link: body.page.split('#')[1] as string, id: body.page.split('#')[1].split('.')[0] as string };
}
const show = (link: string, company = northwind.domain) => exchange('/orders/show', { link, company });
const accept = (link: string, over: Record<string, unknown> = {}) => exchange('/orders/answer', { link, company: northwind.domain, answer: 'accept', name: 'Sam Ortiz', ...over });
const decline = (link: string) => exchange('/orders/answer', { link, company: northwind.domain, answer: 'decline' });
const jobs = () => sql('SELECT job, state, receiver_domain, receiver_id, accepted_by FROM public.exchange_jobs WHERE sender_domain = $1 ORDER BY cleared_at', [northwind.domain]);
const later = async <T>(ms: number, work: () => Promise<T>): Promise<T> => {
  const real = Date.now;
  const clock = vi.spyOn(Date, 'now').mockImplementation(() => real() + ms);
  try { return await work(); } finally { clock.mockRestore(); }
};
/** `by`: the passkey that has to confirm this one, when the company has some already. */
async function passkeyFor(company: Company, who: PretendPerson, by?: any) {
  const { body: { url } } = await exchange('/passkeys/invite', { email: who.login }, company.key);
  const invite = url.split('#')[1];
  const { body: { options } } = await exchange('/passkeys/show', { invite });
  const passkey = enrollingPasskey();
  const response = passkey.create({ challenge: options.challenge, rpId: options.rp.id, origin: BASE });
  const answer = await exchange('/passkeys/register', { invite, response });
  if (!by) expect(answer.status).toBe(200);
  else {
    const { challenge, rpId } = answer.body.confirm;
    expect((await exchange('/passkeys/register', { invite, response, confirmation: by.sign({ challenge, rpId }, { origin: BASE }) })).status).toBe(200);
  }
  return passkey;
}
async function decide(page: string, passkey: any, decision: 'yes' | 'no') {
  const id = page.split('#')[1];
  const { body } = await exchange('/approvals/show', { approval_id: id });
  const response = passkey.sign({ challenge: body.passkey[decision], rpId: body.passkey.rpId }, { origin: BASE });
  expect((await exchange('/approvals/answer', { approval_id: id, decision, response })).status).toBe(200);
  return body;
}

/** A company that takes orders from agents with its own system. */
async function seller(name: string, rule: unknown = 'never') {
  const company = await signUp(name);
  await exchange('/terms', { action: 'order.place', fields: FIELDS, person: rule }, company.key);
  return company;
}
const clear = async (by: Company, over: Record<string, any> = {}) => exchange('/clear', { from: northwind.domain, instruction: await sign({ to: by.domain, link: false, ...over }) }, by.key);
const report = (by: Company, clearing: string, outcome: string) => exchange('/outcome', { clearing_id: decodeJwt(clearing).jti, outcome }, by.key);
const lookUp = async (order: string, by = northwind) => exchange('/record', { order }, (await post('/keys', { kind: 'payment_system' }, by.key)).body.api_key);

suite('an order for a company with no account', () => {
  beforeAll(() => openDatabase('ep_company_orders_test'), 60_000);
  afterAll(closeDatabase);
  beforeEach(async () => {
    fresh();
    const made = await buyer('Northwind');
    ({ company: northwind, who: dana, authority: danaCan, agent, connected } = made);
    [arden, birch] = ['arden', 'birch'].map((name) => `${name}${crypto.randomBytes(4).toString('hex')}.example`);
  });

  describe('from the link to a confirmed order', () => {
    it('shows the order, accepts it without a key, and gives both companies the same record', async () => {
      const { instruction, link } = await offered();
      const { status, body } = await show(link);
      expect(status).toBe(200);
      expect(body).toEqual({
        state: 'waiting', from: northwind.domain, since: expect.any(String), to: arden, agent: 'Buying agent', person: 'Dana Reyes', approved_at: null, passkey: null, job: 'PO-7', total: usd('1200'),
        expires_at: expect.any(String), details: [{ label: 'Items', value: DETAILS.items }, { label: 'Deliver by', value: DETAILS.deliver_by }],
      });
      expect(await jobs()).toEqual([]); // Looking takes nothing.

      const { body: { state, accepted } } = await accept(link, { reference: 'SO-88' });
      expect(state).toBe('accepted');
      expect(accepted).toMatchObject({ accepted_by: 'Sam Ortiz', reference: 'SO-88' });
      expect(Math.abs(Date.parse(accepted.confirmed_at) - Date.now())).toBeLessThan(10_000);
      expect(await jobs()).toEqual([{ job: 'PO-7', state: 'done', receiver_domain: arden, receiver_id: null, accepted_by: 'Sam Ortiz' }]);

      const { keys } = await (await web('GET', '/api/v1/standing/jwks')).json();
      const { payload } = await jwtVerify(accepted.record, createLocalJWKSet({ keys }), { issuer: `${BASE}/api/v1/exchange`, subject: accepted.confirmation });
      expect(payload).toMatchObject({ job: 'PO-7', to: arden, outcome: 'done', reference: 'SO-88', accepted_through_link_by: 'Sam Ortiz', total: usd('1200'), from: { company: northwind.domain, person: { name: 'Dana Reyes' } } });
      expect(JSON.stringify(payload.from)).not.toContain('@'); // A link can be passed on.
      // The supplier can prove what the agent signed without us.
      expect(await readInstruction(payload.signed_instruction as string, payload.agent_key as any, { from: northwind.domain, to: arden })).toMatchObject({ job: 'PO-7', details: DETAILS });

      expect((await ask(instruction)).body).toEqual({ state: 'accepted', to: arden, confirmation: accepted.confirmation, accepted_at: accepted.accepted_at, typed: { name: 'Sam Ortiz', reference: 'SO-88' } });
      const { body: { record } } = await exchange('/record', { clearing_id: accepted.confirmation }, northwind.key);
      expect(decodeJwt(record)).toMatchObject({ sub: accepted.confirmation, accepted_through_link_by: 'Sam Ortiz' });
    });
    it('finds the same acceptance again when the reply was lost, and never says that a second reader has the order', async () => {
      const { link } = await offered();
      const first = await accept(link);
      expect(first.body).not.toHaveProperty('before');
      const again = await accept(link, { name: 'Somebody Else' });
      expect(again.body.before).toBe(true);
      expect(again.body.accepted).toMatchObject({ confirmation: first.body.accepted.confirmation, accepted_by: 'Sam Ortiz' });
      expect((await show(link)).body).toMatchObject({ state: 'accepted', accepted: { confirmation: first.body.accepted.confirmation } });
      // Also in the database, for two requests that both read "waiting".
      const [{ r }] = await sql(`SELECT public.accept_exchange_order($1, 'Third', NULL, FALSE, now()) AS r`, [link.split('.')[0]]);
      expect(r).toEqual({ clearing_id: first.body.accepted.confirmation, before: true });
      expect(await jobs()).toHaveLength(1);
    });
    it('tells the agent about an acceptance after the order has run out', async () => {
      const { instruction, link } = await offered({ lifetimeSeconds: 3600 });
      await accept(link);
      expect((await later(2 * 3_600_000, () => ask(instruction))).body.state).toBe('accepted');
      expect((await later(2 * 3_600_000, () => show(link))).body.state).toBe('accepted');
    });
    it('gives the agent the same link when it asks again, at no cost', async () => {
      const normal = RATE_LIMITS.exchange_question.max;
      const { instruction, link } = await offered();
      RATE_LIMITS.exchange_question.max = 1;
      try { for (let i = 0; i < 3; i += 1) expect((await ask(instruction)).body.page.split('#')[1]).toBe(link); } finally { RATE_LIMITS.exchange_question.max = normal; }
      expect(await sql('SELECT count(*)::int AS n FROM public.exchange_orders WHERE organization_id = $1', [northwind.id])).toEqual([{ n: 1 }]);
    });
    it('works for the agent in the example, a person and two suppliers', async () => {
      const passkey = await passkeyFor(northwind, dana);
      const outbox: Record<string, string> = {};
      const offer = createOrderLinks({
        exchange: `${BASE}/api/v1/exchange`, agentId: agent.id, key: agent.key, me: northwind.domain, pollMs: 5,
        askPerson: async (page: string) => { await decide(page, passkey, 'yes'); },
        fetch: (async (url: string, init: any) => web('POST', new URL(url).pathname, JSON.parse(init.body))) as any,
      });
      const order = (to: string) => offer({ to, job: 'PO-9', fields: FIELDS, details: DETAILS, total: usd('9000'), sendLink: async (page: string) => {
        outbox[to] = page.split('#')[1];
        if (Object.keys(outbox).length === 2) { await accept(outbox[birch]); expect(refusal(await accept(outbox[arden]))).toEqual([409, 'order_taken']); }
      } });
      expect(await Promise.all([order(arden), order(birch)])).toMatchObject([{ state: 'taken', to: birch, outcome: 'done' }, { state: 'accepted', to: birch, typed: { name: 'Sam Ortiz' } }]);
      expect(await jobs()).toMatchObject([{ job: 'PO-9', receiver_domain: birch }]);
    });
  });

  describe('the agent in the example', () => {
    const run = async (answers: (() => Response | Promise<Response>)[], lifetimeSeconds = 3600, step = 0) => {
      let clock = Date.now(); let calls = 0; const sent: string[] = [];
      const offer = createOrderLinks({
        exchange: 'https://x.example', agentId: agent.id, key: agent.key, me: northwind.domain, pollMs: 0, askPerson: async () => {}, now: () => (clock += step),
        fetch: (async () => { calls += 1; return answers[Math.min(calls, answers.length) - 1](); }) as any,
      });
      return { answer: await offer({ to: arden, job: 'PO-1', fields: FIELDS, details: DETAILS, total: usd('1'), lifetimeSeconds, sendLink: async (link: string) => { sent.push(link); } }), calls, sent };
    };
    it('asks again after trouble, sends the link once, and passes on a refusal', async () => {
      const waiting = () => Response.json({ state: 'waiting', page: 'https://x.example/order#1' });
      const { answer, calls, sent } = await run([
        () => { throw new Error('network'); }, () => Response.json({ type: 'https://e/errors/temporarily_unavailable' }, { status: 503 }), () => Response.json({ type: 'https://e/errors/rate_limited' }, { status: 429 }),
        () => new Response('<html>', { status: 502 }), waiting, waiting, () => Response.json({ state: 'accepted', confirmation: '1' }),
      ]);
      expect([answer.state, calls, sent]).toEqual(['accepted', 7, ['https://x.example/order#1']]);
      expect((await run([() => Response.json({ type: 'https://e/errors/job_already_taken' }, { status: 409 })])).answer).toEqual({ state: 'refused', error: 'job_already_taken' });
    });
    it('says that it does not know when nobody answers it, and never that the order is over', async () => {
      expect((await run([() => { throw new Error('network'); }], 60, 120_000)).answer).toEqual({ state: 'unknown' });
    });
  });

  describe('who sent it', () => {
    it('refuses an order from a company with a name that looks alike, and does not say who sent it', async () => {
      const fake = await buyer('Fake', `northwind-corp${crypto.randomBytes(3).toString('hex')}.example`);
      const { link } = await offered({}, fake.agent);
      for (const answer of [await show(link), await accept(link), await decline(link)]) {
        expect(refusal(answer)).toEqual([409, 'different_buyer']);
        expect(JSON.stringify(answer.body)).not.toContain(fake.company.domain);
      }
      expect((await show(link, fake.company.domain)).body.from).toBe(fake.company.domain);
      expect(await sql('SELECT state FROM public.exchange_orders WHERE organization_id = $1', [fake.company.id])).toEqual([{ state: 'waiting' }]);
    });
    it('takes the address however the supplier keeps it, and nothing that is not one', async () => {
      const { link } = await offered();
      expect((await show(link, ` WWW.${northwind.domain.toUpperCase()} `)).status).toBe(200);
      for (const company of ['Northwind', '', undefined, 7, `${northwind.domain}/order`]) expect(refusal(await exchange('/orders/show', { link, company }))).toEqual([400, 'invalid_domain']);
    });
    it('opens for the whole link only', async () => {
      const [one, two] = [await offered(), await offered({ job: 'PO-8' })];
      const secret = one.link.split('.')[1];
      const changed = `${secret.slice(0, -2)}${secret.at(-2) === 'A' ? 'B' : 'A'}${secret.at(-1)}`;
      for (const link of [`${one.id}.${changed}`, `${two.id}.${secret}`, `${crypto.randomUUID()}.${secret}`, one.id, `${one.id}.`, '', undefined, 7]) {
        for (const answer of [await exchange('/orders/show', { link, company: northwind.domain }), await exchange('/orders/answer', { link, company: northwind.domain, answer: 'accept', name: 'X' })]) {
          expect(refusal(answer)).toEqual([404, 'order_not_found']);
        }
      }
      // Reading our database is not enough to accept an order.
      expect(JSON.stringify(await sql('SELECT * FROM public.exchange_orders WHERE order_id = $1', [one.id]))).not.toContain(secret);
      const key = process.env.EP_SECRET_KEY;
      process.env.EP_SECRET_KEY = '1'.repeat(64);
      try { expect(refusal(await show(one.link))).toEqual([404, 'order_not_found']); } finally { process.env.EP_SECRET_KEY = key; }
    });
  });

  describe('one order, once', () => {
    it('gives it to the first supplier that accepts', async () => {
      const [toArden, toBirch] = [await offered(), await offered({ to: birch, job: 'po-7' })];
      expect((await accept(toBirch.link)).body.state).toBe('accepted');
      expect(refusal(await accept(toArden.link))).toEqual([409, 'order_taken']);
      expect((await show(toArden.link)).body.state).toBe('taken');
      expect(await jobs()).toMatchObject([{ receiver_domain: birch }]);
      const [{ clearing_id: confirmation }] = await sql('SELECT clearing_id FROM public.exchange_jobs WHERE sender_domain = $1', [northwind.domain]);
      const went = { state: 'taken', to: birch, clearing_id: confirmation, outcome: 'done' };
      expect((await ask(toArden.instruction)).body).toEqual(went);
      expect((await later(8 * 86_400_000, () => ask(toArden.instruction))).body).toEqual(went); // And not "expired".
      // An agent that started afresh and signed the same job again.
      expect((await ask(await sign({ to: birch })))).toMatchObject({ status: 200, body: went });
      await post('/people/end', { authority_id: agent.id }, northwind.key);
      expect((await ask(toArden.instruction)).body).toEqual({ state: 'taken' }); // Where it went is not for an agent that has ended.
    });
    it('notices when somebody else accepts between the first look and the last step', async () => {
      const [toArden, toBirch] = [await offered(), await offered({ to: birch })];
      const during = async (id: string, reader: string) => {
        let done = false;
        knobs.beforeRead = async (table: string) => {
          if (table !== 'exchange_agents' || done) return;
          done = true;
          await sql(`SELECT public.accept_exchange_order($1, 'First', NULL, FALSE, now())`, [id]);
        };
        try { return await accept(reader, { name: 'Second' }); } finally { knobs.beforeRead = null; }
      };
      expect(refusal(await during(toBirch.id, toArden.link))).toEqual([409, 'order_taken']);
      const same = await offered({ job: 'PO-8' });
      expect((await during(same.id, same.link)).body).toMatchObject({ state: 'accepted', before: true, accepted: { accepted_by: 'First' } });
      expect(await jobs()).toHaveLength(2);
    });
    it('tells another account at the same domain only that the job has gone', async () => {
      const second = await buyer('Northwind too', northwind.domain);
      await accept((await offered()).link);
      expect((await ask(await sign({ to: birch }, second.agent), second.agent)).body).toEqual({ state: 'taken' });
    });
    it('replaces an earlier offer to the same supplier for the same number', async () => {
      const [old, toBirch] = [await offered({ total: usd('4000') }), await offered({ to: birch })];
      const now = await offered({ total: usd('400'), job: 'po-7' });
      expect(refusal(await accept(old.link))).toEqual([410, 'order_not_open']);
      expect((await ask(old.instruction)).body).toEqual({ state: 'replaced' });
      expect((await show(old.link)).body.state).toBe('replaced');
      expect((await show(toBirch.link)).body.state).toBe('waiting');
      expect((decodeJwt((await accept(now.link)).body.accepted.record) as any).total).toEqual(usd('400'));
      await ask(await sign({ total: usd('300') }));
      expect((await show(now.link)).body.state).toBe('accepted');
    });
    it('goes by the offer that was signed last, whichever arrives last', async () => {
      const late = await sign({ total: usd('4000'), now: () => Date.now() - 20_000 });
      const { link } = await offered({ total: usd('400') });
      expect((await ask(late)).body).toEqual({ state: 'replaced' });
      expect((await show(link)).body.state).toBe('waiting');
      // Two that arrive together: the database keeps one.
      await expect(sql(`INSERT INTO public.exchange_orders (organization_id, authority_id, receiver_domain, job, fields, total, details, details_hash, instruction, instruction_hash, signed_at, expires_at)
        SELECT organization_id, authority_id, receiver_domain, 'po-7', fields, total, details, details_hash, instruction, instruction_hash || 'x', signed_at, expires_at FROM public.exchange_orders WHERE order_id = $1`, [link.split('.')[0]])).rejects.toThrow('exchange_orders_one_offer');
    });
    it('never takes an acceptance saved at that moment for somebody else’s', async () => {
      const { instruction, link, id } = await offered();
      let done = false;
      // After the order was read, and before anything else.
      knobs.beforeRead = async (table: string) => {
        if (table !== 'company_accounts' || done) return;
        done = true;
        await sql(`SELECT public.accept_exchange_order($1, 'Sam Ortiz', NULL, FALSE, now())`, [id]);
      };
      try { expect((await accept(link)).body).toMatchObject({ state: 'accepted', before: true }); } finally { knobs.beforeRead = null; }
      expect(done).toBe(true);
      expect((await ask(instruction)).body.state).toBe('accepted');
    });
    it('says that the number was given back, and by itself never that its own company did it', async () => {
      const acme = await seller('Acme');
      const early = { now: () => Date.now() - 5_000 };
      const { instruction, link, id } = await offered(early);
      const { body: { clearing } } = await clear(acme, early);
      await report(acme, clearing, 'not_done');
      expect([(await ask(instruction)).body, (await show(link)).body.state, refusal(await accept(link))]).toEqual([{ state: 'given_back' }, 'given_back', [410, 'order_not_open']]);
      expect(await sql(`SELECT public.accept_exchange_order($1, 'Sam', NULL, FALSE, now()) AS r`, [id])).toEqual([{ r: { state: 'given_back' } }]);
      await accept((await offered({ to: birch, now: () => Date.now() + 2_000 })).link);
      expect((await ask(await sign({ now: () => Date.now() + 3_000 }))).body).toMatchObject({ state: 'taken', to: birch, outcome: 'done' }); // Not Acme, which did not do it.
    });
    it('shares its numbers with companies that do have an account', async () => {
      const acme = await seller('Acme');
      const [one, two] = [await offered({ job: 'A' }), await offered({ job: 'B' })];
      await accept(one.link);
      expect(refusal(await clear(acme, { job: 'A' }))).toEqual([409, 'job_already_taken']);
      expect((await clear(acme, { job: 'B' })).status).toBe(200);
      expect(refusal(await accept(two.link))).toEqual([409, 'order_taken']);
      expect((await ask(two.instruction)).body).toMatchObject({ state: 'taken', to: acme.domain, outcome: 'open' });
    });
    it('cannot be freed or reported otherwise once it is accepted', async () => {
      const { link } = await offered();
      const { body: { accepted: { confirmation } } } = await accept(link);
      await sql(`UPDATE public.exchange_jobs SET cleared_at = now() - interval '1 hour' WHERE clearing_id = $1`, [confirmation]);
      expect(refusal(await exchange('/jobs/release', { action: 'order.place', job: 'PO-7' }, northwind.key))).toEqual([409, 'job_done']);
      expect(refusal(await exchange('/outcome', { clearing_id: confirmation, outcome: 'not_done' }, northwind.key))).toEqual([404, 'job_not_found']);
    });
    it('waits for a company at the same address that has not said what happened', async () => {
      const acme = await seller('Acme');
      const old = await offered({ to: birch, now: () => Date.now() - 50_000 });
      const { body: { clearing } } = await clear(acme, { now: () => Date.now() - 60_000 });
      await sql(`UPDATE public.exchange_jobs SET cleared_at = now() - interval '1 hour' WHERE receiver_id = $1`, [acme.id]);
      expect((await exchange('/jobs/release', { action: 'order.place', job: 'PO-7' }, northwind.key)).status).toBe(200);
      // Offered before the number was given back: that ended it.
      expect(refusal(await accept(old.link))).toEqual([410, 'order_not_open']);
      expect([(await show(old.link)).body.state, (await ask(old.instruction)).body]).toEqual(['given_back', { state: 'given_back' }]);
      await exchange('/terms/end', { action: 'order.place' }, acme.key);
      // Acme may have done it, so its agent hears where to look and gets no link.
      expect((await ask(await sign({ to: acme.domain, now: () => Date.now() + 2_000 }))).body).toMatchObject({ state: 'taken', to: acme.domain, outcome: 'open' });
      const [{ order_id: toAcme }] = await sql(`SELECT order_id FROM public.exchange_orders WHERE receiver_domain = $1`, [acme.domain]);
      expect(await sql(`SELECT public.accept_exchange_order($1, 'Sam', NULL, FALSE, now()) AS r`, [toAcme])).toEqual([{ r: { state: 'taken' } }]);
      expect((await report(acme, clearing, 'not_done')).status).toBe(200);
      expect((await accept((await offered({ to: birch, now: () => Date.now() + 4_000 })).link)).body.state).toBe('accepted');
    });
  });

  describe('an order that did not go out as a link', () => {
    it('cannot be made into one by somebody who saw it, nor the other way round', async () => {
      const acme = await seller('Acme');
      expect(refusal(await ask(await sign({ to: acme.domain, link: false })))).toEqual([400, 'invalid_request']);
      await exchange('/terms/end', { action: 'order.place' }, acme.key);
      expect(refusal(await ask(await sign({ to: acme.domain, link: false })))).toEqual([400, 'invalid_request']);
      const { instruction } = await offered({ to: acme.domain });
      await exchange('/terms', { action: 'order.place', fields: FIELDS, person: 'never' }, acme.key);
      expect(refusal(await exchange('/clear', { from: northwind.domain, instruction }, acme.key))).toEqual([409, 'sent_as_link']);
      expect(await jobs()).toEqual([]);
    });
    it('is what a supplier with its own rules gets, so a link is no way around them', async () => {
      const acme = await seller('Acme', 'always');
      expect(refusal(await ask(await sign({ to: acme.domain })))).toEqual([409, 'takes_orders_here']);
      expect(refusal(await clear(acme))).toEqual([409, 'person_must_approve']);
    });
  });

  describe('whether it still holds', () => {
    it.each([
      ['Dana was shut off', () => { dana.status = 'SUSPENDED'; }],
      ['the DNS record for the account was removed', () => unpublish(`_emilia.${northwind.domain}`, 'emilia-domain-proof=')],
      ['the DNS record for the directory was removed', () => unpublish(`_emilia.${northwind.domain}`, 'emilia-directory=')],
      ['the agent was ended', () => post('/people/end', { authority_id: agent.id }, northwind.key)],
      ['Dana’s permission was ended', () => post('/people/end', { authority_id: danaCan }, northwind.key)],
    ])('accepts nothing when %s', async (_why, change) => {
      const { link } = await offered();
      await change();
      expect(refusal(await accept(link))).toEqual([409, 'may_not_act']);
      expect(await jobs()).toEqual([]);
    });
    it('accepts nothing while the directory cannot be reached, and works afterwards', async () => {
      const { link } = await offered();
      const records = dns.get(`_emilia.${northwind.domain}`)!;
      dns.set(`_emilia.${northwind.domain}`, 'ESERVFAIL');
      expect(refusal(await accept(link))).toEqual([503, 'temporarily_unavailable']);
      dns.set(`_emilia.${northwind.domain}`, records);
      world.state.fail = { match: /okta\.com/, status: 500 };
      expect(refusal(await accept(link))).toEqual([503, 'temporarily_unavailable']);
      expect(await jobs()).toEqual([]);
      world.state.fail = null;
      expect((await accept(link)).body.state).toBe('accepted');
    });
    it('says nothing about Dana, and asks nobody, once the order is over', async () => {
      const [ranOut, lost, won] = [await offered({ job: 'PO-8' }), await offered(), await offered({ to: birch })];
      await sql(`UPDATE public.exchange_orders SET expires_at = now() - interval '200 days' WHERE order_id = $1`, [ranOut.id]);
      await accept(won.link);
      const asked = world.asked.length;
      for (const status of ['ACTIVE', 'SUSPENDED']) {
        dana.status = status;
        expect([refusal(await accept(ranOut.link))[1], refusal(await accept(lost.link))[1]]).toEqual(['order_not_open', 'order_taken']);
      }
      expect(world.asked.length).toBe(asked);
    });
    it('does not say that nothing happened when it cannot know', async () => {
      const { link } = await offered();
      let broken = false;
      knobs.beforeRead = async (table: string) => { if (table === 'exchange_jobs') { broken = true; throw new Error('connection reset'); } };
      const reply = await accept(link);
      knobs.beforeRead = null;
      expect([broken, refusal(reply), reply.body.detail]).toEqual([true, [503, 'temporarily_unavailable'], 'We cannot tell whether your answer was saved. Try again to find out.']);
      expect((await accept(link)).body).toMatchObject({ state: 'accepted', before: true, accepted: { accepted_by: 'Sam Ortiz' } });
    });
    it('asks nobody when it only shows the order', async () => {
      const { link } = await offered();
      const before = world.asked.length;
      await show(link);
      expect(world.asked.length).toBe(before);
    });
    it('checks the agent and the person again in the database', async () => {
      const id = async (job: string) => (await offered({ job })).id;
      const take = (order: string, person = false) => sql(`SELECT public.accept_exchange_order($1, 'Sam', NULL, $2, now())`, [order, person]).then(() => 'accepted', (error) => error.message);
      const [a, b, c, d] = [await id('A'), await id('B'), await id('C'), await id('D')];
      expect(await take(a, true)).toBe('person_must_approve');
      await sql(`UPDATE public.authorities SET action_scopes = '{other}' WHERE authority_id = $1`, [agent.id]);
      expect(await take(a)).toBe('may_not_act');
      await sql(`UPDATE public.authorities SET action_scopes = '{order.place}' WHERE authority_id = $1`, [agent.id]);
      expect(await take(a)).toBe('accepted');
      await sql(`UPDATE public.exchange_orders SET expires_at = now() WHERE order_id = $1`, [b]);
      expect(await take(b)).toBe('order_not_open');
      await sql(`UPDATE public.authorities SET valid_to = now() - interval '1 second' WHERE authority_id = $1`, [danaCan]);
      expect(await take(c)).toBe('may_not_act');
      await sql(`UPDATE public.authorities SET valid_to = now() + interval '1 day' WHERE authority_id = $1`, [danaCan]);
      await post('/people/end', { authority_id: agent.id }, northwind.key);
      expect(await take(d)).toBe('may_not_act');
      expect(await take(crypto.randomUUID())).toBe('order_not_found');
      await sql(`SELECT public.close_exchange_order($1, 'declined', NULL)`, [c]);
      expect(await take(c)).toBe('order_not_open');
      await expect(sql(`SELECT public.close_exchange_order($1, 'withdrawn', NULL)`, [d])).rejects.toThrow('invalid_request');
    });
    it('is off without a signing key', async () => {
      const { link } = await offered();
      delete process.env.EP_STANDING_SIGNING_KEY;
      expect(refusal(await accept(link))).toEqual([503, 'temporarily_unavailable']);
      expect(await jobs()).toEqual([]);
    });
    it('limits the tries for one order, so a link cannot wear out the directory', async () => {
      const normal = RATE_LIMITS.exchange_order.max;
      const [one, two] = [await offered(), await offered({ job: 'PO-8' })];
      dana.status = 'SUSPENDED';
      RATE_LIMITS.exchange_order.max = 1;
      try { expect([refusal(await accept(one.link))[1], refusal(await accept(one.link))[1], refusal(await accept(two.link))[1]]).toEqual(['may_not_act', 'too_many_requests', 'may_not_act']); } finally { RATE_LIMITS.exchange_order.max = normal; }
    });
  });

  describe('when a person has to approve', () => {
    it('gives no link before that, and shows the supplier who approved', async () => {
      const passkey = await passkeyFor(northwind, dana);
      const instruction = await sign({ total: usd('5000.01') });
      const first = (await ask(instruction)).body;
      expect(first).toEqual({ state: 'person_must_approve', approve: expect.stringContaining('/company/approve#'), expires_at: expect.any(String) });
      expect((await ask(instruction)).body).toEqual(first);
      const seen = await decide(first.approve, passkey, 'yes');
      expect(seen).toMatchObject({ to: arden, total: usd('5000.01'), names_by: 'agent', details: [{ label: 'Items' }, { label: 'Deliver by' }] });
      const link = (await ask(instruction)).body.page.split('#')[1];
      expect((await show(link)).body).toMatchObject({ approved_at: expect.any(String), passkey: { since: expect.any(Number), vouched_by: 'company_key' } });
      expect(decodeJwt((await accept(link)).body.accepted.record).approved_at).toEqual(expect.any(Number));
    });
    /** Approved with this passkey. Returns the link. */
    const approvedWith = async (passkey: any, over: Record<string, any> = {}) => {
      const instruction = await sign({ total: usd('6000'), ...over });
      await decide((await ask(instruction)).body.approve, passkey, 'yes');
      return { instruction, link: (await ask(instruction)).body.page.split('#')[1] as string };
    };
    it('names the colleague who confirmed the passkey, and nobody\'s address', async () => {
      const kim = person(northwind, 'kim', 'Kim Osei');
      connected.people.push(kim);
      expect((await post('/people', { directory_id: connected.id, email: kim.login, action: 'order.place' }, northwind.key)).status).toBe(201);
      const { link } = await approvedWith(await passkeyFor(northwind, dana, await passkeyFor(northwind, kim)));
      const seen = await show(link);
      const { body } = await accept(link);
      const passkey = { since: expect.any(Number), vouched_by: 'colleague', confirmed_by: { name: 'Kim Osei' } };
      expect([seen.body.passkey, (decodeJwt(body.accepted.record) as any).passkey]).toEqual([passkey, passkey]);
      expect(JSON.stringify([seen, body, decodeJwt(body.accepted.record)])).not.toContain(kim.login);
    });
    it('is over once the passkey that approved it was ended, for the supplier and for the agent', async () => {
      const passkey = await passkeyFor(northwind, dana);
      const [open, taken] = [await approvedWith(passkey), await approvedWith(passkey, { job: 'PO-8' })];
      expect((await accept(taken.link)).body.state).toBe('accepted');
      expect((await exchange('/passkeys/end', { credential_id: passkey.credential().id }, northwind.key)).status).toBe(200);
      expect((await show(open.link)).body.state).toBe('given_back');
      expect(refusal(await accept(open.link))).toEqual([410, 'order_not_open']);
      expect(refusal(await ask(open.instruction))).toEqual([409, 'approval_ended']);
      // What was accepted stays accepted, and its page says what happened since.
      expect((await show(taken.link)).body).toMatchObject({ state: 'accepted', approved_at: expect.any(String), passkey: { ended_at: expect.any(Number) } });
      expect((await ask(taken.instruction)).body.state).toBe('accepted');
      // The agent signs a new one with the same number.
      expect((await ask(await sign({ total: usd('6000') }))).body.state).toBe('person_must_approve');
    });
    it('asks for an order that says it costs 0, as for one above the limit', async () => {
      for (const amount of ['0', '0.00']) {
        expect((await ask(await sign({ job: `PO-${amount}`, total: usd(amount) }))).body).toMatchObject({ state: 'person_must_approve', approve: expect.stringContaining('/company/approve#') });
      }
    });
    it('ends the order when that person says no', async () => {
      const passkey = await passkeyFor(northwind, dana);
      const instruction = await sign({ total: usd('6000') });
      await decide((await ask(instruction)).body.approve, passkey, 'no');
      expect(refusal(await ask(instruction))).toEqual([409, 'person_refused']);
      const [{ order_id: id }] = await sql('SELECT order_id FROM public.exchange_orders WHERE organization_id = $1', [northwind.id]);
      await expect(sql(`SELECT public.accept_exchange_order($1, 'Sam', NULL, FALSE, now())`, [id])).rejects.toThrow('person_refused');
    });
    it('does not ask about an order that was replaced', async () => {
      const passkey = await passkeyFor(northwind, dana);
      const { approve } = (await ask(await sign({ total: usd('9000') }))).body;
      await offered({ total: usd('900') });
      expect(refusal(await exchange('/approvals/show', { approval_id: approve.split('#')[1] }))).toEqual([410, 'approval_not_open']);
      expect(refusal(await exchange('/approvals/answer', { approval_id: approve.split('#')[1], decision: 'yes', response: passkey.sign({ challenge: 'x', rpId: 'x' }, { origin: BASE }) }))).toEqual([410, 'approval_not_open']);
    });
    it('goes by the rule as it is when the order is accepted', async () => {
      const { instruction, link } = await offered();
      await sql(`UPDATE public.exchange_agents SET person_rule = '"always"' WHERE authority_id = $1`, [agent.id]);
      expect(refusal(await accept(link))).toEqual([409, 'person_must_approve']);
      await decide((await ask(instruction)).body.approve, await passkeyFor(northwind, dana), 'no');
      expect((await show(link)).body).toMatchObject({ state: 'refused', approved_at: null });
      expect(refusal(await accept(link))).toEqual([409, 'person_refused']);
      expect((await (await web('GET', '/api/v1/exchange/account', undefined, northwind.key)).json()).orders).toEqual([]);
      expect(await jobs()).toEqual([]);
    });
  });

  describe('orders that are over', () => {
    it('stays declined, tells the agent, and leaves the number free', async () => {
      const { instruction, link } = await offered();
      expect((await decline(link)).body).toEqual({ state: 'declined' });
      expect((await decline(link)).status).toBe(200);
      expect(refusal(await accept(link))).toEqual([410, 'order_not_open']);
      expect((await show(link)).body.state).toBe('declined');
      expect((await ask(instruction)).body).toEqual({ state: 'declined' });
      expect(refusal(await exchange('/orders/withdraw', { order_id: link.split('.')[0] }, northwind.key))).toEqual([410, 'order_not_open']);
      expect((await accept((await offered({ to: birch })).link)).body.state).toBe('accepted');
    });
    it('can be taken back by the company that sent it, and by nobody else', async () => {
      const { instruction, link, id } = await offered();
      const other = await signUp('Other');
      expect(refusal(await exchange('/orders/withdraw', { order_id: id }, other.key))).toEqual([404, 'order_not_found']);
      expect(refusal(await exchange('/orders/withdraw', { order_id: id }))[0]).toBe(401);
      const { body: { api_key: system } } = await post('/keys', { kind: 'payment_system' }, northwind.key);
      expect(refusal(await exchange('/orders/withdraw', { order_id: id }, system))[0]).toBe(403);
      expect((await exchange('/orders/withdraw', { order_id: id }, northwind.key)).body).toEqual({ state: 'withdrawn' });
      expect(refusal(await accept(link))).toEqual([410, 'order_not_open']);
      expect((await ask(instruction)).body).toEqual({ state: 'withdrawn' });
    });
    it('can no longer be declined or taken back once accepted', async () => {
      const { link, id } = await offered();
      await accept(link);
      expect(refusal(await decline(link))).toEqual([409, 'order_already_accepted']);
      expect(refusal(await exchange('/orders/withdraw', { order_id: id }, northwind.key))).toEqual([409, 'order_already_accepted']);
      expect((await show(link)).body.state).toBe('accepted');
    });
    it('runs out, but is not called over while it could still have been accepted', async () => {
      const { instruction, link } = await offered({ lifetimeSeconds: 3600 });
      expect((await later(3_600_000 + 30_000, () => ask(instruction))).body.state).toBe('waiting');
      expect((await later(3_600_000 + 70_000, () => ask(instruction))).body).toEqual({ state: 'expired' });
      expect((await later(3_600_000 + 70_000, () => show(link))).body.state).toBe('expired');
      await sql('UPDATE public.exchange_orders SET expires_at = now() WHERE organization_id = $1', [northwind.id]);
      expect(refusal(await accept(link))).toEqual([410, 'order_not_open']);
    });
  });

  describe('what an agent can offer', () => {
    it.each([
      ['another kind of work', { action: 'supplier.bank_account.change' }, undefined, [400, 'invalid_request']],
      ['an order without the most it may cost', { total: undefined }, undefined, [409, 'total_missing']],
      ['fields it did not sign', {}, { ...FIELDS, items: { type: 'text', label: 'Gifts' } }, [409, 'fields_not_signed']],
      ['no fields', {}, null, [400, 'invalid_request']],
      ['details that do not fit', { details: { items: 'x' } }, undefined, [409, 'details_do_not_fit']],
      ['an order signed in another way', { link: 'yes' }, undefined, [400, 'instruction_not_valid']],
      ['a detail that shows as nothing', { details: { ...DETAILS, items: '\u3164' } }, undefined, [409, 'details_do_not_fit']],
      ['an order that has run out', { now: () => Date.now() - 86_400_000, lifetimeSeconds: 60 }, undefined, [400, 'instruction_not_valid']],
    ])('refuses %s', async (_what, over, fields, expected) => {
      expect(refusal(await exchange('/orders', { instruction: await sign(over as any), from: northwind.domain, fields: fields === undefined ? FIELDS : fields }))).toEqual(expected);
      expect(await sql('SELECT 1 FROM public.exchange_orders WHERE organization_id = $1', [northwind.id])).toEqual([]);
    });
    it('refuses an order to itself, in another company’s name, or signed by somebody else', async () => {
      expect(refusal(await ask(await sign({ to: northwind.domain })))).toEqual([400, 'invalid_request']);
      expect(refusal(await exchange('/orders', { instruction: await sign(), fields: FIELDS, from: arden }))).toEqual([409, 'different_company']);
      const { privateKey } = crypto.generateKeyPairSync('ed25519');
      expect(refusal(await ask(await sign({ key: privateKey.export({ format: 'jwk' }) })))).toEqual([400, 'instruction_not_valid']);
      const good = await sign();
      const forged = `${good.slice(0, good.lastIndexOf('.'))}.${Buffer.alloc(64).toString('base64url')}`;
      expect(refusal(await ask(forged))).toEqual([400, 'instruction_not_valid']);
      await ask(good);
      expect(refusal(await ask(forged))).toEqual([400, 'instruction_not_valid']); // Also when the real one is known.
    });
    it.each([['an agent that has ended', () => agent.id], ['the agent of a person who has ended', () => danaCan]])('refuses %s', async (_who, which) => {
      const instruction = await sign();
      await post('/people/end', { authority_id: which() }, northwind.key);
      expect(refusal(await ask(instruction))).toEqual([409, 'may_not_act']);
    });
    it('limits how many it can offer', async () => {
      const normal = RATE_LIMITS.exchange_question.max;
      RATE_LIMITS.exchange_question.max = 1;
      try { expect([(await ask(await sign())).status, refusal(await ask(await sign({ to: birch })))[1]]).toEqual([200, 'too_many_requests']); } finally { RATE_LIMITS.exchange_question.max = normal; }
    });
    it('needs a name, and takes nothing hidden in it', async () => {
      const { link } = await offered();
      for (const over of [{ name: '' }, { name: undefined }, { name: 'a\u202Eb' }, { name: '\u3164' }, { reference: '\u2800' }, { name: 'x'.repeat(201) }, { reference: '' }, { reference: 'x'.repeat(201) }, { answer: 'maybe' }]) {
        expect(refusal(await accept(link, over))).toEqual([400, 'invalid_request']);
      }
      expect(await jobs()).toEqual([]);
    });
  });

  describe('what the buying company can say and see', () => {
    it('says in its own DNS that orders count only once confirmed', async () => {
      const rule = async (company = northwind.domain) => { const r = await web('GET', `/api/v1/exchange/orders/rule?company=${company}`); return [r.status, (await r.json()).confirmed_only]; };
      const account = async () => (await (await web('GET', '/api/v1/exchange/account', undefined, northwind.key)).json()).order_rules;
      expect(await rule()).toEqual([200, null]);
      const { now, records } = await account();
      expect(now).toBeNull();
      publish(records.agents.host, records.agents.value);
      expect(await rule(`www.${northwind.domain}`)).toEqual([200, 'agents']);
      publish(records.all.host, records.all.value);
      expect(await rule()).toEqual([200, 'all']);
      expect((await account()).now).toBe('all');
      dns.set(`_emilia.${northwind.domain}`, 'ESERVFAIL');
      expect((await rule())[0]).toBe(503); // Not known is not the same as no rule.
      expect((await account()).now).toBeNull();
      expect((await rule('nonsense'))[0]).toBe(400);
    });
    it('finds who has an order by its number, before it pays', async () => {
      const { body: { api_key: system } } = await post('/keys', { kind: 'payment_system' }, northwind.key);
      const find = (key = system, order = 'po-7') => exchange('/record', { order }, key);
      const { link } = await offered();
      expect(refusal(await find())).toEqual([404, 'order_not_confirmed']);
      await accept(link);
      const { body: { records } } = await find();
      expect(records.map((r: string) => decodeJwt(r))).toMatchObject([{ job: 'PO-7', to: arden, total: usd('1200') }]);
      expect(refusal(await find((await signUp('Other')).key))).toEqual([404, 'order_not_confirmed']);
    });
    it('does not call an order confirmed before the supplier says it was done, and names both when two do', async () => {
      const acme = await seller('Acme');
      const { body: { clearing } } = await clear(acme, { now: () => Date.now() - 60_000 });
      expect(refusal(await lookUp('PO-7'))).toEqual([404, 'order_not_confirmed']);
      await report(acme, clearing, 'unknown');
      expect(refusal(await lookUp('PO-7'))).toEqual([404, 'order_not_confirmed']);
      await sql(`UPDATE public.exchange_jobs SET cleared_at = now() - interval '1 hour' WHERE receiver_id = $1`, [acme.id]);
      await exchange('/jobs/release', { action: 'order.place', job: 'PO-7' }, northwind.key);
      await accept((await offered({ to: birch, now: () => Date.now() + 2_000 })).link);
      await report(acme, clearing, 'done');
      expect((await lookUp('PO-7')).body.records.map((r: string) => (decodeJwt(r) as any).to).sort()).toEqual([acme.domain, birch].sort());
    });
    it('shows orders only to an account that its domain still stands behind', async () => {
      const before = await signUp('Before', northwind.domain);
      const [{ proof_hash: proof }] = await sql('SELECT proof_hash FROM public.company_accounts WHERE organization_id = $1', [before.id]);
      await accept((await offered()).link);
      expect((await lookUp('PO-7', before)).status).toBe(200);
      unpublish(`_emilia.${northwind.domain}`, `emilia-domain-proof=${proof}`);
      expect(refusal(await lookUp('PO-7', before))).toEqual([409, 'own_record_missing']);
      expect((await lookUp('PO-7')).status).toBe(200);
    });
    it('lists what is still waiting and what was accepted', async () => {
      const [one] = [await offered({ job: 'A' }), await offered({ job: 'B' })];
      await accept(one.link);
      const mine = await (await web('GET', '/api/v1/exchange/account', undefined, northwind.key)).json();
      expect(mine.orders).toMatchObject([{ job: 'B', receiver_domain: arden }]);
      await offered({ job: 'C' }); await accept((await offered({ job: 'C', to: birch })).link); // Arden can no longer have it.
      // However many have run out since.
      await sql(`INSERT INTO public.exchange_orders (organization_id, authority_id, receiver_domain, job, fields, total, details, details_hash, instruction, instruction_hash, signed_at, expires_at, created_at)
        SELECT organization_id, authority_id, receiver_domain, 'OLD-' || n, fields, total, details, details_hash, instruction, instruction_hash || n, signed_at, now(), now() + interval '1 second' FROM public.exchange_orders, generate_series(1, 120) AS n WHERE order_id = $1`, [one.id]);
      expect((await (await web('GET', '/api/v1/exchange/account', undefined, northwind.key)).json()).orders).toMatchObject([{ job: 'B' }]);
      const { link } = await offered({ job: 'D' });
      await decline(link);
      const { orders } = await (await web('GET', '/api/v1/exchange/account', undefined, northwind.key)).json();
      expect(orders).toMatchObject([{ job: 'B', state: 'waiting' }, { job: 'D', state: 'declined', answered_at: expect.any(String) }]);
      expect(mine.sent).toMatchObject([{ job: 'A', accepted_by: 'Sam Ortiz', state: 'done' }]);
    });
    it('keeps a trail, and lets the application only read', async () => {
      const [one, two, three] = [await offered({ job: 'A' }), await offered({ job: 'B' }), await offered({ job: 'C' })];
      await accept(one.link); await decline(two.link); await exchange('/orders/withdraw', { order_id: three.id }, northwind.key);
      const trail = await sql(`SELECT event_type, actor_id FROM public.audit_events WHERE target_id = ANY ($1) AND event_type LIKE '%order%' ORDER BY event_type`, [[one.id, two.id, three.id]]);
      expect(trail.map((row) => row.event_type)).toEqual(['exchange.order.accepted', 'exchange.order.declined', 'exchange.order.offered', 'exchange.order.offered', 'exchange.order.offered', 'exchange.order.withdrawn']);
      // Whoever had the link did the first two. The buying company did the rest.
      expect(trail.map((row) => row.actor_id)).toEqual(['order-link', 'order-link', ...Array(4).fill(northwind.id)]);
      for (const statement of [`UPDATE public.exchange_orders SET state = 'waiting'`, 'DELETE FROM public.exchange_orders', `INSERT INTO public.exchange_orders (job) VALUES ('x')`]) {
        await expect(sql(statement, [], 'service_role')).rejects.toThrow('permission denied');
      }
      // A job is either cleared by an account or accepted by a name. Never neither.
      await expect(sql('UPDATE public.exchange_jobs SET accepted_by = NULL WHERE sender_domain = $1', [northwind.domain])).rejects.toThrow('exchange_jobs_receiver_known');
    });
  });
});
