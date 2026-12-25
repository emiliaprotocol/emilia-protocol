// SPDX-License-Identifier: Apache-2.0
/**
 * The hosted clearinghouse: real PostgreSQL, the real route handlers and write
 * guard, a stand-in DNS. Companies sign with real keys, and what comes back is
 * decided with the same code the check page runs.
 */
import crypto from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { BASE, closeDatabase, dns, fresh, openDatabase, refusal, sql, suite } from './helpers/company-service.js';

const registry = vi.hoisted(() => new Map<string, string>());
vi.mock('../lib/clearing/address-age.js', () => ({ addressSince: async (domain: string) => registry.get(domain) ?? null }));

const { keyRecord, newCompanyKey } = await import('../lib/exchange/commitment.js');
const entries = await import('../lib/clearing/entry.js');
const { accountFacts, orderFacts, sealNote, signEntry, signRequest, signTakeBack } = entries;
const { decide, placelessPrint, printsFor } = await import('../lib/clearing/verdict.js');
const { getGuardedClient } = await import('../lib/write-guard.js');
type Facts = import('../lib/clearing/entry.js').Facts;
type Signer = import('../lib/clearing/entry.js').Signer;

const routes = import.meta.glob<Record<string, any>>('../app/api/v1/clearing/**/route.ts');
async function http(method: 'GET' | 'POST', path: string, { body, headers = {} }: { body?: string; headers?: Record<string, string> } = {}) {
  const handler = (await routes[`../app/api/v1/clearing${path.split('?')[0]}/route.ts`]())[method];
  const response: Response = await handler(new Request(`${BASE}/api/v1/clearing${path}`, { method, headers, body }));
  const text = await response.text();
  return { status: response.status, body: JSON.parse(text) };
}
const open = (path: string, body?: unknown) => (body === undefined ? http('GET', path) : http('POST', path, { body: JSON.stringify(body) }));
async function as(signer: Signer, method: 'GET' | 'POST', path: string, body?: unknown) {
  const text = body === undefined ? undefined : JSON.stringify(body);
  const token = await signRequest(signer, method, `/api/v1/clearing${path.split('?')[0]}`, text ?? '');
  return http(method, path, { body: text, headers: { 'x-emilia-signed': token } });
}

const record = (domain: string, line: string) => dns.set(`_emilia.${domain}`, [...((dns.get(`_emilia.${domain}`) as string[][]) ?? []), [line]]);
async function company(domain = `co${crypto.randomBytes(5).toString('hex')}.example`, tags: Omit<Parameters<typeof keyRecord>[1], 'key'> = {}): Promise<Signer> {
  const signer = { company: domain, ...(await newCompanyKey()) };
  record(domain, keyRecord(domain, { key: signer.key, ...tags }).value);
  return signer;
}
async function member(domain?: string): Promise<Signer> {
  const signer = await company(domain);
  expect((await as(signer, 'POST', '/join', {})).status).toBe(200);
  return signer;
}
const order = (number: string, place = '02138') => orderFacts(number, { amount: '1200.50', currency: 'USD' }, place) as Facts;
const ACCOUNT = accountFacts('GB82 WEST 1234 5698 7654 32') as Facts;
const printOf = async (signer: Signer, facts: Facts) => (await printsFor(signer.company, facts))[0];
async function entryFor(signer: Signer, facts: Facts, { ago = 0, days = 30, agent }: { ago?: number; days?: number; agent?: string } = {}) {
  const signed = await signEntry(signer, facts, { days, agent, now: () => Date.now() - ago * 1000 });
  return { signed, placeless: await placelessPrint(signer.company, facts), note: await sealNote(signer.secret, await printOf(signer, facts), { number: 'as typed' }) };
}
const put = async (signer: Signer, ...items: Facts[]) => as(signer, 'POST', '/entries', { entries: await Promise.all(items.map((facts) => entryFor(signer, facts))) });
async function asks(signer: Signer, facts: Facts) {
  const { status, body } = await open('/check', { company: signer.company, kind: facts.kind, prints: await printsFor(signer.company, facts) });
  expect(status).toBe(200);
  return { verdict: await decide(body, facts), body };
}
const says = async (signer: Signer, facts: Facts) => (await asks(signer, facts)).verdict.says;
const takeBack = async (signer: Signer, facts: Facts) => as(signer, 'POST', '/entries/take-back', { take_backs: [await signTakeBack(signer, facts.kind, await printOf(signer, facts))] });

suite('clearinghouse', () => {
  beforeAll(() => openDatabase('ep_clearing'), 120_000);
  afterAll(closeDatabase);
  beforeEach(fresh);
  afterEach(() => vi.unstubAllEnvs());

  it('joins with nothing but a key in the domain, and clears what was signed', async () => {
    const acme = await company();
    expect(refusal(await as(acme, 'GET', '/desk'))).toEqual([409, 'not_joined']);
    const joined = await as(acme, 'POST', '/join', {});
    expect(joined.body).toEqual({ company: acme.company, since: expect.any(String) });
    expect((await as(acme, 'POST', '/join', {})).body).toEqual(joined.body);

    expect((await put(acme, order('PO-1042'), ACCOUNT)).body).toEqual({ kept: 2, already: 0, taken_back: [] });
    const { verdict, body } = await asks(acme, order('1042'));
    expect(verdict).toMatchObject({ says: 'clears', addressOpen: false });
    expect(body).toMatchObject({ since: joined.body.since, has: { order: true, account: true }, rule: null, looks_like: [] });
    expect(await says(acme, order('1043'))).toBe('does_not_clear');
    expect(await says(acme, ACCOUNT)).toBe('clears');

    const plain = await open('/check', { company: acme.company, kind: 'order', number: 'po 001042', total: '1,200.50', currency: 'usd', postcode: '02138-4411' });
    expect(plain.body.verdict).toMatchObject({ says: 'clears' });
    expect((await open('/check', { company: acme.company, kind: 'account', account: 'gb82 west 12345698765432' })).body.verdict.says).toBe('clears');
    for (const [field, wrong] of [['total', { total: '1.200' }], ['number', { number: '??' }], ['postcode', { postcode: '1' }]] as const) {
      const answered = await open('/check', { company: acme.company, kind: 'order', number: '1042', total: '1200.50', currency: 'USD', ...wrong });
      expect([answered.status, answered.body.field]).toEqual([400, field]);
    }

    const desk = (await as(acme, 'GET', '/desk')).body;
    expect(desk).toMatchObject({ plan: 'free', most: 25, live: { order: 1, account: 1 }, ending: 0, pay_at: null });
    expect(desk.days).toEqual(expect.arrayContaining([expect.objectContaining({ kind: 'order', cleared: 2, refused: 1 }), expect.objectContaining({ kind: 'account', cleared: 2 })]));
    const list = (await as(acme, 'GET', '/entries')).body;
    expect(list.next).toBeNull();
    expect(list.entries[1]).toMatchObject({ kind: 'order', print: await printOf(acme, order('1042')), key: acme.key, taken_back_at: null, checks: 2 });
    expect(await entries.openNote(acme.secret, list.entries[1].print, list.entries[1].note)).toEqual({ number: 'as typed' });
  });

  it('refuses at the door what the company did not sign, and keeps none of that batch', async () => {
    const [acme, other] = [await member(), await member()];
    const good = await entryFor(acme, order('1'));
    const stranger = { company: acme.company, ...(await newCompanyKey()) };
    for (const [bad, why] of [[await entryFor(stranger, order('2')), 'not_signed'], [await entryFor(other, order('2')), 'other_company'], [{ signed: good.signed, note: 'account 12345678' }, 'note']] as const) {
      const answered = await as(acme, 'POST', '/entries', { entries: [good, bad] });
      expect([...refusal(answered), answered.body.index, answered.body.why]).toEqual([400, 'invalid_request', 1, why]);
    }
    expect((await as(acme, 'GET', '/entries')).body.entries).toEqual([]);

    expect(refusal(await as(stranger, 'POST', '/join', {}))).toEqual([401, 'not_signed_in']);
    expect(refusal(await http('GET', '/desk'))).toEqual([401, 'not_signed_in']);
    const token = await signRequest(acme, 'POST', '/api/v1/clearing/entries', '{"entries":[]}');
    for (const [path, body] of [['/entries', '{"entries": []}'], ['/join', '{"entries":[]}']] as const) {
      expect(refusal(await http('POST', path, { body, headers: { 'x-emilia-signed': token } }))).toEqual([401, 'not_signed_in']);
    }
  });

  it('takes back, never lets an older signature come alive again, and renews', async () => {
    const acme = await member();
    const facts = order('77');
    const older = await entryFor(acme, facts, { ago: 100 });
    const newer = await entryFor(acme, facts, { ago: 50 });
    expect((await as(acme, 'POST', '/entries', { entries: [newer] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    expect((await as(acme, 'POST', '/entries', { entries: [older] })).body).toEqual({ kept: 0, already: 1, taken_back: [] });

    expect((await takeBack(acme, facts)).body).toEqual({ ended: 1, still: 0 });
    expect((await takeBack(acme, facts)).body).toEqual({ ended: 0, still: 0 });
    expect((await asks(acme, facts)).verdict).toMatchObject({ says: 'taken_back' });
    expect((await as(acme, 'POST', '/entries', { entries: [older, newer] })).body).toEqual({ kept: 0, already: 0, taken_back: [0, 1] });
    expect(await says(acme, facts)).toBe('taken_back');
    expect((await as(acme, 'GET', '/entries')).body.entries[0].taken_back_at).toEqual(expect.any(String));

    // A new signature alone does not bring it back. A person has to say so.
    await new Promise((resolve) => setTimeout(resolve, 1100));
    expect((await put(acme, facts)).body).toEqual({ kept: 0, already: 0, taken_back: [0] });
    expect(await says(acme, facts)).toBe('taken_back');
    expect(refusal(await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, facts)], again: 'yes' }))).toEqual([400, 'invalid_request']);
    expect((await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, facts)], again: true })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    // Brought back, it is renewed like any other.
    expect((await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, facts, { ago: -3 })] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    expect(await says(acme, facts)).toBe('clears');
    expect((await as(acme, 'GET', '/entries')).body.entries).toHaveLength(1);
  });

  it('hands on what ran out, so the reader can tell, and counts it as nothing', async () => {
    const acme = await member();
    const signed = await signEntry(acme, order('5'), { days: 3 / 86_400 });
    expect((await as(acme, 'POST', '/entries', { entries: [{ signed, placeless: await placelessPrint(acme.company, order('5')) }] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    await new Promise((resolve) => setTimeout(resolve, 3100));
    const { verdict, body } = await asks(acme, order('5'));
    expect([verdict.says, body.entries.length, body.has]).toEqual(['ran_out', 1, { order: false, account: false }]);
    expect((await as(acme, 'GET', '/entries')).body.entries[0].checks).toBe(0);
    expect((await as(acme, 'GET', '/desk')).body.live).toEqual({ order: 0, account: 0 });
    await sql("UPDATE public.clearing_entries SET holds_until = now() - interval '401 days' WHERE domain = $1", [acme.company]);
    expect((await asks(acme, order('5'))).body.entries).toEqual([]);
  });

  it('keeps a take-back that came before its entry, and says what still holds', async () => {
    const acme = await member();
    const early = await entryFor(acme, order('6'), { ago: 600 });
    expect((await takeBack(acme, order('6'))).body).toEqual({ ended: 0, still: 0 });
    expect((await as(acme, 'POST', '/entries', { entries: [early] })).body).toEqual({ kept: 0, already: 0, taken_back: [0] });
    const { verdict, body } = await asks(acme, order('6'));
    expect([verdict.says, body.entries, body.take_backs.length]).toEqual(['taken_back', [], 1]);

    // A take-back signed on a slow clock ends nothing, and the answer says so.
    await put(acme, order('7'));
    const slow = await signTakeBack(acme, 'order', await printOf(acme, order('7')), () => Date.now() - 600_000);
    expect((await as(acme, 'POST', '/entries/take-back', { take_backs: [slow] })).body).toEqual({ ended: 0, still: 1 });
    expect(await says(acme, order('7'))).toBe('clears');
    // The newer take-back wins, and an older one does not undo it.
    expect((await takeBack(acme, order('7'))).body).toEqual({ ended: 1, still: 0 });
    await as(acme, 'POST', '/entries/take-back', { take_backs: [slow] });
    expect(await says(acme, order('7'))).toBe('taken_back');

    const agent = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: agent.key, by: 'agents' }).value);
    const later = await entryFor(agent, order('6'), { agent: 'bot', ago: -5 });
    expect((await as(agent, 'POST', '/entries', { entries: [later], again: true })).body).toEqual({ kept: 0, already: 0, taken_back: [0] });
  });

  it('counts the orders that run out within 7 days, not those renewed, taken back or gone', async () => {
    const acme = await member();
    const add = async (number: string, days: number) => as(acme, 'POST', '/entries', { entries: [await entryFor(acme, order(number), { days, ago: 5 })] });
    for (const [number, days] of [['1', 3], ['2', 3], ['3', 30], ['4', 3]] as const) expect((await add(number, days)).body.kept).toBe(1);
    expect((await as(acme, 'GET', '/desk')).body.ending).toBe(3);
    await put(acme, order('2'));
    await takeBack(acme, order('4'));
    expect((await as(acme, 'GET', '/desk')).body.ending).toBe(1);
  });
  it('dates an entry and its key by our clock, through renewals, and afresh after a take-back', async () => {
    const acme = await member();
    const held = async () => (await asks(acme, order('8'))).body.entries[0];
    await put(acme, order('8'));
    await sql("UPDATE public.clearing_entries SET put_in = now() - interval '30 days' WHERE domain = $1", [acme.company]);
    await sql("UPDATE public.clearing_member_keys SET first_seen = now() - interval '90 days' WHERE domain = $1", [acme.company]);
    const first = await held();
    expect(Date.now() - Date.parse(first.key_since)).toBeGreaterThan(89 * 86_400_000);
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, order('8'), { ago: -2 })] });
    expect((await held()).put_in).toBe(first.put_in);
    await as(acme, 'POST', '/entries/take-back', { take_backs: [await signTakeBack(acme, 'order', await printOf(acme, order('8')), () => Date.now() + 3000)] });
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, order('8'), { ago: -5 })], again: true });
    expect(Date.now() - Date.parse((await held()).put_in)).toBeLessThan(60_000);
    expect((await as(acme, 'GET', '/desk')).body.keys).toEqual([{ key: acme.key, first_seen: first.key_since }]);
  });

  it("lets an AI agent's key put in its own orders and nothing else", async () => {
    const acme = await member();
    const agent = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: agent.key, by: 'agents', max: { amount: '5000', currency: 'USD' } }).value);
    const own = await entryFor(agent, order('A-1'), { agent: 'purchasing bot' });
    expect((await as(agent, 'POST', '/entries', { entries: [own] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    expect(await says(acme, order('A-1'))).toBe('clears');

    // What a person signed, what names no agent, and a bank account.
    for (const item of [await entryFor(acme, order('A-2')), await entryFor(acme, order('A-2'), { agent: 'x' }), await entryFor(agent, order('A-2')), await entryFor(agent, ACCOUNT)]) {
      expect(refusal(await as(agent, 'POST', '/entries', { entries: [item] }))).toEqual([400, 'invalid_request']);
    }
    for (const [method, path, body] of [['POST', '/join', {}], ['GET', '/entries', undefined], ['GET', '/desk', undefined], ['POST', '/reports/seen', { ids: [crypto.randomUUID()] }],
      ['POST', '/entries/take-back', { take_backs: [await signTakeBack(agent, 'order', await printOf(acme, order('A-1')))] }]] as const) {
      expect(refusal(await as(agent, method, path, body))).toEqual([401, 'not_signed_in']);
    }
    const alone = await company(undefined, { by: 'agents' });
    expect(refusal(await as(alone, 'POST', '/join', {}))).toEqual([401, 'not_signed_in']);

    // It cannot undo what a person did: not a take-back, and not a person's entry.
    await put(acme, order('P-1'), order('P-2'));
    await takeBack(acme, order('P-1'));
    await new Promise((resolve) => setTimeout(resolve, 1100));
    const again = await entryFor(agent, order('P-1'), { agent: 'purchasing bot' });
    expect((await as(agent, 'POST', '/entries', { entries: [again], again: true })).body).toEqual({ kept: 0, already: 0, taken_back: [0] });
    expect((await as(agent, 'POST', '/entries', { entries: [await entryFor(agent, order('P-2'), { agent: 'bot' })] })).body).toEqual({ kept: 0, already: 1, taken_back: [] });
    expect(await says(acme, order('P-1'))).toBe('taken_back');

    // A line we do not understand may be a limit.
    record(acme.company, `emilia-key=${agent.key};only=weekdays`);
    expect(refusal(await as(agent, 'POST', '/entries', { entries: [own] }))).toEqual([401, 'not_signed_in']);
  });

  // The test database has one connection, so these run one after another. The row
  // lock against truly parallel connections is not tested here.
  it('holds the free plan to its limit, also under calls made at once', async () => {
    const acme = await member();
    const items = await Promise.all(Array.from({ length: 30 }, (_unused, n) => entryFor(acme, order(`N${n}`), { ago: 20 })));
    const answers = await Promise.all(items.map((item) => as(acme, 'POST', '/entries', { entries: [item] })));
    expect(answers.filter((a) => a.status === 200)).toHaveLength(25);
    expect(answers.filter((a) => a.status !== 200).map(refusal)).toEqual(Array(5).fill([409, 'plan_full']));
    // Renewing what already holds does not count again, and a batch that would pass keeps nothing.
    const held = answers.findIndex((a) => a.status === 200);
    expect((await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, order(`N${held}`), { ago: 10 })] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    await takeBack(acme, order(`N${held}`));
    expect(refusal(await put(acme, order('X1'), order('X2')))).toEqual([409, 'plan_full']);
    expect((await put(acme, order('X1'))).status).toBe(200);
    const accounts = Array.from({ length: 6 }, (_unused, n) => accountFacts(`1000000${n}`, '021000021') as Facts);
    expect((await put(acme, ...accounts.slice(0, 5))).status).toBe(200);
    expect(refusal(await put(acme, accounts[5]))).toEqual([409, 'plan_full']);

    await sql("UPDATE public.clearing_members SET plan = 'business' WHERE domain = $1", [acme.company]);
    expect((await put(acme, accounts[5], order('X2'))).status).toBe(200);
    expect((await as(acme, 'GET', '/desk')).body).toMatchObject({ plan: 'business', most: null });
    // Back on the free plan and over it: what holds can still be renewed.
    await sql("UPDATE public.clearing_members SET plan_until = now() - interval '1 day' WHERE domain = $1", [acme.company]);
    expect((await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, order('X1'), { ago: -3 })] })).status).toBe(200);
  });

  it('shows one company nothing of another, and lets it end nothing there', async () => {
    const [acme, other] = [await member(), await member()];
    await put(acme, order('9'));
    const [mine] = (await as(acme, 'GET', '/entries')).body.entries;
    expect((await as(other, 'GET', '/entries')).body.entries).toEqual([]);
    expect((await as(other, 'GET', `/entries?after=${mine.id}`)).body.entries).toEqual([]);
    const theirs = await signTakeBack(other, 'order', await printOf(acme, order('9')));
    expect((await as(other, 'POST', '/entries/take-back', { take_backs: [theirs] })).body).toEqual({ ended: 0, still: 0 });
    const forged = await signTakeBack({ ...other, company: acme.company }, 'order', await printOf(acme, order('9')));
    expect(refusal(await as(other, 'POST', '/entries/take-back', { take_backs: [forged] }))).toEqual([400, 'invalid_request']);
    expect(refusal(await as({ ...other, company: acme.company }, 'GET', '/desk'))).toEqual([401, 'not_signed_in']);
    expect(await says(acme, order('9'))).toBe('clears');
  });

  it('keeps no order number, account, fingerprint or signed text in the clear', async () => {
    const acme = await member();
    const facts = order('ZQ998877');
    const item = await entryFor(acme, facts);
    await as(acme, 'POST', '/entries', { entries: [item, await entryFor(acme, ACCOUNT)] });
    await takeBack(acme, facts);
    await open('/reports', { company: acme.company, kind: 'account', what: 'They asked me to pay GB82WEST12345698765432', contact: 'clerk@buyer.example' });
    const dump = JSON.stringify(await Promise.all(['members', 'member_keys', 'take_backs', 'entries', 'days', 'reports', 'subscriptions'].map((table) => sql(`SELECT * FROM public.clearing_${table}`)))
      .then(async (rows) => [...rows, await sql("SELECT * FROM public.audit_events WHERE event_type LIKE 'clearing.%'")]));
    for (const secret of ['ZQ998877', 'GB82WEST', '1200.5', 'clerk@buyer', await printOf(acme, facts), await printOf(acme, ACCOUNT), item.signed.split('.')[1]]) {
      expect(dump).not.toContain(secret);
    }
    expect((await as(acme, 'GET', '/desk')).body.reports[0]).toMatchObject({ what: 'They asked me to pay GB82WEST12345698765432', contact: 'clerk@buyer.example', seen: false });
  });

  // A tail of letters only, so that one test's names are not found in another's.
  const word = () => [...crypto.randomBytes(7)].map((byte) => 'bcdfghjkmpqtvxyz'[byte % 16]).join('');
  const looks = async (domain: string) => (await open(`/company?company=${domain}`)).body.looks_like as string[];
  const aged = (domain: string, years: number) => sql('UPDATE public.clearing_members SET since = now() - make_interval(years => $2) WHERE domain = $1', [domain, years]);

  it('points out companies here with a web address that looks like the one asked about', async () => {
    const tail = word();
    const real = await member(`modern${tail}.example`);
    await aged(real.company, 2);
    const twin = await member(`rnodern${tail}-orders.example`);
    await member(`orders.modern${tail}.example`);
    expect(await looks(`rnodern${tail}.example`)).toContain(real.company);
    expect(await looks(twin.company)).toContain(real.company);
    // Without both dates nobody knows which is the older one, however long it is here.
    expect(await looks(real.company)).toEqual([twin.company]);
    registry.set(real.company, '2020-01-01T00:00:00.000Z');
    expect(await looks(real.company)).toEqual([twin.company]);
    registry.set(twin.company, '1999-01-01T00:00:00.000Z');
    expect(await looks(real.company)).toEqual([twin.company]);
    // Whoever copied the name later casts no doubt on the older one.
    registry.set(twin.company, '2026-06-01T00:00:00.000Z');
    expect(await looks(real.company)).toEqual([]);
  });

  it.each([
    ['NAME.edu', 'NAME-edu.com'], ['NAME.com', 'NAME-parts.com'], ['bayfield.com', 'bayfeild.com'], ['bayfield.edu', 'bayfield-orders.net'],
    ['NAME.com', 'NAME.com-orders.net'], ['NAME.com', 'NAME.com.evil.net'], ['NAME.com', 'NAME.payments-portal.net'], ['NAME.com', 'NAMEx.com'], ['NAME.com', 'the-NAME-desk.com'],
    ['apple.com', 'xn--pple-43d.com'],
    ['harvard.edu', 'harvard.us.com'], ['NAME.com', 'NAME.shop-orders.net'], ['acme.com', 'acme-logistics.com'], ['acme.com', 'my-acme.com'], ['acme.com', 'acme-hq.com'],
    ['acme.com', 'acmesupplyco.com'], ['arden.com', 'ardenparts.com'], ['arden.com', 'arden-industrial.com'], ['arden.com', 'arden-supplies.com'],
  ])('points from %2$s to %1$s', async (real, copy) => {
    const name = word();
    const [mine, theirs] = [real.replace('NAME', name), copy.replace('NAME', name)];
    await member(mine);
    await aged(mine, 2);
    expect(await looks(theirs)).toContain(mine);
  });

  it.each([['cost.com', 'costco.com'], ['apple.com', 'maple.com'], ['southwind.com', 'northwind.com']])('does not take %s for %s', async (real, other) => {
    await member(real);
    await aged(real, 2);
    expect(await looks(other)).toEqual([]);
  });

  it('is not crowded out by free look-alikes of a look-alike', async () => {
    // Names under one registered name count once, however many join.
    const name = word();
    const real = await member(`${name}.com`);
    await aged(real.company, 2);
    for (let n = 0; n < 50; n += 1) await member(`x${n}.${name}s.net`);
    registry.set(real.company, '2001-01-01T00:00:00.000Z');
    registry.set(`${name}s.com`, '2026-01-01T00:00:00.000Z');
    expect(await looks(`${name}s.com`)).toContain(real.company);
  });

  it('does not give a name under a shared parent the age of the parent', async () => {
    const name = word();
    const real = await member(`${name}.com`);
    await aged(real.company, 2);
    registry.set(real.company, '2011-01-01T00:00:00.000Z');
    registry.set('us.com', '2001-01-01T00:00:00.000Z');
    expect(await looks(`${name}.us.com`)).toContain(real.company);
  });

  it('does not take whoever joined first for the real one', async () => {
    const name = word();
    registry.set(`${name}.com`, '2011-01-01T00:00:00.000Z');
    registry.set(`${name}s.com`, '2026-08-01T00:00:00.000Z');
    registry.set('uk.com', '1996-01-01T00:00:00.000Z');
    const thieves = await Promise.all([`${name}s.com`, `${name}.us.com`, `${name}.github.io`, `${name}s.uk.com`].map((each) => member(each)));
    for (const thief of thieves) await aged(thief.company, 1);
    // The real company comes later, with a name below its own.
    const real = await member(`orders.${name}.com`);
    for (const thief of thieves) expect(await looks(thief.company)).toContain(real.company);
    // Two names below a shared one are two companies.
    await member(`${name}.uk.com`);
    expect(await looks(`${name}s.uk.com`)).toContain(`${name}.uk.com`);
  });

  it('keeps an order canceled when it comes back with its ZIP', async () => {
    const acme = await member();
    const [open_, placed] = [order('1042', ''), order('1042')];
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, open_, { ago: 60 })] });
    const colleague = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: colleague.key }).value);
    await as(colleague, 'POST', '/entries', { entries: [await entryFor(colleague, placed, { ago: 50 })] });
    expect((await takeBack(acme, open_)).body).toEqual({ ended: 2, still: 0 });
    // The colleague's row says so too, and neither "Keep" nor an upload brings it back.
    expect((await as(colleague, 'GET', '/entries')).body.entries.map((entry: any) => typeof entry.taken_back_at)).toEqual(['string']);
    expect((await as(acme, 'GET', '/desk')).body.live.order).toBe(0);
    for (const who of [acme, colleague]) expect((await as(who, 'POST', '/entries', { entries: [await entryFor(who, placed, { ago: -3 })] })).body).toEqual({ kept: 0, already: 0, taken_back: [0] });
    expect(await says(acme, placed)).toBe('taken_back');
    expect((await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, placed, { ago: -3 })], again: true })).body).toMatchObject({ kept: 1 });
    // Left out, the print without the ZIP is asked for.
    const { placeless: _left, ...without } = await entryFor(acme, order('7'));
    expect(refusal(await as(acme, 'POST', '/entries', { entries: [without] }))).toEqual([400, 'invalid_request']);
  });

  it('knows a canceled order from one that was only replaced', async () => {
    const acme = await member();
    const back = async (facts: Facts, ago = 0, replaced = true) => signTakeBack(acme, 'order', await printOf(acme, facts), () => Date.now() - ago * 1000, replaced);
    const swap = async (from: Facts, to: Facts, ago: number, more = {}) => as(acme, 'POST', '/entries', { take_backs: [await back(from, ago)], entries: [await entryFor(acme, to, { ago: ago - 1 })], ...more });
    const [here, there] = [order('70'), order('70', '60607')];
    const dear = orderFacts('70', { amount: '1300', currency: 'USD' }, '02138') as Facts;
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, here, { ago: 100 })] });
    // The total goes up and down again, and the ZIP changes and changes back. To
    // a new version nobody is asked. Back to an old one may just as well be an
    // old file, so then nothing happens until a person says so.
    for (const [from, to, ago, old] of [[here, dear, 90, false], [dear, here, 80, true], [here, there, 70, false], [there, here, 60, true]] as [Facts, Facts, number, boolean][]) {
      if (old) {
        expect((await swap(from, to, ago)).body).toEqual({ kept: 0, already: 0, taken_back: [0], ended: 0, still: 0 });
        expect([await says(acme, from), await says(acme, to)]).toEqual(['clears', 'taken_back']);
      }
      expect((await swap(from, to, ago, old ? { again: true } : {})).body).toEqual({ kept: 1, already: 0, taken_back: [], ended: 1, still: 0 });
      expect([await says(acme, from), await says(acme, to)]).toEqual(['taken_back', 'clears']);
    }
    // Canceled at one desk. The other still shows it, and sends a corrected ZIP or total in its place.
    expect((await as(acme, 'POST', '/entries/take-back', { take_backs: [await back(here, 40, false)] })).body).toEqual({ ended: 1, still: 0 });
    for (const to of [there, dear]) expect(refusal(await swap(here, to, 30))).toEqual([409, 'out_of_date']);
    // Looked at again, the same order with another ZIP is still a canceled order: that one is asked about.
    expect((await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, order('70', '10001'), { ago: 20 })] })).body).toEqual({ kept: 0, already: 0, taken_back: [0] });
    expect([await says(acme, here), await says(acme, order('70', '10001'))]).toEqual(['taken_back', 'nothing_in']);
  });
  it('asks before a replaced version comes back, and before one that ran out hides a cancellation', async () => {
    const acme = await member();
    const back = async (facts: Facts, ago: number, replaced: boolean) => signTakeBack(acme, 'order', await printOf(acme, facts), () => Date.now() - ago * 1000, replaced);
    const renew = async (facts: Facts, more = {}) => (await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, facts, { ago: -2 })], ...more })).body;
    const [old, now] = [order('77'), orderFacts('77', { amount: '1300', currency: 'USD' }, '02138') as Facts];
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, old, { ago: 100 })] });
    await as(acme, 'POST', '/entries', { take_backs: [await back(old, 90, true)], entries: [await entryFor(acme, now, { ago: 89 })] });
    // An old page, or a colleague's file with the old total.
    expect(await renew(old)).toEqual({ kept: 0, already: 0, taken_back: [0] });
    expect((await asks(acme, old)).verdict).toMatchObject({ says: 'taken_back', replaced: true });
    expect((await as(acme, 'POST', '/entries/take-back', { take_backs: [await back(now, 80, false)] })).body).toEqual({ ended: 1, still: 0 });
    expect(await renew(old)).toEqual({ kept: 0, already: 0, taken_back: [0] });
    expect((await asks(acme, now)).verdict).toMatchObject({ says: 'taken_back', replaced: false });
    expect(await renew(old, { again: true })).toEqual({ kept: 1, already: 0, taken_back: [] });
    // Once it is in again, keeping it for longer asks nothing.
    expect((await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, old, { ago: -4 })] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    // One place ran out, or its key left the web domain. The order was canceled with another place since.
    const [first, second] = [order('78', '60607'), order('78')];
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, first, { ago: 100 }), await entryFor(acme, second, { ago: 60 })] });
    await sql("UPDATE public.clearing_entries SET holds_until = now() - interval '1 second' WHERE domain = $1 AND signed_at < now() - interval '95 seconds'", [acme.company]);
    await as(acme, 'POST', '/entries/take-back', { take_backs: [await back(second, 50, false)] });
    for (const facts of [first, second]) expect(await renew(facts)).toEqual({ kept: 0, already: 0, taken_back: [0] });
    const leaver = { company: acme.company, ...(await newCompanyKey()) };
    const [third, fourth] = [order('79', '60607'), order('79')];
    record(acme.company, keyRecord(acme.company, { key: leaver.key }).value);
    await as(leaver, 'POST', '/entries', { entries: [await entryFor(leaver, third, { ago: 100 })] });
    dns.set(`_emilia.${acme.company}`, [[keyRecord(acme.company, { key: acme.key }).value]]);
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, fourth, { ago: 60 })] });
    await as(acme, 'POST', '/entries/take-back', { take_backs: [await back(fourth, 50, false)] });
    expect(await renew(third)).toEqual({ kept: 0, already: 0, taken_back: [0] });
    // What was left out leaves a trace.
    expect(await sql("SELECT count(*)::int AS n FROM public.audit_events WHERE event_type = 'clearing.left_out' AND actor_id = $1", [acme.company])).toEqual([{ n: 5 }]);
  });
  it('does not let a replaced order back in beside another change, or with another ZIP', async () => {
    const acme = await member();
    const at = (total: string, place: string) => orderFacts('84', { amount: total, currency: 'USD' }, place) as Facts;
    const back = async (facts: Facts, ago: number, replaced: boolean) => signTakeBack(acme, 'order', await printOf(acme, facts), () => Date.now() - ago * 1000, replaced);
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, at('1200', '02138'), { ago: 100 }), await entryFor(acme, at('500', '60607'), { ago: 100 })] });
    expect((await as(acme, 'POST', '/entries', { take_backs: [await back(at('1200', '02138'), 90, true)], entries: [await entryFor(acme, at('1300', '02138'), { ago: 89 })] })).body).toMatchObject({ kept: 1, ended: 1 });
    // The old total with another ZIP or without one, by a person or an agent, also while the new version stands.
    const bot = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: bot.key, by: 'agents' }).value);
    const tries = async () => {
      for (const place of ['60607', '']) {
        expect((await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, at('1200', place), { ago: -2 })] })).body).toEqual({ kept: 0, already: 0, taken_back: [0] });
        expect((await as(bot, 'POST', '/entries', { entries: [await entryFor(bot, at('1200', place), { ago: -2, agent: 'bot' })] })).body).toEqual({ kept: 0, already: 0, taken_back: [0] });
      }
    };
    await tries();
    await as(acme, 'POST', '/entries/take-back', { take_backs: [await back(at('1300', '02138'), 80, false)] });
    await tries();
    // An old list that changes the other shipment brings nothing back with it.
    const list = async () => ({ take_backs: [await back(at('500', '60607'), 0, true)], entries: [await entryFor(acme, at('1200', '02138'), { ago: -2 }), await entryFor(acme, at('600', '60607'), { ago: -2 })] });
    expect((await as(acme, 'POST', '/entries', await list())).body).toEqual({ kept: 0, already: 0, taken_back: [0], ended: 0, still: 0 });
    expect([await says(acme, at('1200', '02138')), await says(acme, at('500', '60607'))]).toEqual(['taken_back', 'clears']);
    expect((await as(acme, 'POST', '/entries', { ...await list(), again: true })).body).toMatchObject({ kept: 2, ended: 1 });
  });
  it("ends one version without a ZIP and leaves a colleague's and an agent's shipment", async () => {
    const acme = await member();
    const bot = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: bot.key, by: 'agents' }).value);
    const [bare, placed, elsewhere] = [order('83', ''), order('83'), order('83', '60607')];
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, bare, { ago: 60 })] });
    await as(bot, 'POST', '/entries', { entries: [await entryFor(bot, elsewhere, { ago: 60, agent: 'bot' })] });
    const end = async (replaced: boolean, ago = 30) => [await signTakeBack(acme, 'order', await printOf(acme, bare), () => Date.now() - ago * 1000, replaced)];
    // To replace and to cancel are two calls, and what is signed has to say the same.
    expect(refusal(await as(acme, 'POST', '/entries', { take_backs: await end(false), entries: [await entryFor(acme, placed)] }))).toEqual([400, 'invalid_request']);
    expect(refusal(await as(acme, 'POST', '/entries/take-back', { take_backs: await end(true) }))).toEqual([400, 'invalid_request']);
    expect((await as(acme, 'POST', '/entries', { take_backs: await end(true), entries: [await entryFor(acme, placed, { ago: 29 })] })).body).toEqual({ kept: 1, already: 0, taken_back: [], ended: 1, still: 0 });
    expect([await says(acme, elsewhere), await says(acme, placed), await says(acme, bare)]).toEqual(['clears', 'clears', 'taken_back']);
    expect((await as(bot, 'POST', '/entries', { entries: [await entryFor(bot, elsewhere, { ago: 10, agent: 'bot' })] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    expect((await as(acme, 'GET', '/desk')).body.live.order).toBe(2);
    // An agent's key does not bring back the version that was replaced.
    expect((await as(bot, 'POST', '/entries', { entries: [await entryFor(bot, bare, { ago: -2, agent: 'bot' })] })).body).toEqual({ kept: 0, already: 0, taken_back: [0] });
  });
  it('leaves the old version when its replacement was canceled before', async () => {
    const acme = await member();
    const back = async (facts: Facts, ago = 0, replaced = true) => signTakeBack(acme, 'order', await printOf(acme, facts), () => Date.now() - ago * 1000, replaced);
    const [gone, old] = [order('80'), orderFacts('80', { amount: '99', currency: 'USD' }, '02138') as Facts];
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, gone, { ago: 100 }), await entryFor(acme, old, { ago: 100 }), await entryFor(acme, order('81'), { ago: 100 })] });
    await as(acme, 'POST', '/entries/take-back', { take_backs: [await back(gone, 90, false)] });
    const both = async () => ({ take_backs: [await back(old)], entries: [await entryFor(acme, order('82'), { ago: -1 }), await entryFor(acme, gone, { ago: -1 })] });
    expect((await as(acme, 'POST', '/entries', await both())).body).toEqual({ kept: 0, already: 0, taken_back: [1], ended: 0, still: 0 });
    expect([await says(acme, old), await says(acme, gone), await says(acme, order('82'))]).toEqual(['clears', 'taken_back', 'does_not_clear']);
    expect((await as(acme, 'POST', '/entries', { ...await both(), again: true })).body).toEqual({ kept: 2, already: 0, taken_back: [], ended: 1, still: 0 });
    expect([await says(acme, old), await says(acme, gone)]).toEqual(['taken_back', 'clears']);
  });
  it('ends one shipment and leaves the other, which can still be renewed', async () => {
    const acme = await member();
    const [here, there] = [order('75'), order('75', '60607')];
    await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, here, { ago: 60 }), await entryFor(acme, there, { ago: 60 })] });
    expect((await takeBack(acme, here)).body).toEqual({ ended: 1, still: 0 });
    expect([await says(acme, here), await says(acme, there)]).toEqual(['taken_back', 'clears']);
    expect((await as(acme, 'POST', '/entries', { entries: [await entryFor(acme, here, { ago: -2 }), await entryFor(acme, there, { ago: -2 })] })).body).toEqual({ kept: 1, already: 0, taken_back: [0] });
    // An agent's renewal goes through too, and it cannot bring back the other.
    const bot = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: bot.key, by: 'agents' }).value);
    const [one, two] = [order('76'), order('76', '60607')];
    await as(bot, 'POST', '/entries', { entries: [await entryFor(bot, one, { ago: 60, agent: 'bot' }), await entryFor(bot, two, { ago: 60, agent: 'bot' })] });
    await takeBack(acme, one);
    expect((await as(bot, 'POST', '/entries', { entries: [await entryFor(bot, one, { ago: -2, agent: 'bot' }), await entryFor(bot, two, { ago: -2, agent: 'bot' })] })).body).toEqual({ kept: 1, already: 0, taken_back: [0] });
    expect([await says(acme, one), await says(acme, two)]).toEqual(['taken_back', 'clears']);
  });
  it('replaces an old version in one step, or leaves everything as it was', async () => {
    const acme = await member();
    const orders = Array.from({ length: 25 }, (_unused, n) => order(`R${n}`));
    await as(acme, 'POST', '/entries', { entries: await Promise.all(orders.map((facts) => entryFor(acme, facts, { ago: 60 }))) });
    const back = async (facts: Facts, ahead = 0) => signTakeBack(acme, 'order', await printOf(acme, facts), () => Date.now() + ahead, true);
    const changed = order('R3', '60607');
    // One replaced and one more: no room, so the old one still clears.
    expect(refusal(await as(acme, 'POST', '/entries', { take_backs: [await back(orders[3])], entries: [await entryFor(acme, changed, { ago: -2 }), await entryFor(acme, order('new'), { ago: -2 })] }))).toEqual([409, 'plan_full']);
    expect(await says(acme, orders[3])).toBe('clears');
    expect((await as(acme, 'POST', '/entries', { take_backs: [await back(orders[3])], entries: [await entryFor(acme, changed, { ago: -2 })] })).body).toEqual({ kept: 1, already: 0, taken_back: [], ended: 1, still: 0 });
    expect([await says(acme, orders[3]), await says(acme, changed)]).toEqual(['taken_back', 'clears']);
    // From no ZIP to a ZIP: the take-back is of the same call, so nobody is asked again.
    const [bare, placed] = [order('R4', ''), orders[4]];
    await as(acme, 'POST', '/entries', { take_backs: [await back(placed)], entries: [await entryFor(acme, bare, { ago: -2 })] });
    expect((await as(acme, 'POST', '/entries', { take_backs: [await back(bare, 3000)], entries: [await entryFor(acme, order('R4', '60607'), { ago: -5 })] })).body).toMatchObject({ kept: 1, taken_back: [], ended: 1 });
    // A key of an AI agent replaces nothing.
    const agent = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: agent.key, by: 'agents' }).value);
    expect(refusal(await as(agent, 'POST', '/entries', { take_backs: [await signTakeBack(agent, 'order', await printOf(acme, orders[5]), Date.now, true)], entries: [await entryFor(agent, order('R5', '60607'), { agent: 'bot' })] }))).toEqual([400, 'invalid_request']);
  });

  it('passes reports to a company that is here, only so many of them, and drops old ones', async () => {
    vi.stubEnv('VERCEL', '1'); // So that a header says who is asking.
    let caller = 0;
    const report = (domain: string, from = `10.1.0.${(caller += 1)}`) =>
      http('POST', '/reports', { body: JSON.stringify({ company: domain, kind: 'order', what: 'Somebody used your name.' }), headers: { 'x-vercel-forwarded-for': from } });
    expect(refusal(await report('nobody-here.example'))).toEqual([409, 'not_here']);
    const acme = await member();
    await sql(`INSERT INTO public.clearing_reports (domain, kind, what, at) SELECT $1, 'order', 'epenc:v1:x', now() - interval '181 days' FROM generate_series(1, 3)`, [acme.company]);
    for (let n = 0; n < 200; n += 1) expect((await report(acme.company, `10.0.${n}.1`)).status).toBe(200);
    expect(refusal(await report(acme.company))).toEqual([429, 'too_many_reports']);
    const { reports } = (await as(acme, 'GET', '/desk')).body;
    expect(reports).toHaveLength(200);
    expect((await as(acme, 'POST', '/reports/seen', { ids: reports.slice(0, 2).map((r: any) => r.id) })).body).toEqual({ seen: 2 });
    expect((await report(acme.company)).status).toBe(200);
    expect((await sql('SELECT count(*)::int AS n FROM public.clearing_reports WHERE domain = $1', [acme.company]))[0].n).toBe(201);
  });

  it('takes three reports a day from one address to one company', async () => {
    vi.stubEnv('VERCEL', '1');
    const [acme, other] = [await member(), await member()];
    const report = (domain: string) => http('POST', '/reports', { body: JSON.stringify({ company: domain, kind: 'order', what: 'x' }), headers: { 'x-vercel-forwarded-for': '10.9.9.9' } });
    for (let n = 0; n < 3; n += 1) expect((await report(acme.company)).status).toBe(200);
    expect(refusal(await report(acme.company))).toEqual([429, 'too_many_requests']);
    expect((await report(other.company)).status).toBe(200);
  });

  it('counts questions about companies that are not here, up to a limit a day', async () => {
    const stranger = await company();
    expect(await says(stranger, order('1'))).toBe('nothing_in');
    const counted = () => sql('SELECT refused, outsider FROM public.clearing_days WHERE domain = $1', [stranger.company]);
    expect(await counted()).toEqual([{ refused: 1, outsider: true }]);
    await sql('UPDATE public.clearing_outsider_days SET domains = 10000');
    const late = await company();
    await says(late, order('1'));
    await says(stranger, order('1'));
    expect(await sql('SELECT * FROM public.clearing_days WHERE domain = $1', [late.company])).toEqual([]);
    expect((await counted())[0].refused).toBe(2);
    await sql('DELETE FROM public.clearing_outsider_days');
  });

  it('starts empty for whoever has the web address without any key used here before, backdated or not', async () => {
    const old = await member();
    await put(old, order('1042'));
    await takeBack(old, order('9'));
    await open('/reports', { company: old.company, kind: 'order', what: 'SECRET of a supplier', contact: 'jo@supplier.example' });
    await asks(old, order('1042'));
    await sql("UPDATE public.clearing_members SET since = now() - interval '1 year', plan = 'enterprise' WHERE domain = $1", [old.company]);
    await sql("UPDATE public.clearing_entries SET signed_at = now() - interval '60 days' WHERE domain = $1", [old.company]);

    dns.delete(`_emilia.${old.company}`);
    const next = await company(old.company);
    const bot = { company: old.company, ...(await newCompanyKey()) };
    record(old.company, keyRecord(old.company, { key: bot.key, by: 'agents' }).value);
    expect(refusal(await as(bot, 'POST', '/entries', { entries: [await entryFor(bot, order('1'), { agent: 'bot' })] }))).toEqual([409, 'not_joined']);
    // The trick: an entry dated before the change, sent as the first call.
    const backdated = await entryFor(next, order('x9'), { ago: 20 * 86_400, days: 60 });
    expect((await as(next, 'POST', '/entries', { entries: [backdated] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    expect((await as(next, 'GET', '/entries')).body.entries.map((e: any) => e.key)).toEqual([next.key]);
    const desk = (await as(next, 'GET', '/desk')).body;
    expect(desk).toMatchObject({ plan: 'enterprise', live: { order: 1 }, reports: [], days: [], keys: [{ key: next.key }] });
    expect(Date.now() - Date.parse(desk.since)).toBeLessThan(60_000);
    expect((await asks(next, order('9'))).body.take_backs).toEqual([]);
    expect(await says(old, order('1042'))).toBe('does_not_clear');
  });

  it('keeps everything while a new key stands beside an old one, and starts over after a clean swap', async () => {
    const first = await member();
    await put(first, order('1'));
    await open('/reports', { company: first.company, kind: 'order', what: 'before the second key' });
    const second = { company: first.company, ...(await newCompanyKey()) };
    record(first.company, keyRecord(first.company, { key: second.key }).value);
    const { since } = (await as(first, 'GET', '/desk')).body;
    expect((await as(second, 'GET', '/desk')).body).toMatchObject({ since, live: { order: 1 } });
    // The old line is public, so standing beside it proves little: a new key sees only what comes after it.
    await open('/reports', { company: first.company, kind: 'order', what: 'after the second key' });
    const told = async (signer: Signer) => (await as(signer, 'GET', '/desk')).body.reports.map((report: any) => report.what).sort();
    expect(await told(second)).toEqual(['after the second key']);
    expect(await told(first)).toEqual(['after the second key', 'before the second key']);
    dns.set(`_emilia.${first.company}`, [[keyRecord(first.company, { key: second.key }).value]]);
    expect((await as(second, 'GET', '/desk')).body.since).toBe(since);

    const third = { company: first.company, ...(await newCompanyKey()) };
    dns.set(`_emilia.${first.company}`, [[keyRecord(first.company, { key: third.key }).value]]);
    await new Promise((resolve) => setTimeout(resolve, 20));
    const joined = (await as(third, 'POST', '/join', {})).body;
    expect(Date.parse(joined.since)).toBeGreaterThan(Date.parse(since));
    expect((await as(third, 'GET', '/entries')).body.entries).toEqual([]);
  });

  it('gives no yes when an AI agent puts back, without its address, what a person took back', async () => {
    const acme = await member();
    const agent = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: agent.key, by: 'agents' }).value);
    await put(acme, order('7'));
    await takeBack(acme, order('7'));
    // Another fingerprint, so the server cannot tell. The reader does.
    expect((await as(agent, 'POST', '/entries', { entries: [await entryFor(agent, order('7', ''), { agent: 'bot', ago: -5 })] })).status).toBe(200);
    expect(await says(acme, order('7'))).toBe('taken_back');
  });

  it('lets the application role write none of the tables directly', async () => {
    for (const table of ['members', 'member_keys', 'take_backs', 'entries', 'days', 'outsider_days', 'reports', 'subscriptions']) {
      await expect(sql(`DELETE FROM public.clearing_${table}`, [], 'service_role')).rejects.toThrow(/permission denied/);
    }
    for (const inner of ["SELECT public.clearing_audit('a.b','c','{}')", "SELECT public.clearing_plan('aaaa.b')", "SELECT public.clearing_ended('aaaa.b','order','x','x',now())"]) {
      await expect(sql(inner, [], 'service_role')).rejects.toThrow(/permission denied/);
    }
  });

  it('skips what was canceled and takes in the rest of an agent upload', async () => {
    const acme = await member();
    const bot = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: bot.key, by: 'agents' }).value);
    await as(bot, 'POST', '/entries', { entries: [await entryFor(bot, order('1'), { agent: 'bot' })] });
    await takeBack(acme, order('1'));
    await new Promise((resolve) => setTimeout(resolve, 1100));
    const all = await Promise.all(['1', '2', '3', '4'].map((n) => entryFor(bot, order(n), { agent: 'bot' })));
    expect((await as(bot, 'POST', '/entries', { entries: all })).body).toEqual({ kept: 3, already: 0, taken_back: [0] });
    expect([await says(acme, order('1')), await says(acme, order('4'))]).toEqual(['taken_back', 'clears']);
  });

  it("lets a person's entry take the place of an agent's, however the agent dated it, and never the reverse", async () => {
    const acme = await member();
    const bot = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: bot.key, by: 'agents', max: { amount: '5', currency: 'USD' } }).value);
    const copy = await entryFor(bot, order('300'), { agent: 'bot', ago: -280, days: 180 });
    expect((await as(bot, 'POST', '/entries', { entries: [copy] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    expect(await says(acme, order('300'))).toBe('does_not_clear');
    await sql("UPDATE public.clearing_entries SET put_in = now() - interval '30 days' WHERE domain = $1", [acme.company]);
    const own = await entryFor(acme, order('300'));
    expect((await as(acme, 'POST', '/entries', { entries: [own] })).body).toEqual({ kept: 1, already: 0, taken_back: [] });
    const { verdict, body } = await asks(acme, order('300'));
    expect(verdict.says).toBe('clears');
    expect(Date.now() - Date.parse(body.entries[0].put_in)).toBeLessThan(60_000);
    expect((await as(acme, 'POST', '/entries', { entries: [own] })).body).toEqual({ kept: 0, already: 1, taken_back: [] });
    const newer = await entryFor(bot, order('300'), { agent: 'bot', ago: -290, days: 180 });
    expect((await as(bot, 'POST', '/entries', { entries: [newer] })).body).toEqual({ kept: 0, already: 1, taken_back: [] });
    expect(await says(acme, order('300'))).toBe('clears');
  });

  it('gives no plan room to what a key signed that is no longer in the web domain', async () => {
    const acme = await member();
    const bot = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: bot.key, by: 'agents' }).value);
    const junk = await Promise.all(Array.from({ length: 25 }, (_unused, n) => entryFor(bot, order(`J${n}`), { agent: 'bot', days: 180 })));
    expect((await as(bot, 'POST', '/entries', { entries: junk })).status).toBe(200);
    expect(refusal(await put(acme, order('1')))).toEqual([409, 'plan_full']);
    dns.set(`_emilia.${acme.company}`, [[keyRecord(acme.company, { key: acme.key }).value]]);
    expect((await put(acme, order('1'))).status).toBe(200);
    expect((await as(acme, 'GET', '/desk')).body).toMatchObject({ live: { order: 1 }, ending: 0, earlier: 0 });
    expect((await asks(acme, order('J1'))).body.has.order).toBe(true);
  });

  it('shows a key only what it signed and what came in after it first signed in', async () => {
    const acme = await member();
    await put(acme, order('1042'), order('77'));
    await sql("UPDATE public.clearing_member_keys SET first_seen = now() - interval '300 days' WHERE domain = $1", [acme.company]);
    await sql("UPDATE public.clearing_entries SET put_in = now() - interval '300 days' WHERE domain = $1", [acme.company]);
    // The old line is public, and the next owner of the web address shows it beside their own.
    const next = { company: acme.company, ...(await newCompanyKey()) };
    record(acme.company, keyRecord(acme.company, { key: next.key }).value);
    expect((await as(next, 'GET', '/entries')).body.entries).toEqual([]);
    expect((await as(next, 'GET', '/desk')).body).toMatchObject({ live: { order: 2 }, earlier: 2 });
    await put(acme, order('new'));
    await put(next, order('mine'));
    expect((await as(next, 'GET', '/entries')).body.entries).toHaveLength(2);
    expect((await as(acme, 'GET', '/entries')).body.entries).toHaveLength(4);
    expect((await as(acme, 'GET', '/desk')).body.earlier).toBe(0);
    // An old date would end nothing and still tell whether a guess is right.
    const old = await signTakeBack(next, 'order', await printOf(next, order('77')), () => Date.now() - 2 * 86_400_000);
    expect(refusal(await as(next, 'POST', '/entries/take-back', { take_backs: [old] }))).toEqual([400, 'invalid_request']);
    // Taking back works for any facts the caller names, but the answer tells nothing.
    expect([(await takeBack(next, order('77'))).body, (await takeBack(next, order('nothing'))).body]).toEqual([{ ended: 0, still: 0 }, { ended: 0, still: 0 }]);
    expect(await says(acme, order('77'))).toBe('taken_back');
  });

  it('shows the badge only for a company that joined, while a key used here is in its web domain', async () => {
    const { GET } = await import('../app/badge/[domain]/route.js');
    const shows = async (domain: string) => (await (await GET(new Request(`${BASE}/badge/${domain}`) as never, { params: Promise.resolve({ domain }) })).text()).includes('If it clears');
    const stranger = await company();
    expect(await shows(stranger.company)).toBe(false);
    const acme = await member();
    expect(await shows(acme.company)).toBe(true);
    const line = keyRecord(acme.company, { key: acme.key }).value;
    dns.set(`_emilia.${acme.company}`, [[`${line};revoked`]]);
    expect(await shows(acme.company)).toBe(false);
    dns.set(`_emilia.${acme.company}`, [[keyRecord(acme.company, { key: (await newCompanyKey()).key }).value]]);
    expect(await shows(acme.company)).toBe(false);
  });

  it('gives no lines at all rather than a cut list', async () => {
    const acme = await company();
    for (let n = 0; n < 51; n += 1) record(acme.company, `emilia-note=${n}`);
    expect((await open(`/dns?company=${acme.company}`)).body).toMatchObject({ lines: [], too_many: true });
  });

  it('never calls DNS trouble an answer', async () => {
    const acme = await member();
    await put(acme, order('1'));
    dns.set(`_emilia.${acme.company}`, 'ESERVFAIL');
    for (const answered of [await open('/check', { company: acme.company, kind: 'order', prints: await printsFor(acme.company, order('1')) }),
      await open(`/company?company=${acme.company}`), await open(`/dns?company=${acme.company}`), await as(acme, 'GET', '/desk')]) {
      expect(refusal(answered)).toEqual([503, 'temporarily_unavailable']);
    }
    expect((await open('/check', { company: acme.company, kind: 'order', prints: await printsFor(acme.company, order('1')) })).body.detail).toContain('no answer about the order');
    dns.delete(`_emilia.${acme.company}`);
    expect(await says(acme, order('1'))).toBe('not_here');
    expect((await open(`/dns?company=${acme.company}`)).body).toEqual({ company: acme.company, lines: [], host: null });
  });

  it('lets the application role write no table directly', async () => {
    for (const table of ['members', 'entries', 'days', 'outsider_days', 'reports', 'subscriptions']) {
      await expect(sql(`DELETE FROM public.clearing_${table}`, [], 'service_role')).rejects.toThrow(/permission denied/);
      expect(() => getGuardedClient().from(`clearing_${table}`).insert({})).toThrow(/WRITE_DISCIPLINE_VIOLATION/);
    }
    for (const call of ["public.clearing_plan('a.example')", "public.clearing_audit('clearing.x', 'a.example', '{}')"]) {
      await expect(sql(`SELECT ${call}`, [], 'service_role')).rejects.toThrow(/permission denied/);
    }
    await sql('RESET ROLE');
  });

  it('turns the business plan on when Stripe says it was paid, also before joining, and off when it stops', async () => {
    process.env.EP_CLEARING_WEBHOOK_SECRET = 'whsec_test';
    process.env.EP_CLEARING_PAYMENT_LINK = 'https://buy.stripe.com/test_abc';
    process.env.EP_CLEARING_PAYMENT_LINK_ID = 'plink_1';
    let created = 1_700_000_000;
    const tell = (type: string, object: object, at = (created += 10)) => {
      const body = JSON.stringify({ id: `evt_${crypto.randomUUID()}`, type, created: at, data: { object } });
      const t = Math.floor(Date.now() / 1000);
      const v1 = crypto.createHmac('sha256', 'whsec_test').update(`${t}.${body}`).digest('hex');
      return http('POST', '/billing/events', { body, headers: { 'stripe-signature': `t=${t},v1=${v1}` } });
    };
    const domain = `pay${crypto.randomBytes(5).toString('hex')}.example`;
    const paid = { id: `cs_${domain}`, subscription: `sub_${domain}`, customer: 'cus_1', mode: 'subscription', payment_link: 'plink_1', payment_status: 'paid', client_reference_id: domain.replaceAll('.', '_') };
    expect((await tell('checkout.session.completed', paid)).status).toBe(200);
    expect(await sql('SELECT * FROM public.clearing_members WHERE domain = $1', [domain])).toEqual([]);
    const acme = await member(domain);
    const plan = async () => (await as(acme, 'GET', '/desk')).body.plan;
    expect(await plan()).toBe('business');
    expect((await as(acme, 'GET', '/desk')).body.pay_at).toBe(`https://buy.stripe.com/test_abc?client_reference_id=${paid.client_reference_id}`);

    await tell('customer.subscription.updated', { id: paid.subscription, status: 'unpaid' });
    expect(await plan()).toBe('free');
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'active' });
    expect(await plan()).toBe('business');
    // Older news that arrives late changes nothing.
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'unpaid' }, 1_700_000_000);
    expect(await plan()).toBe('business');
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'unpaid' });
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'active' }, 1_700_000_000);
    expect(await plan()).toBe('free');
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'active' });
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'paused' });
    expect(await plan()).toBe('free');
    // Two in the same second: off wins, whichever arrives last.
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'unpaid' }, (created += 10));
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'active' }, created);
    expect(await plan()).toBe('free');
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'active' });
    await tell('customer.subscription.deleted', { id: paid.subscription });
    expect(await plan()).toBe('free');
    // Sent again, or out of order, it stays ended.
    await tell('checkout.session.completed', paid);
    await tell('customer.subscription.updated', { id: paid.subscription, status: 'active' });
    expect(await plan()).toBe('free');
    await tell('customer.subscription.deleted', { id: 'sub_early' });
    await tell('checkout.session.completed', { ...paid, subscription: 'sub_early' });
    expect(await plan()).toBe('free');
    delete process.env.EP_CLEARING_WEBHOOK_SECRET;
    delete process.env.EP_CLEARING_PAYMENT_LINK;
    delete process.env.EP_CLEARING_PAYMENT_LINK_ID;
  });
});
