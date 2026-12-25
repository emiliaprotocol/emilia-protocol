// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it, vi } from 'vitest';
import { keyRecord, newCompanyKey } from '../lib/exchange/commitment.js';
import { openKey, sealKey } from '../lib/exchange/key-file.js';
import { accountFacts, agentNotes, entryPrint, openAnyNote, openNote, orderFacts, orderNumber, postcode, readEntry, readTakeBack, requestFrom, requestHolds, sealNote, signEntry, signRequest, signTakeBack, type AccountFacts, type OrderFacts } from '../lib/clearing/entry.js';
import { askOwnDns, bothShow } from '../lib/clearing/own-dns.js';
import { check } from '../lib/clearing/client.js';
import { established, givenOutBy, oddAddress } from '../lib/clearing/odd-address.js';
import { decide, printsFor, type CheckAnswer, type HeldEntry } from '../lib/clearing/verdict.js';

const usd = (amount: string) => ({ amount, currency: 'USD' });
const order = (number = 'PO-1042', amount = '18400.00', place = '02138') => orderFacts(number, usd(amount), place) as OrderFacts;
const ACCOUNT = accountFacts('12345 6789 01', '021000021') as AccountFacts;
const company = 'acme.example';
const pair = await newCompanyKey();
const mine = { company, ...pair };
const line = (more: object = {}) => keyRecord(company, { key: pair.key, ...more }).value;
const answer = (more: Partial<CheckAnswer> = {}): CheckAnswer => ({ company, keys: [line()], rule: 'all', since: '2026-12-25T00:00:00Z', has: { order: true, account: true }, address_since: null, address_name: null, looks_like: [], entries: [], take_backs: [], ...more });

describe('one way to write what stands on an order', () => {
  it('reads the ways people write one order number as the same', () => {
    for (const written of ['PO-1042', 'po 1042', 'P.O. 1042', '#1042', 'PO# 0001042', 'Purchase order no. 1042', 'PO–1042', '１０４２']) expect(orderNumber(written)).toBe('1042');
    expect(orderNumber('AB-0042')).toBe('AB0042');
    expect(orderNumber('POLAR7')).toBe('POLAR7');
    expect(orderNumber('0000')).toBe('0');
    for (const bad of ['', '--', 'é12', '10\u200b42', '٤٢', 'x'.repeat(65)]) expect(orderNumber(bad)).toBeNull();
  });
  it('keeps places and amounts apart that are not the same', async () => {
    expect([postcode('02138-1234'), postcode('sw1a 1aa'), postcode('D-10115')]).toEqual(['02138', 'SW1A1AA', 'D10115']);
    const print = (...args: Parameters<typeof order>) => entryPrint(company, order(...args));
    expect(await print('1042', '18400')).toBe(await print('PO-1042', '18400.00', '02138-9999'));
    expect(await print('1042', '18400.50')).toBe(await print('1042', '18400.5'));
    const all = await Promise.all([print(), print('1043'), print('1042', '18400.01'), print('1042', '1840'), print('1042', '18400', '02139'), print('1042', '18400', ''), entryPrint('acme2.example', order()), entryPrint(company, { ...order(), total: { amount: '18400', currency: 'EUR' } })]);
    expect(new Set(all).size).toBe(all.length);
  });
  it('says which box is wrong', () => {
    expect(orderFacts('', usd('1'))).toEqual({ wrong: 'number' });
    expect(orderFacts('1', null)).toEqual({ wrong: 'total' });
    expect(orderFacts('1', usd('0.00'))).toEqual({ wrong: 'total' });
    expect(orderFacts('1', usd('1'), 'é')).toEqual({ wrong: 'postcode' });
    expect(accountFacts('123456789')).toEqual({ wrong: 'bank' });
  });
  it('finds a typing mistake in an IBAN and ignores the bank typed beside it', () => {
    expect(accountFacts('DE89 3704 0044 0532 0130 00', 'COBADEFFXXX')).toEqual({ kind: 'account', account: 'DE89370400440532013000', bank: null });
    expect(accountFacts('DE89 3704 0044 0532 0130 01')).toEqual({ wrong: 'account' });
  });
});

describe('an entry', () => {
  it('holds for exactly these facts, this company and this key', async () => {
    const signed = await signEntry(mine, order(), { days: 90 });
    expect(await readEntry(signed, { from: company, facts: order(), records: [line()] })).toMatchObject({ ok: true, entry: { company, kind: 'order', agent: null } });
    const other = await newCompanyKey();
    const cases: [object, string][] = [
      [{ from: 'acme2.example' }, 'other_company'], [{ facts: order('1042', '18400.01') }, 'other_facts'], [{ facts: ACCOUNT }, 'other_facts'], [{ records: [] }, 'no_key'],
      [{ records: [keyRecord(company, { key: other.key }).value] }, 'not_signed'], [{ records: [line({ by: 'agents' })] }, 'not_allowed'], [{ records: [line({ max: usd('18399') })] }, 'not_allowed'],
      [{ records: [line(), line({ max: usd('10') })] }, 'not_allowed'], [{ records: [`${line()};day=monday`] }, 'not_allowed'],
      [{ now: () => Date.now() - 86400_000 }, 'from_the_future'], [{ now: () => Date.now() + 91 * 86400_000 }, 'over'],
    ];
    for (const [over, why] of cases) expect(await readEntry(signed, { from: company, facts: order(), records: [line()], ...over })).toMatchObject({ ok: false, why });
  });
  it('cannot be changed by whoever keeps it', async () => {
    const [head, body, seal] = (await signEntry(mine, order(), { days: 90 })).split('.');
    const change = (over: object) => Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body, 'base64url').toString()), ...over })).toString('base64url');
    const exp = Math.floor(Date.now() / 1000) + 86400;
    for (const text of [`${head}.${change({ exp })}.${seal}`, `${head}.${change({ print: await entryPrint(company, order('1')) })}.${seal}`, `${head}.${body}.${seal[0] === 'A' ? 'B' : 'A'}${seal.slice(1)}`, `${head}.${body}`, '', null, 7]) {
      expect((await readEntry(text, { from: company, records: [line()] })).ok).toBe(false);
    }
  });
  it('lets an agent place orders within its limit and never say where a company is paid', async () => {
    const signed = await signEntry(mine, order(), { days: 30, agent: 'Buying agent' });
    const read = (records: string[]) => readEntry(signed, { from: company, facts: order(), records });
    expect(await read([line({ by: 'agents', max: usd('20000') })])).toMatchObject({ ok: true, entry: { agent: 'Buying agent' } });
    expect(await read([line({ by: 'people' })])).toEqual({ ok: false, why: 'not_allowed' });
    await expect(signEntry(mine, ACCOUNT, { days: 30, agent: 'Buying agent' })).rejects.toThrow();
    const account = await signEntry(mine, ACCOUNT, { days: 400 });
    expect((await readEntry(account, { from: company, facts: ACCOUNT, records: [line()] })).ok).toBe(true);
    expect(await readEntry(account, { from: company, facts: ACCOUNT, records: [line({ max: usd('5') })] })).toEqual({ ok: false, why: 'not_allowed' });
  });
  it('is never signed for longer than it may hold', async () => {
    await expect(signEntry(mine, order(), { days: 181 })).rejects.toThrow();
    await expect(signEntry(mine, order(), { days: 0 })).rejects.toThrow();
  });
});

describe('the answer to the person who asks', () => {
  const held = { taken_back: null as string | null, put_in: '2026-12-25T08:00:00.000Z', key_since: '2026-12-20T08:00:00.000Z' };
  const hour = 3600_000;
  const put = async (facts: OrderFacts | AccountFacts, now?: () => number) => ({ signed: await signEntry(mine, facts, { days: 90, now }), ...held });
  it('clears what the company signed, also when it left out where the order goes', async () => {
    expect(await decide(answer({ entries: [await put(order())] }), order())).toMatchObject({ says: 'clears', addressOpen: false });
    expect(await printsFor(company, order())).toHaveLength(2);
    expect(await decide(answer({ entries: [await put(order('1042', '18400', ''))] }), order())).toMatchObject({ says: 'clears', addressOpen: true });
    // The other way round it does not: the company said a place, and the reader has none to compare.
    expect(await decide(answer({ entries: [await put(order())] }), order('1042', '18400', ''))).toEqual({ says: 'does_not_clear', firm: true });
  });
  it('never takes our word for a yes', async () => {
    const thief = { company, ...await newCompanyKey() };
    const forged = { signed: await signEntry(thief, order(), { days: 90 }), ...held };
    // Not even when we hand out the thief's key as the company's: the reader's own computer saw another one.
    const lying = answer({ keys: [keyRecord(company, { key: thief.key }).value], entries: [forged] });
    expect((await decide(lying, order())).says).toBe('clears');
    const seen = bothShow(lying.keys, [line()]);
    expect(seen).toEqual({ keys: [], seenBy: 'not_yet' });
    expect(await decide(lying, order(), Date.now, seen.keys)).toEqual({ says: 'not_here' });
    expect(await decide(answer({ entries: [forged] }), order())).toEqual({ says: 'does_not_clear', firm: true });
    expect(await decide(answer({ entries: [await put(order('7'))] }), order())).toEqual({ says: 'does_not_clear', firm: true });
    expect(await decide(answer({ keys: [], entries: [await put(order())] }), order())).toEqual({ says: 'not_here' });
  });
  it('says no to something taken back, until the company signs it again', async () => {
    const first = await put(order(), () => Date.now() - 2 * hour);
    first.taken_back = await signTakeBack(mine, 'order', await entryPrint(company, order()), () => Date.now() - hour);
    expect(await decide(answer({ entries: [first] }), order())).toMatchObject({ says: 'taken_back' });
    expect(await decide(answer({ entries: [{ ...first, taken_back: 'something else' }] }), order())).toMatchObject({ says: 'taken_back' });
    expect(await decide(answer({ entries: [first, await put(order())] }), order())).toMatchObject({ says: 'clears' });
    expect(await decide(answer({ entries: [{ ...await put(order()), taken_back: first.taken_back }] }), order())).toMatchObject({ says: 'clears' });
  });
  it('lets a take-back end the order however it was put in, and lets no AI agent undo it', async () => {
    const open = order('1042', '18400', '');
    const [ago, before] = [() => Date.now() - 2 * hour, () => Date.now() - hour];
    const back = await signTakeBack(mine, 'order', await entryPrint(company, order()), before);
    // In twice, taken back once: with its address.
    expect(await decide(answer({ entries: [await put(open, ago)], take_backs: [back] }), order())).toMatchObject({ says: 'taken_back' });
    const agent = { company, ...await newCompanyKey() };
    const keys = [line(), keyRecord(company, { key: agent.key, by: 'agents' }).value];
    const again = { signed: await signEntry(agent, open, { days: 90, agent: 'Buying agent' }), ...held };
    expect(await decide(answer({ keys, entries: [again] }), order())).toMatchObject({ says: 'clears' });
    expect(await decide(answer({ keys, entries: [again], take_backs: [back] }), order())).toMatchObject({ says: 'taken_back' });
    expect(await decide(answer({ entries: [await put(order())], take_backs: [back] }), order())).toMatchObject({ says: 'clears' });
    // One for another order or another company ends nothing.
    const other = [await signTakeBack(mine, 'order', await entryPrint(company, order('7'))), await signTakeBack({ ...mine, company: 'acme2.example' }, 'order', await entryPrint(company, order()))];
    expect(await decide(answer({ entries: [await put(order())], take_backs: other }), order())).toMatchObject({ says: 'clears' });
  });
  it('ends only one version when that was replaced, and tells it from one that was canceled', async () => {
    const [open, placed, elsewhere] = [order('1042', '18400', ''), order(), order('1042', '18400', '60607')];
    const [ago, before, since] = [() => Date.now() - 2 * hour, () => Date.now() - hour, () => Date.now() - hour / 2];
    const back = async (facts: OrderFacts, replaced: boolean, at = before) => signTakeBack(mine, 'order', await entryPrint(company, facts), at, replaced);
    const asked = async (facts: OrderFacts, entries: HeldEntry[], ...take_backs: string[]) => decide(answer({ entries, take_backs }), facts);
    expect(await asked(placed, [await put(placed, ago)], await back(placed, true))).toMatchObject({ says: 'taken_back', replaced: true });
    expect(await asked(elsewhere, [await put(elsewhere, ago)], await back(open, true))).toMatchObject({ says: 'clears', addressOpen: false });
    expect(await asked(placed, [await put(open, ago)], await back(placed, true))).toMatchObject({ says: 'clears', addressOpen: true });
    for (const facts of [open, placed]) expect(await asked(placed, [await put(open, ago), await put(placed, ago)], await back(facts, false))).toMatchObject({ says: 'taken_back', replaced: false });
    // The last one speaks.
    expect(await asked(placed, [], await back(placed, true, since), await back(placed, false))).toMatchObject({ says: 'taken_back', replaced: true });
    expect(await asked(placed, [], await back(placed, true), await back(placed, false, since))).toMatchObject({ says: 'taken_back', replaced: false });
    // Said of bank details, or said in another way, it is not one of ours.
    const records = [line()];
    expect(await readTakeBack(await back(placed, true), { from: company, records })).toMatchObject({ replaced: true });
    expect(await readTakeBack(await signTakeBack(mine, 'account', await entryPrint(company, placed), before, true), { from: company, records })).toBeNull();
  });
  it('keeps an order canceled when the key that canceled it is gone from the web domain', async () => {
    const colleague = { company, ...await newCompanyKey() };
    const keys = [keyRecord(company, { key: colleague.key }).value];
    const copy = { signed: await signEntry(colleague, order('1042', '18400', ''), { days: 90, now: () => Date.now() - 2 * hour }), ...held };
    const back = await signTakeBack(mine, 'order', await entryPrint(company, order()), () => Date.now() - hour);
    expect(await decide(answer({ keys, entries: [copy] }), order())).toMatchObject({ says: 'clears' });
    expect(await decide(answer({ keys, entries: [copy], take_backs: [back] }), order())).toMatchObject({ says: 'taken_back' });
    expect(await decide(answer({ keys, entries: [{ ...copy, signed: await signEntry(colleague, order(), { days: 90 }) }], take_backs: [back] }), order())).toMatchObject({ says: 'clears' });
  });
  it('tells what ran out, and a company that put nothing in, from what was never signed', async () => {
    const old = await put(order(), () => Date.now() - 100 * 24 * hour);
    expect(await decide(answer({ entries: [old] }), order())).toEqual({ says: 'ran_out', at: expect.any(Number) });
    expect(await decide(answer({ entries: [old, await put(order())] }), order())).toMatchObject({ says: 'clears', putIn: Date.parse(held.put_in), keySince: Date.parse(held.key_since) });
    expect(await decide(answer({ rule: null, has: { order: false, account: true } }), order())).toEqual({ says: 'nothing_in' });
    expect(await decide(answer({ rule: 'all', has: { order: false, account: true } }), order())).toEqual({ says: 'does_not_clear', firm: true });
  });
  it('is firm only when the company answers for nothing else', async () => {
    expect(await decide(answer({ rule: null }), order())).toEqual({ says: 'does_not_clear', firm: false });
    expect(await decide(answer({ rule: 'agents' }), order())).toEqual({ says: 'does_not_clear', firm: false });
    expect(await decide(answer({ rule: null }), ACCOUNT)).toEqual({ says: 'does_not_clear', firm: true });
    expect(await decide(answer({ has: { order: true, account: false } }), ACCOUNT)).toEqual({ says: 'nothing_in' });
  });
});

describe('a company that signs in with its key', () => {
  const at = { from: company, method: 'POST', path: '/api/v1/clearing/entries', body: '{"entries":[]}', records: [line()] };
  it('is let in for one path and body, for two minutes', async () => {
    const token = await signRequest(mine, at.method, at.path, at.body);
    expect(requestFrom(token)).toBe(company);
    expect(await requestHolds(token, at)).toMatchObject({ key: pair.key });
    for (const over of [{ from: 'acme2.example' }, { method: 'GET' }, { path: '/api/v1/clearing/desk' }, { body: '{"entries":[1]}' }, { records: [] }, { records: [line({ by: 'agents' })] }, { now: () => Date.now() + 121_000 + 1000 }, { now: () => Date.now() - 122_000 }]) {
      expect(await requestHolds(token, { ...at, ...over })).toBeNull();
    }
  });
  it('cannot use one kind of statement as another', async () => {
    const print = await entryPrint(company, order());
    const [entry, back, token] = [await signEntry(mine, order(), { days: 1 }), await signTakeBack(mine, 'order', print), await signRequest(mine, at.method, at.path, at.body)];
    expect(await requestHolds(entry, at)).toBeNull();
    expect(await readTakeBack(entry, { from: company, records: [line()] })).toBeNull();
    expect((await readEntry(token, { from: company, records: [line()] })).ok).toBe(false);
    expect((await readEntry(back, { from: company, records: [line()] })).ok).toBe(false);
    expect(await readTakeBack(back, { from: company, records: [line()] })).toMatchObject({ kind: 'order', print });
    expect(await readTakeBack(back, { from: 'acme2.example', records: [line()] })).toBeNull();
  });
  it('keeps a list that only its own key can read', async () => {
    const print = await entryPrint(company, order());
    const note = { number: 'PO-1042', total: '18,400.00 USD', for: 'Børge & søn' };
    const sealed = await sealNote(pair.secret, print, note);
    expect(sealed).not.toContain('1042');
    expect(await openNote(pair.secret, print, sealed)).toEqual(note);
    expect(await openNote((await newCompanyKey()).secret, print, sealed)).toBeNull();
    expect(await openNote(pair.secret, await entryPrint(company, order('7')), sealed)).toBeNull();
  });

  it("lets the company read what its AI agent put in, and not the other way round", async () => {
    const agent = await newCompanyKey();
    const notes = await agentNotes(pair.secret, agent.key);
    const file = await sealKey({ company, ...agent, notes }, 'a long passphrase');
    expect(file).not.toContain(notes);
    expect(await openKey(file, 'a long passphrase')).toEqual({ company, ...agent, notes });
    const print = await entryPrint(company, order());
    const byAgent = { print, key: agent.key, note: await sealNote(notes, print, { number: '1042' }) };
    expect(await openAnyNote(pair.secret, byAgent)).toEqual({ number: '1042' });
    expect(await openAnyNote((await newCompanyKey()).secret, byAgent)).toBeNull();
    expect(await openAnyNote(notes, { print, key: pair.key, note: await sealNote(pair.secret, print, { number: '1042' }) })).toBeNull();
    expect(await openAnyNote(agent.secret, { ...byAgent, note: await sealNote(await agentNotes(pair.secret, 'other'), print, {}) })).toBeNull();
  });
});

describe("the reader's own look into the web domain", () => {
  afterEach(() => vi.unstubAllGlobals());
  const says = (answers: Record<string, unknown>) => vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    const found = answers[new URL(url).hostname];
    if (!found) throw new TypeError('blocked');
    return new Response(JSON.stringify(found));
  }));
  const txt = (...lines: string[]) => ({ Status: 0, TC: false, Answer: lines.map((data) => ({ type: 16, data })) });
  it('joins the pieces of a line, and takes no answer for no line', async () => {
    says({ 'cloudflare-dns.com': txt(`"${line().slice(0, 20)}" "${line().slice(20)}"`), 'dns.google': txt(line()) });
    expect(await askOwnDns(company)).toEqual([line()]);
    says({ 'dns.google': { Status: 3 } });
    expect(await askOwnDns(company)).toEqual([]);
    says({ 'cloudflare-dns.com': { Status: 2 } });
    expect(await askOwnDns(company)).toBeNull();
  });
  it('counts a key that both show, with every limit on it, wherever that stands', () => {
    const limited = line({ max: usd('5000') });
    expect(bothShow([line()], [line()])).toEqual({ keys: [line()], seenBy: 'you' });
    expect(bothShow([line()], [line(), limited])).toEqual({ keys: [line(), limited], seenBy: 'you' });
    expect(bothShow([line()], null)).toEqual({ keys: [line()], seenBy: 'us' });
    expect(bothShow([line()], [])).toEqual({ keys: [], seenBy: 'not_yet' });
    expect(bothShow([], [line()])).toEqual({ keys: [], seenBy: 'you' });
  });
  it('knows an address with a track record, so that a look-alike cannot hold back its every yes', () => {
    const now = Date.now();
    const ago = (days: number) => new Date(now - days * 86_400_000).toISOString();
    const known = (name: string, address: number | null, here: number | null, of = name) => ({ company: name, address_since: address === null ? null : ago(address), address_name: address === null ? null : of, since: here === null ? null : ago(here) });
    const is = (...what: Parameters<typeof known>) => established(known(...what), now);
    expect([is('harvard.edu', null, 1), is('gsa.gov', null, null), is('acme.com', 900, 1), is('acme.de', null, 200)]).toEqual([true, true, true, true]);
    expect([is('harvard-edu.com', 40, 40), is('harvard-edu.com', null, 40), is('edu.example', null, null), is('acme.com', 700, 100)]).toEqual([false, false, false, false]);
    // Whoever runs us.com gives out harvard.us.com. It has none of the age of us.com.
    expect(is('harvard.us.com', 9000, 20, 'us.com')).toBe(false);
    // Time here changes nothing about that, also under an ending that no list of ours has.
    expect(['harvard.us.com', 'orders.acme.com', 'acme.unheard.at', 'acme.co.uk', 'acme.or.at', 'med.harvard.edu', 'acme.com'].map(givenOutBy)).toEqual(['us.com', 'acme.com', 'unheard.at', null, null, null, null]);
  });
  it('calls a key that this computer does not see yet no fake, and says how far the clocks are apart', async () => {
    const second = { company, ...await newCompanyKey() };
    const lines = [line(), keyRecord(company, { key: second.key }).value];
    const signed = await signEntry(second, order(), { days: 90 });
    const asking = async (own: string[], date = Date.now()) => {
      vi.stubGlobal('fetch', vi.fn(async (url: string) => (String(url).startsWith('https:') ? new Response(JSON.stringify({ Status: 0, TC: false, Answer: own.map((data) => ({ type: 16, data })) }))
        : new Response(JSON.stringify(answer({ keys: lines, entries: [{ signed, taken_back: null, put_in: '2026-12-25T08:00:00.000Z', key_since: null }] })), { headers: { date: new Date(date).toUTCString() } }))));
      return check(company, order());
    };
    expect(await asking(lines)).toMatchObject({ verdict: { says: 'clears' }, seenBy: 'you', apart: 0 });
    expect(await asking([line()])).toMatchObject({ verdict: { says: 'not_here' }, seenBy: 'not_yet' });
    expect((await asking(lines, Date.now() + 20 * 86_400_000)).apart).toBeGreaterThan(19 * 86_400_000);
    await asking(lines);
  });
  it('points at an address that is built like a fake, also when the real company is not here', () => {
    expect(oddAddress('harvard-edu.com')).toEqual({ why: 'word', word: 'edu' });
    for (const glued of ['bayfielduedu.org', 'northernuedu.net']) expect(oddAddress(glued)).toEqual({ why: 'word', word: 'edu' });
    expect(oddAddress('acmepurchasing.com')).toEqual({ why: 'word', word: 'purchasing' });
    expect(oddAddress('acme.com.evil.net')).toEqual({ why: 'inside', name: 'acme.com' });
    expect(oddAddress('acme.com-orders.net')).toEqual({ why: 'inside', name: 'acme.com' });
    expect(oddAddress('xn--cme-7cd.com')).toEqual({ why: 'letters' });
    for (const plain of ['acme.com', 'orders.acme.com', 'acme.co.uk', 'orders.acme.co.uk', 'johnson-controls.com', 'compass.com', 'paypal.com', 'york.ac.uk', 'gatech.edu', 'schedu.com', 'bayfielduedu.edu', 'bayfielduedu.edu.example', 'education.example', 'bayfieldeducation.com']) expect(oddAddress(plain)).toBeNull();
  });
});
