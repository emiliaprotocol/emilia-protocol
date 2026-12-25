// SPDX-License-Identifier: Apache-2.0
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { agentKeys, endingSoon, keyLines, oldVersions, onePerThing, putIn, readRow, sameAgain, sameNumber, stateOf, takeBackList, type Item, type Row } from '../components/clearing/desk/data';
import Desk, { sentence } from '../components/clearing/desk/Desk';
import { itemOf, numbers, replace } from '../components/clearing/desk/Import';
import Join, { mainAddress, shows } from '../components/clearing/desk/Join';
import { matches, nameOf } from '../components/clearing/desk/List';
import { badgeCode, cleanAddress, DNS_HOSTS, GO_AND_TYPE, findHost, masked, messageForDomainPerson, notice, ORDERS_RULE, recordName } from '../components/clearing/desk/words';
import { checkedSentence, Reports } from '../components/clearing/desk/Sections';
import { entryPrint, MAX_NOTE_LENGTH, orderFacts, sealNote, type OrderFacts } from '../lib/clearing/entry';
import { lots, sendLot } from '../lib/clearing/replace';
import { decide } from '../lib/clearing/verdict';
import { findColumns, readOrders, readTable } from '../lib/clearing/orders-file';
import { keyRecord, newCompanyKey } from '../lib/exchange/commitment';
import { orderRuleRecord } from '../lib/standing/domain';

describe('the web address', () => {
  it.each(['acme.com', ' https://WWW.Acme.com/about?x=1 ', 'jane.doe@acme.com', 'mailto:ap@acme.com', 'acme.com.'])('reads %s', (typed) => {
    expect(cleanAddress(typed)).toEqual({ company: 'acme.com' });
  });
  it.each(['', 'acme', 'our company', '10.0.0.1', 'x@gmail.com', 'outlook.com'])('refuses %s', (typed) => {
    expect(cleanAddress(typed)).toHaveProperty('why');
  });
});

describe('a name under the main address', () => {
  it.each([['orders.acme.com', 'acme.com'], ['mail.acme.co.uk', 'acme.co.uk'], ['acme.com', null], ['acme.co.uk', null], ['cs.harvard.edu', null], ['gsa.treasury.gov', null], ['supply.army.mil', null]])('%s', (typed, main) => {
    expect(mainAddress(typed!)).toBe(main);
  });
});

describe('the line in the web domain', () => {
  it('puts only the part before the web address in the name box', () => {
    expect(recordName('acme.com').short).toBe('_emilia');
    expect(recordName('shop.acme.com')).toEqual({ short: '_emilia.shop', full: '_emilia.shop.acme.com', zone: 'acme.com' });
    expect(recordName('acme.co.uk')).toEqual({ short: '_emilia', full: '_emilia.acme.co.uk', zone: 'acme.co.uk' });
  });
  it('has steps for every provider and adds quote marks for Route 53 only', () => {
    expect(DNS_HOSTS.map((each) => each.id)).toEqual(['godaddy', 'cloudflare', 'namecheap', 'squarespace', 'route53', 'azure', 'google', 'wix', 'shopify', 'ionos', 'hostinger', 'bluehost', 'dreamhost', 'networksolutions', 'porkbun']);
    expect(DNS_HOSTS.filter((each) => each.quoted).map((each) => each.id)).toEqual(['route53']);
    for (const each of DNS_HOSTS) expect(each.path('acme.com').join(' ')).toContain('TXT');
  });
  it('finds the provider by what the service calls it', () => {
    for (const each of DNS_HOSTS) expect(findHost({ id: each.id, name: each.name }).id).toBe(each.id);
    expect(findHost({ id: 'aws', name: 'Amazon Route 53' }).id).toBe('route53');
    expect(findHost(null).id).toBe('other');
    expect(findHost({ id: 'x', name: 'Example DNS' }).id).toBe('other');
  });
  it('writes a message with the name, the value and why', () => {
    const text = messageForDomainPerson('acme.com', 'emilia-key=abc;by=people');
    for (const part of ['Name: _emilia\n', 'Value: emilia-key=abc;by=people', '_emilia.acme.com', 'Why:']) expect(text).toContain(part);
  });
  it('knows its own key from another, and from an agent key', async () => {
    const { key } = await newCompanyKey();
    const mine = keyRecord('acme.com', { key, by: 'people' }).value;
    expect(shows([mine], key)).toBe('yes');
    expect(shows([keyRecord('acme.com', { key, by: 'agents' }).value], key)).toBe('wrong');
    expect(shows(['emilia-orders=all'], key)).toBe('no');
  });
  it('tells an agent key from the company key', async () => {
    const [own, agent] = [(await newCompanyKey()).key, (await newCompanyKey()).key];
    const lines = [keyRecord('acme.com', { key: own, by: 'people' }).value, keyRecord('acme.com', { key: agent, by: 'agents', max: { amount: '5', currency: 'USD' } }).value];
    expect([...agentKeys(lines, own)]).toEqual([agent]);
  });
  it('writes the orders rule as the rest of the code reads it', () => {
    expect(ORDERS_RULE).toBe(orderRuleRecord('acme.com', 'all').value);
  });
});

describe('the words that go to other people', () => {
  it('teaches nobody to follow a link', () => {
    expect(GO_AND_TYPE).not.toContain('http');
    expect(notice('acme.com')).toContain(GO_AND_TYPE);
    expect(notice('acme.com')).not.toContain('/c/');
  });
  it('points at the check page and says what the badge is for', () => {
    expect(badgeCode('acme.com')).toBe('<a href="https://www.emiliaprotocol.ai/c/acme.com"><img src="https://www.emiliaprotocol.ai/badge/acme.com" width="240" height="64" alt="Check an order from acme.com"></a>');
  });
  it('never promises more than a check', () => {
    const all = [badgeCode('a.com'), notice('a.com'), messageForDomainPerson('a.com', 'v'), JSON.stringify(DNS_HOSTS.map((h) => h.path('a.com')))].join(' ');
    expect(all).not.toMatch(/guarantee|insured|risk-free|trusted|verified|unhackable|—|!(?!DOCTYPE)/i);
  });
});

const row = (over: Partial<Row>): Row => ({ id: '1', kind: 'order', print: 'p', note: '', key: 'k', signed_at: '2026-01-01', holds_until: '2030-01-01', taken_back_at: null, checks: 0, last_checked_at: null, said: { number: 'PO-7', total: '18400', currency: 'USD', supplier: 'Arden Parts' }, ...over });

describe('the list', () => {
  const now = Date.parse('2026-06-01');
  it('tells holding, taken back and ran out apart', () => {
    expect([row({}), row({ taken_back_at: '2026-02-01' }), row({ holds_until: '2026-05-01' })].map((r) => stateOf(r, now))).toEqual(['holds', 'back', 'over']);
  });
  it('shows one row for each order, preferring one that holds', () => {
    expect(onePerThing([row({ id: 'new', taken_back_at: '2026-02-01' }), row({ id: 'old' }), row({ id: 'other', print: 'q' })], now).map((r) => r.id)).toEqual(['old', 'other']);
  });
  it('finds orders that run out within a week', () => {
    expect(endingSoon([row({ holds_until: '2026-06-05' }), row({ holds_until: '2026-06-20' }), row({ kind: 'account', holds_until: '2026-06-05' })], now)).toHaveLength(1);
  });
  it('searches number, total and supplier, and names what another key locked', () => {
    expect(['po-7', '18,400', 'arden', 'zzz'].map((s) => matches(row({}), s))).toEqual([true, true, true, false]);
    expect(matches(row({ said: null }), 'po')).toBe(false);
    expect(nameOf(row({ said: null }))).toBe('An order signed with another key');
    expect(masked('GB82 WEST 1234 5698 7654 32')).toBe('•••• 5432');
  });
  it('keeps even a long note within what the service takes', async () => {
    const table = readTable(`PO,Total,ZIP,Supplier\n${'A'.repeat(60)},999999999999.99,02138,${'é€'.repeat(80)}`);
    if (table.ok === false) throw new Error(table.why);
    const [good] = readOrders(table.lines, findColumns(table.lines, 'order'), 'USD').good;
    expect((await sealNote((await newCompanyKey()).secret, 'p', itemOf(good).note)).length).toBeLessThanOrEqual(MAX_NOTE_LENGTH);
  });
});

describe('a note and what was signed', () => {
  const company = 'acme.com';
  const facts = orderFacts('PO-9', { amount: '4999', currency: 'USD' }, '02138') as OrderFacts;
  const entryWith = async (secret: string, note: unknown) => {
    const print = await entryPrint(company, facts);
    return { id: '1', kind: 'order' as const, print, note: await sealNote(secret, print, note), key: 'k', signed_at: '2026-06-01T00:00:00Z', holds_until: '2030-01-01T00:00:00Z', taken_back_at: null, checks: 0, last_checked_at: null };
  };
  it('shows a note only when it matches', async () => {
    const pair = await newCompanyKey();
    const signer = { company, ...pair };
    const read = async (note: unknown) => readRow(signer, { ...await entryWith(pair.secret, note), key: pair.key });
    expect((await read({ number: 'PO-9', total: '4999.00', currency: 'USD', postcode: '02138' })).said).toMatchObject({ number: 'PO-9' });
    for (const note of [{ number: 'PO-9', total: '40', currency: 'USD', postcode: '02138', supplier: 'paper clips' }, { number: { a: 1 }, total: '4999', currency: 'USD' }, 'text', [1], { number: 'PO-9', total: '4999', currency: 'USD', postcode: '02138', supplier: {} }]) {
      expect(await read(note)).toMatchObject({ said: null, lies: true });
    }
  });
  it('takes one shipment back by itself, and all of an order that is in without a ZIP too', async () => {
    const note = { number: 'PO-9', total: '4999', currency: 'USD', postcode: '02138' };
    const one = { ...await entryWith((await newCompanyKey()).secret, note), said: note };
    const there = { ...await entryWith((await newCompanyKey()).secret, { ...note, postcode: '60607' }), id: '2', said: { ...note, postcode: '60607' }, print: 'there', signed_at: '2026-07-01T00:00:00Z' };
    expect(await takeBackList(company, [one], [one, there])).toEqual([{ kind: 'order', print: one.print, after: Date.parse(one.signed_at) }]);
    const placeless = await entryPrint(company, { ...facts, postcode: null });
    const bare = { ...one, id: '3', print: placeless, said: { ...note, postcode: '' } };
    // The take-back of the row without a ZIP is dated after everything it ends.
    for (const chosen of [one, bare]) expect((await takeBackList(company, [chosen], [one, there, bare])).find(({ print }) => print === placeless)).toEqual({ kind: 'order', print: placeless, after: Date.parse(there.signed_at) });
    expect(await takeBackList(company, [{ ...one, said: null, lies: true }])).toHaveLength(1);
  });
  it('points at keys that are not the one in use', () => {
    const k = (n: string) => n.repeat(43);
    const lines = [`emilia-key=${k('a')};by=people`, `emilia-key=${k('b')};by=agents;max=5USD`, `emilia-key=${k('c')};by=agents;max=5USD`, `emilia-key=${k('d')};by=people`];
    const now = Date.parse('2026-06-30');
    const seen = [{ key: k('b'), first_seen: '2026-06-25' }, { key: k('c'), first_seen: '2026-01-01' }];
    expect(keyLines(lines, k('a'), seen, now).map((line) => [line.who, line.warn])).toEqual([['own', false], ['agent', true], ['agent', false], ['other', true]]);
  });
});

describe('the pages', () => {
  it('says plainly what was checked', () => {
    expect(sentence({ order: 38, account: 1 })).toBe('38 orders and 1 bank account clear today.');
    expect(sentence({ order: 1, account: 0 })).toBe('1 order clears today.');
    expect(sentence({ order: 0, account: 0 })).toContain('Nothing clears yet');
    expect(checkedSentence([{ day: '2026-06-01', kind: 'order', cleared: 1, refused: 2 }], 'order')).toBe('In the last 30 days, 1 check of your orders cleared and 2 did not.');
  });
  it('shows a report as text only', () => {
    const html = renderToStaticMarkup(createElement(Reports, { signer: { company: 'a.com', key: 'k', secret: 's' }, onSeen: async () => undefined,
      reports: [{ id: '1', at: '2026-06-01', kind: 'order', what: '<img src=x onerror=alert(1)> http://evil.example', contact: '<b>me</b>', seen: false }] }));
    expect(html).toContain('&lt;img src=x');
    expect(html).not.toContain('<img');
    expect(html).not.toContain('href="http://evil');
  });
  it('cannot send a form before the program runs, and puts no secret in one', () => {
    for (const page of [Join, Desk]) {
      const html = renderToStaticMarkup(createElement(page));
      expect(html).toContain('<form');
      for (const button of html.match(/<button[^>]*>/g) ?? []) expect(button).toContain('disabled');
    }
  });
});

describe('what the second reviewer got past the desk', () => {
  const company = 'northwind.example';
  afterEach(() => vi.unstubAllGlobals());
  const facts = (number: string, total: string, zip = '02138') => orderFacts(number, { amount: total, currency: 'USD' }, zip) as OrderFacts;
  const item = (number: string, total: string, zip = '02138'): Item => ({ facts: facts(number, total, zip), note: { number, total, currency: 'USD', postcode: zip } });
  const held = async (id: string, key: string, number: string, total: string, zip = '02138', over: Partial<Row> = {}): Promise<Row> => ({
    ...row({ id, key, print: await entryPrint(company, facts(number, total, zip)), signed_at: new Date(Date.now() - 60_000).toISOString() }),
    said: { number, total, currency: 'USD', postcode: zip }, ...over,
  });
  /** A service that notes what it is sent. */
  function service(answer: (path: string, body: any) => object = () => ({ kept: 0, already: 0, ended: 0 })) {
    const sent: { path: string; body: any }[] = [];
    vi.stubGlobal('fetch', async (url: string, init: { body: string }) => {
      const call = { path: String(url).split('/clearing')[1], body: JSON.parse(init.body) };
      sent.push(call);
      return new Response(JSON.stringify(answer(call.path, call.body)), { headers: { 'content-type': 'application/json' } });
    });
    return sent;
  }
  const signer = async () => ({ company, ...await newCompanyKey() });

  it('never signs again what another key put in', async () => {
    const mine = await signer();
    const theirs = await held('a', 'the agent key', 'PO-2000', '480000', '89109');
    expect(await sameAgain(mine, theirs)).toBeNull();
    expect(await sameAgain(mine, { ...theirs, key: mine.key })).toMatchObject({ note: { number: 'PO-2000' } });
  });

  it('never asks to bring back what was canceled, and names it', async () => {
    const mine = await signer();
    const items = Array.from({ length: 202 }, (_each, i) => item(`PO-${i + 1}`, '10'));
    const sent = service((_path, body) => ({ kept: body.entries.length - 1, already: 0, taken_back: [1] }));
    const result = await putIn(mine, items, 90);
    expect(sent.every((call) => !('again' in call.body))).toBe(true);
    expect(numbers(result.takenBack)).toBe('PO-2, PO-202');
    await putIn(mine, result.takenBack, 90, undefined, { again: true });
    expect(sent.at(-1)!.body.again).toBe(true);
  });

  it('finds the other versions under one order number', async () => {
    const one = await held('1', 'k', 'PO-0090', '18000');
    const all = [one, await held('2', 'k', '90', '18400'), await held('3', 'k', '90', '18000', '60607'), await held('4', 'k', '91', '18000'),
      await held('5', 'k', '90', '1', '02138', { taken_back_at: '2026-01-02' })];
    const found = sameNumber([one], all);
    expect([found.tied.map((r) => r.id), found.other.map((r) => r.id)]).toEqual([[], ['2', '3']]);
    // In without a ZIP too: then the other places of the same total stop with it.
    const bare = sameNumber([one], [...all, await held('6', 'k', '90', '18000', '')]);
    expect([bare.tied.map((r) => r.id), bare.other.map((r) => r.id)]).toEqual([['3', '6'], ['2']]);
    const old = await oldVersions(company, [item('PO-90', '18400')], all);
    expect(old.map((each) => each.row.id)).toEqual(['1', '3']);
  });

  it.each([
    ['another total', ['18000', '02138'], ['18400', '02138']],
    ['another ZIP', ['18000', '02138'], ['18000', '60607']],
    ['no ZIP any more', ['18000', '02138'], ['18000', '']],
    ['a ZIP now', ['18000', ''], ['18000', '60607']],
  ])('takes the old version back in the same step, so the new one clears: %s', async (_what, [total, zip], [newTotal, newZip]) => {
    const mine = await signer();
    const sent = service();
    await replace(mine, [item('90', newTotal, newZip)], [await held('1', mine.key, '90', total, zip)], 90);
    expect(sent.map((call) => call.path)).toEqual(['/entries']);
    const answer = { keys: [keyRecord(company, { key: mine.key, by: 'people' }).value], rule: null, has: { order: true, account: false }, take_backs: sent[0].body.take_backs,
      entries: [{ signed: sent[0].body.entries[0].signed, taken_back: null, put_in: new Date().toISOString(), key_since: null }] };
    const later = () => Date.now() + 5_000;
    expect((await decide({ ...answer, company } as never, facts('90', newTotal, newZip), later)).says).toBe('clears');
    // With no ZIP any more, any ZIP is meant to clear.
    if (newZip) expect((await decide({ ...answer, company, entries: [] } as never, facts('90', total, zip), later)).says).toBe('taken_back');
  });

  it('sends what replaces something first, and never parts one number', async () => {
    const mine = await signer();
    const sent = service();
    const rows = [await held('1', mine.key, '300', '18000'), await held('2', mine.key, '305', '18000')];
    await replace(mine, [item('300', '18400'), ...Array.from({ length: 200 }, (_each, n) => item(`N${n}`, '5')), item('305', '18400'), item('300', '18400', '60607')], rows, 90);
    expect(sent.map(({ body }) => [body.entries.length, body.take_backs?.length ?? 0])).toEqual([[3, 2], [200, 0]]);
    const end = (number: string, print: string) => ({ number, print });
    const first = (each: string) => each[0];
    expect(lots(['a1', 'b1', 'a2', 'c'], first, [end('a', '1'), end('a', '2'), end('b', '3')], 2)).toEqual([{ items: ['a1', 'a2'], ends: [end('a', '1'), end('a', '2')] }, { items: ['b1'], ends: [end('b', '3')] }, { items: ['c'], ends: [] }]);
    // More under one number than a call can hold: no call is ever too big.
    const many = lots(['a1', 'a2', 'a3', 'a4', 'a5'], first, [end('a', '1'), end('a', '2'), end('a', '3')], 2);
    expect(many.map(({ items, ends }) => [items.length, ends.length])).toEqual([[2, 2], [2, 0], [1, 0]]);
  });

  it('keeps the old version when its replacement was canceled before, and sends the rest again', async () => {
    const calls: { items: string[]; ends: string[] }[] = [];
    const end = (number: string) => ({ number, print: `old ${number}` });
    const out = await sendLot({ items: ['a1', 'b1', 'b2'], ends: [end('a'), end('b')] }, (each) => each[0], async ({ items, ends }) => {
      calls.push({ items, ends: ends.map(({ print }) => print) });
      return calls.length === 1 ? { kept: 0, already: 0, taken_back: [1], ended: 0 } : { kept: items.length, already: 0, taken_back: [], ended: ends.length };
    });
    expect(calls).toEqual([{ items: ['a1', 'b1', 'b2'], ends: ['old a', 'old b'] }, { items: ['a1', 'b2'], ends: ['old a'] }]);
    expect(out).toEqual({ kept: 2, already: 0, ended: 1, still: 0, left: ['b1'], stayed: [end('b')] });
  });
});
