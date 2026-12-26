// SPDX-License-Identifier: Apache-2.0
import { createElement } from 'react';
import { renderToStaticMarkup, renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import CheckPage from '../app/check/CheckPage.js';
import Checker, { TypedFake, webAddress, type Checked } from '../components/clearing/Checker.js';
import Result, { Question, standsOut, Stop, total, warnings } from '../components/clearing/Result.js';
import { accountFacts, orderFacts, type Entry, type OrderFacts } from '../lib/clearing/entry.js';
import type { CheckAnswer, Verdict } from '../lib/clearing/verdict.js';
import { keyRecord } from '../lib/exchange/commitment.js';

const company = 'northwind.example';
const key = 'A'.repeat(43);
const at = Date.parse('2026-12-25T12:00:00Z');
const daysAgo = (days: number) => at - days * 86_400_000;
const iso = (days: number) => new Date(daysAgo(days)).toISOString();
const facts = orderFacts('PO-1042', { amount: '18400.00', currency: 'USD' }, '02138') as OrderFacts;
const entry: Entry = { company, kind: 'order', print: 'p', agent: null, signedAt: daysAgo(1), holdsUntil: daysAgo(-30), key, says: '' };
const yes = { says: 'clears', entry, addressOpen: false, putIn: daysAgo(40), keySince: daysAgo(40) } as const;
const answer = (more: Partial<CheckAnswer> = {}): CheckAnswer => ({ company, keys: [keyRecord(company, { key }).value], rule: 'all', since: iso(300), has: { order: true, account: true }, address_since: iso(5000), address_name: company, looks_like: [], entries: [], take_backs: [], ...more });
const checked = (verdict: Verdict, more: Partial<Checked> = {}): Checked => ({ company, facts, typed: { number: '1042', postcode: '02138', account: '', bank: '' }, answer: answer(), verdict, seenBy: 'you', apart: 0, at, ...more });
const bank = { facts: accountFacts('123456789', '021000021') as Checked['facts'], typed: { number: '', postcode: '', account: '123456789', bank: '021000021' } };
const words = (html: string) => html.replace(/<wbr\/?>/g, '').replace(/<[^>]*>/g, ' ').replace(/&#x27;|&#39;/g, "'").replace(/\s+/g, ' ').replace(/ ([.,?])/g, '$1');
const html = (verdict: Verdict, more: Partial<Checked> = {}, from: 'records' | 'message' | null = 'records') => renderToStaticMarkup(createElement(Result, { ...checked(verdict, more), from }));
const read = (...given: Parameters<typeof html>) => words(html(...given));
const green = (markup: string) => /yesStamp|_yes_/.test(markup);

describe('the form', () => {
  it.each([['any company', {}], ['one company', { company }]])('sends nothing before the page runs: %s', (_name, props) => {
    const markup = renderToString(createElement(Checker, props));
    expect(markup).toMatch(/<button[^>]* disabled=""[^>]*type="submit"|<button[^>]*type="submit"[^>]* disabled=""/);
    expect(markup.includes('name="company"')).toBe(!('company' in props));
  });
  it('asks on a company page which company the reader means, before the order', () => {
    const markup = renderToString(createElement(Checker, { company }));
    expect(markup).toContain('Which company do you think this is?');
    expect(markup.indexOf('name="known"')).toBeGreaterThan(0);
    expect(markup.indexOf('name="known"')).toBeLessThan(markup.indexOf('name="number"'));
  });
  it('understands a web address typed as an email address or a link', () => {
    for (const typed of ['northwind.example', ' Northwind.Example. ', 'https://www.northwind.example/suppliers?x=1', 'orders@northwind.example', 'www.northwind.example', 'Northwind <orders@northwind.example>', 'northwind.example:443']) {
      expect(webAddress(typed)).toBe(company);
    }
    for (const typed of ['', 'northwind', 'north wind.example', '10.0.0.1', 'https://', 'orders.northwind.example.evil.example!']) expect(webAddress(typed)).not.toBe(company);
    expect(webAddress('n\u043erthwind.example')).toMatch(/^xn--/);
  });
  it('shows a total without rounding it', () => {
    expect(total({ amount: '18400', currency: 'USD' })).toBe('$18,400.00');
    expect(total({ amount: '1234567.5', currency: 'EUR' })).toBe('1,234,567.50 EUR');
    expect(total({ amount: '5000', currency: 'JPY' })).toBe('5,000 JPY');
  });
});

describe('before the web address is proven', () => {
  it('asks where the address is from and shows nothing that reads as a yes', () => {
    const markup = renderToStaticMarkup(createElement(Question, { ...checked(yes), onFrom: () => undefined }));
    expect(words(markup)).toContain('One question before you ship. Where did you get this web address?');
    expect(words(markup)).toContain('From our own records');
    expect(words(markup)).toContain('From this message');
    expect(words(markup)).not.toMatch(/clears|signed|18,400/i);
    expect(markup).not.toMatch(/Stamp/);
    expect(green(markup)).toBe(false);
    expect(words(renderToStaticMarkup(createElement(Question, { ...checked(yes, bank), onFrom: () => undefined })))).toContain('before you pay.');
  });
  it('gives no yes when the address is from the message', () => {
    for (const from of ['message', null] as const) {
      const markup = html(yes, {}, from);
      expect(words(markup)).toContain('Not sure yet');
      expect(words(markup)).toContain('Anyone can join with a web address of their own, even a thief.');
      expect(words(markup)).not.toMatch(/signed that|Put in on|In the clearinghouse since/);
      expect(green(markup)).toBe(false);
    }
  });
  it('stops when the records name another company', () => {
    const text = words(renderToStaticMarkup(createElement(Stop, { typed: 'northwind.example', company: 'northwind-orders.example' })));
    expect(text).toContain('Stop Your records say northwind.example. This page checks northwind-orders.example. They are not the same.');
    expect(text).toContain('Check northwind.example instead');
  });
  it('points at an address that looks made to pass for another', () => {
    const of = (name: string) => warnings(answer({ company: name }), at).join(' ');
    expect(of('orders-northwind.example')).toContain('This address has “orders” in it. Many fakes are made that way.');
    for (const school of ['bayfield-edu.org', 'bayfielduedu.org']) expect(of(school)).toContain(standsOut(school));
    expect(standsOut('bayfielduedu.org')).toContain('does not end in .edu');
    expect([standsOut('bayfield.edu'), standsOut(company)]).toEqual([null, null]);
    expect(of('acme.com.evil.example')).toContain('This address has acme.com inside it, but it belongs to somebody else.');
    expect(of('xn--nrthwind-x1g.example')).toContain('letters from another alphabet');
  });
});

describe('a yes from a proven address', () => {
  it('is green when nothing speaks against it, and says what it covers', () => {
    const markup = html(yes);
    expect(green(markup)).toBe(true);
    const text = words(markup);
    expect(text).toContain('northwind.example signed that this order is its own: number 1042, $18,400.00, going to 02138.');
    expect(text).toContain('Only the number, the total and the ZIP match. We did not check the street, the goods, or which supplier it was meant for.');
    expect(text).toContain('Order details match');
    expect(text).toContain('A different street can share the same ZIP.');
    expect(text).toContain('This does not mean they will pay.');
    expect(text).toContain('Company’s key read by Your computer, from its web domain');
    expect(text).toContain('First registered northwind.example, ');
    expect(text).toContain('Put in on November 15, 2026');
    expect(text).toContain('A picture, a printout or a link proves nothing. Check it yourself at www.emiliaprotocol.ai/check.');
    expect(text).not.toContain('Tell the company');
    expect(green(html(yes, { answer: answer({ address_since: null, address_name: null }) }))).toBe(true);
    expect(read({ ...yes }, bank)).toContain('northwind.example signed that this bank account is its own. No bank confirmed it.');
  });
  it.each<[string, Verdict, Partial<Checked>, string]>([
    ['a look-alike', yes, { answer: answer({ looks_like: ['acme.com'], since: iso(40), address_since: iso(200) }) }, 'looks like this one: acme.com.'],
    ['another address inside it', yes, { company: 'acme.com.evil.example', answer: answer({ company: 'acme.com.evil.example' }) }, 'has acme.com inside it'],
    ['a name under another one', yes, { company: 'harvard.us.com', answer: answer({ company: 'harvard.us.com', address_name: 'us.com', since: iso(30) }) }, 'harvard.us.com is a name under us.com.'],
    ['a computer with the wrong date', yes, { apart: 20 * 86_400_000 }, 'The date on this computer is 20 days off. Set it right, then check again.'],
    ['a young web address', yes, { answer: answer({ address_since: iso(12) }) }, 'registered 12 days ago'],
    ['a new member', yes, { answer: answer({ since: iso(13) }) }, 'The company joined 13 days ago.'],
    ['a new key', { ...yes, keySince: daysAgo(2) }, {}, 'had this key for only 2 days'],
    ['a key of unknown age', { ...yes, keySince: null }, {}, 'do not know how long'],
    ['a new bank account', { ...yes, putIn: daysAgo(2) }, bank, 'This bank account was put in 2 days ago. Call the company on a number you already have before you pay.'],
    ['no delivery ZIP', { ...yes, addressOpen: true }, {}, 'The company did not say where this order goes. Call it to confirm the address before you ship.'],
  ])('is not green with %s, and gives that reason first', (_name, verdict, more, reason) => {
    const markup = html(verdict, more);
    expect(green(markup)).toBe(false);
    expect(markup).toContain('unsureStamp');
    const text = words(markup);
    expect(text).toContain('Not sure yet');
    expect(text).toContain(reason);
    if (text.includes('signed that')) expect(text.indexOf(reason)).toBeLessThan(text.indexOf('signed that'));
  });
  it('lets nobody hold back the yes of a company with a track record by joining with a look-alike, and still names it', () => {
    const markup = html(yes, { answer: answer({ looks_like: ['northwind-edu.example'], since: iso(20), address_since: iso(5000) }) });
    expect(green(markup)).toBe(true);
    expect(words(markup)).toContain('looks like this one: northwind-edu.example.');
  });
  it('stays green when the network blocks the reader’s own look, and says whom the answer relies on', () => {
    const markup = html(yes, { seenBy: 'us' });
    expect(green(markup)).toBe(true);
    expect(words(markup)).toContain('so this answer relies on EMILIA for that.');
    expect(words(markup)).toContain('Company’s key read by EMILIA only.');
    expect(read(yes)).not.toContain('relies on EMILIA');
  });
  it('never names the agent, and gives the limit when there is one', () => {
    const agent: Verdict = { ...yes, entry: { ...entry, agent: 'Approved by the CFO' } };
    expect(read(agent)).toContain('Placed by an AI agent. No person confirmed it here.');
    expect(read(agent)).not.toContain('CFO');
    expect(read(agent)).not.toContain('limit');
    expect(read(agent, { answer: answer({ keys: [keyRecord(company, { key, max: { amount: '20000', currency: 'USD' } }).value] }) })).toContain('limit for its agents is $20,000.00.');
  });
});

describe('everything that is not a yes', () => {
  it.each<[Verdict, Partial<Checked>, string, string]>([
    [{ says: 'does_not_clear', firm: true }, {}, 'Does not clear', 'northwind.example says all its orders are here. This one is not. Do not ship.'],
    [{ says: 'does_not_clear', firm: false }, {}, 'Does not clear', 'northwind.example has not put in an order with these details. Do not ship. Check the total, with and without tax and freight'],
    [{ says: 'does_not_clear', firm: true }, bank, 'Does not clear', 'If someone says the entry is late or being updated, do not pay.'],
    [{ says: 'taken_back', at }, {}, 'Taken back', 'northwind.example canceled this order on December 25, 2026. Do not ship.'],
    [{ says: 'ran_out', at }, {}, 'Ran out', 'signed this order, but only until December 25, 2026. Ask it to put the order in again before you ship.'],
    [{ says: 'nothing_in' }, {}, 'We can’t tell', 'has joined, but has not put in any orders. So a no says nothing here.'],
    [{ says: 'nothing_in' }, bank, 'We can’t tell', 'has not put in any bank details.'],
    [{ says: 'not_here' }, { seenBy: 'not_yet' }, 'We can’t tell', 'We see a key for northwind.example, but your computer does not see it in the web domain yet.'],
    [{ says: 'not_here' }, { answer: answer({ since: null, keys: [] }) }, 'We can’t tell', 'is not in the clearinghouse'],
  ])('%o', (verdict, more, stamp, sentence) => {
    const markup = html(verdict, more);
    expect(green(markup)).toBe(false);
    expect(words(markup)).toContain(stamp);
    expect(words(markup)).toContain(sentence);
    expect(words(markup)).toContain('proves nothing');
    expect(words(markup)).toMatch(/do not (ship|pay|act)/i);
  });
  it('offers the report only for an address that was not taken from the message', () => {
    const no: Verdict = { says: 'does_not_clear', firm: true };
    expect(read(no)).toContain('This goes to whoever runs northwind.example. Send it only if that address is in your own records.');
    expect(read(no, {}, null)).toContain('Tell the company');
    expect(read(no, {}, 'message')).not.toContain('Tell the company');
  });
  it('asks a company that is not here to join', () => {
    expect(read({ says: 'not_here' }, { answer: answer({ since: null, keys: [] }) })).toContain('/join#northwind.example');
  });
});

describe('what is published about an address, or built into it', () => {
  const listed = { address: 'westernu-edu.org', real: 'westernu.edu', name: 'Western University of Health Sciences', source: 'https://www.westernu.edu/notice.pdf', read: '2026-12-25', verify: 'point@westernu.edu' };
  const notice = { real: 'westernu.edu', name: listed.name, source: listed.source, read: listed.read, verify: listed.verify, fakes: 14 };
  const absent = (more: Partial<CheckAnswer>) => ({ answer: answer({ since: null, keys: [], ...more }) });

  it('shows a listed fake in red, whatever the signature says and wherever the address is from', () => {
    for (const from of ['records', 'message', null] as const) {
      const markup = html(yes, { company: listed.address, answer: answer({ company: listed.address, listed_fake: listed, stands_for: listed.real }) }, from);
      expect(green(markup)).toBe(false);
      expect(markup).toContain('noStamp');
      const text = words(markup);
      expect(text).toContain('Listed as fake');
      expect(text).toContain('Western University of Health Sciences lists westernu-edu.org as a fake used in its name. Its own address is westernu.edu. Do not ship or pay.');
      expect(text).toContain('It asks suppliers to send an order they doubt to point@westernu.edu.');
      expect(text).toContain('read on December 25, 2026.');
      expect(text).toContain('See every fake published for westernu.edu');
      expect(text).toContain('Check westernu.edu instead');
      expect(text).not.toMatch(/signed that|Where did you get|Order details match/);
      expect(markup).toContain(`href="${listed.source}"`);
      expect(markup).toContain('href="/fake-orders/westernu.edu"');
      expect(markup).toContain('href="/check#westernu.edu"');
    }
    expect(read({ says: 'not_here' }, absent({ listed_fake: { ...listed, verify: null } }))).not.toContain('order they doubt');
  });
  it('holds back a yes from an address that looks like a real one, and offers that one', () => {
    const like = { company: 'westernu-edu.org', address_name: 'westernu-edu.org', stands_for: 'westernu.edu' };
    const more = { company: like.company, answer: answer({ ...like, since: iso(40), address_since: iso(200) }) };
    const line = 'This address looks like westernu.edu, which is a real address. It is not the same one.';
    for (const from of ['records', 'message'] as const) {
      const markup = html(yes, more, from);
      expect(green(markup)).toBe(false);
      expect(words(markup)).toContain(line);
      expect(words(markup)).toContain('Check westernu.edu instead');
      expect(markup).toContain('href="/check#westernu.edu"');
    }
    expect(warnings(more.answer, at)).toContain(line);
    // An address with a track record is left alone: many honest names read this way too.
    expect(words(html(yes, { company: like.company, answer: answer(like) }, 'records'))).not.toMatch(/looks like|instead/);
    expect(read(yes)).not.toContain('instead');
  });
  it('says at once that a typed address is a published fake, before any order details', () => {
    const said = (typed: string) => renderToStaticMarkup(createElement(TypedFake, { typed }));
    for (const typed of ['westernu-edu.org', 'Buyer <po@WesternU-edu.org>', 'https://mail.westernu-edu.org/order']) {
      expect(words(said(typed))).toContain('Western University of Health Sciences lists westernu-edu.org as a fake used in its name. Its own address is westernu.edu. Do not ship or pay.');
      expect(said(typed)).toContain('href="/fake-orders/westernu-edu.org"');
    }
    for (const typed of ['', 'westernu.edu', 'northwind.example', 'not an address']) expect(said(typed)).toBe('');
  });
  it('still cannot tell about a real organization that has not joined, and says what it published', () => {
    const markup = html({ says: 'not_here' }, { company: 'westernu.edu', ...absent({ company: 'westernu.edu', notice }) });
    const text = words(markup);
    expect(text).toContain('We can’t tell');
    expect(text).toContain('Western University of Health Sciences asks suppliers to send an order they doubt to point@westernu.edu.');
    expect(text).toContain('It has published 14 fake addresses used in its name. See them');
    expect(markup).toContain('href="/fake-orders/westernu.edu"');
    const none = read({ says: 'not_here' }, absent({ notice: { ...notice, verify: null, fakes: 0 } }));
    expect(none).not.toMatch(/order they doubt|It has published/);
    expect(read({ says: 'not_here' }, absent({ notice: { ...notice, fakes: 1 } }))).toContain('1 fake address used');
    // Joined: the answer is about its signature, not about its notice.
    expect(read({ says: 'does_not_clear', firm: true }, { answer: answer({ notice }) })).not.toContain('order they doubt');
  });
});

describe('the words on the check page', () => {
  it('promise no more than the check does', () => {
    const text = renderToStaticMarkup(createElement(CheckPage)) + read(yes);
    expect(text).toContain('we cannot make up an order');
    expect(text).toContain('public DNS service');
    expect(text).not.toMatch(/guarantee|insured|risk-free|trusted company|verified company|bank-grade|unhackable|—|!(?!DOCTYPE)/i);
  });
});
