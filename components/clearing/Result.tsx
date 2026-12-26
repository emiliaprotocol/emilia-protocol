'use client';
// SPDX-License-Identifier: Apache-2.0
// The answer to one check: a stamp, what exactly is known, and what to do now.

import Link from 'next/link';
import { Fragment, useEffect, useId, useRef, useState, type ReactNode, type RefObject } from 'react';
import { Button, Copy, day, formValue, useSend } from '@/app/company/account';
import { report } from '@/lib/clearing/client';
import type { Facts } from '@/lib/clearing/entry';
import { established, givenOutBy, oddAddress } from '@/lib/clearing/odd-address';
import type { CompanyAnswer } from '@/lib/clearing/verdict';
import { companyKeys } from '@/lib/exchange/commitment';
import type { Money } from '@/lib/exchange/details';
import type { Checked } from './Checker';
import { SealShows } from './Stage';
import { Seal, Slip, Stamp } from './ui';
import css from './check.module.css';

const DAY = 86_400_000;
const SITE = 'https://www.emiliaprotocol.ai';

/** A web address that breaks after its dots, not in the middle of a name. */
export function Address({ of }: { of: string }) {
  return <span className={css.address}>{of.split('.').map((label, i) => <Fragment key={i}>{i > 0 && <>.<wbr /></>}{label}</Fragment>)}</span>;
}

/** The exact total as typed and signed, never rounded. */
export function total({ amount, currency }: Money): string {
  const [whole, part = ''] = amount.split('.');
  const cents = currency === 'JPY' && !part ? '' : `.${part.padEnd(2, '0')}`;
  const number = `${whole.replace(/\B(?=(\d{3})+$)/g, ',')}${cents}`;
  return currency === 'USD' ? `$${number}` : `${number} ${currency}`;
}

const ago = (since: string | number, now: number) => Math.floor((now - (typeof since === 'number' ? since : Date.parse(since))) / DAY);
const age = (count: number) => (count < 1 ? 'less than a day' : count === 1 ? '1 day' : `${count} days`);
const date = (at: number) => day(new Date(at).toISOString());

/** Named every time. It holds back a yes only from an address without a track record. */
const alike = ({ looks_like: names }: CompanyAnswer): string[] => (names.length === 0 ? []
  : [`${names.length === 1 ? 'Another company here has a web address that looks' : 'Other companies here have web addresses that look'} like this one: ${names.join(', ')}.`]);

/** What stands out in the web address itself. It needs no answer from us, so it can also be said when a check fails. */
export function standsOut(company: string): string | null {
  const odd = oddAddress(company);
  if (odd?.why === 'inside') return `This address has ${odd.name} inside it, but it belongs to somebody else.`;
  if (odd?.why === 'letters') return 'This address uses letters from another alphabet.';
  if (odd?.word === 'edu' && !company.endsWith('.edu')) return 'This address has “edu” in it, but it does not end in .edu. Nearly every US college has an address that does. Many fakes are made this way.';
  return odd ? `This address has “${odd.word}” in it. Many fakes are made that way.` : null;
}

/** The real address this one looks like. An address with a track record is left alone: many honest names read this way too. */
export const copies = (answer: CompanyAnswer, now: number): string | null => (answer.listed_fake || established(answer, now) ? null : answer.stands_for ?? null);

/** What is wrong with the look or the age of a web address itself. These keep a yes from being green. */
function doubts(answer: CompanyAnswer, now: number): string[] {
  const { company, address_since: registered, address_name: name } = answer;
  const list = established(answer, now) ? [] : alike(answer);
  const copied = copies(answer, now);
  if (copied) list.unshift(`This address looks like ${copied}, which is a real address. It is not the same one.`);
  const odd = oddAddress(company);
  if (odd && odd.why !== 'word') list.push(standsOut(company)!);
  const over = givenOutBy(company);
  if (over) list.push(`${company} is a name under ${over}. Whoever runs ${over} gives such names out, so this may be anybody.`);
  if (registered && ago(registered, now) < 90) {
    list.push(`${name && name !== company ? `The web address ${name}` : 'This web address'} was registered ${age(ago(registered, now))} ago.`);
  }
  return list;
}

/** Reasons to look twice at a web address, however its check came out. */
export function warnings(answer: CompanyAnswer, now: number): string[] {
  const list = [...new Set([...alike(answer), ...doubts(answer, now)])];
  const odd = oddAddress(answer.company);
  if (odd?.why === 'word') list.push(standsOut(answer.company)!);
  if (answer.since && ago(answer.since, now) < 14) list.push(`The company joined ${age(ago(answer.since, now))} ago.`);
  return list;
}

/** Why a signature that holds is still no green yes. Empty when nothing speaks against it. */
export function reasons({ facts, answer, verdict, apart, at }: Checked): string[] {
  if (verdict.says !== 'clears') return [];
  if (apart > DAY) return [`The date on this computer is ${age(Math.round(apart / DAY))} off. Set it right, then check again.`];
  const list = doubts(answer, at);
  if (!answer.since || ago(answer.since, at) < 14) list.push(answer.since ? `The company joined ${age(ago(answer.since, at))} ago.` : 'The company has not joined yet.');
  if (verdict.keySince === null) list.push('We do not know how long the company has had this key.');
  else if (ago(verdict.keySince, at) < 14) list.push(`The company has had this key for ${ago(verdict.keySince, at) < 1 ? '' : 'only '}${age(ago(verdict.keySince, at))}.`);
  // A date that cannot be read is no old date.
  if (facts.kind === 'account' && !(ago(verdict.putIn, at) >= 14)) list.push(`This bank account was put in ${age(ago(verdict.putIn, at) || 0)} ago.`);
  const call = `Call the company on a number you already have before you ${facts.kind === 'order' ? 'ship' : 'pay'}.`;
  const said = list.map((reason, i) => (i === 0 ? `${reason} ${call}` : reason));
  if (facts.kind === 'order' && verdict.addressOpen) said.push('The company did not say where this order goes. Call it to confirm the address before you ship.');
  return said;
}

export function Warnings({ list }: { list: string[] }) {
  if (list.length === 0) return null;
  return (
    <div className={css.warning}>
      <strong>Look twice at this web address.</strong>
      {list.map((text) => <p key={text}>{text}</p>)}
    </div>
  );
}

/** Scrolls a new slip into view and puts the keyboard there. */
function useArrive() {
  const top = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    top.current?.focus({ preventScroll: true });
    top.current?.scrollIntoView({ block: 'start', behavior: calm ? 'auto' : 'smooth' });
  }, []);
  return top;
}

/** Asked before any yes is shown: a thief can have a web address, a key and signed orders of their own. */
export function Question({ company, answer, facts, at, onFrom }: Checked & { onFrom: (from: 'records' | 'message') => void }) {
  const top = useArrive();
  return (
    <div ref={top} tabIndex={-1} className={css.result}>
      <SealShows tone="unsure" />
      <Slip tone="unsure">
        <div role="alert">
          <h2 className={css.ask1}>One question before you {facts.kind === 'order' ? 'ship' : 'pay'}.</h2>
          <p className={css.known}>Where did you get this web address?</p>
          <div className={css.who}><Seal address={company} size={72} /><div><p className={css.big}><Address of={company} /></p></div></div>
          <Warnings list={warnings(answer, at)} />
        </div>
        <div className={css.choices}>
          <button type="button" className={css.secondary} onClick={() => onFrom('records')}>From our own records</button>
          <button type="button" className={css.secondary} onClick={() => onFrom('message')}>From this message</button>
        </div>
        <p className={css.next}>Our own records means an old invoice, your customer list, or a contract. Not the email, call or link that brought this order.</p>
      </Slip>
    </div>
  );
}

/** The address typed from the reader's records is not the one this page checks. */
export function Stop({ typed, company }: { typed: string; company: string }) {
  const top = useArrive();
  return (
    <div ref={top} tabIndex={-1} className={css.result}>
      <SealShows tone="no" />
      <Slip tone="no">
        <div role="alert">
          <Stamp tone="no">Stop</Stamp>
          <p className={`${css.known} ${css.apart}`}>Your records say <Address of={typed} />. This page checks <Address of={company} />. They are not the same.</p>
          <p className={css.next}>Do not ship or pay because of anything on this page.</p>
        </div>
        <a className={css.secondary} href={`/check#${typed}`}>Check {typed} instead</a>
      </Slip>
    </div>
  );
}

/** A message the reader sends from their own mail program. We never send mail. */
export function AskToJoin({ company, kind }: { company: string; kind: Facts['kind'] }) {
  const subject = 'Can you put your orders in the EMILIA Clearinghouse?';
  const got = kind === 'order' ? 'an order in your company’s name and could not check it' : 'bank details in your company’s name and could not check them';
  const body = `Hello,\n\nI got ${got}. If you put your orders and bank details in the EMILIA Clearinghouse, anyone can check whether they are really yours. It starts with one line in your web domain, and there is a free plan:\n\n${SITE}/join#${company}\n\nThank you`;
  return (
    <div className={css.ask}>
      <h3>Ask them to join</h3>
      <p>Send this from your own mail program, to an address you already have for them.</p>
      <Copy label="Message" value={body} />
      <a className={css.secondary} href={`mailto:?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`}>Open in your mail program</a>
    </div>
  );
}

/** An organization published this address as a fake. That beats everything else, a signature too. */
function Listed({ fake, company, order, top }: { fake: NonNullable<CompanyAnswer['listed_fake']>; company: string; order: boolean; top: RefObject<HTMLDivElement | null> }) {
  return (
    <div ref={top} tabIndex={-1} className={css.result}>
      <SealShows tone="no" />
      <Slip tone="no" label={order ? 'Order check' : 'Bank details check'}>
        <div role="alert">
          <Stamp tone="no">Listed as fake</Stamp>
          <div className={css.who}><Seal address={company} size={72} /><div><p className={css.big}><Address of={company} /></p></div></div>
          <p className={css.known}>{fake.name} lists <Address of={fake.address} /> as a fake used in its name. Its own address is <Address of={fake.real} />.</p>
          <p className={css.next}>Do not ship or pay.</p>
          {fake.verify && <p className={css.next}>It asks suppliers to send an order they doubt to {fake.verify}.</p>}
          {/* Noon, so that the day reads the same in every time zone. */}
          <p className={css.next}>Source: <a href={fake.source} rel="noreferrer">the notice published by {fake.name}</a>, read on {day(`${fake.read}T12:00:00Z`)}.</p>
          <p className={css.next}><a href={`/fake-orders/${fake.real}`}>See every fake published for {fake.real}</a></p>
        </div>
        <a className={css.secondary} href={`/check#${fake.real}`}>Check {fake.real} instead</a>
      </Slip>
    </div>
  );
}

/** What a real organization that has not joined says about orders in its name. */
function Noticed({ notice }: { notice: NonNullable<CompanyAnswer['notice']> }) {
  return (
    <>
      {notice.verify && <p className={css.next}>{notice.name} asks suppliers to send an order they doubt to {notice.verify}.</p>}
      {notice.fakes > 0 && <p className={css.next}>It has published {notice.fakes} fake {notice.fakes === 1 ? 'address' : 'addresses'} used in its name. <a href={`/fake-orders/${notice.real}`}>See them</a></p>}
    </>
  );
}

function Report({ company, kind }: { company: string; kind: Facts['kind'] }) {
  const { busy, run, problem } = useSend();
  const [saved, setSaved] = useState(false);
  const id = useId();
  return (
    <Slip className={css.noPrint}>
      <h2 className={css.h2}>Tell the company that someone used its name</h2>
      {saved ? <p role="status" className={css.last}>Saved. Whoever runs {company} can read it. If money or goods are at stake, call them too.</p> : (
        <form onSubmit={(event) => { const at = formValue(event); const what = at('what'); if (!what) return; void run(async () => { await report(company, kind, what, at('contact') || undefined); setSaved(true); }); }}>
          <p>This goes to whoever runs {company}. Send it only if that address is in your own records. It is not locked, so we can read it too.</p>
          <div className={css.field}><label htmlFor={`${id}-what`}>What happened</label><textarea id={`${id}-what`} name="what" required maxLength={2000} rows={3} placeholder="Who sent it, how it reached you, what they asked for" /></div>
          <div className={css.field}><label htmlFor={`${id}-contact`}>How they can reach you (optional)</label><input id={`${id}-contact`} name="contact" maxLength={200} autoComplete="email" /></div>
          {problem}
          <Button busy={busy} type="submit">Send report</Button>
        </form>
      )}
    </Slip>
  );
}

type Shown = Checked & {
  /** Where the reader has the web address from. Only 'records' lets a yes show. Null when nobody asked. */
  from: 'records' | 'message' | null;
  onAnother?: () => void;
};

export default function Result({ from, onAnother, ...checked }: Shown) {
  const { company, facts, typed, answer, verdict, seenBy, at } = checked;
  const top = useArrive();
  const order = facts.kind === 'order';
  if (answer.listed_fake) return <Listed fake={answer.listed_fake} company={company} order={order} top={top} />;
  const act = order ? 'ship' : 'pay';
  const clears = verdict.says === 'clears';
  const unproven = clears && from !== 'records';
  const waiting = seenBy === 'not_yet';
  // A company that shows a key but never joined has nothing here, so there is nothing to compare with.
  const absent = !waiting && (verdict.says === 'not_here' || (!answer.since && (verdict.says === 'nothing_in' || (verdict.says === 'does_not_clear' && !verdict.firm))));
  const why = unproven ? [] : reasons(checked);

  let word: string;
  let tone: 'yes' | 'no' | 'unsure' = 'unsure';
  /** The large line, then the lines under it. */
  let known: ReactNode;
  const next: string[] = [];
  let signed = '';
  if (verdict.says === 'clears') {
    const where = facts.kind === 'order' && !verdict.addressOpen && facts.postcode ? `, going to ${typed.postcode}` : '';
    signed = facts.kind === 'order' ? `${company} signed that this order is its own: number ${typed.number}, ${total(facts.total)}${where}.` : `${company} signed that this bank account is its own.`;
  }

  if (unproven) {
    word = 'Not sure yet';
    known = 'Anyone can join with a web address of their own, even a thief.';
    next.push('Find the company’s web address yourself, in an old invoice or on its website that you looked up, and check that one.');
  } else if (waiting) {
    word = 'We can’t tell';
    known = `We see a key for ${company}, but your computer does not see it in the web domain yet.`;
    next.push('A new line can take an hour. Try again later, and do not act on it before.');
  } else if (absent) {
    word = 'We can’t tell';
    known = `${company} is not in the clearinghouse, so nobody can tell from here whether this is real.`;
    next.push(`Do not ${act} until you know. Call the company on a number you already have.`);
  } else if (verdict.says === 'clears') {
    word = why.length ? 'Not sure yet' : order ? 'Order details match' : 'Clears';
    if (!why.length) { tone = 'yes'; next.push(...alike(answer)); }
    known = why.length ? why[0] : signed;
    next.push(...why.slice(1), ...(why.length ? [signed] : []));
    if (verdict.entry.agent) {
      const max = companyKeys(answer.keys).find((line) => line.key === verdict.entry.key && line.max)?.max;
      next.push(`Placed by an AI agent. No person confirmed it here.${max ? ` The company’s limit for its agents is ${total(max)}.` : ''}`);
    }
    next.push(order
      ? `Only the number${verdict.addressOpen ? ' and the total match' : ', the total and the ZIP match'}. We did not check the street, the goods, or which supplier it was meant for. A different street can share the same ZIP. Confirm the full delivery address and your company’s name as the supplier before shipping. If anything changed, call Purchasing on a number from your own records. This does not mean they will pay.`
      : 'No bank confirmed it. If the account is new to you, call a number you already have before you pay.');
  } else if (verdict.says === 'taken_back') {
    word = 'Taken back';
    tone = 'no';
    known = verdict.replaced ? `${company} changed this order on ${date(verdict.at)}, so this version is out of date. Do not ${act}.` : `${company} canceled ${order ? 'this order' : 'these bank details'} on ${date(verdict.at)}. Do not ${act}.`;
    if (verdict.replaced) next.push('Ask for the current version, on a number you already have.');
  } else if (verdict.says === 'ran_out') {
    word = 'Ran out';
    known = `Do not ${act} yet. ${company} signed this ${order ? 'order' : 'bank account'}, but only until ${date(verdict.at)}.`;
    next.push(`Ask it to put ${order ? 'the order' : 'it'} in again before you ${act}.`);
  } else if (verdict.says === 'does_not_clear') {
    word = 'Does not clear';
    tone = 'no';
    if (!order) {
      known = `This is not one of ${company}’s bank accounts here. Do not pay.`;
      next.push('If someone says the entry is late or being updated, do not pay. Call a number you already have.');
    } else if (verdict.firm) {
      known = `${company} says all its orders are here. This one is not. Do not ship.`;
    } else {
      known = `${company} has not put in an order with these details. Do not ship.`;
      next.push('Check the total, with and without tax and freight, and the delivery ZIP. Some companies put their orders in overnight. If it is still no tomorrow, call a number you already have.');
    }
    if (facts.kind === 'order' && !facts.postcode) next.push('You checked it without a delivery address. If the order has one, type its ZIP or postal code and check again.');
  } else {
    word = 'We can’t tell';
    known = `${company} has joined, but has not put in any ${order ? 'orders' : 'bank details'}. So a no says nothing here.`;
    next.push(`Do not ${act} yet. Call a number you already have.`);
  }

  const registered = answer.address_since ? `${answer.address_name ?? company}, ${day(answer.address_since)}` : 'Not known';
  const rows: [string, string][] = [
    ['Web address checked', company],
    ['Checked', order ? 'An order' : 'Bank details'],
    ...(facts.kind === 'order' ? [
      ['Order number', typed.number], ['Total', `${total(facts.total)}${facts.total.currency === 'USD' ? ' USD' : ''}`], ['ZIP or postal code', typed.postcode || 'No delivery address'],
    ] as [string, string][] : [
      ['Account number or IBAN', typed.account], ...(typed.bank ? [['Bank code', typed.bank]] : []),
    ] as [string, string][]),
    // Dates of an entry would read like a yes to somebody who has not shown where the address comes from.
    ...(verdict.says === 'clears' && !unproven ? [['Put in on', date(verdict.putIn)], ['Holds until', date(verdict.entry.holdsUntil)]] as [string, string][] : []),
    ...(!unproven && (answer.keys.length > 0 || seenBy !== 'you') ? [['Company’s key read by', seenBy === 'you' ? 'Your computer, from its web domain'
      : seenBy === 'us' ? 'EMILIA only. Your network did not let your computer look.' : 'EMILIA only. Your computer does not see it yet.']] as [string, string][] : []),
    ...(!unproven ? [['First registered', registered]] as [string, string][] : []),
    ['Result', word],
    ['Time of this check', new Date(at).toLocaleString('en-US', { dateStyle: 'long', timeStyle: 'long' })],
  ];

  return (
    <div ref={top} tabIndex={-1} className={css.result}>
      <SealShows tone={tone} />
      <Slip tone={tone} label={order ? 'Order check' : 'Bank details check'}>
        <div role={tone === 'yes' ? 'status' : 'alert'}>
          <Stamp tone={tone}>{word}</Stamp>
          <div className={css.who}>
            <Seal address={company} size={72} />
            <div>
              <p className={css.big}><Address of={company} /></p>
              {!unproven && !absent && answer.since && <p>In the clearinghouse since {day(answer.since)}</p>}
              {!unproven && answer.address_since && <p>{answer.address_name && answer.address_name !== company ? `${answer.address_name} was first registered` : 'Web address first registered'} {day(answer.address_since)}</p>}
            </div>
          </div>
          {/* A yes that is held back gives its reasons as the answer, not twice. */}
          {(!clears || (unproven && copies(answer, at))) && <Warnings list={warnings(answer, at)} />}
          <p className={css.known}>{known}</p>
          {next.map((text) => <p key={text} className={css.next}>{text}</p>)}
          {absent && answer.notice && <Noticed notice={answer.notice} />}
          {/* Office networks often block the public DNS services, so this does not hold back a yes. */}
          {clears && !unproven && seenBy === 'us' && <p className={css.next}>Your network did not let your computer read the company’s key itself, so this answer relies on EMILIA for that.</p>}
        </div>
        {unproven && onAnother && <button type="button" className={`${css.secondary} ${css.another} ${css.noPrint}`} onClick={onAnother}>Check another web address</button>}
        {copies(answer, at) && <a className={`${css.secondary} ${css.noPrint}`} href={`/check#${copies(answer, at)}`}>Check {copies(answer, at)} instead</a>}
        {absent && <AskToJoin company={company} kind={facts.kind} />}
        <dl className={css.facts}>{rows.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
        <button type="button" className={`${css.secondary} ${css.noPrint}`} onClick={() => window.print()}>Print or save this result</button>
        <p className={css.proof}>A picture, a printout or a link proves nothing. Check it yourself at www.emiliaprotocol.ai/check.</p>
      </Slip>
      {from !== 'message' && !waiting && !absent && answer.since && (verdict.says === 'does_not_clear' || verdict.says === 'taken_back') && <Report company={company} kind={facts.kind} />}
      <aside className={`${css.protect} ${css.noPrint}`}>
        <p><strong>Could someone send an order in your company’s name?</strong> One line in your web domain lets anyone check, the way you just did.</p>
        <Link href="/join">Protect your company</Link>
      </aside>
    </div>
  );
}
