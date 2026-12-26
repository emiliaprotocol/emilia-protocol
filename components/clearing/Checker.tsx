'use client';
// SPDX-License-Identifier: Apache-2.0
// The form that asks: did this company sign this order, or these bank details?

import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Button, formValue, useSend } from '@/app/company/account';
import { check, clock, type Checked as Answered } from '@/lib/clearing/client';
import { accountFacts, orderFacts, type Facts, type Kind } from '@/lib/clearing/entry';
import { publishedFake } from '@/lib/clearing/published-fakes';
import { typedMoney } from '@/lib/exchange/details';
import { normalizeDomain } from '@/lib/standing/domain-name';
import Result, { Question, standsOut, Stop } from './Result';
import { SealShows } from './Stage';
import { Slip } from './ui';
import css from './check.module.css';

/** What the person typed, so the answer can show it back the way they wrote it. */
export interface Typed { number: string; postcode: string; account: string; bank: string }
export interface Checked extends Answered { company: string; facts: Facts; typed: Typed; at: number }

/** The web address in whatever was typed: an address, an email address or a link. Null when there is none. */
export function webAddress(typed: string): string | null {
  const text = typed.trim().replace(/^.*</, '').replace(/>.*$/, '').replace(/^mailto:/i, '')
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0].split('@').at(-1)!.replace(/:\d+$/, '');
  if (!text || /[\s%\\]/.test(text)) return null;
  try {
    // Letters from other alphabets come out as xn--, so a copy of a name does not look like the name.
    return normalizeDomain(new URL(`http://${text}`).hostname);
  } catch { return null; }
}

export const CURRENCIES = ['USD', 'CAD', 'EUR', 'GBP', 'MXN', 'AUD', 'CHF', 'CNY', 'JPY', 'INR'];
const SIGNS: Record<string, string[]> = { $: ['USD', 'CAD', 'MXN', 'AUD'], '€': ['EUR'], '£': ['GBP'], '¥': ['JPY', 'CNY'], '₹': ['INR'] };
/** Drops a money sign that agrees with the currency chosen. One that does not stays, and is refused. */
const unsigned = (amount: string, currency: string) => (SIGNS[amount.trim()[0]]?.includes(currency) ? amount.trim().slice(1).trim() : amount);
const looksIban = (value: string) => /^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(value.replace(/[\s-]/g, '').toUpperCase());

type FieldName = 'company' | 'known' | 'number' | 'total' | 'currency' | 'postcode' | 'account' | 'bank';
const WRONG: Record<FieldName, string> = {
  company: 'Type the company’s web address, such as northwind.example.',
  known: 'Type the company’s web address as your own records have it.',
  number: 'Type the order number as it stands on the order.',
  total: 'Type the total like 18,400.00, with a point before the cents.',
  currency: 'Type the three letters of the currency, such as SEK.',
  postcode: 'Type the ZIP or postal code, or check the box below if the order has no delivery address.',
  account: 'Look at the account number or IBAN again. One character is wrong or missing.',
  bank: 'Type the routing number, sort code or bank code that came with the account.',
};

/** Some older browsers cannot check a signature. They must not answer "does not clear" for that reason. */
async function canCheck(): Promise<boolean> {
  try { await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']); return true; } catch { return false; }
}

/** With `company`, on that company's own page, the reader types its address before anything is sent. */
/** Said as soon as the address is typed: an organization lists it as a fake. That needs nothing about the order. */
export function TypedFake({ typed }: { typed: string }) {
  const asked = webAddress(typed);
  const fake = asked ? publishedFake(asked) : null;
  if (!fake) return null;
  return (
    <p className={css.wrong} role="alert">
      {fake.notice.name} lists {fake.address} as a fake used in its name. Its own address is {fake.notice.real}. Do not ship or pay. <a href={`/fake-orders/${fake.address}`}>See where it says so</a>
    </p>
  );
}

export default function Checker({ company }: { company?: string }) {
  const [kind, setKind] = useState<Kind>('order');
  const [currency, setCurrency] = useState('USD');
  const [noAddress, setNoAddress] = useState(false);
  const [iban, setIban] = useState(false);
  const [wrong, setWrong] = useState<FieldName | null>(null);
  const [result, setResult] = useState<Checked | null>(null);
  const [from, setFrom] = useState<'records' | 'message' | null>(null);
  const [other, setOther] = useState<string | null>(null);
  const [showing, setShowing] = useState(''); // The web address as typed so far, only for the seal behind the form.
  const address = useRef<HTMLInputElement>(null);
  const version = useRef(0);
  const { busy, run, problem } = useSend();
  const id = useId();

  const changed = () => { version.current += 1; setResult(null); setFrom(null); setOther(null); setWrong(null); };
  const another = () => { changed(); if (address.current) { address.current.value = ''; address.current.focus(); } setShowing(''); };
  // "Check acme.com instead" comes here with that address after the #, also from a result on this page.
  useEffect(() => {
    if (company) return undefined;
    const take = () => {
      const given = webAddress(window.location.hash.slice(1));
      if (!given || !address.current) return false;
      address.current.value = given;
      setShowing(given);
      return true;
    };
    const again = () => { if (take()) { changed(); address.current?.focus(); } };
    take();
    window.addEventListener('hashchange', again);
    return () => window.removeEventListener('hashchange', again);
  }, [company]);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    const at = formValue(event);
    const form = event.currentTarget;
    changed();
    // So that the same "Check instead" link works a second time.
    if (window.location.hash) window.history.replaceState(null, '', window.location.pathname + window.location.search);
    const refuse = (field: FieldName) => { setWrong(field); (form.elements.namedItem(field) as HTMLElement | null)?.focus(); };
    const asking = webAddress(at(company ? 'known' : 'company'));
    if (!asking) return refuse(company ? 'known' : 'company');
    if (company && asking !== company) return setOther(asking);
    const typed: Typed = { number: at('number'), postcode: noAddress ? '' : at('postcode'), account: at('account'), bank: at('bank') };
    let facts: Facts;
    if (kind === 'order') {
      const code = currency === 'other' ? at('currency').toUpperCase() : currency;
      if (!orderNumberHolds(typed.number)) return refuse('number');
      if (!/^[A-Z]{3}$/.test(code)) return refuse('currency');
      const made = orderFacts(typed.number, typedMoney(unsigned(at('total'), code), code), typed.postcode);
      if ('wrong' in made) return refuse(made.wrong);
      if (!noAddress && !typed.postcode) return refuse('postcode');
      facts = made;
    } else {
      const made = accountFacts(typed.account, typed.bank);
      if ('wrong' in made) return refuse(made.wrong);
      facts = made;
      if (facts.bank === null) typed.bank = '';
    }
    const asked = version.current;
    void run(async () => {
      if (!await canCheck()) throw new Error('This browser cannot check a company’s signature. Update it, or use another browser.');
      // A fake address often has no working name servers, and then we have no answer. What stands out in it is said all the same.
      const answered = await check(asking, facts).catch((error: Error) => {
        const fake = publishedFake(asking);
        const listed = fake && `${fake.notice.name} lists ${fake.address} as a fake used in its name. Its own address is ${fake.notice.real}. Do not ship or pay.`;
        throw new Error([error.message, listed || standsOut(asking)].filter(Boolean).join(' '));
      });
      if (asked !== version.current) return;
      setResult({ ...answered, company: asking, facts, typed, at: clock() });
    });
  };

  const field = (name: FieldName, label: string, props: React.InputHTMLAttributes<HTMLInputElement>, hint?: ReactNode) => (
    <div className={css.field}>
      <label htmlFor={`${id}-${name}`}>{label}</label>
      <input id={`${id}-${name}`} name={name} autoComplete="off" spellCheck={false} aria-invalid={wrong === name || undefined}
        aria-describedby={[wrong === name && `${id}-${name}-wrong`, hint && `${id}-${name}-hint`].filter(Boolean).join(' ') || undefined} {...props} ref={name === 'company' ? address : undefined}
        onInput={name === 'company' ? (event) => setShowing(event.currentTarget.value) : undefined} />
      {wrong === name && <p id={`${id}-${name}-wrong`} className={css.wrong} role="alert">{WRONG[name]}</p>}
      {hint && <p id={`${id}-${name}-hint`} className={css.hint}>{hint}</p>}
      {name === 'company' && <TypedFake typed={showing} />}
    </div>
  );

  return (
    <div className={css.checker}>
      {showing && <SealShows address={webAddress(showing) ?? showing.trim().toLowerCase()} />}
      <Slip className={css.formSlip}>
        <form onSubmit={submit} onChange={changed} noValidate>
          {company && (
            <div className={css.first}>
              <h2>Which company do you think this is?</h2>
              {field('known', 'Its web address, from your own records', { autoCapitalize: 'none', inputMode: 'url', className: css.mono }, 'Take it from an old invoice or your customer list, not from the message.')}
            </div>
          )}
          <fieldset className={css.kinds}>
            <legend>What do you want to check?</legend>
            {(['order', 'account'] as const).map((each) => (
              <label key={each}><input type="radio" name="kind" value={each} checked={kind === each} onChange={() => setKind(each)} /><span>{each === 'order' ? 'An order' : 'Bank details'}</span></label>
            ))}
          </fieldset>
          {!company && field('company', 'Company’s web address', { placeholder: 'northwind.example', autoCapitalize: 'none', inputMode: 'url', className: css.mono },
            'Take it from your own records or an old invoice, not from the message.')}
          {kind === 'order' ? (
            <>
              {field('number', 'Order number', { placeholder: 'PO-1042', className: css.mono })}
              <div className={css.money}>
                {field('total', 'Total', { placeholder: '18,400.00', inputMode: 'decimal', className: css.mono })}
                <div className={css.field}>
                  <label htmlFor={`${id}-unit`}>Currency</label>
                  <select id={`${id}-unit`} value={currency} onChange={(event) => setCurrency(event.target.value)}>
                    {CURRENCIES.map((code) => <option key={code}>{code}</option>)}
                    <option value="other">Other</option>
                  </select>
                </div>
              </div>
              {currency === 'other' && field('currency', 'Currency letters', { maxLength: 3, autoCapitalize: 'characters', className: css.mono })}
              {field('postcode', 'ZIP or postal code it goes to', { disabled: noAddress, autoCapitalize: 'characters', className: css.mono })}
              <label className={css.tick}><input type="checkbox" checked={noAddress} onChange={(event) => setNoAddress(event.target.checked)} /><span>The order has no delivery address</span></label>
            </>
          ) : (
            <>
              <div onInput={(event) => setIban(looksIban((event.target as HTMLInputElement).value))}>
                {field('account', 'Account number or IBAN', { autoCapitalize: 'characters', className: css.mono })}
              </div>
              {!iban && field('bank', 'Routing number, sort code or bank code', { autoCapitalize: 'characters', className: css.mono }, 'An IBAN does not need one.')}
            </>
          )}
          {problem}
          <div className={css.actions}><Button busy={busy} type="submit">{kind === 'order' ? 'Check this order' : 'Check these bank details'}</Button></div>
          <p className={css.private}>What you type stays on this computer. We get the web address and a fingerprint of the rest.</p>
        </form>
      </Slip>
      {company && other && <Stop typed={other} company={company} />}
      {result && (result.verdict.says === 'clears' && !result.answer.listed_fake && !company && !from
        ? <Question key={result.at} {...result} onFrom={setFrom} />
        : <Result key={`${result.at}-${from}`} {...result} from={company ? 'records' : from} onAnother={company ? undefined : another} />)}
    </div>
  );
}

/** orderFacts stops at the first wrong field. This lets the form point at the number before it looks at the currency. */
const orderNumberHolds = (value: string) => !('wrong' in orderFacts(value, { amount: '1', currency: 'USD' }));
