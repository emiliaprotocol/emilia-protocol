'use client';
// SPDX-License-Identifier: Apache-2.0
// A made-up order that runs the real check: a key made here, one signature,
// then decide() on whatever is typed. Nothing is sent anywhere.

import { useEffect, useState } from 'react';
import { SealShows } from '@/components/clearing/Stage';
import { Seal, Slip, Stamp } from '@/components/clearing/ui';
import { orderFacts, signEntry } from '@/lib/clearing/entry';
import { decide, type CheckAnswer } from '@/lib/clearing/verdict';
import { keyRecord, newCompanyKey } from '@/lib/exchange/commitment';
import { typedMoney } from '@/lib/exchange/details';
import css from './site.module.css';

const COMPANY = 'northwind.example';
const PRINTED = { number: '1042', total: '18,400.00', zip: '02138' };
const THIEF_ZIP = '89109';

type Result = { tone: 'yes' | 'no' | 'unsure'; stamp: string; text: string };

async function makeExample(): Promise<CheckAnswer> {
  const { key, secret } = await newCompanyKey();
  const facts = orderFacts(PRINTED.number, typedMoney(PRINTED.total, 'USD'), PRINTED.zip);
  if ('wrong' in facts) throw new Error('The example order cannot be read.');
  const signed = await signEntry({ company: COMPANY, key, secret }, facts, { days: 30 });
  return {
    company: COMPANY, keys: [keyRecord(COMPANY, { key }).value], rule: null, since: null,
    has: { order: true, account: false }, address_since: null, address_name: null, looks_like: [],
    entries: [{ signed, taken_back: null, put_in: new Date().toISOString(), key_since: null }], take_backs: [],
  };
}

async function answerFor(example: CheckAnswer, typed: typeof PRINTED): Promise<Result> {
  const facts = orderFacts(typed.number, typedMoney(typed.total, 'USD'), typed.zip);
  if ('wrong' in facts) {
    const ask = { number: 'Type the order number.', total: 'Type the total like 18,400.00.', postcode: 'Type the whole ZIP code.' };
    return { tone: 'unsure', stamp: 'Not checked', text: ask[facts.wrong] };
  }
  // A blank ZIP is not the order as printed.
  const verdict = await decide(example, facts);
  return verdict.says === 'clears'
    ? { tone: 'yes', stamp: 'Order details match', text: `${COMPANY} signed this number, total and ZIP. Confirm the full address and supplier before shipping.` }
    : { tone: 'no', stamp: 'Does not clear', text: `${COMPANY} did not sign this order as written. Do not act on it.` };
}

export default function OrderDemo() {
  const [example, setExample] = useState<CheckAnswer | null>(null);
  const [failed, setFailed] = useState(false);
  const [typed, setTyped] = useState(PRINTED);
  const [result, setResult] = useState<Result | null>(null);

  useEffect(() => {
    let gone = false;
    makeExample().then(
      (made) => { if (!gone) setExample(made); },
      () => { if (!gone) setFailed(true); },
    );
    return () => { gone = true; };
  }, []);

  useEffect(() => {
    if (!example) return undefined;
    let gone = false;
    answerFor(example, typed).then(
      (next) => { if (!gone) setResult(next); },
      () => { if (!gone) setFailed(true); },
    );
    return () => { gone = true; };
  }, [example, typed]);

  const changed = typed !== PRINTED;
  const field = (name: keyof typeof PRINTED, label: string, mode: 'numeric' | 'decimal') => (
    <label className={css.field}>
      <span>{label}</span>
      <input value={typed[name]} inputMode={mode} autoComplete="off" spellCheck={false} disabled={!example}
        onChange={(event) => setTyped({ ...typed, [name]: event.target.value })} />
    </label>
  );

  return (
    <div className={css.demo}>
      {/* The big seal behind the order holds together only while the order clears. */}
      <SealShows scene={1} address={COMPANY} tone={result?.tone} />
      <Slip label="Try it with a made-up order" no="Purchase order" className={css.orderForm}>
        <div className={css.from}>
          <Seal address={COMPANY} size={44} />
          <p><span className={css.small}>From</span><strong>{COMPANY}</strong></p>
        </div>
        <div className={css.fields}>
          {field('number', 'Order number', 'numeric')}
          {field('total', 'Total, USD', 'decimal')}
          {field('zip', 'Delivery ZIP', 'numeric')}
        </div>
        <button type="button" className={changed ? css.secondary : css.thief} disabled={!example}
          onClick={() => setTyped(changed ? PRINTED : { ...PRINTED, zip: THIEF_ZIP })}>
          {changed ? 'Put the printed order back' : 'Try what a thief would change'}
        </button>
      </Slip>
      {/* On a phone the seal stands in the gap, right under the button, with the stamp across it. */}
      <div className={css.answer} role="status">
        {failed ? (
          <p>This browser cannot run the example. Update it, or <a href="/check">check an order</a> from another one.</p>
        ) : (
          <>
            <div className={css.gap} data-gap="">{result && <Stamp key={result.stamp} tone={result.tone}>{result.stamp}</Stamp>}</div>
            <p>{result ? result.text : 'The answer appears here.'}</p>
          </>
        )}
      </div>
      <p className={`${css.small} ${css.note}`}>This is the real check, running on your computer with a key made just now. Northwind is made up.</p>
      <p className={`${css.small} ${css.note}`}><strong>A real check first asks where you got the web address.</strong> It has to come from your own records. <a href="/check">Check an order you got</a>.</p>
    </div>
  );
}
