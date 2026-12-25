'use client';
// SPDX-License-Identifier: Apache-2.0
// A request that a company signed itself. This browser has checked it. We get to
// see it only if the reader accepts it here.

import { useState } from 'react';
import { styles } from '@/lib/tokens';
import { fingerprint, proofFile, type Commitment } from '@/lib/exchange/commitment';
import { Button, Copy, exchange, Field, formValue, money, saveFile, useSend } from '../company/account';
import { OwnCompany } from './own-company';
import css from '../company/company.module.css';

interface Accepted { confirmation: string; accepted_at: string; accepted_by: string; reference: string | null; released_at: string | null; record: string }
const fileName = (c: Commitment) => `${c.job.replace(/[^A-Za-z0-9.-]/g, '-')}-${c.from}`;
const moment = (value: string | number) => new Date(value).toLocaleString('en-US', { dateStyle: 'long', timeStyle: 'short' });

const TITLES: Record<string, (c: Commitment) => string> = {
  'order.place': (c) => `Order ${c.job} from ${c.from}`,
  'order.change': (c) => `${c.from} changes its order ${c.of}`,
  'order.cancel': (c) => `${c.from} cancels its order ${c.of}`,
  'quote.accept': (c) => `${c.from} accepts your quote`,
  'return.request': (c) => `${c.from} asks to return goods`,
  'supplier.bank_account.change': (c) => `New bank details from ${c.from}`,
  'terms.agree': (c) => `${c.from} agrees to a document`,
};

/** What a company signed, the same for the one who signs it and the one who gets it. */
export function Facts({ request: c }: { request: Commitment }) {
  return (
    <>
      <dl className={css.facts}>
        <div><dt>From</dt><dd>{c.from}</dd></div>
        <div><dt>For</dt><dd>{c.to}</dd></div>
        <div><dt>Placed by</dt><dd>{c.by.agent ? `${c.by.agent}, an AI agent acting for ${c.by.person}` : c.by.person}</dd></div>
        {c.approvedBy && <div><dt>Approved by</dt><dd>{c.approvedBy}</dd></div>}
        <div><dt>Signed on</dt><dd>{moment(c.signedAt)}</dd></div>
        <div><dt>Their number</dt><dd>{c.job}</dd></div>
        {c.of && <div><dt>About their order</dt><dd>{c.of}</dd></div>}
        {c.total && <div><dt>Most they will pay</dt><dd>{money(c.total)}</dd></div>}
        <div><dt>{c.total ? 'They will not take it back before' : 'Check it before'}</dt><dd>{moment(c.heldUntil)}</dd></div>
      </dl>
      <p>In the words they signed: “{c.says}”</p>
      <h3>The details they wrote</h3>
      <p>If something here disagrees with the rows above, the rows above count.</p>
      <dl className={css.facts}>{Object.entries(c.fields).map(([name, { label }]) => { const value = c.details[name]; return <div key={name}><dt>{label}</dt><dd>{typeof value === 'object' ? money(value) : String(value)}</dd></div>; })}</dl>
    </>
  );
}

export default function SignedRequest({ text, request: c }: { text: string; request: Commitment }) {
  const [accepted, setAccepted] = useState<(Accepted & { before?: boolean }) | null>(null);
  const { busy, run, problem } = useSend();
  const accept = (body: Record<string, string>) => run(async () => {
    const ask = (more = {}) => exchange<{ before?: boolean; accepted: Accepted }>('/signed', null, { commitment: text, company: c.from, ...body, ...more });
    const answer = await ask().catch((error: Error & { code?: string }) => {
      if (error.code !== 'accepted_earlier') throw error;
      if (!window.confirm(`Number ${c.job} was already accepted once for ${c.to}, and ${c.from} freed it since. Did you do the work then? Do not do it twice. Accept it again?`)) throw new Error(`You did not accept it. Ask ${c.from} on a number you already have.`);
      return ask({ again: true });
    });
    setAccepted({ ...answer.accepted, before: answer.before });
  });
  const facts = <Facts request={c} />;

  if (accepted) {
    return (
      <main className={css.main}>
        <h1 style={styles.h1}>{accepted.before ? 'This was already accepted' : 'Accepted'}</h1>
        <p style={styles.body} className={css.lead}>{accepted.before
          ? `Someone who gave the name “${accepted.accepted_by}” accepted it on ${moment(accepted.accepted_at)}. If that was not you or a colleague, do not act on it.`
          : `${c.from} signed order ${c.job}. EMILIA has recorded your acceptance and will reject any further acceptance of that number. Tell ${c.from} that you accepted it.`}</p>
        <section className={css.panel}>
          {accepted.released_at && <p role="alert" className={css.error}>{c.from} deleted the key that signed this, and freed the number on {moment(accepted.released_at)}. Somebody else may have used that key. Do not act on this before you have called {c.from} on a number you already have.</p>}
          <Copy label="Confirmation number, for your invoice" value={accepted.confirmation} />
          {facts}
          <Button onClick={() => saveFile(`${fileName(c)}-accepted.txt`, `${accepted.record}\n`, 'text/plain')}>Save the record</Button>
          <p style={{ margin: '16px 0 0' }}>It holds what {c.from} signed, and our word that we saw its key in its own web domain at that time. So it still proves this after they replace their key.</p>
        </section>
        <OwnCompany domain={c.to} />
      </main>
    );
  }
  return (
    <main className={css.main}>
      <h1 style={styles.h1}>{TITLES[c.action](c)}</h1>
      <section className={css.panel}>
        <p className={css.good}><strong>{c.from} signed this.</strong> The signature fits the key in its own web domain, and nothing was changed since. This page checked the signature on your computer, and we have not seen what it says. We only know that it is between {c.from} and {c.to}, because our site looked both up. If you would rather not rely on us for that, use <a className={css.link} href="/check-signed-order.html" download>the page you can keep</a>. It asks two other services.</p>
        {facts}
        <p>Is {c.to} not your company? Then do not act on it. Act only on what stands here, and not on a message that says something else{c.total ? ', such as another address to deliver to' : ''}. A real change is signed too.</p>
        {c.action === 'terms.agree' && <Compare expected={String(c.details.document)} />}
        {c.action === 'supplier.bank_account.change' || c.action === 'terms.agree'
          ? (
            <>
              <h2>Keep the proof</h2>
              <p>{c.from} can replace its key one day, and then the signed file alone proves nothing. So we confirm that its key is in its domain today. We get a fingerprint of the file, and not what it says.</p>
              {problem}
              <Button busy={busy} onClick={() => run(async () => {
                const { record } = await exchange<{ record: string }>('/signed/seen', null, { company: c.from, key: c.key, fingerprint: await fingerprint(new TextEncoder().encode(text)) });
                saveFile(`${fileName(c)}-proof.txt`, proofFile(text, record), 'text/plain');
              })}>Save the proof</Button>
            </>
          )
          : (
            <form className={css.form} onSubmit={(event) => { const at = formValue(event); void accept({ name: at('name'), ...(at('reference') ? { reference: at('reference') } : {}) }); }}>
              <h2>Accept it for {c.to}</h2>
              <p>This sends it to us. We check that number {c.job} is not taken, and give you a record. You can also accept without us: tell {c.from} yourself before {moment(c.heldUntil)}, and keep the signed file.</p>
              {problem}
              <Field label="Your name" name="name" maxLength={200} autoComplete="name" hint={`${c.from} can see this.`} />
              <label className={css.field}><span>Your own order number (optional)</span><input name="reference" maxLength={200} autoComplete="off" /></label>
              <Button busy={busy} type="submit">Accept</Button>
            </form>
          )}
      </section>
      <OwnCompany domain={c.to} />
    </main>
  );
}

function Compare({ expected }: { expected: string }) {
  const [same, setSame] = useState<boolean | null>(null);
  return (
    <>
      <label className={css.field}><span>Is it the document you have?</span><input type="file" onChange={async (event) => { const file = event.target.files?.[0]; setSame(file ? await fingerprint(new Uint8Array(await file.arrayBuffer())) === expected : null); }} /><small>Choose your own copy. It stays on your computer.</small></label>
      {same !== null && <p role="status" className={same ? css.good : css.error}>{same ? 'Yes. This is the document they agreed to.' : 'No. They agreed to a different document, or to another version of it.'}</p>}
    </>
  );
}
