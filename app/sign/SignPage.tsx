'use client';
// SPDX-License-Identifier: Apache-2.0
// A person signs orders, and other requests, in the name of their company. The
// key is made in this browser and saved on their own computer. We never get it,
// and nothing on this page sends us what they sign.

import { useEffect, useState } from 'react';
import { ABOUT_AN_ORDER, companyKeys, fingerprint, keyRecord, newCompanyKey, readCommitment, sentence, signCommitment, WHY, type Commitment } from '@/lib/exchange/commitment';
import { typedMoney, type Details, type Fields } from '@/lib/exchange/details';
import { MIN_PASSPHRASE, openKey, sealKey, type OpenKey } from '@/lib/exchange/key-file';
import { normalizeDomain, recordHost } from '@/lib/standing/domain-name';
import { styles } from '@/lib/tokens';
import { Button, Copy, Field, formValue, saveFile, takeSecret, useNextLink, useSend } from '../company/account';
import { lookUp, supplierTerms, type CompanySays } from '../order/own-company';
import { Facts } from '../order/SignedRequest';
import css from '../company/company.module.css';

/** What a person can sign here. `spends`: the most it may cost has to be said. */
const KINDS: Record<string, { name: string; spends?: true; fields: Record<string, string>; lines?: string; file?: true; number: string }> = {
  'order.place': { name: 'An order', spends: true, lines: 'What you order', fields: { deliver_to: 'Deliver to' }, number: 'Your order number' },
  'order.change': { name: 'A change to an order', spends: true, lines: 'The whole order as it is now', fields: { deliver_to: 'Deliver to' }, number: 'A new number for this change' },
  'order.cancel': { name: 'The end of an order', fields: { reason: 'Reason' }, number: 'A new number for this' },
  'supplier.bank_account.change': { name: 'Our new bank details', fields: { holder: 'Account holder', account: 'Account number or IBAN', bank: 'Bank and routing number' }, number: 'A number for this' },
  'terms.agree': { name: 'Our agreement to a document', fields: { title: 'Name of the document' }, file: true, number: 'A number for this' },
};
const HOW = 'Write the amount like 1200 or 1200.50, above zero, and the currency like USD.';

export default function SignPage() {
  const [domain, setDomain] = useState('');
  const [mine, setMine] = useState<OpenKey | null>(null);
  const [says, setSays] = useState<CompanySays | null>(null);
  useNextLink();
  // eslint-disable-next-line react-hooks/set-state-in-effect -- window is not available while rendering on the server
  useEffect(() => { const given = normalizeDomain(takeSecret()); if (given) setDomain(given); }, []);
  const look = async (company: string) => { const found = await lookUp(company); setSays(found); return found; };

  return (
    <main className={css.main}>
      <h1 style={styles.h1}>{mine ? `Sign for ${mine.company}` : 'Sign orders in your company’s name'}</h1>
      <p style={styles.body} className={css.lead}>{mine ? 'Your key is open in this tab only. Close the tab to put it away.'
        : 'Then your suppliers can tell your orders from fake ones. You sign with your own key, and anyone can check it against your own web domain, even without us. Free, with no account.'}</p>
      {mine
        ? <><InYourDomain {...{ mine, says, look }} /><Sign {...{ mine, look }} /><TheRule {...{ company: mine.company, says, look }} /></>
        : <GetKey key={domain} domain={domain} onOpen={(key) => { setMine(key); void look(key.company).catch(() => undefined); }} />}
    </main>
  );
}

function GetKey({ domain, onOpen }: { domain: string; onOpen: (key: OpenKey) => void }) {
  const [have, setHave] = useState(false);
  const { busy, run, problem } = useSend();
  if (have) {
    return (
      <form className={css.panel} onSubmit={(event) => { const at = formValue(event); const file = new FormData(event.currentTarget).get('file') as File; void run(async () => onOpen(await openKey(await file.text(), at('passphrase')))); }}>
        <h2>Open your key</h2>
        {problem}
        <Field label="Your key file" name="file" type="file" />
        <Field label="Its passphrase" name="passphrase" type="password" autoComplete="off" hint="Both stay in this browser." />
        <div className={css.two}><Button busy={busy} type="submit">Open</Button><button type="button" className={css.link} onClick={() => setHave(false)}>Make a new key</button></div>
      </form>
    );
  }
  const make = async (at: (name: string) => string) => {
    const company = normalizeDomain(at('company'));
    if (!company) throw new Error('Type your web address like acme.com.');
    if (at('passphrase') !== at('again')) throw new Error('The two passphrases are not the same.');
    const pair = await newCompanyKey().catch(() => { throw new Error('This browser cannot make a key. Use the current version of Chrome, Edge, Firefox or Safari.'); });
    const key = { company, ...pair };
    saveFile(`${company}-key.json`, await sealKey(key, at('passphrase')), 'application/json');
    onOpen(key);
  };
  return (
    <form className={css.panel} onSubmit={(event) => { const at = formValue(event); void run(() => make(at)); }}>
      <h2>Make your company’s key</h2>
      <p>It works like a company stamp: whoever has the file and its passphrase can sign for your company. It is made in this browser and saved on your computer. We never get it, so we cannot replace it either.</p>
      {problem}
      <Field label="Your company’s web address" name="company" defaultValue={domain} placeholder="acme.com" autoCapitalize="none" spellCheck={false} />
      <Field label="Choose a passphrase" name="passphrase" type="password" minLength={MIN_PASSPHRASE} autoComplete="new-password" hint={`At least ${MIN_PASSPHRASE} characters. Without it the file is no use to anybody.`} />
      <Field label="The passphrase again" name="again" type="password" autoComplete="new-password" />
      <div className={css.two}><Button busy={busy} type="submit">Make the key and save it</Button><button type="button" className={css.link} onClick={() => setHave(true)}>I already have a key file</button></div>
    </form>
  );
}

type Look = (company: string) => Promise<CompanySays>;

function InYourDomain({ mine, says, look }: { mine: OpenKey; says: CompanySays | null; look: Look }) {
  const [limit, setLimit] = useState('');
  const [currency, setCurrency] = useState('USD');
  const [checked, setChecked] = useState(false);
  const { busy, run, problem } = useSend();
  const shown = companyKeys(says?.keys ?? []).filter(({ key }) => key === mine.key);
  if (shown.length > 0 && shown.every(({ understood, by }) => understood && by !== 'agents')) {
    const max = shown.find((line) => line.max)?.max;
    return <section className={css.panel}><h2>Your key is in your domain</h2><p style={{ margin: 0 }}>Anyone can now check what you sign.{max ? ` Your domain says that one request may cost at most ${max.amount} ${max.currency} with this key.` : ''} Did you lose the key, or did somebody else get it? Delete its line at {recordHost(mine.company)}. Once everybody sees that, which can take a day, nobody can accept anything new with it. What was accepted before still counts.</p></section>;
  }
  const max = typedMoney(limit, currency);
  const unclear = limit.trim() !== '' && !max;
  const { host, value } = keyRecord(mine.company, { key: mine.key, by: 'people', max });
  return (
    <section className={css.panel}>
      <h2>Put your key in your domain</h2>
      {shown.length > 0 && <p role="alert" className={css.error}>Your domain shows this key, but its line says that only AI agents may use it, or something we do not understand. Others will refuse what you sign here. Put the line below there instead.</p>}
      <p>Add this TXT record where you manage {mine.company}, or send it to whoever does. It is the public half. Everybody may see it, and nobody can sign with it.</p>
      <div className={css.pair}>
        <label className={css.field}><span>Most that one request may cost (optional)</span><input value={limit} onChange={(event) => setLimit(event.target.value)} inputMode="decimal" placeholder="5000" /><small>Suppliers then refuse any request above it, even from someone who stole the key. It counts for each request and does not limit how many there are. A key with a limit cannot sign anything without a price: no cancellations, no new bank details and no agreements.</small></label>
        <label className={css.field}><span>Currency</span><input value={currency} onChange={(event) => setCurrency(event.target.value)} maxLength={3} /></label>
      </div>
      {unclear ? <p role="alert" className={css.error}>We cannot read that limit. {HOW}</p> : <><Copy label="Name" value={host} /><Copy label="Value" value={value} /></>}
      {problem}
      {checked && shown.length === 0 && <p role="alert" className={css.error}>We do not see it yet. It can take a while to appear. You can sign already, but nobody can check it before then.</p>}
      <Button busy={busy} onClick={() => run(async () => { await look(mine.company); setChecked(true); })}>Check the record</Button>
    </section>
  );
}

function Sign({ mine, look }: { mine: OpenKey; look: Look }) {
  const [action, setAction] = useState('order.place');
  const [draft, setDraft] = useState<{ signed: string; request: Commitment; checkable: boolean } | null>(null);
  const [saved, setSaved] = useState('');
  const { busy, run, problem } = useSend();
  const kind = KINDS[action];

  const sign = async (at: (name: string) => string, file: File | null) => {
    const to = normalizeDomain(at('to'));
    if (!to) throw new Error('Type the other company’s web address like borealis.com.');
    const fields: Fields = {}; const details: Details = {};
    const add = (name: string, label: string, value: string) => { fields[name] = { type: 'text', label }; details[name] = value; };
    if (kind.lines) at('lines').split('\n').map((line) => line.trim()).filter(Boolean).forEach((line, i) => add(`item_${i + 1}`, `Item ${i + 1}`, line));
    for (const [name, label] of Object.entries(kind.fields)) add(name, label, at(name));
    if (kind.file) add('document', 'Fingerprint of the document', await fingerprint(new Uint8Array(await file!.arrayBuffer())));
    const total = kind.spends ? typedMoney(at('total'), at('currency')) : undefined;
    if (total === null) throw new Error(HOW);
    const signed = await signCommitment({ ...mine, from: mine.company, to, action, job: at('job'), of: at('of') || undefined, fields, details, by: { person: at('person') }, holdDays: Number(at('days')), total })
      .catch((error: Error) => { throw new Error(/(job|of)$/.test(error.message) ? 'A number can hold letters, digits and . _ / - and no spaces.' : error.message); });
    // The way the other company will see it, before it goes out.
    const { keys } = await look(mine.company);
    const seen = await readCommitment(signed, { from: mine.company, to, records: keys });
    if (!seen.ok && seen.why === 'not_allowed') throw new Error(`Your own domain does not let this key sign this. ${to} would refuse it. Look at the limit in your domain, or use another key.`);
    if (!seen.ok && !['no_key', 'not_signed'].includes(seen.why)) throw new Error(`${to} would refuse this. ${WHY[seen.why]}`);
    const own = await readCommitment(signed, { from: mine.company, to, records: [keyRecord(mine.company, { key: mine.key }).value] });
    if (!own.ok) throw new Error(`${to} would refuse this. ${WHY[own.why]}`);
    setDraft({ signed, request: own.commitment, checkable: seen.ok });
  };

  const save = () => {
    const name = `${draft!.request.job.replace(/[^A-Za-z0-9.-]/g, '-')}-${mine.company}.txt`;
    saveFile(name, `${draft!.signed}\n`, 'text/plain');
    setSaved(name);
  };

  if (draft && saved) {
    const { request: { to, job }, checkable } = draft;
    return (
      <section className={css.panel}>
        <h2>Signed</h2>
        <p>We saved <strong>{saved}</strong> on your computer. Send it to {to} the way you always do. It is no use to any other company.</p>
        {!checkable && <p className={css.notice}>Your key is not in your domain yet, so {to} cannot check this. Add the record above before you send it.</p>}
        <Copy label="Text to send with it" value={`Attached is ${job} from ${mine.company}, signed with our own key. Please check it before you act on it: type emiliaprotocol.ai/order in your browser and choose the attached file. It is free and needs no account.`} />
        <Button onClick={() => { setDraft(null); setSaved(''); }}>Sign something else</Button>
      </section>
    );
  }
  // The form stays there behind it, so going back keeps what was typed.
  return (
    <>
    {draft && (
      <section className={css.panel}>
        <h2>Is this right?</h2>
        <p>This is what {draft.request.to} will see. Nothing is saved yet. Once the file is out, you cannot take it back before the time it says.</p>
        <Facts request={draft.request} />
        <div className={css.two}><Button onClick={save}>Yes, save the signed file</Button><button type="button" className={css.link} onClick={() => setDraft(null)}>Go back and change it</button></div>
      </section>
    )}
    <form className={css.panel} key={action} hidden={draft !== null} onSubmit={(event) => { const at = formValue(event); const file = new FormData(event.currentTarget).get('file') as File | null; void run(() => sign(at, file)); }}>
      <h2>Sign something</h2>
      <label className={css.field}><span>What do you want to sign?</span>
        <select value={action} onChange={(event) => setAction(event.target.value)}>{Object.entries(KINDS).map(([id, { name }]) => <option key={id} value={id}>{name}</option>)}</select>
        <small>Your company will say: “{sentence(action)}”</small></label>
      <Field label="Web address of the company it is for" name="to" placeholder="borealis.com" autoCapitalize="none" autoComplete="off" spellCheck={false} />
      <Field label={kind.number} name="job" maxLength={64} autoComplete="off" spellCheck={false} hint="Use each number once. This page keeps no list of them." />
      {ABOUT_AN_ORDER.includes(action) && <Field label="Number of the order it is about" name="of" maxLength={64} autoComplete="off" spellCheck={false} />}
      {kind.lines && <label className={css.field}><span>{kind.lines}</span><textarea name="lines" required placeholder={'40 oak chairs, model 7\n10 oak tables, model 2'} /><small>One item on each line, 25 at most.</small></label>}
      {Object.entries(kind.fields).map(([name, label]) => <Field key={name} label={label} name={name} autoComplete="off" />)}
      {kind.file && <Field label="The document" name="file" type="file" hint="It stays on your computer. Only its fingerprint is signed, and the other company compares that with its own copy." />}
      {kind.spends && <div className={css.pair}><Field label="The most it may cost you" name="total" inputMode="decimal" placeholder="4800" /><Field label="Currency" name="currency" defaultValue="USD" maxLength={3} /></div>}
      <label className={css.field}><span>{kind.spends ? 'You will not take it back for' : 'They have to check it within'}</span>
        <select name="days" defaultValue="7">{[1, 3, 7, 14, 30, 60].map((n) => <option key={n} value={n}>{n === 1 ? '1 day' : `${n} days`}</option>)}</select>
        {kind.spends && <small>If they accept in that time, you are bound. That is why they can start work without calling you.</small>}</label>
      <Field label="Your name" name="person" maxLength={200} autoComplete="name" />
      {problem}
      <Button busy={busy} type="submit">Look at it before you save it</Button>
    </form>
    </>
  );
}

function TheRule({ company, says, look }: { company: string; says: CompanySays | null; look: Look }) {
  const [checked, setChecked] = useState(false);
  const { busy, run, problem } = useSend();
  if (says?.confirmed_only === 'all') return <section className={css.panel}><h2>Unsigned orders do not count</h2><p style={{ margin: 0 }}>Your domain says so, and anyone can look it up. Put it in your supplier terms as well.</p></section>;
  return (
    <section className={css.panel}>
      <h2>Say that unsigned orders do not count</h2>
      <p>Do this once all your orders go out signed. A signature shows which orders are real. This line shows that all the others are not.</p>
      <Copy label="Name" value={recordHost(company)} />
      <Copy label="Value" value="emilia-orders=all" />
      <p>Agree on it with your suppliers too, before you need it. Have your lawyer read this first.</p>
      <Copy label="For your supplier terms" value={supplierTerms(company, 'all')} />
      {problem}
      {checked && <p role="alert" className={css.error}>We do not see it yet. It can take a while to appear.</p>}
      <Button busy={busy} onClick={() => run(async () => { await look(company); setChecked(true); })}>Check the record</Button>
    </section>
  );
}
