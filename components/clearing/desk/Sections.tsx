'use client';
// SPDX-License-Identifier: Apache-2.0
// The rest of the desk: the badge, the line that makes orders firm, keys for AI
// agents, what was checked, reports and the plan.

import Link from 'next/link';
import { useState } from 'react';
import { signedCall, type DeskAnswer } from '@/lib/clearing/client';
import { agentNotes, type Signer } from '@/lib/clearing/entry';
import { companyKeys, keyRecord, newCompanyKey } from '@/lib/exchange/commitment';
import { typedMoney } from '@/lib/exchange/details';
import { MIN_PASSPHRASE, sealKey } from '@/lib/exchange/key-file';
import { day, money, saveFile, useSend } from '@/app/company/account';
import { askDns } from './Join';
import { Button, CopyBox, Field } from './parts';
import { badgeCode, count, GO_AND_TYPE, notice, ORDERS_RULE, recordName, SUPPORT } from './words';
import type { KeyLine } from './data';
import css from './desk.module.css';

export function Badge({ company }: { company: string }) {
  const { zone } = recordName(company);
  return (
    <>
      <p>It links to a page where anyone can check an order from {company}. It does not ask them to trust the page it sits on, so a copy on a fake page sends people to a check that fails.</p>
      <div className={css.badges}>
        {/* eslint-disable-next-line @next/next/no-img-element -- the badge as other sites will load it */}
        <figure><img src={`/badge/${company}`} width={240} height={64} alt={`Badge on a light page: check an order from ${company}`} /><figcaption>On a light page</figcaption></figure>
        {/* eslint-disable-next-line @next/next/no-img-element -- the badge as other sites will load it */}
        <figure className={css.dark}><img src={`/badge/${company}?tone=dark`} width={240} height={64} alt={`Badge on a dark page: check an order from ${company}`} /><figcaption>On a dark page</figcaption></figure>
      </div>
      <CopyBox label="For your website" what="the website code" value={badgeCode(company)}><small>Give this to whoever looks after {zone}. On a dark page, add ?tone=dark after {company} in the picture address.</small></CopyBox>
      <CopyBox label="For your email signature, purchase orders and invoices" what="the line for email and forms" value={GO_AND_TYPE}><small>No link on purpose. A thief would send the same words with a link of their own.</small></CopyBox>
      <CopyBox label="A notice for suppliers and customers" what="the notice" value={notice(company)}><small><strong>Have your lawyer read this before you send it.</strong> Send it only once every order goes in here.</small></CopyBox>
    </>
  );
}

export function Firm({ company, on, onLook }: { company: string; on: boolean; onLook: () => Promise<boolean> }) {
  const [missed, setMissed] = useState(false);
  const { busy, run, problem } = useSend();
  if (on) return <p><strong>This is on.</strong> Your web domain says that an order without a match here is not yours. If you stop putting orders in, remove the line <code>{ORDERS_RULE}</code>.</p>;
  return (
    <>
      <p>Right now an order that does not clear tells people not to act on it. One more line in your web domain says it outright: orders without a match here are not yours.</p>
      <p className={css.warn}>Add it only when every order your company places goes in here. An order you forget will look fake.</p>
      <CopyBox label="Name" what="the name of the line" value={recordName(company).short} />
      <CopyBox label="Value" what="the value of the line" value={ORDERS_RULE} />
      {problem}
      {missed && <p role="alert" className={css.error}>We do not see it yet. It can take a while. Check again later.</p>}
      <Button tone="secondary" busy={busy} onClick={() => run(async () => { setMissed(!await onLook()); })}>I added it. Check now</Button>
    </>
  );
}

export function Agents({ signer }: { signer: Signer }) {
  const { company } = signer;
  const [made, setMade] = useState<{ key: string; value: string; limit: string } | null>(null);
  const [seen, setSeen] = useState<boolean | null>(null);
  const [open, setOpen] = useState(false);
  const { busy, run, problem } = useSend();
  const make = (form: FormData) => run(async () => {
    const at = (name: string) => String(form.get(name) ?? '');
    const max = typedMoney(at('limit'), at('currency'));
    if (!max) throw new Error('Type the most one order may cost, like 5000, and a currency like USD.');
    if (at('passphrase').length < MIN_PASSPHRASE) throw new Error(`Use at least ${MIN_PASSPHRASE} characters for the passphrase.`);
    if (at('passphrase') !== at('again')) throw new Error('The two passphrases are not the same.');
    const pair = await newCompanyKey();
    saveFile(`${company}-agent-key.json`, await sealKey({ company, ...pair, notes: await agentNotes(signer.secret, pair.key) }, at('passphrase')), 'application/json');
    setMade({ key: pair.key, value: keyRecord(company, { key: pair.key, by: 'agents', max }).value, limit: money(max) });
  });
  const look = () => run(async () => { setSeen(companyKeys((await askDns(company)).lines).some((line) => line.key === made!.key && line.by === 'agents' && line.max !== null)); });
  return (
    <>
      <p>Software that places orders for you can put them in too. Give it its own key with a limit, never your own key file. <Link href="/docs/clearinghouse">How to connect an agent or a nightly script</Link>.</p>
      {made ? (
        <>
          <p>We saved <strong>{company}-agent-key.json</strong> to your computer. Now add this line to your web domain, next to your own. With it, an order signed by this key clears only up to {made.limit}. The limit is for each order, not for all of them together.</p>
          <CopyBox label="Name" what="the name of the agent line" value={recordName(company).short} />
          <CopyBox label="Value" what="the value of the agent line" value={made.value} />
          {problem}
          {seen !== null && <p role="status" className={seen ? css.good : css.warn}>{seen ? 'We see the line. The agent can use its key.' : 'We do not see it yet. It can take a while.'}</p>}
          <Button tone="secondary" busy={busy} onClick={() => void look()}>Check now</Button>
          <p className={css.quiet}>To switch the agent off, delete its line.</p>
        </>
      ) : !open ? <Button tone="secondary" onClick={() => setOpen(true)}>Make a key for agents</Button> : (
        <form noValidate onSubmit={(event) => { event.preventDefault(); void make(new FormData(event.currentTarget)); }}>
          {problem}
          <div className={css.pairs}>
            <Field label="The most one order may cost" name="limit" inputMode="decimal" placeholder="5000" autoComplete="off" />
            <Field label="Currency" name="currency" defaultValue="USD" maxLength={3} autoComplete="off" />
            <Field label="A passphrase for this key" name="passphrase" type="password" autoComplete="new-password" hint={`At least ${MIN_PASSPHRASE} characters. Not the one for your own key.`} />
            <Field label="Type it again" name="again" type="password" autoComplete="new-password" />
          </div>
          <div className={css.actions}><Button type="submit" busy={busy}>Make the agent key and save the file</Button><Button tone="secondary" onClick={() => setOpen(false)}>Cancel</Button></div>
        </form>
      )}
    </>
  );
}

export function checkedSentence(days: DeskAnswer['days'], kind: 'order' | 'account'): string {
  const sum = (key: 'cleared' | 'refused') => days.filter((each) => each.kind === kind).reduce((total, each) => total + each[key], 0);
  const [cleared, refused] = [sum('cleared'), sum('refused')];
  const what = kind === 'order' ? 'your orders' : 'your bank details';
  if (cleared + refused === 0) return `Nobody checked ${what} in the last 30 days.`;
  return `In the last 30 days, ${count(cleared, 'check')} of ${what} cleared and ${refused.toLocaleString('en-US')} did not.`;
}

export function Checked({ days }: { days: DeskAnswer['days'] }) {
  const byDay = new Map<string, number[]>();
  for (const each of days) {
    const row = byDay.get(each.day) ?? [0, 0, 0, 0];
    const at = each.kind === 'order' ? 0 : 2;
    row[at] += each.cleared; row[at + 1] += each.refused;
    byDay.set(each.day, row);
  }
  const rows = [...byDay].filter(([, numbers]) => numbers.some(Boolean)).sort(([a], [b]) => b.localeCompare(a));
  return (
    <>
      <p>{checkedSentence(days, 'order')}<br />{checkedSentence(days, 'account')}</p>
      {rows.length > 0 && (
        <div className={css.tableWrap}>
          <table className={`${css.table} ${css.days}`}>
            <thead>
              <tr><th scope="col" rowSpan={2}>Day</th><th scope="colgroup" colSpan={2} className={css.group}>Orders</th><th scope="colgroup" colSpan={2} className={css.group}>Bank details</th></tr>
              <tr>{[0, 1].flatMap((i) => [<th key={`${i}y`} scope="col" className={css.num}>Cleared</th>, <th key={`${i}n`} scope="col" className={css.num}>Did not</th>])}</tr>
            </thead>
            <tbody>{rows.map(([date, numbers]) => <tr key={date}><th scope="row">{new Date(`${date.slice(0, 10)}T12:00:00Z`).toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })}</th>{numbers.map((n, i) => <td key={i} className={`${css.num}${i % 2 && n ? ` ${css.refused}` : ''}`}>{n.toLocaleString('en-US')}</td>)}</tr>)}</tbody>
          </table>
        </div>
      )}
      <p className={css.quiet}>A check that does not clear can be a typing mistake, an order that was never put in, or a fake.</p>
    </>
  );
}

export function Reports({ reports, signer, onSeen }: { reports: DeskAnswer['reports']; signer: Signer; onSeen: () => Promise<void> }) {
  const { busy, run, problem } = useSend();
  if (reports.length === 0) return <p>No reports. When someone gets an order or bank details in your name that do not clear, they can tell you here.</p>;
  return (
    <>
      <p className={css.warn}><strong>We do not know who wrote these. Do not call, click or pay because of one.</strong></p>
      {problem}
      <ul className={css.reports}>
        {[...reports].sort((a, b) => Number(a.seen) - Number(b.seen) || b.at.localeCompare(a.at)).map((report) => (
          <li key={report.id} data-new={!report.seen || undefined}>
            <p className={css.quiet}>{day(report.at)}, about {report.kind === 'order' ? 'an order' : 'bank details'}{report.seen ? '' : '. New'}</p>
            <p className={css.said}>{report.what}</p>
            {report.contact && <p className={css.said}><span className={css.quiet}>Reach them at </span>{report.contact}</p>}
            {!report.seen && <Button tone="secondary" className={css.small} busy={busy} onClick={() => run(async () => { await signedCall(signer, 'POST', '/reports/seen', { ids: [report.id] }); await onSeen(); })}>Mark as read</Button>}
          </li>
        ))}
      </ul>
    </>
  );
}

export function Plan({ desk }: { desk: DeskAnswer }) {
  const pay = desk.pay_at && /^https:\/\//.test(desk.pay_at) ? desk.pay_at : null;
  const mail = `mailto:${SUPPORT}?subject=${encodeURIComponent(`Switch ${desk.company} to Business`)}`;
  return (
    <>
      <p><strong>You are on the {desk.plan === 'free' ? 'Free' : desk.plan === 'business' ? 'Business' : 'Enterprise'} plan.</strong>{desk.plan_until ? ` Paid until ${day(desk.plan_until)}.` : ''} {desk.plan === 'free' && `${desk.live.order} of ${desk.most ?? 25} open orders used.`}</p>
      <dl className={css.plans}>
        <div><dt>Free</dt><dd>Up to 25 open orders and 5 bank accounts.</dd></div>
        <div><dt>Business</dt><dd>$500 a month. Up to 100,000 open orders.</dd></div>
        <div><dt>Enterprise</dt><dd>By agreement. <a href={`mailto:${SUPPORT}?subject=${encodeURIComponent(`Enterprise for ${desk.company}`)}`}>Write to us</a>.</dd></div>
      </dl>
      {desk.plan === 'free' && (pay ? <p><a className={`${css.button} ${css.secondary}`} href={pay}>Switch to Business</a></p> : <p>Write to <a href={mail}>{SUPPORT}</a> to switch to Business.</p>)}
    </>
  );
}

export function Keys({ lines }: { lines: KeyLine[] }) {
  return (
    <ul className={css.keys}>
      {lines.map((line) => (
        <li key={line.key} data-warn={line.warn || undefined}>
          <strong>{line.who === 'own' ? 'Your key, the one you opened' : line.who === 'agent' ? 'A key for AI agents' : 'Another key'}</strong>
          <span>{line.who === 'agent' && (line.limit ? `Up to ${money(line.limit)} for each order. ` : 'No limit. ')}{line.since ? `First seen ${day(line.since)}.` : line.who === 'own' ? '' : 'Has not signed in here yet.'}</span>
          <code>emilia-key={line.key}</code>
        </li>
      ))}
    </ul>
  );
}

/** At the very top, because whoever holds such a key can sign in the company's name. */
export function StrangeKeys({ lines }: { lines: KeyLine[] }) {
  if (lines.length === 0) return null;
  return (
    <div role="alert" className={css.error}>
      {lines.map((line) => (
        <p key={line.key}><strong>Your web domain shows another key{line.since ? `, first seen on ${day(line.since)}` : ''}.</strong> Not yours? Delete that line now. Whoever has it can sign in your name.{line.who === 'agent' ? ' If you just made it for your AI agent, this is expected.' : ''} The line starts <code>emilia-key={line.key.slice(0, 8)}</code>.</p>
      ))}
    </div>
  );
}
