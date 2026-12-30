'use client';
// SPDX-License-Identifier: Apache-2.0
// A company with no account checks an order from another company, and accepts it.
// The order is either a file that company signed itself, or a link from its agent. The reader types the buying company first. Until then the page says
// nothing about who sent the order, so nobody can simply agree with the message.

import { useEffect, useState } from 'react';
import { styles } from '@/lib/tokens';
import { looksSigned, readCommitment, signedText, WHY, type Commitment } from '@/lib/exchange/commitment';
import type { VouchedBy } from '@/lib/exchange/instruction';
import { Button, Copy, day, exchange, Field, formValue, money, saveFile, takeSecret, useNextLink, useSend } from '../company/account';
import { lookUp, OwnCompany, type CompanySays } from './own-company';
import SignedRequest from './SignedRequest';
import Stage, { BESIDE_FORM } from '@/components/clearing/Stage';
import dark from '@/components/clearing/check.module.css';
import css from '../company/company.module.css';

type Value = string | number | { amount: string; currency: string };
interface Accepted { confirmation: string; confirmed_at: string; accepted_at: string; accepted_by: string; reference: string | null; record: string }
interface Order {
  state: 'waiting' | 'accepted' | 'declined' | 'withdrawn' | 'replaced' | 'expired' | 'taken' | 'given_back' | 'refused'; from: string; since: string; to: string; agent: string; person: string; approved_at: string | null;
  /** The one they approved it with. Times are in seconds. */
  passkey: { since: number; vouched_by: VouchedBy; confirmed_by?: { name: string }; ended_at?: number } | null;
  job: string; total: { amount: string; currency: string }; expires_at: string; details: { label: string; value: Value }[]; accepted?: Accepted;
  /** Only when this reader accepted it just now. Anyone with the link sees the rest. */
  mine?: boolean;
}
const moment = (value: string) => new Date(value).toLocaleString('en-US', { dateStyle: 'long', timeStyle: 'short' });
const date = (seconds: number) => day(new Date(seconds * 1000).toISOString());
const STANDS_BEHIND: Record<VouchedBy, (company: string, colleague?: string) => string> = {
  own_passkey: () => 'It was confirmed with the one before it.', colleague: (company, colleague) => `${colleague} at ${company} confirmed it with a passkey.`, domain: (company) => `${company} confirmed it in its web domain.`,
  company_key: (company) => `It was made with the key of the account of ${company}. Nobody else confirmed it.`, not_recorded: () => 'We did not write down who confirmed it.',
};
const shown = (value: Value) => (typeof value === 'object' ? money(value) : String(value));
const RECORDS = 'Take it from your own records or an old invoice, not from the message that brought you here.';
/** The code in a link of ours. Nothing else that somebody pastes is sent to us. */
const isLink = (given: string) => /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[\w-]{43}$/.test(given);

type Found = { company: string; link: string; order: Order } | { text: string; request: Commitment };

export default function OrderPage() {
  const [link, setLink] = useState<string | null>(null);
  const [found, setFound] = useState<Found | null>(null);
  useNextLink();
  // eslint-disable-next-line react-hooks/set-state-in-effect -- window is not available while rendering on the server
  useEffect(() => { const given = takeSecret(); setLink((before) => before || given); }, []);

  if (found && 'request' in found) return <SignedRequest {...found} />;
  if (found) return <TheOrder {...found} onChange={(order) => setFound({ ...found, order })} />;
  return (
    <main>
      <Stage address="northwind.example" scenes={BESIDE_FORM} pinned form>
      <div className={`${css.main} ${dark.main} ${dark.order}`}>
      <h1>{link ? 'Check this order' : 'Is this order real?'}</h1>
      <p className={dark.lead}>See whether the company stands behind it before you ship or start work. For orders from people and from AI agents. Free, with no account.</p>
      <WhoSentIt key={link} link={link} onFound={setFound} onOther={() => setLink('')} />
      {link === '' && <><TheirRule /><section className={css.panel}><h2>Check without us</h2><p style={{ margin: 0 }}>You can keep a small page on your computer that checks signed files by itself. It works when this site is down, and it would work if we were gone. <a className={css.link} href="/check-signed-order.html" download>Save the page</a></p></section></>}
      </div>
      </Stage>
    </main>
  );
}

function WhoSentIt({ link, onFound, onOther }: { link: string | null; onFound: (found: Found) => void; onOther: () => void }) {
  const { busy, run, problem } = useSend();
  const check = async (company: string, pasted: string) => {
    const given = pasted.split('#').at(-1)!;
    if (!given) throw new Error('Choose the signed file, or paste what you got.');
    if (isLink(given)) return onFound({ link: given, company, order: await exchange<Order>('/orders/show', null, { link: given, company }) });
    if (!looksSigned(given)) throw new Error('This is not a signed file and not a link of ours. Choose the file you got, or paste all of its text and nothing else.');
    const { company: from, keys } = await lookUp(company);
    const checked = await readCommitment(given, { from, records: keys });
    if (!checked.ok) throw new Error(WHY[checked.why]);
    onFound({ text: given, request: checked.commitment });
  };
  return (
    <form className={css.panel} onSubmit={(event) => {
      const at = formValue(event); const file = new FormData(event.currentTarget).get('file') as File | null;
      void run(async () => check(at('company'), link || signedText(file?.size ? await file.text() : at('given'))));
    }}>
      <h2>{link ? 'Which company is it from?' : 'Check an order'}</h2>
      {!link && (
        <>
          <label className={css.field}><span>The signed file you got</span><input name="file" type="file" accept=".txt,.jwt,text/plain" /></label>
          <label className={css.field}><span>Or paste the link, the code or the signed text</span><textarea name="given" spellCheck={false} autoComplete="off" /></label>
        </>
      )}
      <p>A message can claim any name. Type the company&rsquo;s web address, and we tell you whether that company sent this order.</p>
      {problem}
      <Field label="Company’s web address" name="company" placeholder="acme.com" autoCapitalize="none" autoComplete="off" spellCheck={false} hint={RECORDS} />
      <div className={css.two}><Button busy={busy} type="submit">{link ? 'Show the order' : 'Check'}</Button>{link && <button type="button" className={css.link} onClick={onOther}>Check something else</button>}</div>
    </form>
  );
}

const RULES = {
  all: 'says that every order in its name must be signed by it or confirmed here. Did you get neither a signed file nor a link, and did your own system not confirm it? Then do not fill the order.',
  agents: 'says that every order from its AI agents must be signed by it or confirmed here. Did an agent send yours, with neither a signed file nor a link, and did your own system not confirm it? Then do not fill it. This says nothing about orders sent by people.',
};
function TheirRule() {
  const { busy, run, problem } = useSend();
  const [found, setFound] = useState<CompanySays | null>(null);
  return (
    <form className={css.panel} onSubmit={(event) => { const company = formValue(event)('company'); setFound(null); void run(async () => { setFound(await lookUp(company)); }); }}>
      <h2>I got no file and no link</h2>
      <p>Some companies say, in the settings of their own web domain, that an order counts only when they signed it or it was confirmed here.</p>
      {problem}
      {found && (found.confirmed_only
        ? <p role="status" className={css.error}><strong>{found.company}</strong> {RULES[found.confirmed_only]}</p>
        : <p role="status" className={css.notice}><strong>{found.company}</strong> {found.keys.length > 0 ? 'can sign its orders, but has not said that others do not count. Ask for a signed one.' : 'has not said this. We cannot tell you whether your order is real.'} Call the company on a number you already have.</p>)}
      <Field label="Company’s web address" name="company" placeholder="acme.com" autoCapitalize="none" autoComplete="off" spellCheck={false} hint={RECORDS} />
      <Button busy={busy} type="submit">Check</Button>
    </form>
  );
}

const OVER = {
  declined: 'This order was declined', withdrawn: 'The company took this order back', expired: 'This order has run out',
  replaced: 'The company replaced this order', given_back: 'This order has ended', taken: 'This order is already taken', refused: 'The company said no to this order',
};

function TheOrder({ link, company, order, onChange }: { link: string; company: string; order: Order; onChange: (order: Order) => void }) {
  const { busy, run, problem } = useSend();
  const answer = (body: Record<string, unknown>) => run(async () => {
    const { before, ...result } = await exchange<Pick<Order, 'state' | 'accepted'> & { before?: boolean }>('/orders/answer', null, { link, company, ...body });
    onChange({ ...order, ...result, mine: !before });
  });
  const facts = (
    <>
      <dl className={css.facts}>
        <div><dt>From</dt><dd>{order.from}</dd></div>
        <div><dt>Sent to</dt><dd>{order.to}</dd></div>
        <div><dt>Ordered by</dt><dd>{order.agent}, an AI agent acting for {order.person}</dd></div>
        <div><dt>Approved by a person</dt><dd>{order.approved_at ? `Yes, by ${order.person} with a passkey, ${moment(order.approved_at)}` : 'No. Nobody looked at this order itself'}</dd></div>
        {order.passkey && <div><dt>That passkey</dt><dd>Set up {date(order.passkey.since)}. {STANDS_BEHIND[order.passkey.vouched_by](order.from, order.passkey.confirmed_by?.name)}{order.passkey.ended_at ? ` It was ended on ${date(order.passkey.ended_at)}.` : ''}</dd></div>}
        <div><dt>Their order number</dt><dd>{order.job}</dd></div>
        <div><dt>Most they will pay</dt><dd>{money(order.total)}</dd></div>
      </dl>
      <h3>What the agent wrote</h3>
      <p>We pass this on and did not check it. If it disagrees with the rows above, the rows above count.</p>
      <dl className={css.facts}>{order.details.map(({ label, value }) => <div key={label}><dt>{label}</dt><dd>{shown(value)}</dd></div>)}</dl>
    </>
  );
  if (order.state === 'accepted') return <Done order={order} accepted={order.accepted!} facts={facts} />;
  if (order.state !== 'waiting') {
    return <main className={css.main}><h1 style={styles.h1}>{OVER[order.state]}</h1><p style={styles.body} className={css.lead}>{order.state === 'taken' ? 'Another company has it, or a colleague of yours took it another way. Do not fill it.'
      : order.state === 'replaced' ? `Do not fill it. ${order.from} sent you a newer one with the same number.`
        : `Do not fill it. If ${order.from} still wants it, it has to send you a new order.`}</p></main>;
  }
  return (
    <main className={css.main}>
      <h1 style={styles.h1}>Order {order.job} from {order.from}</h1>
      <section className={css.panel}>
        <p className={css.notice}><strong>Not confirmed yet.</strong> Do not ship or start work until you have accepted it below.</p>
        {facts}
        <p>{order.from} proved to us on {day(order.since)} that this web address is its own.</p>
        <form className={css.form} onSubmit={(event) => { const at = formValue(event); void answer({ answer: 'accept', name: at('name'), ...(at('reference') ? { reference: at('reference') } : {}) }); }}>
          <h2>Accept this order for {order.to}</h2>
          <p>We ask {order.from}&rsquo;s own staff directory, at that moment, whether {order.person} still works there and the agent may still order. If the answer is no, or another company already has the order, nothing is accepted and we tell you. Is {order.to} not your company? Then do not accept it.</p>
          {problem}
          <Field label="Your name" name="name" maxLength={200} autoComplete="name" hint={`${order.from} sees this.`} />
          <label className={css.field}><span>Your own order number (optional)</span><input name="reference" maxLength={200} autoComplete="off" /></label>
          <div className={css.two}>
            <Button busy={busy} type="submit">Check and accept</Button>
            <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm(`Decline this order? ${order.from} can see that, and you can no longer accept it.`)) void answer({ answer: 'decline' }); }}>Decline</button>
          </div>
        </form>
        <p style={{ margin: '20px 0 0' }}>You can answer until {moment(order.expires_at)}.</p>
      </section>
    </main>
  );
}

function Done({ order, accepted, facts }: { order: Order; accepted: Accepted; facts: React.ReactNode }) {
  const save = () => saveFile(`order-${order.job.replace(/[^A-Za-z0-9-]/g, '-')}-${order.from}.jwt`, accepted.record, 'application/jwt');
  return (
    <main className={css.main}>
      <h1 style={styles.h1}>{order.mine ? 'Order confirmed' : 'This order was already accepted'}</h1>
      <p style={styles.body} className={css.lead}>{order.mine
        ? `${order.from} stood behind this order on ${moment(accepted.confirmed_at)}. It cannot be accepted a second time.`
        : `It was sent to ${order.to}. Someone who gave the name “${accepted.accepted_by}” accepted it on ${moment(accepted.accepted_at)}. If that was not you or a colleague, do not fill it.`}</p>
      <section className={css.panel}>
        <Copy label="Confirmation number, for the invoice of whoever accepted it" value={accepted.confirmation} />
        <p>Do not charge more than {money(order.total)}. {order.from} agreed to no more than that.</p>
        {facts}
        <dl className={css.facts}>
          <div><dt>Accepted by</dt><dd>{accepted.accepted_by}, {moment(accepted.accepted_at)}</dd></div>
          {accepted.reference && <div><dt>Supplier’s order number</dt><dd>{accepted.reference}</dd></div>}
        </dl>
        <div className={css.two}><Button onClick={save}>Save the signed record</Button><button type="button" className={css.link} onClick={() => window.print()}>Print this page</button></div>
        <p style={{ margin: '16px 0 0' }}>The record carries {order.from}&rsquo;s signature and ours. Keep the link too: it opens this page again.</p>
      </section>
      <OwnCompany domain={order.to} />
    </main>
  );
}
