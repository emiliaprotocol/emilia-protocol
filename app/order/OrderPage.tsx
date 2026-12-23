'use client';
// SPDX-License-Identifier: Apache-2.0
// A company with no account checks an order another company's agent sent, and
// accepts it. The reader types the buying company first. Until then the page says
// nothing about who sent the order, so nobody can simply agree with the message.

import { useEffect, useState } from 'react';
import { styles } from '@/lib/tokens';
import { Button, Copy, day, exchange, Field, formValue, money, takeSecret, useNextLink, useSend } from '../company/account';
import css from '../company/company.module.css';

type Value = string | number | { amount: string; currency: string };
interface Accepted { confirmation: string; confirmed_at: string; accepted_at: string; accepted_by: string; reference: string | null; record: string }
interface Order {
  state: 'waiting' | 'accepted' | 'declined' | 'withdrawn' | 'replaced' | 'expired' | 'taken' | 'given_back' | 'refused'; from: string; since: string; to: string; agent: string; person: string; approved_at: string | null;
  job: string; total: { amount: string; currency: string }; expires_at: string; details: { label: string; value: Value }[]; accepted?: Accepted;
  /** Only when this reader accepted it just now. Anyone with the link sees the rest. */
  mine?: boolean;
}
const moment = (value: string) => new Date(value).toLocaleString('en-US', { dateStyle: 'long', timeStyle: 'short' });
const shown = (value: Value) => (typeof value === 'object' ? money(value) : String(value));
const RECORDS = 'Take it from your own records or an old invoice, not from the message that brought you here.';

export default function OrderPage() {
  const [link, setLink] = useState<string | null>(null);
  const [company, setCompany] = useState('');
  const [order, setOrder] = useState<Order | null>(null);
  useNextLink();
  // eslint-disable-next-line react-hooks/set-state-in-effect -- window is not available while rendering on the server
  useEffect(() => { const given = takeSecret(); setLink((before) => before || given); }, []);

  if (order) return <TheOrder {...{ link: link!, company, order }} onChange={setOrder} />;
  return (
    <main className={css.main}>
      <h1 style={styles.h1}>{link ? 'Check this order' : 'Did an AI agent send you an order?'}</h1>
      <p style={styles.body} className={css.lead}>See who authorized it, what they approved, and whether it still stands. Free, with no account.</p>
      {link ? <WhoSentIt link={link} onOrder={(typed, found) => { setCompany(typed); setOrder(found); }} onOther={() => setLink('')} /> : <PasteLink onLink={setLink} />}
      {link === '' && <TheirRule />}
    </main>
  );
}

function PasteLink({ onLink }: { onLink: (link: string) => void }) {
  return (
    <form className={css.panel} onSubmit={(event) => { onLink(formValue(event)('link').split('#').at(-1)!); }}>
      <h2>I have a link or a code</h2>
      <Field label="Link or code from the order" name="link" autoComplete="off" spellCheck={false} />
      <Button type="submit">Continue</Button>
    </form>
  );
}

function WhoSentIt({ link, onOrder, onOther }: { link: string; onOrder: (company: string, order: Order) => void; onOther: () => void }) {
  const { busy, run, problem } = useSend();
  return (
    <form className={css.panel} onSubmit={(event) => { const company = formValue(event)('company'); void run(async () => onOrder(company, await exchange<Order>('/orders/show', null, { link, company }))); }}>
      <h2>Which company is it from?</h2>
      <p>A message can claim any name. Type the company&rsquo;s web address, and we tell you whether that company sent this order.</p>
      {problem}
      <Field label="Company’s web address" name="company" placeholder="acme.com" autoCapitalize="none" autoComplete="off" spellCheck={false} hint={RECORDS} />
      <div className={css.two}><Button busy={busy} type="submit">Show the order</Button><button type="button" className={css.link} onClick={onOther}>Use another link</button></div>
    </form>
  );
}

const RULES = {
  all: 'says that every order in its name must be confirmed here. Did your own system not confirm yours, and do you have no link? Then do not fill it.',
  agents: 'says that every order from its AI agents must be confirmed here. Did an agent send yours, did your own system not confirm it, and do you have no link? Then do not fill it. This says nothing about orders sent by people.',
};
function TheirRule() {
  const { busy, run, problem } = useSend();
  const [found, setFound] = useState<{ company: string; confirmed_only: keyof typeof RULES | null } | null>(null);
  return (
    <form className={css.panel} onSubmit={(event) => { const company = formValue(event)('company'); setFound(null); void run(async () => { setFound(await exchange(`/orders/rule?company=${encodeURIComponent(company)}`, null)); }); }}>
      <h2>I have no link</h2>
      <p>Some companies say, in the settings of their own web domain, that an order counts only once it is confirmed here.</p>
      {problem}
      {found && (found.confirmed_only
        ? <p role="status" className={css.error}><strong>{found.company}</strong> {RULES[found.confirmed_only]}</p>
        : <p role="status" className={css.notice}><strong>{found.company}</strong> has not said this. We cannot tell you whether your order is real. Call the company on a number you already have.</p>)}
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
  const save = () => {
    const url = URL.createObjectURL(new Blob([accepted.record], { type: 'application/jwt' }));
    const a = document.createElement('a');
    a.href = url; a.download = `order-${order.job.replace(/[^A-Za-z0-9-]/g, '-')}-${order.from}.jwt`; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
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
      <section className={css.panel}>
        <h2>Do you send orders too?</h2>
        <p>Let your suppliers check them the same way, so they can tell your orders from fake ones.</p>
        <p style={{ margin: 0 }}><a className={css.link} href="/company">Open a company account</a></p>
      </section>
    </main>
  );
}
