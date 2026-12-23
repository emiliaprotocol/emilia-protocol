'use client';
// SPDX-License-Identifier: Apache-2.0
// Orders your agents sent as a link, and the rule that makes suppliers check.

import { useState } from 'react';
import { Button, Copy, day, exchange, useSend } from './account';
import css from './company.module.css';

export interface SentOrder { order_id: string; receiver_domain: string; job: string; state: 'waiting' | 'declined'; created_at: string; answered_at: string | null; expires_at: string }
export interface OrderRules { now: 'all' | 'agents' | null; records: Record<'all' | 'agents', { host: string; value: string }> }

const RULES = { all: 'Every order in your name', agents: 'Only orders from your AI agents' };
const TERMS = {
  all: (domain: string) => `An order in the name of ${domain} is valid only once it has been confirmed through EMILIA (emiliaprotocol.ai), either on the page its link opens or by the supplier’s own system. We do not accept or pay for deliveries on an order that has no such confirmation.`,
  agents: (domain: string) => `An order placed by an AI agent of ${domain} is valid only once it has been confirmed through EMILIA (emiliaprotocol.ai), either on the page its link opens or by the supplier’s own system. We do not accept or pay for deliveries on such an order without that confirmation.`,
};

export default function OrdersPanel({ apiKey, domain, orders, rules, reload }: { apiKey: string; domain: string; orders: SentOrder[]; rules: OrderRules; reload: () => Promise<void> }) {
  const { busy, run, problem } = useSend();
  const [rule, setRule] = useState<'all' | 'agents'>(rules.now ?? 'agents');
  const [checked, setChecked] = useState(false);
  return (
    <section className={css.panel}>
      <h2>Orders to suppliers without an account</h2>
      <p>Your agent can send such a supplier an order as a link. The supplier checks it and accepts in the browser. You can offer one order to several suppliers: the first to accept has it.</p>
      {problem}
      {orders.map((order) => (
        <div key={order.order_id} className={css.row}>
          <div><strong>{order.job}</strong><small>Offered to {order.receiver_domain}, {day(order.created_at)}. {order.state === 'declined' ? `Declined through the link, ${day(order.answered_at!)}.` : 'No answer yet.'}</small></div>
          {order.state === 'waiting' && <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm(`Take ${order.job} back from ${order.receiver_domain}? The link stops working.`)) void run(async () => { await exchange('/orders/withdraw', apiKey, { order_id: order.order_id }); await reload(); }); }}>Take it back</button>}
        </div>
      ))}
      <div className={css.form}>
        <h3>Make a confirmation the rule</h3>
        {rules.now
          ? <p className={css.good}>{rules.now === 'all' ? 'Your domain says that every order in your name must be confirmed.' : 'Your domain says that every order from your AI agents must be confirmed.'} Anyone can look that up.</p>
          : <p>Without a rule, someone can still send a supplier a fake order in your name with no link at all. With it, the supplier can look up that such an order does not count.</p>}
        <label className={css.field}><span>Which orders must be confirmed?</span>
          <select value={rule} onChange={(event) => setRule(event.target.value as 'all' | 'agents')}>{Object.entries(RULES).map(([id, name]) => <option key={id} value={id}>{name}</option>)}</select>
          <small>{rule === 'all' ? 'Choose this only when your purchasing system sends all its orders this way. People’s emails and phone orders would stop counting.' : 'Orders your people send themselves are not affected.'}</small></label>
        <p>1. Add this TXT record to your domain.</p>
        <Copy label="Name" value={rules.records[rule].host} />
        <Copy label="Value" value={rules.records[rule].value} />
        {rules.now && rules.now !== rule && <p>Remove the other one, {rules.records[rules.now].value}. While both are there, the stricter rule counts.</p>}
        <p>2. Put this in your supplier terms. Have your lawyer read it first.</p>
        <Copy label="For your supplier terms" value={TERMS[rule](domain)} />
        <p>3. Before you pay an invoice, look up its order number. Your payment system can ask with a system key which supplier confirmed it.</p>
        {checked && !rules.now && <p role="alert" className={css.error}>We do not see the record yet. It can take a while to appear.</p>}
        <Button busy={busy} onClick={() => run(async () => { await reload(); setChecked(true); })}>Check the record</Button>
      </div>
    </section>
  );
}
