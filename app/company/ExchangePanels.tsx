'use client';
// SPDX-License-Identifier: Apache-2.0
// The exchange, on the company page: what you accept from other companies'
// agents, the agents you send out, and the jobs on either side.

import { useCallback, useEffect, useState } from 'react';
import { Button, Copy, day, exchange, Field, formValue, money, send, useSend } from './account';
import type { Authority, Directory, Overview } from './CompanyPage';
import type { VouchedBy } from '@/lib/exchange/instruction';
import OrdersPanel, { type OrderRules, type SentOrder } from './OrdersPanel';
import css from './company.module.css';

type Rule = 'always' | 'never' | { over: { amount: string; currency: string } };
type Fields = Record<string, { type: string; label: string }>;
interface Job {
  clearing_id: string; sender_domain: string; receiver_domain: string; agent: string | null; person_name: string; action_type: string; job: string;
  cleared_at: string; state: 'open' | 'done' | 'not_done' | 'unknown'; reference: string | null; released_at: string | null; accepted_by: string | null;
}
interface Passkey { credential_id: string; subject_ref: string; name: string; created_at: string; vouched_by: VouchedBy; confirmed_by: { name: string; email: string } | null; ended_at: string | null }
interface Exchange {
  exchange: string; key: object | null; actions: Record<string, string>; always_a_person: string[];
  terms: { action_type: string; fields: Fields; person_rule: Rule }[];
  agents: { authority_id: string; person_rule: Rule }[]; passkeys: Passkey[];
  orders: SentOrder[]; order_rules: OrderRules; sent: Job[]; received: Job[]; signed: Job[] | null; loadedAt: number;
}
interface Panel { apiKey: string; mine: Exchange; reload: () => Promise<void> }

const TYPES = { text: 'Words', money: 'Amount of money', number: 'Number', date: 'Date' };
const START: Record<string, [string, keyof typeof TYPES][]> = {
  'order.place': [['Items', 'text'], ['Deliver to', 'text']],
  'order.change': [['Order', 'text'], ['Change', 'text']],
  'order.cancel': [['Order', 'text'], ['Reason', 'text']],
  'return.request': [['Order', 'text'], ['Items', 'text'], ['Refund', 'money']],
  'quote.accept': [['Quote', 'text']],
  'supplier.bank_account.change': [['Bank account', 'text'], ['Start date', 'date']],
};
const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
const ruleText = (rule: Rule) => (rule === 'always' ? 'A person must approve every one' : rule === 'never' ? 'No approval by a person needed' : `A person must approve above ${money(rule.over)}`);

/** Whether a person has to approve. Reads back as the rule the service takes. With `always`, there is nothing to choose. */
function RuleFields({ label, hint, always }: { label: string; hint: string; always: boolean }) {
  const [kind, setKind] = useState('over');
  return (
    <>
      <label className={css.field}><span>{label}</span>
        <select name="rule" value={always ? 'always' : kind} onChange={(event) => setKind(event.target.value)}>
          {!always && <option value="over">Above an amount</option>}<option value="always">Always</option>{!always && <option value="never">Never</option>}
        </select><small>{always ? 'A person approves every one of these with a passkey. Neither company can turn this off.' : hint}</small></label>
      {!always && kind === 'over' && <div className={css.pair}><Field label="Amount" name="amount" inputMode="decimal" placeholder="5000" /><Field label="Currency" name="currency" defaultValue="USD" maxLength={3} /></div>}
    </>
  );
}
const ruleOf = (at: (name: string) => string): Rule => (at('rule') === 'over' ? { over: { amount: at('amount').replace(/,/g, ''), currency: at('currency').toUpperCase() } } : at('rule') as Rule);
const ActionSelect = ({ actions, value, onChange }: { actions: Record<string, string>; value: string; onChange: (action: string) => void }) => (
  <label className={css.field}><span>What for</span>
    <select name="action" value={value} onChange={(event) => onChange(event.target.value)}>
      {Object.entries(actions).map(([id, means]) => <option key={id} value={id}>{capital(means)}</option>)}
    </select></label>
);

export default function ExchangePanels({ apiKey, data, connected, reload }: { apiKey: string; data: Overview; connected?: Directory; reload: () => Promise<void> }) {
  const [mine, setMine] = useState<Exchange | null>(null);
  const { busy, run, problem } = useSend();
  const load = useCallback(async () => { setMine({ ...await exchange<Omit<Exchange, 'loadedAt'>>('/account', apiKey), loadedAt: Date.now() }); }, [apiKey]);
  // eslint-disable-next-line react-hooks/exhaustive-deps -- once for each key; later changes reload it themselves
  useEffect(() => { void run(load); }, [load]);
  if (!mine) return <section className={css.panel}><h2>Work between agents and companies</h2>{problem}{!busy && problem && <Button onClick={() => run(load)}>Try again</Button>}</section>;
  const all = async () => { await Promise.all([load(), reload()]); };
  return (
    <>
      <TermsPanel {...{ apiKey, mine }} reload={load} domain={data.company.domain} />
      {connected && <AgentsPanel {...{ apiKey, mine, data, connected }} reload={all} />}
      {mine.passkeys.length > 0 && <PasskeysPanel apiKey={apiKey} mine={mine} reload={load} />}
      {mine.agents.length > 0 && <OrdersPanel apiKey={apiKey} domain={data.company.domain} orders={mine.orders} rules={mine.order_rules} reload={load} />}
      {mine.received.length > 0 && <JobsPanel title="Jobs other companies’ agents brought you" side="received" {...{ apiKey, mine }} reload={load} />}
      {mine.sent.length > 0 && <JobsPanel title="Jobs your agents took to other companies" side="sent" {...{ apiKey, mine }} reload={load} />}
      {mine.signed === null && <section className={css.panel}><h2>Requests signed with your own key</h2><p style={{ margin: 0 }}>We could not check your domain just now, so we cannot show them. Try again later.</p></section>}
      {mine.signed !== null && mine.signed.length > 0 && <SignedPanel {...{ apiKey, jobs: mine.signed, actions: mine.actions }} reload={load} />}
    </>
  );
}

function TermsPanel({ apiKey, mine, reload, domain }: Panel & { domain: string }) {
  const { busy, run, problem } = useSend();
  const [open, setOpen] = useState(false);
  const [action, setAction] = useState('order.place');
  const [rows, setRows] = useState(START['order.place']);
  const choose = (next: string) => { setAction(next); setRows(START[next] ?? [['', 'text']]); };
  const change = (index: number, row: (typeof rows)[number]) => setRows(rows.map((old, i) => (i === index ? row : old)));
  const save = (at: (name: string) => string) => run(async () => {
    const fields: Fields = {};
    for (const [label, type] of rows) {
      const name = label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+|_+$/g, '').slice(0, 40);
      if (!name || Object.hasOwn(fields, name)) throw new Error(`Give every detail its own name, starting with a letter. Check “${label}”.`);
      fields[name] = { type, label: label.trim() };
    }
    await exchange('/terms', apiKey, { action, fields, person: ruleOf(at) });
    setOpen(false); await reload();
  });
  return (
    <section className={css.panel}>
      <h2>What you accept from other companies&rsquo; agents</h2>
      <p>Say what an agent has to bring. Anyone can read this. Before you act, your system asks us once, and we say who sent the agent, whether that still holds, and whether the job was already taken.</p>
      {problem}
      {mine.terms.map((t) => (
        <div key={t.action_type} className={css.row}>
          <div><strong>{capital(mine.actions[t.action_type] ?? t.action_type)}</strong><small>{Object.values(t.fields).map((f) => f.label).join(', ')}. {ruleText(t.person_rule)}.</small></div>
          <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm('Stop accepting this from agents?')) void run(async () => { await exchange('/terms/end', apiKey, { action: t.action_type }); await reload(); }); }}>Stop</button>
        </div>
      ))}
      {!open ? <div className={css.two}><Button onClick={() => setOpen(true)}>Accept something from agents</Button></div> : (
        <form className={css.form} onSubmit={(event) => { void save(formValue(event)); }}>
          <ActionSelect actions={mine.actions} value={action} onChange={choose} />
          <h3>Details an agent must give</h3>
          <p>You also get the job number, and the most it may cost if the agent says so. You do not have to ask for them here.</p>
          {rows.map(([label, type], index) => (
            <div key={index} className={css.pair}>
              <Field label={`Detail ${index + 1}`} name={`label${index}`} value={label} maxLength={100} onChange={(event) => change(index, [event.target.value, type])} />
              <label className={css.field}><span>Kind</span><select value={type} onChange={(event) => change(index, [label, event.target.value as keyof typeof TYPES])}>{Object.entries(TYPES).map(([id, name]) => <option key={id} value={id}>{name}</option>)}</select></label>
            </div>
          ))}
          <div className={css.two} style={{ marginBottom: 20 }}>
            <button type="button" className={css.link} onClick={() => setRows([...rows, ['', 'text']])}>Add a detail</button>
            {rows.length > 1 && <button type="button" className={css.link} onClick={() => setRows(rows.slice(0, -1))}>Remove the last one</button>}
          </div>
          <RuleFields label="Must a person at the other company approve?" always={mine.always_a_person.includes(action)} hint="Either company can ask for this. The stricter one counts. Without a cost, in another currency, or for an order or quote of 0, a person must approve." />
          <div className={css.two}><Button busy={busy} type="submit">Save</Button><button type="button" className={css.link} onClick={() => setOpen(false)}>Cancel</button></div>
        </form>
      )}
      {mine.terms.length > 0 && (
        <div className={css.form}>
          <h3>Connect your system</h3>
          <p>Give these to whoever runs it, with a system key. The example at examples/agent-exchange shows the one call it makes.</p>
          <Copy label="Settings" value={JSON.stringify({ exchange: mine.exchange, key: mine.key, me: domain }, null, 2)} />
        </div>
      )}
    </section>
  );
}

/** `confirm`: who has to confirm the passkey made with this link. */
interface PasskeyLink { url: string; expires_at: string; confirm: { by: 'own_passkey' | 'colleague' | 'domain' } | null }
const CONFIRMS = {
  own_passkey: (name: string) => `${name} confirms the new passkey with the one they have now. If that is lost, their page shows a record that you can add to your domain instead.`,
  colleague: (name: string) => `Somebody here who already has a passkey confirms it, on the screen of ${name}. If nobody can, their page shows a record that you can add to your domain instead.`,
  domain: (name: string) => `No passkey here can confirm it. The page of ${name} shows a record that you add to your domain. Call ${name} before you do.`,
};
function SendLink({ name, link: { url, expires_at: until, confirm } }: { name: string; link: PasskeyLink }) {
  return (
    <>
      <Copy label={`Send this to ${name}`} value={url} />
      <p>It works once, until {day(until)}. {confirm ? CONFIRMS[confirm.by](name) : `Whoever opens it first can approve as ${name}, so send it in a way only they can read.`}</p>
    </>
  );
}

/** Everybody who can approve for the company, also those without an agent. A passkey that a stolen key made shows up here. */
function PasskeysPanel({ apiKey, mine, reload }: Panel) {
  const { busy, run, problem } = useSend();
  const behind = ({ vouched_by: by, confirmed_by: who }: Passkey) => ({
    own_passkey: 'confirmed with the one before it', colleague: `confirmed by ${who?.name}`, domain: 'confirmed in your web domain', company_key: 'made with your company key alone', not_recorded: 'we did not write down who confirmed it',
  }[by]);
  return (
    <section className={css.panel}>
      <h2>Passkeys at your company</h2>
      <p>Whoever has one of these approves in that person&rsquo;s name. If the person does not know it, end it here and find out who made it.</p>
      {problem}
      {mine.passkeys.map((passkey) => (
        <div key={passkey.credential_id} className={css.row}>
          <div><strong>{passkey.name}</strong><small>{passkey.subject_ref}. Set up {day(passkey.created_at)}, {behind(passkey)}.{passkey.ended_at ? ` Ended ${day(passkey.ended_at)}.` : ''}</small></div>
          {!passkey.ended_at && <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm(`End the passkey of ${passkey.name}? Approvals given with it stop counting, except for work that was already cleared. A new passkey for ${passkey.name} then has to be confirmed in your web domain.`)) void run(async () => { await exchange('/passkeys/end', apiKey, { credential_id: passkey.credential_id }); await reload(); }); }}>End it</button>}
        </div>
      ))}
    </section>
  );
}

function AgentsPanel({ apiKey, mine, data, connected, reload }: Panel & { data: Overview; connected: Directory }) {
  const { busy, run, problem } = useSend();
  const [open, setOpen] = useState(false);
  const [action, setAction] = useState('order.place');
  const [link, setLink] = useState<PasskeyLink & { email: string } | null>(null);
  const active = data.authorities.filter((a) => a.status === 'active' && Date.parse(a.valid_to) > data.loadedAt);
  const agents = mine.agents.flatMap((agent) => {
    const own = active.find((a) => a.authority_id === agent.authority_id);
    const person = own && active.find((a) => a.authority_id === own.delegation_parent);
    return own && person ? [{ ...agent, own, person }] : [];
  });
  const nameOf = (a: Authority) => data.people.find((p) => p.subject_ref === a.subject_ref)?.display_name ?? a.subject_ref;
  const people = [...new Map(agents.map(({ person }) => [person.subject_ref, person])).values()];
  const passkey = (email: string) => mine.passkeys.find((p) => p.subject_ref === email && !p.ended_at);

  const add = (form: HTMLFormElement, at: (name: string) => string) => run(async () => {
    let publicKey: unknown;
    try { publicKey = JSON.parse(at('public_key')); } catch { throw new Error('The public key must be a JWK, which starts with { and ends with }.'); }
    const email = at('email').toLowerCase();
    const known = active.find((a) => a.subject_type === 'human_approver' && a.subject_ref === email && a.action_scopes.includes(action));
    const person = known ?? await send<{ authority_id: string }>('/people', apiKey, { directory_id: connected.directory_id, email, action });
    // The person may be named now even if the agent is refused, so show that.
    try { await exchange('/agents', apiKey, { person_authority_id: person.authority_id, agent: at('agent'), public_key: publicKey, person: ruleOf(at) }); } finally { await reload(); }
    form.reset(); setOpen(false);
  });
  return (
    <section className={css.panel}>
      <h2>Agents you send to other companies</h2>
      <p>Each agent acts for one person and signs with a key of its own. When that person&rsquo;s account is shut off, the agent stops too.</p>
      {problem}
      {agents.map(({ own, person, person_rule: rule }) => (
        <div key={own.authority_id} className={css.row}>
          <div><strong>{own.subject_ref}</strong><small>May {mine.actions[own.action_scopes[0]] ?? own.action_scopes[0]} for {nameOf(person)}. {ruleText(mine.always_a_person.includes(own.action_scopes[0]) ? 'always' : rule)}. Until {day(own.valid_to)}.</small><small>Agent id {own.authority_id}</small></div>
          <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm(`End ${own.subject_ref}? Other companies will refuse it from now on.`)) void run(async () => { await send('/people/end', apiKey, { authority_id: own.authority_id }); await reload(); }); }}>End now</button>
        </div>
      ))}
      {people.map((person) => (
        <div key={person.subject_ref}>
          <div className={css.row}>
            <div><strong>{nameOf(person)}</strong><small>{passkey(person.subject_ref) ? `Approves with a passkey set up ${day(passkey(person.subject_ref)!.created_at)}.` : 'Has no passkey yet, so cannot approve anything.'}</small></div>
            <button type="button" className={css.link} disabled={busy} onClick={() => run(async () => { setLink({ email: person.subject_ref, ...await exchange<PasskeyLink>('/passkeys/invite', apiKey, { email: person.subject_ref }) }); })}>{passkey(person.subject_ref) ? 'Replace the passkey' : 'Make a passkey link'}</button>
          </div>
          {link?.email === person.subject_ref && <SendLink name={nameOf(person)} link={link} />}
        </div>
      ))}
      {!open ? <div className={css.two} style={{ marginTop: agents.length ? 20 : 0 }}><Button onClick={() => setOpen(true)}>Add an agent</Button></div> : (
        <form className={css.form} onSubmit={(event) => { const form = event.currentTarget; void add(form, formValue(event)); }}>
          <Field label="Agent name" name="agent" maxLength={100} />
          <Field label="Acts for" name="email" type="email" placeholder={`name@${data.company.domain}`} hint="The person’s work sign-in address." />
          <ActionSelect actions={mine.actions} value={action} onChange={setAction} />
          <RuleFields label="Must this person approve?" always={mine.always_a_person.includes(action)} hint="They see the exact details and approve with a passkey. Without a cost, in another currency, or for an order or quote of 0, they always must." />
          <label className={css.field}><span>The agent&rsquo;s public key</span><textarea name="public_key" required spellCheck={false} placeholder='{"kty":"OKP","crv":"Ed25519","x":"…"}' /><small>The agent makes the pair and keeps the private half. Never paste the private half here.</small></label>
          <div className={css.two}><Button busy={busy} type="submit">Add the agent</Button><button type="button" className={css.link} onClick={() => setOpen(false)}>Cancel</button></div>
        </form>
      )}
    </section>
  );
}

function SignedPanel({ apiKey, jobs, actions, reload }: { apiKey: string; jobs: Job[]; actions: Record<string, string>; reload: () => Promise<void> }) {
  const { busy, run, problem } = useSend();
  return (
    <section className={css.panel}>
      <h2>Requests signed with your own key</h2>
      <p>These were accepted here by whoever had the signed file. Is there one that your company did not send? Then somebody else has your key. Delete its line from your domain first. After that you can free the number here.{jobs.length === 100 ? ' These are the latest 100.' : ''}</p>
      {problem}
      {jobs.map((job) => (
        <div key={job.clearing_id} className={css.row}>
          <div><strong>{job.job}</strong><small>{capital(actions[job.action_type] ?? job.action_type)}. To {job.receiver_domain}, by {job.agent ? `${job.agent} for ${job.person_name}` : job.person_name}. Accepted {day(job.cleared_at)} by “{job.accepted_by}”, a name we did not check.{job.released_at ? ` You freed this number ${day(job.released_at)}.` : ''}</small></div>
          {!job.released_at && <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm(`Free ${job.job}? Do this only if your company did not send it. ${job.receiver_domain} may already be working on it, so call them too. They keep their record of it.`)) void run(async () => { await exchange('/jobs/release', apiKey, { action: job.action_type, job: job.job }); await reload(); }); }}>Free this number</button>}
        </div>
      ))}
    </section>
  );
}

function JobsPanel({ title, side, apiKey, mine, reload }: Panel & { title: string; side: 'sent' | 'received' }) {
  const { busy, run, problem } = useSend();
  const report = (job: Job, outcome: string) => run(async () => { await exchange('/outcome', apiKey, { clearing_id: job.clearing_id, outcome }); await reload(); });
  const said = (job: Job) => {
    // Accepted through a link: all we have is the name that was typed.
    const answer = job.accepted_by ? `Accepted through the link by “${job.accepted_by}”, a name we did not check` : job.state === 'done' ? 'Done' : job.state === 'not_done' ? 'Not done' : side === 'sent' ? 'No answer yet' : 'You have not said what happened';
    // An answer can still come after the number was freed.
    return `${answer}${job.reference ? `, ${job.reference}` : ''}${job.released_at ? `. ${side === 'sent' ? 'You' : job.sender_domain} freed this number ${day(job.released_at)}` : ''}`;
  };
  return (
    <section className={css.panel}>
      <h2>{title}</h2>
      {side === 'sent' ? <p>A job number can be used once, by any of your agents, at any company. It is free again when the other company says the job was not done.</p>
        : <p>Your system should report what happened. Until it does, no other agent can take the job. If the other company frees the number first, you still have to answer before you can take that job again.</p>}
      {problem}
      {mine[side].map((job) => {
        const waiting = job.state === 'open' || job.state === 'unknown';
        return (
          <div key={job.clearing_id} className={css.row}>
            <div><strong>{job.job}</strong><small>{capital(mine.actions[job.action_type] ?? job.action_type)}. {side === 'sent' ? `To ${job.receiver_domain}` : `From ${job.sender_domain}`}, by {job.agent} for {job.person_name}, {day(job.cleared_at)}. {said(job)}.</small></div>
            {waiting && side === 'received' && (
              <div className={css.actions}>
                <button type="button" className={css.link} disabled={busy} onClick={() => report(job, 'done')}>It was done</button>
                <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm('Say this was not done? Another agent can then take the job, so be sure.')) void report(job, 'not_done'); }}>It was not done</button>
              </div>
            )}
            {waiting && side === 'sent' && !job.released_at && (
              <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm(`Free ${job.job}? First ask ${job.receiver_domain} whether it was done. If it was, it can now be done twice. The agent then has to sign a new instruction.`)) void run(async () => { await exchange('/jobs/release', apiKey, { action: job.action_type, job: job.job }); await reload(); }); }}>Free this number</button>
            )}
          </div>
        );
      })}
    </section>
  );
}
