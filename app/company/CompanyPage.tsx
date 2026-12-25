'use client';
// SPDX-License-Identifier: Apache-2.0
// The supplier's page: connect a directory, name people, give out links.

import { useCallback, useState } from 'react';
import { styles } from '@/lib/tokens';
import { Account, Button, Copy, day, Field, formValue, PaymentKey, send, useSend } from './account';
import css from './company.module.css';
import ExchangePanels from './ExchangePanels';

const ACTION = 'supplier.bank_account.change';
interface Address { issuer: string; jwksUri: string; subject: string; audience: string }
interface DnsRecord { host: string; value: string }
export interface Directory { directory_id: string; provider: 'okta' | 'entra'; host: string; connected_at: string | null; address: Address; record: DnsRecord }
export interface Authority { action_scopes: string[]; authority_id: string; subject_type: string; subject_ref: string; status: string; valid_to: string; delegation_parent: string | null }
interface GivenLink { link_id: string; authority_id: string; asker_domain: string; expires_at: string; accepted_at: string | null; ended_at: string | null }
interface HeldLink { link_id: string; supplier_domain: string; person_name: string; person_email: string; actor: string | null; accepted_at: string; ended_at: string | null }
export interface Overview {
  company: { name: string; domain: string };
  directories: Directory[]; people: { subject_ref: string; display_name: string }[];
  authorities: Authority[]; links_given: GivenLink[]; links_held: HeldLink[];
  keys: { kind: 'company' | 'payment_system'; created_at: string }[];
  loadedAt: number;
}
const providerName = { okta: 'Okta', entra: 'Microsoft Entra ID' };

export default function CompanyPage() {
  const [key, setKey] = useState<string | null>(null);
  const [data, setData] = useState<Overview | null>(null);
  const load = useCallback(async (withKey: string) => { setData({ ...await send<Omit<Overview, 'loadedAt'>>('/companies', withKey), loadedAt: Date.now() }); }, []);
  return (
    <main className={css.main}>
      <h1 style={styles.h1}>{data ? data.company.name : 'Let customers check that your people can still act for you'}</h1>
      <p style={styles.body} className={css.lead}>
        {data ? `${data.company.domain} is proved.`
          : 'A customer about to change the bank account it pays you into can ask whether the person who approved the change still works for you. The answer comes from your own directory, at that moment.'}
      </p>
      {!key || !data ? <Account onReady={(ready) => { setKey(ready); void load(ready); }} /> : <Manage apiKey={key} data={data} reload={() => load(key)} onNewKey={(next) => { setKey(next); void load(next); }} />}
    </main>
  );
}

function Manage({ apiKey, data, reload, onNewKey }: { apiKey: string; data: Overview; reload: () => Promise<void>; onNewKey: (key: string) => void }) {
  const connected = data.directories.filter((d) => d.connected_at).at(-1);
  const waiting = data.directories.filter((d) => !d.connected_at).at(-1);
  return (
    <>
      <DirectoryPanel key={waiting?.directory_id ?? 'none'} {...{ apiKey, connected, waiting, reload }} />
      {connected && <PeoplePanel {...{ apiKey, data, connected, reload }} />}
      {connected && data.links_given.length > 0 && <LinksPanel {...{ apiKey, data, reload }} />}
      {data.links_held.length > 0 && <HeldPanel {...{ apiKey, data, reload }} />}
      <ExchangePanels {...{ apiKey, data, connected, reload }} />
      <KeyPanel {...{ apiKey, data, onNewKey, reload }} />
    </>
  );
}

function DirectoryPanel({ apiKey, connected, waiting, reload }: { apiKey: string; connected?: Directory; waiting?: Directory; reload: () => Promise<void> }) {
  const { busy, run, problem } = useSend();
  const [chosen, setChosen] = useState<'okta' | 'entra' | null>(null);
  if (connected) {
    return (
      <section className={`${css.panel} ${css.done}`}>
        <h2>Directory connected</h2>
        <p>{providerName[connected.provider]}, {connected.host}. Our access is read-only, and we use it only to look up the people you name.</p>
        <Copy label={`Keep this TXT record at ${connected.record.host}`} value={connected.record.value} />
        <p style={{ margin: 0 }}>Keep the one that proves your domain too. We read both at every question. If you ever lose control of this account, delete either one: every answer about your people becomes no.</p>
      </section>
    );
  }
  if (!waiting || chosen) {
    return (
      <section className={css.panel}>
        <h2>Connect your directory</h2>
        <p>Choose where your company turns work accounts on and off. You need someone who administers it. We get read-only access and store no password.</p>
        {problem}
        <div className={css.choice}>
          <button type="button" aria-pressed={chosen === 'okta'} onClick={() => setChosen('okta')}>Okta</button>
          <button type="button" aria-pressed={chosen === 'entra'} onClick={() => setChosen('entra')}>Microsoft Entra ID</button>
        </div>
        {chosen && (
          <form key={chosen} style={{ marginTop: 20 }} onSubmit={(event) => { const at = formValue(event); void run(async () => { await send('/directories', apiKey, { provider: chosen, host: at('host') }); setChosen(null); await reload(); }); }}>
            <Field label={chosen === 'okta' ? 'Okta address' : 'Directory (tenant) ID'} name="host" placeholder={chosen === 'okta' ? 'acme.okta.com' : undefined} autoCapitalize="none" spellCheck={false}
              hint={chosen === 'okta' ? 'The okta.com address, even if you sign in at your own domain.' : 'On the Overview page of the Microsoft Entra admin center.'} />
            <Button busy={busy} type="submit">Continue</Button>
          </form>
        )}
      </section>
    );
  }
  const { address, provider, record } = waiting;
  return (
    <form className={css.panel} onSubmit={(event) => { const at = formValue(event); void run(async () => {
      await send('/directories/connect', apiKey, { directory_id: waiting.directory_id, client_id: at('client_id'), test_email: at('test_email') });
      await reload();
    }); }}>
      <h2>Connect {providerName[provider]}</h2>
      <p>First add this TXT record to your DNS, next to the one you already have. It says that {waiting.host} is your directory, so nobody can bring in a different one.</p>
      <Copy label="Name" value={record.host} />
      <Copy label="Value" value={record.value} />
      <p>Then, in {providerName[provider]}:</p>
      {provider === 'okta' ? (
        <ol className={css.steps}>
          <li>In the Okta Admin Console, open Applications and create an app integration of type API Services. Name it EMILIA and use an Okta-generated client ID. Okta shows a client secret. You do not need it.</li>
          <li>Under Public keys, choose Use a URL to fetch keys dynamically, enter this address and save:<Copy label="Key address" value={address.jwksUri} /></li>
          <li>Under Client Credentials, choose Public key / Private key and save. Okta then deletes the secret.</li>
          <li>Under Okta API Scopes, grant okta.users.read and nothing else.</li>
          <li>Under Admin roles, assign Read-only Administrator. Okta may ask you to sign in again.</li>
        </ol>
      ) : (
        <ol className={css.steps}>
          <li>In the Microsoft Entra admin center, open App registrations and register a new app for this directory only. Name it EMILIA.</li>
          <li>Under Certificates &amp; secrets, add a federated credential. Choose Other issuer, then enter:
            <Copy label="Issuer" value={address.issuer} /><Copy label="Subject" value={address.subject} /><Copy label="Audience" value={address.audience} /></li>
          <li>Under API permissions, add the Microsoft Graph application permission User.Read.All, then grant admin consent.</li>
        </ol>
      )}
      {problem}
      <Field label={provider === 'okta' ? 'Client ID' : 'Application (client) ID'} name="client_id" autoCapitalize="none" spellCheck={false} />
      <Field label="Your work sign-in address" name="test_email" type="email" hint="We look you up once to test the connection." />
      <Button busy={busy} type="submit">Test and connect</Button>{' '}
      <button type="button" className={css.link} disabled={busy} onClick={() => setChosen(provider)}>Use a different directory</button>
    </form>
  );
}

function PeoplePanel({ apiKey, data, connected, reload }: { apiKey: string; data: Overview; connected: Directory; reload: () => Promise<void> }) {
  const { busy, run, problem } = useSend();
  const [open, setOpen] = useState<{ id: string; kind: 'link' | 'agent' } | null>(null);
  const [made, setMade] = useState<{ url: string; asker_domain: string; expires_at: string } | null>(null);
  const active = data.authorities.filter((a) => a.status === 'active' && Date.parse(a.valid_to) > data.loadedAt && a.action_scopes.includes(ACTION));
  const people = active.filter((a) => a.subject_type === 'human_approver');
  const nameOf = (a: Authority) => data.people.find((p) => p.subject_ref === a.subject_ref)?.display_name ?? a.subject_ref;
  const agentsOf = (a: Authority) => active.filter((b) => b.delegation_parent === a.authority_id);

  const entry = (a: Authority, owner?: Authority) => (
    <div key={a.authority_id}>
      <div className={css.row}>
        <div><strong>{owner ? a.subject_ref : nameOf(a)}</strong>
          <small>{owner ? `AI agent acting for ${nameOf(owner)}.` : `${a.subject_ref}. Can approve a change to the bank account you are paid into.`} Until {day(a.valid_to)}.</small></div>
        <div className={css.actions}>
          <button type="button" className={css.link} onClick={() => { setMade(null); setOpen({ id: a.authority_id, kind: 'link' }); }}>Make a link</button>
          {!owner && <button type="button" className={css.link} onClick={() => setOpen({ id: a.authority_id, kind: 'agent' })}>Add an agent</button>}
          <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm(`End this for ${owner ? a.subject_ref : nameOf(a)}? Links already given out will answer no, for good.`)) void run(async () => { await send('/people/end', apiKey, { authority_id: a.authority_id }); await reload(); }); }}>End now</button>
        </div>
      </div>
      {open?.id === a.authority_id && open.kind === 'link' && (made ? (
        <><Copy label={`Send this to ${made.asker_domain}`} value={made.url} /><p>It works once, only for an account that has proved {made.asker_domain}, until {day(made.expires_at)}.</p></>
      ) : (
        <form onSubmit={(event) => { const at = formValue(event); void run(async () => { setMade(await send('/links', apiKey, { authority_id: a.authority_id, asker_domain: at('asker_domain') })); await reload(); }); }}>
          <Field label="Your customer’s web domain" name="asker_domain" autoCapitalize="none" spellCheck={false} hint="Only this company will be able to ask." />
          <Button busy={busy} type="submit">Make the link</Button>
        </form>
      ))}
      {open?.id === a.authority_id && open.kind === 'agent' && (
        <form onSubmit={(event) => { const at = formValue(event); void run(async () => { await send('/agents', apiKey, { person_authority_id: a.authority_id, agent: at('agent') }); setOpen(null); await reload(); }); }}>
          <Field label="Agent name" name="agent" maxLength={100} hint={`It can act only while ${nameOf(a)} can.`} />
          <Button busy={busy} type="submit">Add the agent</Button>
        </form>
      )}
    </div>
  );

  return (
    <section className={css.panel}>
      <h2>People who can act for you</h2>
      <p>When someone&rsquo;s account is shut off in your directory, the answer about them becomes no. You do not have to remember to come here.</p>
      {problem}
      {people.map((a) => <div key={a.authority_id}>{entry(a)}{agentsOf(a).map((b) => entry(b, a))}</div>)}
      <form style={{ marginTop: people.length ? 24 : 0 }} onSubmit={(event) => { const form = event.currentTarget; const at = formValue(event); void run(async () => {
        await send('/people', apiKey, { directory_id: connected.directory_id, email: at('email'), action: ACTION }); form.reset(); await reload();
      }); }}>
        <Field label="Work sign-in address" name="email" type="email" placeholder={`name@${data.company.domain}`} hint="They will be able to approve a change to the bank account you are paid into." />
        <Button busy={busy} type="submit">Add this person</Button>
      </form>
    </section>
  );
}

function LinksPanel({ apiKey, data, reload }: { apiKey: string; data: Overview; reload: () => Promise<void> }) {
  const { busy, run, problem } = useSend();
  const who = (link: GivenLink) => data.authorities.find((a) => a.authority_id === link.authority_id);
  const state = (link: GivenLink) => {
    if (link.ended_at) return `Ended ${day(link.ended_at)}`;
    if (who(link)?.status !== 'active') return 'The permission behind it has ended, so the answer is no';
    if (link.accepted_at) return `Accepted ${day(link.accepted_at)}. They can ask`;
    return Date.parse(link.expires_at) < data.loadedAt ? 'Expired before it was used' : `Not used yet. Expires ${day(link.expires_at)}`;
  };
  return (
    <section className={css.panel}>
      <h2>Companies that can ask</h2>
      {problem}
      {data.links_given.map((link) => (
        <div key={link.link_id} className={css.row}>
          <div><strong>{link.asker_domain}</strong><small>About {who(link)?.subject_ref ?? 'someone'}. {state(link)}.</small></div>
          {!link.ended_at && <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => run(async () => { await send('/links/end', apiKey, { link_id: link.link_id }); await reload(); })}>End</button>}
        </div>
      ))}
    </section>
  );
}

function HeldPanel({ apiKey, data, reload }: { apiKey: string; data: Overview; reload: () => Promise<void> }) {
  const { busy, run, problem } = useSend();
  return (
    <section className={css.panel}>
      <h2>Suppliers you can ask</h2>
      {problem}
      {data.links_held.map((link) => (
        <div key={link.link_id} className={css.row}>
          <div><strong>{link.supplier_domain}</strong>
            <small>About {link.actor ? `${link.actor}, an AI agent acting for ` : ''}{link.person_name}, {link.person_email}. {link.ended_at ? `The supplier ended this on ${day(link.ended_at)}. Remove it once you know why.` : `Since ${day(link.accepted_at)}.`}</small></div>
          <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => { if (window.confirm(`Remove this link to ${link.supplier_domain}? You will need a new one to ask again.`)) void run(async () => { await send('/links/end', apiKey, { link_id: link.link_id }); await reload(); }); }}>{link.ended_at ? 'Remove' : 'End'}</button>
        </div>
      ))}
    </section>
  );
}

function KeyPanel({ apiKey, data, onNewKey, reload }: { apiKey: string; data: Overview; onNewKey: (key: string) => void; reload: () => Promise<void> }) {
  const { busy, run, problem } = useSend();
  const [made, setMade] = useState<string | null>(null);
  const since = data.keys.find((k) => k.kind === 'company')?.created_at;
  if (made) {
    return (
      <section className={css.panel}>
        <h2>Save your new company key</h2>
        <p>The old one has stopped working. This is the only time we show the new one.</p>
        <Copy label="Company key" value={made} />
        <Button onClick={() => { onNewKey(made); setMade(null); }}>I have saved it</Button>
      </section>
    );
  }
  return (
    <section className={css.panel}>
      <h2>Keys</h2>
      {problem}
      <div className={css.row}>
        <div><strong>Company key</strong><small>Manages this account.{since ? ` Made ${day(since)}.` : ''} Replace it if somebody else may have seen it.</small></div>
        <button type="button" className={css.link} disabled={busy} onClick={() => { if (window.confirm('Replace the company key? The current one stops working at once.')) void run(async () => { setMade((await send('/keys', apiKey, { kind: 'company' })).api_key); }); }}>Replace</button>
      </div>
      <PaymentKey {...{ apiKey, reload }} since={data.keys.find((k) => k.kind === 'payment_system')?.created_at} />
    </section>
  );
}
