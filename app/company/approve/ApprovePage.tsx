'use client';
// SPDX-License-Identifier: Apache-2.0
// A person says yes or no to one exact thing their agent wants to do at another
// company. The agent signed the details, the total and the names of the details.
// Those names were written by the other company, or by the agent for an order it
// sends as a link. The page says which.

import { useEffect, useState } from 'react';
import { styles } from '@/lib/tokens';
import { Button, exchange, money, useNextLink, useSend } from '../account';
import css from '../company.module.css';

interface Question {
  person: string; agent: string; to: string; means: string; job: string; expires_at: string;
  total: { amount: string; currency: string } | null; names_by: 'agent' | 'receiver';
  details: { label: string; value: string | number | { amount: string; currency: string } }[];
  passkey: { rpId: string; credential_id: string; yes: string; no: string } | null;
}

export default function ApprovePage() {
  const [id, setId] = useState('');
  const [asked, setAsked] = useState<Question | null>(null);
  const [said, setSaid] = useState<'yes' | 'no' | null>(null);
  const { busy, run, problem } = useSend();
  useNextLink();
  const show = (approval: string) => run(async () => { setAsked(await exchange<Question>('/approvals/show', null, { approval_id: approval })); });

  useEffect(() => {
    const given = window.location.hash.slice(1);
    setId(given); void show(given);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once, when the page opens
  }, []);

  const answer = (decision: 'yes' | 'no') => run(async () => {
    const { rpId, credential_id: credential, [decision]: challenge } = asked!.passkey!;
    const { startAuthentication } = await import('@simplewebauthn/browser');
    let response;
    try {
      response = await startAuthentication({ optionsJSON: { challenge, rpId, allowCredentials: [{ id: credential, type: 'public-key' }], userVerification: 'required' } });
    } catch { throw new Error('Your passkey was not used, so nothing was sent. Try again on the device that has it.'); }
    await exchange('/approvals/answer', null, { approval_id: id, decision, response });
    setSaid(decision);
  });

  if (said) {
    return (
      <main className={css.main}>
        <h1 style={styles.h1}>{said === 'yes' ? 'You approved this' : 'You refused this'}</h1>
        <p style={styles.body} className={css.lead}>{said === 'yes' ? `${asked!.agent} can now do exactly this at ${asked!.to}, once. You can close this page.` : `${asked!.to} will refuse it. You can close this page.`}</p>
      </main>
    );
  }
  return (
    <main className={css.main}>
      <h1 style={styles.h1}>{asked ? `May ${asked.agent} ${asked.means} at ${asked.to}?` : 'An agent is asking for your approval'}</h1>
      {!asked && (problem ?? <p style={styles.body}>Loading…</p>)}
      {!asked && problem && <Button busy={busy} onClick={() => show(id)}>Try again</Button>}
      {asked && (
        <section className={css.panel}>
          <p>For {asked.person}. If you approve, it can do exactly this and nothing else. If you did not expect it, refuse it.</p>
          <dl className={css.facts}>
            <div><dt>Company</dt><dd>{asked.to}</dd></div>
            <div><dt>Most it can cost you</dt><dd>{asked.total ? money(asked.total) : 'The agent did not say'}</dd></div>
            <div><dt>Your number</dt><dd>{asked.job}</dd></div>
            <div><dt>Answer by</dt><dd>{new Date(asked.expires_at).toLocaleString('en-US', { dateStyle: 'long', timeStyle: 'short' })}</dd></div>
          </dl>
          <h2>{asked.names_by === 'agent' ? 'Details of the order' : `Details ${asked.to} asked for`}</h2>
          <dl className={css.facts}>
            {asked.details.map(({ label, value }) => <div key={label}><dt>{label}</dt><dd>{typeof value === 'object' ? money(value) : String(value)}</dd></div>)}
          </dl>
          <p>{asked.names_by === 'agent' ? 'Your agent wrote all of this.' : `${asked.to} chose the names of these details. Your agent filled them in.`} If something looks odd, refuse it and ask.</p>
          {problem}
          {asked.passkey ? (
            <div className={css.two}>
              <Button busy={busy} onClick={() => answer('yes')}>Approve with passkey</Button>
              <button type="button" className={`${css.link} ${css.danger}`} disabled={busy} onClick={() => answer('no')}>Refuse with passkey</button>
            </div>
          ) : <><p className={css.error}>You have no passkey here yet. Ask whoever manages your company account for a passkey link, set it up, then come back to this page.</p><Button busy={busy} onClick={() => show(id)}>I have set it up</Button></>}
        </section>
      )}
    </main>
  );
}
