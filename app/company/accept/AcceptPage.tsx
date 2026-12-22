'use client';
// SPDX-License-Identifier: Apache-2.0
// The buyer's page: open a supplier's link, check it against your own records,
// and get what your payment system needs to ask from then on.

import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { styles } from '@/lib/tokens';
import { Account, Button, Copy, day, Field, formValue, PaymentKey, send, useNextLink, useSend } from '../account';
import css from '../company.module.css';

interface Accepted {
  supplier: { name: string; domain: string; domain_verified_at: string };
  person: { name: string; email: string }; agent: string | null;
  ask: { handle: string; endpoint: string } & Record<string, unknown>;
}
type Now = { said: 'yes' | 'no' | 'unknown'; at: string };

export default function AcceptPage() {
  const [token, setToken] = useState<string | null>(null);
  const [key, setKey] = useState<string | null>(null);
  const [accepted, setAccepted] = useState<Accepted | null>(null);
  const [now, setNow] = useState<Now | null>(null);
  const [paymentKey, setPaymentKey] = useState<string | undefined>();
  const { busy, run, problem } = useSend();
  const router = useRouter();
  useNextLink();

  useEffect(() => {
    // The part after the # exists only in the browser. Take it out of the
    // address bar, so the link is not left in the history. The router must do
    // it: it writes its own copy of the address back otherwise.
    const given = window.location.hash.slice(1);
    if (given) router.replace(window.location.pathname, { scroll: false });
    // eslint-disable-next-line react-hooks/set-state-in-effect -- window is not available while rendering on the server
    setToken((before) => before || given);
  }, [router]);

  const loadKeys = async (withKey: string) => {
    const { keys } = await send<{ keys: { kind: string; created_at: string }[] }>('/companies', withKey);
    setPaymentKey(keys.find((k) => k.kind === 'payment_system')?.created_at);
  };
  const ask = async (link: Accepted, withKey: string) => {
    setNow(null); // An earlier yes must not stay on the page if this fails.
    const at = new Date().toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', second: '2-digit' });
    const response = await fetch('/api/v1/standing/introspect', {
      method: 'POST', headers: { authorization: `Bearer ${withKey}`, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: link.ask.handle }).toString(),
    }).catch(() => null);
    if (response?.status !== 200) { setNow({ said: 'unknown', at }); return; }
    const payload = JSON.parse(atob((await response.text()).split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    setNow({ said: payload.token_introspection.active === true ? 'yes' : 'no', at });
  };
  const who = accepted && (accepted.agent ? `${accepted.agent}, an AI agent acting for ${accepted.person.name},` : accepted.person.name);

  return (
    <main className={css.main}>
      <h1 style={styles.h1}>{accepted ? `You can now ask ${accepted.supplier.domain}` : 'Your supplier sent you a link'}</h1>
      <p style={styles.body} className={css.lead}>
        {accepted ? `This company calls itself ${accepted.supplier.name}. It says ${who} can approve a change to the bank account it is paid into.`
          : 'It lets you check that the person approving a bank account change still works for that supplier, just before you make the change.'}
      </p>
      {token === '' && !accepted && <p role="alert" className={css.error}>This address has no link in it. Open the full link your supplier sent you.</p>}
      {token && !key && <Account onReady={setKey} />}
      {token && key && !accepted && (
        <form className={css.panel} onSubmit={(event) => { const at = formValue(event); void run(async () => {
          const link = await send<Accepted>('/links/accept', key, { link: token, supplier_domain: at('supplier_domain') });
          setAccepted(link);
          await ask(link, key);
          await loadKeys(key);
        }); }}>
          <h2>Which supplier should this be?</h2>
          <p>Enter the web domain from your own supplier records. Do not copy it from the message that brought you here.</p>
          {problem}
          <Field label="Supplier’s web domain" name="supplier_domain" autoCapitalize="none" autoComplete="off" spellCheck={false} />
          <Button busy={busy} type="submit">Check this link</Button>
        </form>
      )}
      {accepted && key && (
        <>
          <section className={css.panel}>
            <h2>Can {accepted.agent ?? accepted.person.name} act for {accepted.supplier.domain} right now?</h2>
            <p>{accepted.person.email}. This account proved {accepted.supplier.domain} on {day(accepted.supplier.domain_verified_at)}.</p>
            <div aria-live="polite">
              {now?.said === 'yes' && <p className={css.good}>Yes, at {now.at}. This does not show that a message you received came from {accepted.agent ?? accepted.person.name}. Confirm the change itself with them another way.</p>}
              {now?.said === 'no' && <p className={css.error}>No, at {now.at}. Do not make the change.</p>}
              {now?.said === 'unknown' && <p className={css.error}>We could not find out at {now.at}. Wait, and ask again before you make the change.</p>}
            </div>
            {problem}
            <Button busy={busy} onClick={() => run(() => ask(accepted, key))}>Ask now</Button>
          </section>
          <section className={css.panel}>
            <h2>Connect your payment system</h2>
            <p>Give these settings to whoever runs it. This is the only time we show them. They work only together with a system key. Do not use your company key there: it can manage this account.</p>
            <Copy label="Settings" value={JSON.stringify(accepted.ask, null, 2)} />
            <PaymentKey apiKey={key} since={paymentKey} reload={() => loadKeys(key)} />
          </section>
        </>
      )}
    </main>
  );
}
