'use client';
// SPDX-License-Identifier: Apache-2.0
// Shared by the supplier's page and the buyer's page: calling the service,
// opening an account by proving a domain, and signing in with a company key.

import { useEffect, useState, useSyncExternalStore, type FormEvent, type ReactNode } from 'react';
import { cta } from '@/lib/tokens';
import css from './company.module.css';

export async function send<T = any>(path: string, key: string | null, body?: unknown, service: 'standing' | 'exchange' = 'standing'): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1/${service}${path}`, {
      method: body === undefined ? 'GET' : 'POST', cache: 'no-store',
      headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error('We could not reach the service. Check your connection and try again.');
  }
  const value = await response.json().catch(() => null);
  if (response.status === 429) throw new Error('Too many tries in a short time. Wait a minute and try again.');
  if (!response.ok) throw Object.assign(new Error(value?.detail || 'Something went wrong. Try again.'), { code: String(value?.type).split('/').at(-1), body: value });
  return value as T;
}

export const exchange = <T = any,>(path: string, key: string | null, body?: unknown) => send<T>(path, key, body, 'exchange');

/** Runs one request at a time and keeps its error message next to the form. */
export function useSend() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async (work: () => Promise<void>): Promise<void> => {
    if (busy) return;
    setBusy(true); setError(null);
    try { await work(); } catch (problem) { setError((problem as Error).message); }
    setBusy(false);
  };
  return { busy, run, problem: error ? <p role="alert" className={css.error}>{error}</p> : null };
}

/**
 * The secret after the # in a one-time link. It exists only in the browser, and
 * is taken out of the address bar and the history. That waits a moment, until the
 * router listens: before that it would write its own copy of the address back.
 * The router's own replace() is no use here. In a production build it leaves the
 * part after the # where it is.
 */
export function takeSecret(): string {
  const given = window.location.hash.slice(1);
  if (given) setTimeout(() => window.history.replaceState(null, '', window.location.pathname));
  return given;
}

/** Opening another link in the same tab changes only the part after the #. Without this the page would go on showing the first one. */
export function useNextLink() {
  useEffect(() => {
    const again = () => window.location.reload();
    window.addEventListener('hashchange', again);
    return () => window.removeEventListener('hashchange', again);
  }, []);
}

const never = () => () => undefined;
/**
 * Off until this page's program runs. Before that the browser itself would send
 * the form, with what was typed in the address. That may be a passphrase, a key
 * or an order. A form whose button is off is not sent with Enter either.
 */
export function Button({ busy, children, ...rest }: { busy?: boolean; children: ReactNode } & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  const running = useSyncExternalStore(never, () => true, () => false);
  const off = busy || rest.disabled;
  return <button {...rest} disabled={off || !running} className="ep-cta" style={off ? cta.disabled : cta.primary}>{busy ? 'Working…' : children}</button>;
}

export function Field({ label, hint, ...rest }: { label: string; hint?: string } & React.InputHTMLAttributes<HTMLInputElement>) {
  return <label className={css.field}><span>{label}</span><input {...rest} required />{hint && <small>{hint}</small>}</label>;
}

export function Copy({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* The text can still be selected. */ }
  };
  return (
    <div className={css.copy}><span>{label}</span>
      <div><code>{value}</code><button type="button" onClick={copy} aria-label={`Copy ${label}`}>{copied ? 'Copied' : 'Copy'}</button></div>
    </div>
  );
}

export function saveFile(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const day = (value: string) => new Date(value).toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' });

/** The exact amount as signed, never rounded. */
export const money = ({ amount, currency }: { amount: string; currency: string }) => {
  const [whole, part] = amount.split('.');
  return `${whole.replace(/\B(?=(\d{3})+$)/g, ',')}${part ? `.${part}` : ''} ${currency}`;
};

const formValue = (event: FormEvent<HTMLFormElement>) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  return (name: string) => String(form.get(name) ?? '').trim();
};
export { formValue };

interface Proof { name: string; domain: string; secret: string; record: { host: string; value: string } }

/** Calls onReady with a working company key. The key is held in memory only. */
export function Account({ onReady }: { onReady: (key: string) => void }) {
  const [proof, setProof] = useState<Proof | null>(null);
  const [fresh, setFresh] = useState<string | null>(null);
  const [haveKey, setHaveKey] = useState(false);
  const { busy, run, problem } = useSend();

  if (fresh) {
    return (
      <section className={css.panel}>
        <h2>Save your company key</h2>
        <p>This is the only time we show it. Whoever has it can manage this account, so store it like a password. You will need it to come back.</p>
        <Copy label="Company key" value={fresh} />
        <Button onClick={() => onReady(fresh)}>I have saved it</Button>
      </section>
    );
  }
  if (haveKey) {
    return (
      <form className={css.panel} onSubmit={(event) => { const at = formValue(event); void run(async () => { const key = at('key'); await send('/companies', key); onReady(key); }); }}>
        <h2>Use your company key</h2>
        {problem}
        <Field label="Company key" name="key" type="password" autoComplete="off" hint="We do not keep it in this browser." />
        <Button busy={busy} type="submit">Continue</Button>{' '}
        <button type="button" className={css.link} onClick={() => setHaveKey(false)}>Open a new account instead</button>
      </form>
    );
  }
  if (proof) {
    return (
      <section className={css.panel}>
        <h2>Prove that {proof.domain} is yours</h2>
        <p>Add this TXT record where you manage the domain, or send it to whoever does. Keep this page open. Leave the record in place afterwards.</p>
        <Copy label="Name" value={proof.record.host} />
        <Copy label="Value" value={proof.record.value} />
        {problem}
        <Button busy={busy} onClick={() => run(async () => { setFresh((await send('/companies', null, { name: proof.name, domain: proof.domain, secret: proof.secret })).api_key); })}>Check the record</Button>{' '}
        <button type="button" className={css.link} onClick={() => setProof(null)}>Use a different domain</button>
      </section>
    );
  }
  return (
    <form className={css.panel} onSubmit={(event) => { const at = formValue(event); void run(async () => { const name = at('name'); setProof({ name, ...await send<Omit<Proof, 'name'>>('/companies', null, { domain: at('domain') }) }); }); }}>
      <h2>Open a company account</h2>
      <p>You will prove your web domain, so other companies can see who they are dealing with.</p>
      {problem}
      <Field label="Company name" name="name" maxLength={200} autoComplete="organization" />
      <Field label="Company web domain" name="domain" placeholder="acme.com" autoCapitalize="none" spellCheck={false} hint="The one your work email addresses use." />
      <Button busy={busy} type="submit">Continue</Button>{' '}
      <button type="button" className={css.link} onClick={() => setHaveKey(true)}>I already have a key</button>
    </form>
  );
}

/** A key that can ask and report and nothing else, so a payment or order system never holds the key that manages the account. */
export function PaymentKey({ apiKey, since, reload }: { apiKey: string; since?: string; reload: () => Promise<void> }) {
  const { busy, run, problem } = useSend();
  const [made, setMade] = useState<string | null>(null);
  const make = () => run(async () => { setMade((await send('/keys', apiKey, { kind: 'payment_system' })).api_key); await reload(); });
  return (
    <>
      {problem}
      <div className={css.row}>
        <div><strong>System key</strong><small>For your payment or order system. It can ask and report, and nothing else.{since ? ` Made ${day(since)}.` : ' Not made yet.'}</small></div>
        <button type="button" className={css.link} disabled={busy} onClick={() => { if (!since || window.confirm('Replace the system key? The current one stops working at once.')) void make(); }}>{since ? 'Replace' : 'Make one'}</button>
      </div>
      {made && <><Copy label="System key" value={made} /><p>This is the only time we show it.</p></>}
    </>
  );
}
