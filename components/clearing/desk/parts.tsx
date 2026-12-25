'use client';
// SPDX-License-Identifier: Apache-2.0
import { useState, useSyncExternalStore, type ReactNode } from 'react';
import { MIN_PASSPHRASE, openKey, type OpenKey } from '@/lib/exchange/key-file';
import { useSend } from '@/app/company/account';
import css from './desk.module.css';

const never = () => () => undefined;
const useRunning = () => useSyncExternalStore(never, () => true, () => false);

/** Off until the page's program runs, so the browser never sends a passphrase or an order in the address. */
export function Button({ busy, tone = 'primary', className, children, ...rest }: { busy?: boolean; tone?: 'primary' | 'secondary' | 'danger' | 'link' } & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  const running = useRunning();
  return <button type="button" {...rest} disabled={busy || rest.disabled || !running} className={[css.button, css[tone], className].filter(Boolean).join(' ')}>{busy ? 'Working…' : children}</button>;
}

export function Field({ label, hint, className, ...rest }: { label: string; hint?: ReactNode } & React.InputHTMLAttributes<HTMLInputElement>) {
  return <label className={[css.field, className].filter(Boolean).join(' ')}><span>{label}</span><input {...rest} />{hint && <small>{hint}</small>}</label>;
}

export function CopyBox({ label, value, what, children }: { label: string; value: string; what?: string; children?: ReactNode }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1600); } catch { /* The text can still be selected. */ }
  };
  return (
    <div className={css.copy}>
      <div className={css.copyHead}><span>{label}</span><Button tone="secondary" className={css.small} onClick={copy} aria-label={`Copy ${what ?? label.toLowerCase()}`}>{copied ? 'Copied' : 'Copy'}</Button></div>
      <code>{value}</code>
      {children}
    </div>
  );
}

/** Opens a key file with its passphrase. Both stay in this browser. */
export function OpenKeyForm({ onOpen, submit, children }: { onOpen: (key: OpenKey) => void | Promise<void>; submit: string; children?: ReactNode }) {
  const { busy, run, problem } = useSend();
  return (
    <form noValidate onSubmit={(event) => {
      event.preventDefault();
      const form = new FormData(event.currentTarget);
      const file = form.get('file') as File | null;
      const passphrase = String(form.get('passphrase') ?? '');
      void run(async () => {
        if (!file?.size) throw new Error('Choose your key file. Its name ends in key.json.');
        if (file.size > 10_000) throw new Error('This is not a company key file. Its name ends in key.json.');
        if (passphrase.length < MIN_PASSPHRASE) throw new Error('Type the passphrase of this key file.');
        const key = await openKey(await file.text(), passphrase);
        if (key.notes) throw new Error('This is the key file for an AI agent. Choose your own company key file.');
        await onOpen(key);
      });
    }}>
      {problem}
      <Field label="Your key file" name="file" type="file" accept=".json,application/json" hint="Look in your Downloads folder for a file ending in key.json." />
      <Field label="Its passphrase" name="passphrase" type="password" autoComplete="current-password" hint="Both stay in this browser. We never get them." />
      <div className={css.actions}><Button type="submit" busy={busy}>{submit}</Button>{children}</div>
    </form>
  );
}
