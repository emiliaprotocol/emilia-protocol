'use client';
// SPDX-License-Identifier: Apache-2.0
// Type a web address and its seal forms behind the words. The form goes on to /join with that address.

import { useState, type FormEvent } from 'react';
import { SealShows } from '@/components/clearing/Stage';
import { normalizeDomain } from '@/lib/standing/domain-name';
import css from './site.module.css';

const EXAMPLE = 'northwind.example';
/** The web address in an address, a link or an email address. Null while it is not one yet. */
const read = (typed: string): string | null => normalizeDomain(typed.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#\s]/)[0].split('@').at(-1) ?? '');

export default function NameForm() {
  const [typed, setTyped] = useState('');
  const company = read(typed);
  const go = (event: FormEvent) => { event.preventDefault(); window.location.assign(company ? `/join#${encodeURIComponent(company)}` : '/join'); };
  return (
    <form action="/join" onSubmit={go} className={css.name}>
      <SealShows address={company ?? (typed.trim().toLowerCase() || EXAMPLE)} />
      <label htmlFor="your-name">Type your web address and see your seal</label>
      <div>
        <input id="your-name" value={typed} onChange={(event) => setTyped(event.target.value)} placeholder="yourcompany.com" inputMode="url" autoComplete="url" autoCapitalize="none" spellCheck={false} maxLength={253} />
        <button type="submit" className={css.primary}>Protect your name</button>
      </div>
      <p className={css.small}>{typed && !company ? 'Keep typing. It ends in something like .com.' : <>This is the seal of <b>{company ?? EXAMPLE}</b>. Every web address has its own.</>}</p>
    </form>
  );
}
