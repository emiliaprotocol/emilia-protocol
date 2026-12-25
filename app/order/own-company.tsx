'use client';
// SPDX-License-Identifier: Apache-2.0
// Whoever has just checked an order is a company that somebody else could
// pretend to be. This shows them their own side, with what to do about it.

import { useEffect, useState } from 'react';
import { exchange } from '../company/account';
import css from '../company/company.module.css';

export interface CompanySays { company: string; confirmed_only: 'all' | 'agents' | null; keys: string[] }
export const lookUp = (company: string) => exchange<CompanySays>(`/orders/rule?company=${encodeURIComponent(company)}`, null);

export const supplierTerms = (domain: string, rule: 'all' | 'agents') => {
  const which = rule === 'all' ? `An order in the name of ${domain}` : `An order placed by an AI agent of ${domain}`;
  return `${which} is valid only if it is signed with a key that ${domain} shows in its own web domain, within the limits shown there for that key, or was confirmed through EMILIA (emiliaprotocol.ai). An order that is signed or confirmed in this way is ours, up to the amount it states, even if the person or agent who placed it was not allowed to. We do not accept or pay for deliveries on any other order.`;
};

export function OwnCompany({ domain }: { domain: string }) {
  const [says, setSays] = useState<CompanySays | null>(null);
  useEffect(() => {
    let here = true;
    lookUp(domain).then((found) => { if (here) setSays(found); }, () => undefined); // The panel works without the answer.
    return () => { here = false; };
  }, [domain]);
  const signs = Boolean(says?.keys.length);
  if (signs && says?.confirmed_only === 'all') {
    return <section className={css.panel}><h2>{domain} is covered too</h2><p style={{ margin: 0 }}>Your company signs its orders and says that others do not count. <a className={css.link} href={`/sign#${domain}`}>Sign one now</a></p></section>;
  }
  return (
    <section className={css.panel}>
      <h2>{signs ? `One step is left for ${domain}` : `Can anyone check an order from ${domain}?`}</h2>
      {signs
        ? <p>Your company can sign its orders. It has not said yet that unsigned ones do not count, so a fake one still gets through.</p>
        : <p>{says ? 'Not yet. ' : ''}Someone can order in your name, or send your customers new bank details, and nobody who gets that can tell. You just saw how to stop it. You sign with your own key, and your suppliers and customers check it the way you did.</p>}
      <p style={{ margin: 0 }}><a className={css.link} href={`/sign#${domain}`}>{signs ? 'Finish it' : `Set up ${domain}`}</a> It takes one line in your web domain. Free, with no account.</p>
    </section>
  );
}
