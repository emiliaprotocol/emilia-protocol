'use client';
// SPDX-License-Identifier: Apache-2.0
// Whether the company is in the clearinghouse is read now, from its own web domain.

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { day } from '@/app/company/account';
import Checker from '@/components/clearing/Checker';
import { Address, AskToJoin, Warnings, warnings } from '@/components/clearing/Result';
import css from '@/components/clearing/check.module.css';
import Stage, { BESIDE_FORM } from '@/components/clearing/Stage';
import { Slip } from '@/components/clearing/ui';
import { askCompany, clock } from '@/lib/clearing/client';
import type { CompanyAnswer } from '@/lib/clearing/verdict';

type State = { answer: CompanyAnswer; at: number } | { problem: string } | null;

export default function CompanyPage({ domain }: { domain: string }) {
  const [state, setState] = useState<State>(null);
  const read = useCallback(() => askCompany(domain).then(
    (answer) => setState({ answer, at: clock() }),
    (error: Error) => setState({ problem: error.message }),
  ), [domain]);
  useEffect(() => { void read(); }, [read]);

  return (
    <main>
      <Stage address={domain} scenes={BESIDE_FORM} pinned form>
      <div className={css.main}>
      <header className={css.head}>
        <h1>Check an order from <Address of={domain} /></h1>
      </header>
      {/* Whoever has a web address gets a page here, so the page must not sound like a recommendation. */}
      <p className={css.ours}>Anyone can have a page here, even a thief. Look up the company&rsquo;s web address in your own records before you use this one.</p>
      {state === null && <p role="status" className={css.state}>Reading the web domain of {domain}&hellip;</p>}
      {state && 'problem' in state && (
        <div role="alert">
          <p>{state.problem}</p>
          <button type="button" className={css.secondary} onClick={() => { setState(null); void read(); }}>Try again</button>
        </div>
      )}
      {state && 'answer' in state && <Company domain={domain} {...state} />}
      </div>
      </Stage>
    </main>
  );
}

function Company({ domain, answer, at }: { domain: string; answer: CompanyAnswer; at: number }) {
  if (!answer.since || answer.keys.length === 0) {
    return (
      <Slip tone="unsure">
        <p role="status" className={css.missing}>{domain} is not in the clearinghouse, so nobody can tell from here whether an order or bank details in its name are real.</p>
        <Warnings list={warnings(answer, at)} />
        <p>Call the company on a number you already have.</p>
        <AskToJoin company={domain} kind="order" />
        <p className={css.under}>Is this your company? <Link className={css.text} href={`/join#${domain}`}>Put your orders in</Link>.</p>
      </Slip>
    );
  }
  const nothing = !answer.has.order && !answer.has.account;
  return (
    <>
      <p role="status" className={css.state}>
        {domain} joined on {day(answer.since)}. If it doesn&rsquo;t clear, don&rsquo;t act on it.
        {nothing ? ' It has no orders or bank details here that hold now, so nothing will clear.' : ''}
      </p>
      <Warnings list={warnings(answer, at)} />
      <Checker company={domain} />
    </>
  );
}
