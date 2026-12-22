'use client';
// SPDX-License-Identifier: Apache-2.0
// A person opens their one-time link and sets up the passkey they approve with.

import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { styles } from '@/lib/tokens';
import { Button, exchange, useNextLink, useSend } from '../account';
import css from '../company.module.css';

interface Invitation { company: string; person: { name: string; email: string }; options: any }

export default function PasskeyPage() {
  const [invite, setInvite] = useState<string | null>(null);
  const [shown, setShown] = useState<Invitation | null>(null);
  const [done, setDone] = useState(false);
  const { busy, run, problem } = useSend();
  const router = useRouter();
  useNextLink();
  const show = (link: string) => run(async () => { setShown(await exchange<Invitation>('/passkeys/show', null, { invite: link })); });

  useEffect(() => {
    // The part after the # is a secret. Take it out of the address bar and the history.
    const given = window.location.hash.slice(1);
    if (given) router.replace(window.location.pathname, { scroll: false });
    // eslint-disable-next-line react-hooks/set-state-in-effect -- window is not available while rendering on the server
    setInvite((before) => before || given);
    if (given) void show(given);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once, when the page opens
  }, []);

  const create = () => run(async () => {
    const { startRegistration } = await import('@simplewebauthn/browser');
    let response;
    try { response = await startRegistration({ optionsJSON: shown!.options }); } catch { throw new Error('No passkey was made. Try again, or open the link on another device.'); }
    await exchange('/passkeys/register', null, { invite, response });
    setDone(true);
  });

  return (
    <main className={css.main}>
      <h1 style={styles.h1}>{done ? 'Your passkey is ready' : 'Set up the passkey you approve with'}</h1>
      <p style={styles.body} className={css.lead}>
        {done ? 'When an agent needs your approval, it sends you a page with the exact details. You can close this page.'
          : shown ? `For ${shown.person.name}, ${shown.person.email}, at ${shown.company}. If that is not you, close this page and tell whoever sent it.`
            : 'You use it to say yes or no when an AI agent wants to do something for you at another company.'}
      </p>
      {invite === '' && <p role="alert" className={css.error}>This address has no link in it, or it was already opened. Open the full link you were sent.</p>}
      {problem}
      {shown && !done && <Button busy={busy} onClick={create}>Create passkey</Button>}
      {invite && !shown && problem && <Button busy={busy} onClick={() => show(invite)}>Try again</Button>}
    </main>
  );
}
