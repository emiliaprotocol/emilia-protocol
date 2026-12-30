'use client';
// SPDX-License-Identifier: Apache-2.0
// A person opens their one-time link and sets up the passkey they approve with.
// Once their company has passkeys, one of those has to confirm it: the one they
// had, or a colleague's. A record in the company's web domain can stand in for it.

import { useEffect, useState } from 'react';
import { styles } from '@/lib/tokens';
import { Button, Copy, exchange, takeSecret, useNextLink, useSend } from '../account';
import css from '../company.module.css';

type By = 'own_passkey' | 'colleague' | 'domain';
interface Ask { by: By; challenge: string; rpId: string; credential_ids: string[]; record: { host: string; value: string } }
interface Invitation { company: string; person: { name: string; email: string }; options: any; confirm: { by: By } | null }

// The record names this very passkey, and somebody else may have to add it. A
// phone can load the page anew in the meantime, and the passkey would be lost. So
// the browser keeps the new passkey's public answer until it counts. The one-time
// link is not kept: whoever opens it again goes on from here.
const KEPT = 'emilia-new-passkey';
const keep = (response: unknown) => { try { if (response) localStorage.setItem(KEPT, JSON.stringify(response)); else localStorage.removeItem(KEPT); } catch { /* Then the page has to stay open. */ } };
/** The passkey that was already made for an invitation. Its answer carries the invitation's challenge. */
const kept = (challenge: string): unknown => {
  try {
    const made = JSON.parse(localStorage.getItem(KEPT) ?? 'null');
    const signed = JSON.parse(atob(made.response.clientDataJSON.replaceAll('-', '+').replaceAll('_', '/')));
    return signed.challenge === challenge ? made : null;
  } catch { return null; }
};

const BEFORE: Record<By, (company: string) => string> = {
  own_passkey: () => 'You already have a passkey here. After this step you confirm the new one with it, so have it at hand.',
  colleague: () => 'After this step a colleague who already has a passkey confirms yours, here on this page.',
  domain: (company) => `After this step somebody who manages the web domain ${company} has to confirm it there.`,
};
const NEXT: Record<By, (company: string) => string> = {
  own_passkey: () => 'Your new passkey counts once you confirm it with the one you have used until now. If that one is on another device, your browser can show a code to scan with it.',
  colleague: () => 'Your new passkey counts once a colleague who already has one confirms it, here on this page. If theirs is on a phone, your browser can show a code for them to scan.',
  domain: (company) => `Your new passkey counts once it is confirmed in the web domain ${company}.`,
};

export default function PasskeyPage() {
  const [link, setLink] = useState<string | null>(null);
  const [shown, setShown] = useState<Invitation | null>(null);
  const [made, setMade] = useState<{ response: unknown; ask: Ask } | null>(null);
  const [done, setDone] = useState(false);
  const { busy, run, problem } = useSend();
  useNextLink();

  /** The answer without a confirmation says which passkey has to confirm the new one, and what it signs. */
  const store = async (invite: string, response: unknown, confirmation?: unknown) => {
    try {
      await exchange('/passkeys/register', null, { invite, response, confirmation });
      keep(null); setDone(true);
    } catch (refused) {
      const { code, body } = refused as { code?: string; body?: { confirm: Ask } };
      if (code !== 'passkey_needs_confirmation' || !body) throw refused;
      keep(response); setMade({ response, ask: body.confirm });
      if (made) throw new Error('We cannot see the record yet. New records can take a while to appear. Try again in a few minutes.');
    }
  };
  const open = (invite: string) => run(async () => {
    let invitation: Invitation;
    try { invitation = await exchange<Invitation>('/passkeys/show', null, { invite }); } catch (refused) {
      if ((refused as { code?: string }).code === 'invite_not_usable') keep(null);
      throw refused;
    }
    setShown(invitation);
    const before = kept(invitation.options.challenge);
    if (before) await store(invite, before);
  });

  useEffect(() => {
    const invite = takeSecret();
    // eslint-disable-next-line react-hooks/set-state-in-effect -- window is not available while rendering on the server
    setLink((known) => known || invite);
    if (invite) void open(invite);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once, when the page opens
  }, []);

  const create = () => run(async () => {
    const { startRegistration } = await import('@simplewebauthn/browser');
    let response;
    try { response = await startRegistration({ optionsJSON: shown!.options }); } catch { throw new Error('No passkey was made. Try again, or open the link on another device.'); }
    await store(link!, response);
  });
  const confirm = () => run(async () => {
    const { response, ask: { challenge, rpId, credential_ids: ids } } = made!;
    const { startAuthentication } = await import('@simplewebauthn/browser');
    let confirmation;
    try {
      confirmation = await startAuthentication({ optionsJSON: { challenge, rpId, allowCredentials: ids.map((id) => ({ id, type: 'public-key' })), userVerification: 'required' } });
    } catch { throw new Error('No passkey was used, so nothing was confirmed. Try again.'); }
    await store(link!, response, confirmation);
  });

  const company = shown?.company ?? '';
  return (
    <main className={css.main}>
      <h1 style={styles.h1}>{done ? 'Your passkey is ready' : made ? 'One more step' : 'Set up the passkey you approve with'}</h1>
      <p style={styles.body} className={css.lead}>
        {done ? 'When an agent needs your approval, it sends you a page with the exact details. You can close this page.'
          : made ? NEXT[made.ask.by](company)
            : shown ? `For ${shown.person.name}, ${shown.person.email}, at ${company}. If that is not you, close this page and tell whoever sent it.`
              : 'You use it to say yes or no when an AI agent wants to do something for you at another company.'}
      </p>
      {link === '' && <p role="alert" className={css.error}>This address has no link in it, or the page was loaded again. Open the full link you were sent. A passkey you already made here is not lost.</p>}
      {shown?.confirm && !made && !done && <p className={css.notice}>{BEFORE[shown.confirm.by](company)}</p>}
      {shown && made && !done && <p className={css.notice}>Whoever holds this passkey approves as <strong>{shown.person.name}</strong>, {shown.person.email}.</p>}
      {problem}
      {shown && !made && !done && <Button busy={busy} onClick={create}>Create passkey</Button>}
      {made && !done && (
        <>
          {made.ask.by !== 'domain' && <Button busy={busy} onClick={confirm}>{made.ask.by === 'own_passkey' ? 'Confirm with my old passkey' : 'Let a colleague confirm'}</Button>}
          <section className={css.panel}>
            <h2>{{ own_passkey: 'Is the old one lost?', colleague: 'Can nobody confirm it here?', domain: 'What to send them' }[made.ask.by]}</h2>
            <p>Whoever manages {company} can confirm it with this TXT record. Ask them to call you first, so that they know it is really you. The record is good for this one passkey, and can be deleted as soon as this page says that yours is ready.</p>
            <Copy label="Name" value={made.ask.record.host} />
            <Copy label="Value" value={made.ask.record.value} />
            <p>It can take a while until we see it. Keep this page open until then.</p>
            <button type="button" className={css.link} disabled={busy} onClick={() => run(() => store(link!, made.response))}>The record is there</button>
          </section>
        </>
      )}
      {link && !shown && problem && <Button busy={busy} onClick={() => open(link)}>Try again</Button>}
    </main>
  );
}
