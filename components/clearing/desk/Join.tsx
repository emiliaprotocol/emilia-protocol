'use client';
// SPDX-License-Identifier: Apache-2.0
// Joining, one step at a time: the web address, a key, one line in the web
// domain. The key is made here and saved on the person's own computer.

import Link from 'next/link';
import { useCallback, useEffect, useRef, useState } from 'react';
import { askCompany, ClearingError, clock, signedCall } from '@/lib/clearing/client';
import { sharedEnding } from '@/lib/clearing/look-alike';
import { givenOutBy } from '@/lib/clearing/odd-address';
import { companyKeys, keyRecord, newCompanyKey } from '@/lib/exchange/commitment';
import { MIN_PASSPHRASE, sealKey, type OpenKey } from '@/lib/exchange/key-file';
import { saveFile, useSend } from '@/app/company/account';
import Stage, { BESIDE_FORM, SealShows } from '@/components/clearing/Stage';
import { Seal, Slip } from '@/components/clearing/ui';
import { heldKey, holdKey, keepStarted, started } from './open-key';
import { Button, CopyBox, Field, OpenKeyForm } from './parts';
import { ANY_HOST, cleanAddress, DNS_HOSTS, findHost, messageForDomainPerson, NOTHING_IN, recordName, type DnsHost, TOO_MANY_LINES } from './words';
import css from './desk.module.css';

type Step = 'company' | 'key' | 'line' | 'done';
const STEPS: [Step, string][] = [['company', 'Which company'], ['key', 'Make your key'], ['line', 'Put one line in your web domain'], ['done', 'Done']];

export default function Join() {
  const [step, setStep] = useState<Step>('company');
  const [company, setCompany] = useState('');
  const [publicKey, setPublicKey] = useState('');
  const [mine, setMine] = useState<OpenKey | null>(null);
  const [keyFile, setKeyFile] = useState<string | null>(null);
  const [hasKeys, setHasKeys] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const moved = useRef(false);

  const go = (next: Step) => { moved.current = true; setStep(next); };
  useEffect(() => { if (moved.current) heading.current?.focus(); }, [step]);

  // What the address says after the #, or what was begun here before. Neither exists on the server.
  useEffect(() => {
    const read = () => {
      const given = cleanAddress(window.location.hash.slice(1));
      const before = started();
      const open = heldKey();
      if (before && (!('company' in given) || given.company === before.company)) {
        setCompany(before.company); setPublicKey(before.key); setMine(open?.key === before.key ? open : null); setStep('line');
      } else {
        setCompany('company' in given ? given.company : ''); setMine(null); setPublicKey(''); setStep('company');
      }
    };
    read();
    window.addEventListener('hashchange', read);
    return () => window.removeEventListener('hashchange', read);
  }, []);

  const haveKey = (key: OpenKey) => {
    holdKey(key); keepStarted(key);
    setMine(key); setCompany(key.company); setPublicKey(key.key);
  };
  const startOver = () => { keepStarted(null); holdKey(null); setMine(null); setKeyFile(null); setPublicKey(''); go('company'); };
  const at = STEPS.findIndex(([id]) => id === step);
  const title: Record<Step, string> = { company: 'Which company?', key: 'Make your key', line: 'Put one line in your web domain', done: `${company} is in` };
  const past = (i: number) => i < at || step === 'done';

  return (
    <Stage address="emiliaprotocol.ai" scenes={BESIDE_FORM} pinned form>
    <div className={css.join}>
      {step !== 'company' && <SealShows address={company} />}
      <nav aria-label="Steps" className={css.steps}>
        <p>Join the clearinghouse</p>
        <ol>{STEPS.map(([id, name], i) => <li key={id} aria-current={id === step ? 'step' : undefined} data-done={past(i) ? '' : undefined}><span aria-hidden="true">{past(i) ? '✓' : i + 1}</span>{name}{past(i) && <span className={css.hidden}> (done)</span>}</li>)}</ol>
        <p className={css.quiet}>Free. No password, no account form.</p>
      </nav>
      <div className={css.stage}>
        <h1 ref={heading} tabIndex={-1} className={css.h1}>{title[step]}</h1>
        {step === 'company' && <Company initial={company} onDone={(found, keys) => { setCompany(found); setHasKeys(keys); go('key'); }} />}
        {step === 'key' && <MakeKey company={company} hasKeys={hasKeys} back={() => go('company')} onMade={(key, file) => { haveKey(key); setKeyFile(file); go('line'); }} />}
        {step === 'line' && <Line key={`${company} ${publicKey}`} {...{ company, publicKey, mine, keyFile }} onOpen={haveKey} onJoined={() => { keepStarted(null); go('done'); }} startOver={startOver} />}
        {step === 'done' && <Done company={company} />}
      </div>
    </div>
    </Stage>
  );
}

/** The main web address above a name such as orders.acme.com. Null when there is none, and for schools and governments. */
export const mainAddress = (company: string): string | null => givenOutBy(company);

/** The address whose seal shows while it is being typed. */
const forming = (value: string): string => { const read = cleanAddress(value); return 'company' in read ? read.company : value.trim().toLowerCase(); };

function Company({ initial, onDone }: { initial: string; onDone: (company: string, hasKeys: boolean) => void }) {
  const [typed, setTyped] = useState<string | null>(null);
  const { busy, run, problem } = useSend();
  const value = typed ?? initial;
  // A name under another address was typed: ask which of the two before going on.
  const [under, setUnder] = useState<{ typed: string; company: string; main: string } | null>(null);
  const asked = under?.typed === value ? under : null;
  const goOn = (company: string) => run(async () => {
    // A second person from the same company should hear that there is a key already.
    const known = await askCompany(company).catch(() => null);
    onDone(company, Boolean(known?.keys.length));
  });
  return (
    <Slip>
      <SealShows address={forming(value)} />
      <form noValidate onSubmit={(event) => {
        event.preventDefault();
        void run(async () => {
          const read = cleanAddress(value);
          if ('why' in read) throw new Error(read.why);
          const main = mainAddress(read.company);
          if (main) { setUnder({ typed: value, company: read.company, main }); return; }
          const known = await askCompany(read.company).catch(() => null);
          onDone(read.company, Boolean(known?.keys.length));
        });
      }}>
        {problem}
        <Field label="Your company’s web address" name="company" value={value} onChange={(event) => setTyped(event.target.value)} placeholder="acme.com" autoCapitalize="none" autoComplete="url" spellCheck={false} inputMode="url" className={css.bigField}
          hint="The part after @ in your work email. A link or an email address works too." />
        {asked ? (
          <>
            <p role="alert" className={css.warn}>{sharedEnding(asked.company)
              ? <>Anybody can get a name under {asked.main}, so every check of {asked.company} says “Not sure yet”. Use a web address of your own if you have one.</>
              : <>Use your main web address, {asked.main}. It is the one your customers and suppliers have in their records. A name under it, like {asked.company}, always shows “Not sure yet”, since nobody can tell from outside who was given it.</>}</p>
            <div className={css.actions}>{!sharedEnding(asked.company) && <Button busy={busy} onClick={() => void goOn(asked.main)}>Use {asked.main}</Button>}<Button tone="secondary" disabled={busy} onClick={() => void goOn(asked.company)}>Keep {asked.company}</Button></div>
          </>
        ) : <div className={css.actions}><Button type="submit" busy={busy}>Continue</Button></div>}
      </form>
    </Slip>
  );
}

function MakeKey({ company, hasKeys, back, onMade }: { company: string; hasKeys: boolean; back: () => void; onMade: (key: OpenKey, file: string | null) => void }) {
  const [have, setHave] = useState(false);
  const { busy, run, problem } = useSend();
  const make = async (form: FormData) => {
    const [passphrase, again] = [String(form.get('passphrase') ?? ''), String(form.get('again') ?? '')];
    if (passphrase.length < MIN_PASSPHRASE) throw new Error(`Use at least ${MIN_PASSPHRASE} characters. Four or five words in a row work well.`);
    if (passphrase !== again) throw new Error('The two passphrases are not the same. Type them again.');
    const pair = await newCompanyKey().catch(() => { throw new Error('This browser cannot make a key. Use the current version of Chrome, Edge, Firefox or Safari.'); });
    const key = { company, ...pair };
    const file = await sealKey(key, passphrase);
    saveFile(`${company}-key.json`, file, 'application/json');
    onMade(key, file);
  };
  return (
    <>
      <Who company={company} change={back} />
      {hasKeys && !have && <p className={css.note}>{company} already shows a key in its web domain. If someone at your company made it, <Button tone="link" onClick={() => setHave(true)}>use that key file</Button>.</p>}
      <Slip>
        {have ? (
          <OpenKeyForm submit="Open the key file" onOpen={(key) => onMade(key, null)}>
            <Button tone="link" onClick={() => setHave(false)}>Make a new key instead</Button>
          </OpenKeyForm>
        ) : (
          <form noValidate onSubmit={(event) => { event.preventDefault(); const form = new FormData(event.currentTarget); void run(() => make(form)); }}>
            <p className={css.first}>It works like the company stamp: whoever has the file and the passphrase signs for the company. We never get it, and we cannot replace it.</p>
            {problem}
            <input type="text" name="username" autoComplete="username" value={`${company} key`} readOnly hidden />
            <Field label="Choose a passphrase" name="passphrase" type="password" autoComplete="new-password" hint={`At least ${MIN_PASSPHRASE} characters. Keep it in your password manager.`} />
            <Field label="Type the passphrase again" name="again" type="password" autoComplete="new-password" />
            <div className={css.actions}><Button type="submit" busy={busy}>Make the key and save the file</Button><Button tone="link" onClick={() => setHave(true)}>I already have a key file</Button></div>
          </form>
        )}
      </Slip>
    </>
  );
}

function Who({ company, change }: { company: string; change?: () => void }) {
  return <p className={css.who}><Seal address={company} size={44} /><strong>{company}</strong>{change && <Button tone="link" onClick={change}>Change</Button>}</p>;
}

const EVERY = 10_000;
const GIVE_UP = 30 * 60_000;
/** `too_many`: there are more lines than are read, so none of them is given. */
export interface DnsAnswer { company: string; lines: string[]; host: { id: string; name: string } | null; too_many?: true }
export async function askDns(company: string): Promise<DnsAnswer> {
  const response = await fetch(`/api/v1/clearing/dns?company=${encodeURIComponent(company)}`, { cache: 'no-store' }).catch(() => null);
  if (response?.status === 429) throw new Error('Too many looks in a short time. We will try again.');
  if (!response?.ok) throw new Error('We could not look just now. We will try again.');
  return response.json();
}
/** Does the web domain show this key, for a person to use? */
export function shows(lines: string[], key: string): 'yes' | 'wrong' | 'no' {
  const own = companyKeys(lines).filter((line) => line.key === key);
  if (own.length === 0) return 'no';
  return own.every((line) => line.understood && line.by !== 'agents') ? 'yes' : 'wrong';
}

function Line({ company, publicKey, mine, keyFile, onOpen, onJoined, startOver }: { company: string; publicKey: string; mine: OpenKey | null; keyFile: string | null; onOpen: (key: OpenKey) => void; onJoined: () => void; startOver: () => void }) {
  const [host, setHost] = useState<DnsHost | null>(null);
  const [runBy, setRunBy] = useState('');
  const [chosen, setChosen] = useState<string | null>(null);
  const [state, setState] = useState<'no' | 'yes' | 'wrong' | 'twice'>('no');
  const [looked, setLooked] = useState('');
  const [looking, setLooking] = useState(false);
  const [trouble, setTrouble] = useState('');
  const [stopped, setStopped] = useState(false);
  const [round, setRound] = useState(0);
  const [joinError, setJoinError] = useState('');
  const joining = useRef(false);
  const since = useRef(0);
  const { short, full, zone } = recordName(company);

  const look = useCallback(async () => {
    since.current ||= Date.now();
    setLooking(true);
    try {
      const found = await askDns(company);
      setHost((was) => (found.host || !was ? findHost(found.host) : was));
      setRunBy(found.host?.name ?? '');
      let seen: 'no' | 'yes' | 'wrong' | 'twice' = shows(found.lines, publicKey);
      // The usual mistake: the whole name typed into a box that adds the web address again.
      if (seen === 'no' && Date.now() - since.current > 55_000) {
        const doubled = await askDns(`${company}.${zone}`).catch(() => null);
        if (doubled && shows(doubled.lines, publicKey) !== 'no') seen = 'twice';
      }
      setState(seen);
      setTrouble(found.too_many ? TOO_MANY_LINES : '');
    } catch (problem) { setTrouble((problem as Error).message); }
    setLooked(new Date().toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', second: '2-digit' }));
    setLooking(false);
  }, [company, publicKey, zone]);

  // Looks by itself while the tab is in front, for half an hour.
  const found = state === 'yes';
  useEffect(() => {
    if (found) return undefined;
    const until = Date.now() + GIVE_UP;
    let timer: ReturnType<typeof setTimeout>;
    let over = false;
    const tick = async () => {
      clearTimeout(timer);
      if (over) return;
      if (Date.now() > until) { setStopped(true); return; }
      if (document.visibilityState === 'visible') await look();
      if (!over) { clearTimeout(timer); timer = setTimeout(tick, EVERY); }
    };
    const front = () => { if (document.visibilityState === 'visible') void tick(); };
    void tick();
    document.addEventListener('visibilitychange', front);
    return () => { over = true; clearTimeout(timer); document.removeEventListener('visibilitychange', front); };
  }, [look, round, found]);

  const join = useCallback(async () => {
    if (!mine || joining.current) return;
    joining.current = true; setJoinError('');
    try {
      await signedCall(mine, 'POST', '/join', {});
      onJoined();
    } catch (problem) {
      setJoinError((problem as ClearingError).code === 'not_signed_in' ? 'We see the line in one place but not yet everywhere. Wait a minute, then try again.' : (problem as Error).message);
    }
    joining.current = false;
  }, [mine, onJoined]);
  const joinNow = useRef(join);
  useEffect(() => { joinNow.current = join; });
  useEffect(() => { if (found && mine) void joinNow.current(); }, [found, mine]);

  const at = chosen ? DNS_HOSTS.find((each) => each.id === chosen) ?? ANY_HOST : host ?? ANY_HOST;
  const bare = keyRecord(company, { key: publicKey, by: 'people' }).value;

  return (
    <>
      <Who company={company} />
      {!mine && (
        <Slip label="Pick up where you left off">
          <p className={css.first}>You started setting up {company}. Open your key file so we can finish.</p>
          <OpenKeyForm submit="Open the key file" onOpen={(key) => {
            if (key.key !== publicKey) throw new Error(`That file holds another key. Open the one you saved for ${company}, or start over below.`);
            onOpen(key);
          }} />
        </Slip>
      )}
      {mine && keyFile && (
        <p className={css.note}>We saved <strong>{company}-key.json</strong> to your computer, usually in Downloads. Keep it somewhere safe. <Button tone="link" onClick={() => saveFile(`${company}-key.json`, keyFile, 'application/json')}>Save it again</Button></p>
      )}
      <Slip>
        <p className={css.first}>This line shows the public half of your key, so anyone can tell that what you sign comes from {company}. It changes nothing about your website or email.</p>
        <label className={css.field}><span>Who runs your web domain?</span>
          <select value={at.id} onChange={(event) => setChosen(event.target.value)}>
            {[...DNS_HOSTS, ANY_HOST].map((each) => <option key={each.id} value={each.id}>{each.name}{host?.id === each.id && host !== ANY_HOST ? ' (looks like yours)' : ''}</option>)}
          </select>
        </label>
        {runBy && at === ANY_HOST && !chosen && <p>Your web domain looks to be run by {runBy}.</p>}
        <div className={css.how}>
          <strong>Usually:</strong>
          <ol>{at.path(zone).map((text) => <li key={text}>{text}</li>)}</ol>
        </div>
        <CopyBox label={at.nameBox} value={short} what="the name">{at.note && !at.quoted && <small>{at.note}</small>}</CopyBox>
        <CopyBox label={at.valueBox} value={at.quoted ? `"${bare}"` : bare} what="the value">{at.quoted && <small>{at.note}</small>}</CopyBox>
        <p className={css.after}>After saving, the full name should read <code>{full}</code>, with {zone} in it once.</p>
        {at !== ANY_HOST && <p className={css.quiet}>Screens look different? Find DNS or DNS records where you manage {zone}, add a record of type TXT, and put {short} as its name and the value above as its value.</p>}
        <details className={css.more}>
          <summary>Someone else runs our web domain</summary>
          <p>Send them this message. You can close this page in the meantime and come back to it on this computer.</p>
          <CopyBox label="Message for that person" what="the message" value={messageForDomainPerson(company, bare)} />
        </details>
      </Slip>
      <div className={css.watch}>
        <div role="status">
          {state === 'yes' ? <p><strong>We see your line.</strong> {mine ? (joinError ? '' : 'Finishing now.') : 'Open your key file above to finish.'}</p>
            : stopped ? <p><strong>We stopped looking.</strong> When the line is in, choose Look now.</p>
              : <p><strong><span className={css.pulse} aria-hidden="true" />Waiting for your line.</strong> We look every 10 seconds and move on by ourselves. It often takes a few minutes, sometimes an hour.</p>}
        </div>
        {state === 'wrong' && <p role="alert" className={css.error}>The line is there, but its value is not the one we gave. Replace it with the value above.</p>}
        {state === 'twice' && <p role="alert" className={css.error}>The line is at {full}.{zone}, so the web address is in the name twice. Change the name to {short} and save.</p>}
        {trouble && state !== 'yes' && <p className={css.quiet}>{trouble}</p>}
        {joinError && <p role="alert" className={css.error}>{joinError}</p>}
        <div className={css.actions}>
          {joinError ? <Button onClick={() => void join()}>Try again</Button>
            : state !== 'yes' && <Button tone="secondary" busy={looking && stopped} onClick={() => { setStopped(false); setRound((n) => n + 1); }}>Look now</Button>}
          {looked && state !== 'yes' && <span className={css.quiet}>Last looked at {looked}</span>}
        </div>
      </div>
      <p><Button tone="link" onClick={() => { if (window.confirm('Start over? A key file you already saved stays on your computer, but this page will forget it.')) startOver(); }}>Start over</Button></p>
    </>
  );
}

function Done({ company }: { company: string }) {
  return (
    <>
      <Slip tone="yes">
        <div className={css.done}>
          <Seal address={company} size={120} />
          <div>
            <p><strong>From now on, anyone can check what you sign.</strong></p>
            <p>Next, put in your open orders and your bank details.</p>
            <p>{NOTHING_IN}</p>
          </div>
        </div>
        <div className={css.actions}><Link href="/desk" className={`${css.button} ${css.primary}`}>Go to your desk</Link></div>
      </Slip>
      <p className={css.quiet}>Keep your key file and its passphrase. You need both to open your desk again.</p>
    </>
  );
}
