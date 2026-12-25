'use client';
// SPDX-License-Identifier: Apache-2.0
// Your desk: opened with the key file, which never leaves this browser.

import Link from 'next/link';
import { useSend } from '@/app/company/account';
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { ClearingError, clock, signedCall, type DeskAnswer } from '@/lib/clearing/client';
import type { OpenKey } from '@/lib/exchange/key-file';
import Stage, { BESIDE_FORM } from '@/components/clearing/Stage';
import { Slip } from '@/components/clearing/ui';
import { agentKeys, endingSoon, keyLines, loadEntries, onePerThing, putIn, sameAgain, stateOf, type Item, type Row } from './data';
import Import, { numbers, type Room } from './Import';
import { askDns, shows } from './Join';
import List from './List';
import { heldKey, holdKey } from './open-key';
import { Button, OpenKeyForm } from './parts';
import { Agents, Badge, Checked, Firm, Keys, Plan, Reports, StrangeKeys } from './Sections';
import { count, NOTHING_IN, ORDERS_RULE, PROMISE, recordName, TOO_MANY_LINES } from './words';
import css from './desk.module.css';

/** How many of the newest entries to open before asking for more. */
const FIRST = 2000;
const HEAD = [{ wide: { x: 0.62, y: -0.1, scale: 1.9, tiltX: 0.45, tiltY: -0.4 }, narrow: { x: 0.7, y: 0.1, scale: 1.2, tiltX: 0.45, tiltY: -0.3 } }];

export default function Desk() {
  const [mine, setMine] = useState<OpenKey | null>(heldKey);
  if (mine) return <Open key={mine.key} mine={mine} close={() => { holdKey(null); setMine(null); }} />;
  return (
    <Stage address="emiliaprotocol.ai" scenes={BESIDE_FORM} pinned form>
    <div className={css.gate}>
      <h1 className={css.h1}>Your desk</h1>
      <p className={css.lead}>Put in orders and bank details, get your badge, and see what was checked in your name. Open it with your key file.</p>
      <Slip>
        <OpenKeyForm submit="Open your desk" onOpen={async (key) => {
          try { await signedCall(key, 'POST', '/join', {}); }
          catch (error) {
            const found = (error as ClearingError).code === 'not_signed_in' ? await askDns(key.company).catch(() => null) : null;
            if (found?.too_many) throw new Error(TOO_MANY_LINES);
            if (found && shows(found.lines, key.key) === 'wrong') throw new Error('The web domain does not let this key open the desk. It may be the key for your AI agents. Use your own key file.');
            if ((error as ClearingError).code === 'not_signed_in') throw new Error(`We could not find this key’s line in the web domain of ${key.company}. Add the line, or wait a few minutes if you just did. To see the line again, join with this key file.`);
            throw error;
          }
          holdKey(key); setMine(key);
        }} />
      </Slip>
      <p>No key yet? <Link href="/join">Join the clearinghouse</Link>. It is free.</p>
    </div>
    </Stage>
  );
}

/** `lines` is null when we could not look, or when there are too many to read. */
interface Data { desk: DeskAnswer; rows: Row[]; next: string | null; lines: string[] | null; crowded: boolean }

export function sentence(live: DeskAnswer['live']): string {
  const parts = [live.order && count(live.order, 'order'), live.account && count(live.account, 'bank account')].filter(Boolean);
  if (parts.length === 0) return 'Nothing clears yet. Start by putting in your orders.';
  return `${parts.join(' and ')} ${live.order + live.account === 1 ? 'clears' : 'clear'} today.`;
}

function Open({ mine, close }: { mine: OpenKey; close: () => void }) {
  const [data, setData] = useState<Data | null>(null);
  const [problem, setProblem] = useState('');
  const [only, setOnly] = useState<Set<string> | null>(null);
  const [renewed, setRenewed] = useState<{ done: string; canceled: string }>({ done: '', canceled: '' });
  const renewing = useSend();
  const [now, setNow] = useState(clock);

  const load = useCallback(async (atLeast: number) => {
    try {
      const [desk, entries, dns] = await Promise.all([
        signedCall<DeskAnswer>(mine, 'GET', '/desk'),
        loadEntries(mine, atLeast),
        askDns(mine.company).catch(() => null),
      ]);
      setData({ desk, ...entries, lines: dns && !dns.too_many ? dns.lines : null, crowded: Boolean(dns?.too_many) });
      setNow(clock()); setProblem('');
    } catch (error) { setProblem((error as Error).message); }
  }, [mine]);
  // eslint-disable-next-line react-hooks/set-state-in-effect -- reading the desk is what opening it means
  useEffect(() => { void load(FIRST); }, [load]);

  const rows = useMemo(() => onePerThing(data?.rows ?? [], now), [data?.rows, now]);
  const orders = useMemo(() => rows.filter((row) => row.kind === 'order'), [rows]);
  const accounts = useMemo(() => rows.filter((row) => row.kind === 'account'), [rows]);
  const prints = useMemo(() => new Set(rows.filter((row) => stateOf(row, now) === 'holds').map((row) => row.print)), [rows, now]);

  const reload = async () => load(Math.max(FIRST, data?.rows.length ?? 0));
  const older = async () => {
    if (!data?.next) return;
    try {
      const page = await loadEntries(mine, 1, data.next);
      setData((was) => was && { ...was, rows: [...was.rows, ...page.rows], next: page.next });
    } catch (error) { setProblem((error as Error).message); }
  };

  const renew = (own: Row[]) => renewing.run(async () => {
    const items = (await Promise.all(own.map((row) => sameAgain(mine, row)))).filter((item): item is Item => item !== null);
    if (items.length === 0) throw new Error('We cannot read the notes on these. Put them in again from your spreadsheet.');
    const { kept, takenBack } = await putIn(mine, items, 90);
    setRenewed({
      done: [kept && `${count(kept, 'order')} now ${kept === 1 ? 'holds' : 'hold'} for 90 more days.`, items.length < own.length && 'We cannot read the notes on the rest. Put those in again from your spreadsheet.'].filter(Boolean).join(' '),
      canceled: takenBack.length ? `${count(takenBack.length, 'order')} ${takenBack.length === 1 ? 'was' : 'were'} canceled or replaced in the meantime and ${takenBack.length === 1 ? 'stays' : 'stay'} out: ${numbers(takenBack)}.` : '',
    });
    setOnly(null);
    await reload();
  });

  const head = (
    <Stage address={mine.company} scenes={HEAD}>
    <header className={css.head}>
      <div>
        <p className={css.quiet}>Your desk</p>
        <h1 className={css.h1}>{mine.company}</h1>
        <p className={css.state} role="status">{data ? sentence(data.desk.live) : problem ? 'Your desk did not open.' : 'Opening your desk…'}</p>
      </div>
      <Button tone="link" className={css.close} onClick={close}>Close the desk</Button>
    </header>
    </Stage>
  );
  if (!data) return <>{head}<div className={css.desk}>{problem && <><p role="alert" className={css.error}>{problem}</p><Button onClick={() => void load(FIRST)}>Try again</Button></>}</div></>;

  const { desk, lines, crowded } = data;
  const unread = desk.reports.filter((report) => !report.seen).length;
  const soon = endingSoon(rows, now);
  // Only what this key put in can be kept with a button. Signing again what another key put in would make it ours.
  const agents = agentKeys(lines ?? [], mine.key);
  const own = soon.filter((row) => row.key === mine.key);
  const byAgent = soon.filter((row) => row.key !== mine.key && agents.has(row.key)).length;
  const byOther = soon.length - own.length - byAgent;
  const unseen = data.next ? Math.max(0, desk.ending - soon.length) : 0;
  const full = desk.most !== null && desk.live.order >= desk.most;
  const lost = lines !== null && shows(lines, mine.key) !== 'yes';
  const firm = Boolean(lines?.includes(ORDERS_RULE));
  const keys = keyLines(lines ?? [], mine.key, desk.keys ?? [], now);
  const strange = keys.filter((line) => line.warn);
  const lying = rows.filter((row) => row.lies && stateOf(row, now) === 'holds');
  const joined = Math.floor((now - Date.parse(desk.since)) / 86_400_000);
  const orderRoom: Room = { most: desk.most, live: desk.live.order, prints };
  const accountRoom: Room = { most: desk.plan === 'free' ? 5 : null, live: desk.live.account, prints };
  const parts: [string, string][] = [['orders', 'Orders'], ['bank', 'Bank details'], ['badge', 'Your badge'], ...(desk.live.order > 0 || firm ? [['firm', 'Make it firm'] as [string, string]] : []), ['agents', 'AI agents'], ['checked', 'Checked'], ['reports', unread ? `Reports (${unread} new)` : 'Reports'], ['plan', 'Plan']];
  const { earlier } = desk;
  const needs = unread > 0 || soon.length > 0 || unseen > 0 || full || lost || lying.length > 0;

  return (
    <>
    {head}
    <div className={css.desk}>
      {crowded && <div role="alert" className={css.error}><p><strong>{TOO_MANY_LINES}</strong></p><Button tone="secondary" onClick={() => void reload()}>Look again</Button></div>}
      <StrangeKeys lines={strange} />
      <nav aria-label="On your desk" className={css.index}>{parts.map(([id, name]) => <a key={id} href={`#${id}`}>{name}</a>)}</nav>
      {problem && <p role="alert" className={css.error}>{problem}</p>}
      {joined < 14 && <p className={css.note}><strong>For your first 14 days, people who check see “Not sure yet” and “joined {joined < 1 ? 'today' : joined === 1 ? '1 day ago' : `${joined} days ago`}”.</strong> Thieves join too, with new web addresses, so a new one does not get a yes right away.</p>}
      {desk.live.order === 0 && <p className={css.warn}>{NOTHING_IN}</p>}
      {renewed.done && <p role="status" className={css.good}>{renewed.done}</p>}
      {renewed.canceled && <p role="alert" className={css.warn}>{renewed.canceled}</p>}
      {needs && (
        <section aria-label="Needs your attention" className={css.attention}>
          <h2>Needs your attention</h2>
          <ul>
            {lying.length > 0 && <li><strong>{count(lying.length, 'entry', 'entries')} with a note that does not match what was signed.</strong> Take {lying.length === 1 ? 'it' : 'them'} back unless you know {lying.length === 1 ? 'it' : 'them'}. <a href={lying[0].kind === 'order' ? '#orders' : '#bank'} onClick={() => setOnly(new Set(lying.map((row) => row.id)))}>Show {lying.length === 1 ? 'it' : 'them'}</a></li>}
            {lost && <li><strong>Your web domain no longer shows this key.</strong> Nothing you signed with it clears until the line is back at {recordName(mine.company).full}.</li>}
            {unread > 0 && <li><strong>{count(unread, 'new report')}.</strong> Someone may be using your name. <a href="#reports">Read {unread === 1 ? 'it' : 'them'}</a></li>}
            {soon.length > 0 && <li><strong>{count(soon.length, 'order')} {soon.length === 1 ? 'runs' : 'run'} out in the next 7 days.</strong> After that {soon.length === 1 ? 'it does' : 'they do'} not clear. <a href="#orders" onClick={() => setOnly(new Set(soon.map((row) => row.id)))}>Show {soon.length === 1 ? 'it' : 'them'}</a>

              {byAgent > 0 && <p>{byAgent === soon.length ? (byAgent === 1 ? 'Your AI agent put it in.' : 'Your AI agent put them in.') : `Your AI agent put in ${byAgent}.`} We do not sign an agent’s order with your key. Have the agent put {byAgent === 1 ? 'it' : 'them'} in again, or upload {byAgent === 1 ? 'it' : 'them'} yourself once you have checked {byAgent === 1 ? 'it' : 'them'}.</p>}
              {byOther > 0 && <p>{byOther === soon.length ? (byOther === 1 ? 'Another key put it in.' : 'Another key put them in.') : `Another key put in ${byOther}.`} Whoever holds that key has to put {byOther === 1 ? 'it' : 'them'} in again, or upload {byOther === 1 ? 'it' : 'them'} from your own records.</p>}
              {own.length > 0 && <div className={css.actions}>{renewing.problem}<Button tone="secondary" busy={renewing.busy} onClick={() => void renew(own)}>Keep {own.length < soon.length ? `the ${own.length} you put in` : own.length === 1 ? 'it' : 'them'} for 90 more days</Button></div>}</li>}
            {unseen > 0 && <li><strong>{count(unseen, soon.length ? 'more order' : 'order')} further down your list {unseen === 1 ? 'runs' : 'run'} out in the next 7 days.</strong> Upload {unseen === 1 ? 'it' : 'them'} again, or <Button tone="link" onClick={older}>load older ones</Button>.</li>}
            {full && <li><strong>Your plan is full.</strong> No more orders go in until you take some back or switch. <a href="#plan">See plans</a></li>}
          </ul>
        </section>
      )}
      {lines !== null && (strange.length > 0
        ? <Part id="keys" title="Keys in your web domain"><Keys lines={keys} /></Part>
        : <details id="keys" className={css.quietPart}><summary>Keys in your web domain ({keys.length})</summary><Keys lines={keys} /></details>)}
      {earlier > 0 && <p className={css.quiet}>{earlier === 1 ? '1 more entry was' : `${earlier.toLocaleString('en-US')} more entries were`} put in before this key first signed in here. To see {earlier === 1 ? 'it' : 'them'}, open the desk with the key that put {earlier === 1 ? 'it' : 'them'} in.</p>}
      <Part id="orders" title="Put in your orders">
        <Import kind="order" signer={mine} room={orderRoom} rows={orders} onSent={reload} />
        <List kind="order" signer={mine} rows={orders} more={Boolean(data.next)} onMore={older} onChanged={reload} only={only && orders.some((row) => only.has(row.id)) ? only : null} clearOnly={() => setOnly(null)} agents={agents} />
      </Part>
      <Part id="bank" title="Bank details">
        <p>The accounts your customers should pay into. A fake “our bank details changed” email then fails the check.</p>
        <Import kind="account" signer={mine} room={accountRoom} onSent={reload} />
        <List kind="account" signer={mine} only={only && accounts.some((row) => only.has(row.id)) ? only : null} clearOnly={() => setOnly(null)} rows={accounts} more={Boolean(data.next)} onMore={older} onChanged={reload} />
      </Part>
      <Part id="badge" title="Your badge"><Badge company={mine.company} /></Part>
      {(desk.live.order > 0 || firm) && <Part id="firm" title="Make it firm"><Firm company={mine.company} on={firm} onLook={async () => {
        const found = await askDns(mine.company);
        setData((was) => was && { ...was, lines: found.too_many ? null : found.lines, crowded: Boolean(found.too_many) });
        return found.lines.includes(ORDERS_RULE);
      }} /></Part>}
      <Part id="agents" title="Your AI agents"><Agents signer={mine} /></Part>
      <Part id="checked" title="What was checked in your name"><Checked days={desk.days} /></Part>
      <Part id="reports" title="Reports"><Reports reports={desk.reports} signer={mine} onSeen={reload} /></Part>
      <Part id="plan" title="Plan"><Plan desk={desk} /></Part>
      <p className={css.promise}>{PROMISE}</p>
    </div>
    </>
  );
}

function Part({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return <section id={id} className={css.part} aria-labelledby={`${id}-title`}><h2 id={`${id}-title`}>{title}</h2>{children}</section>;
}
