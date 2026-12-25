'use client';
// SPDX-License-Identifier: Apache-2.0
// The company's own list, opened with its key, and taking things back.

import { useEffect, useRef, useState } from 'react';
import type { Kind, Signer } from '@/lib/clearing/entry';
import { day, money } from '@/app/company/account';
import { sameNumber, stateOf, StillClears, takeBack, type Row } from './data';
import { clock } from '@/lib/clearing/client';
import { Button } from './parts';
import { count, LIES, masked, SUPPORT } from './words';
import css from './desk.module.css';

const SHOW = 200;
const totalOf = (said: Record<string, any>) => (typeof said.total === 'string' && typeof said.currency === 'string' ? money({ amount: said.total, currency: said.currency }) : '');
export function nameOf(row: Row): string {
  if (row.lies) return `${row.kind === 'order' ? 'an order' : 'an account'} whose note does not match`;
  if (!row.said) return `${row.kind === 'order' ? 'An order' : 'An account'} signed with another key`;
  return row.kind === 'order' ? `order ${row.said.number}` : `the account ending ${String(row.said.account ?? '').slice(-4)}`;
}
export function matches(row: Row, search: string): boolean {
  const wanted = search.trim().toLowerCase();
  if (!wanted) return true;
  const said = row.said;
  if (!said) return false;
  const text = row.kind === 'order' ? [said.number, said.total, totalOf(said), said.postcode, said.supplier] : [String(said.account ?? '').slice(-4), said.account, said.bank, said.name];
  return text.some((value) => String(value ?? '').toLowerCase().includes(wanted));
}

export default function List({ kind, signer, rows, more, onMore, onChanged, only, clearOnly, agents }: {
  kind: Kind; signer: Signer; rows: Row[]; more: boolean; onMore: () => Promise<void>; onChanged: () => Promise<void>;
  /** Show only these, when the desk points at something. */ only?: Set<string> | null; clearOnly?: () => void;
  /** Keys that the web domain shows for AI agents. */ agents?: Set<string>;
}) {
  const [search, setSearch] = useState('');
  const [ended, setEnded] = useState(false);
  const [shown, setShown] = useState(SHOW);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [asking, setAsking] = useState<Row[] | null>(null);
  const [also, setAlso] = useState(0);
  const [loading, setLoading] = useState(false);
  const [now] = useState(clock);

  const all = rows.filter((row) => (ended || stateOf(row, now) === 'holds') && (!only || only.has(row.id)) && matches(row, search));
  const visible = all.slice(0, shown);
  const chosen = all.filter((row) => picked.has(row.id) && stateOf(row, now) === 'holds');
  const pick = (ids: string[], on: boolean) => setPicked((was) => { const next = new Set(was); for (const id of ids) { if (on) next.add(id); else next.delete(id); } return next; });
  const loadMore = async () => {
    setShown((n) => n + SHOW);
    if (more && all.length <= shown + SHOW) { setLoading(true); await onMore(); setLoading(false); }
  };
  const anyEnded = rows.some((row) => stateOf(row, now) !== 'holds');
  if (rows.length === 0 && !more) return null;
  const order = kind === 'order';
  const pickable = visible.filter((row) => stateOf(row, now) === 'holds').map((row) => row.id);

  return (
    <div className={css.list}>
      <div className={css.listTools}>
        <label className={css.field}><span>{order ? 'Search your orders' : 'Search your accounts'}</span><input type="search" value={search} onChange={(event) => { setSearch(event.target.value); setShown(SHOW); }} placeholder={order ? 'Number, total or supplier' : 'Name or last 4 digits'} /></label>
        {anyEnded && <label className={css.tick}><input type="checkbox" checked={ended} onChange={(event) => setEnded(event.target.checked)} />Show taken back and ran out</label>}
        {only && <Button tone="link" onClick={clearOnly}>Show all</Button>}
      </div>
      {more && search && <p className={css.quiet}>Searching the newest {rows.length.toLocaleString('en-US')}. <Button tone="link" busy={loading} onClick={async () => { setLoading(true); await onMore(); setLoading(false); }}>Load older ones</Button></p>}
      {also > 0 && <p role="status" className={css.warn}>{also === 1 ? 'One more order' : `${also.toLocaleString('en-US')} more orders`} with the same number and total stopped too: signed with another key, or further down your list.</p>}
      {chosen.length > 0 && <div className={css.bulk}><span>{count(chosen.length, order ? 'order' : 'account')} chosen</span><Button tone="danger" onClick={() => setAsking(chosen)}>Take back</Button><Button tone="link" onClick={() => setPicked(new Set())}>Choose none</Button></div>}
      {all.length === 0 ? <p className={css.quiet}>{search ? 'Nothing matches that.' : ended ? 'Nothing here.' : order ? 'No order clears now.' : 'No account clears now.'}</p> : (
        <div className={css.tableWrap}>
          <table className={`${css.table} ${css.ledger}`}>
            <thead><tr>
              <th scope="col"><input type="checkbox" aria-label="Choose all shown" checked={pickable.length > 0 && pickable.every((id) => picked.has(id))} onChange={(event) => pick(pickable, event.target.checked)} /></th>
              {order ? <><th scope="col">Order</th><th scope="col" className={css.num}>Total</th><th scope="col">Supplier</th></> : <><th scope="col">Account</th><th scope="col">Bank code</th><th scope="col">Name</th></>}
              <th scope="col">Holds until</th><th scope="col">Last checked</th><th scope="col"><span className={css.hidden}>Take back</span></th>
            </tr></thead>
            <tbody>{visible.map((row) => {
              const state = stateOf(row, now);
              const said = row.said;
              return (
                <tr key={row.id} data-ended={state !== 'holds' || undefined}>
                  <td className={css.pickCell}>{state === 'holds' && <input type="checkbox" aria-label={`Choose ${nameOf(row)}`} checked={picked.has(row.id)} onChange={(event) => pick([row.id], event.target.checked)} />}</td>
                  {!said ? <td data-label={order ? 'Order' : 'Account'} colSpan={3} className={row.lies ? css.lies : css.locked}>{row.lies ? LIES : 'Signed with another key'}{agents?.has(row.key) && <span className={css.byAgent}>by an AI agent</span>}</td> : order ? (
                    <><td data-label="Order" className={css.mono}>{said.number}<span className={css.byAgent}>{said.postcode ? `to ${said.postcode}` : 'no ZIP'}{agents?.has(row.key) ? ', by an AI agent' : ''}</span></td><td data-label="Total" className={css.num}>{totalOf(said)}</td><td data-label="Supplier">{said.supplier || <span className={css.none}>Not given</span>}</td></>
                  ) : (
                    <><td data-label="Account" className={css.mono}>{open.has(row.id) ? said.account : masked(String(said.account ?? ''))} <Button tone="link" aria-expanded={open.has(row.id)} onClick={() => setOpen((was) => { const next = new Set(was); if (!next.delete(row.id)) next.add(row.id); return next; })}>{open.has(row.id) ? 'Hide' : 'Show'}</Button></td><td data-label="Bank code" className={css.mono}>{said.bank || <span className={css.none}>In the IBAN</span>}</td><td data-label="Name">{said.name || <span className={css.none}>Not given</span>}</td></>
                  )}
                  <td data-label="Holds until">{state === 'back' ? <span className={css.ended}>Taken back {day(row.taken_back_at!)}</span> : state === 'over' ? <span className={css.ended}>Ran out {day(row.holds_until)}</span> : day(row.holds_until)}</td>
                  <td data-label="Last checked">{row.last_checked_at ? `${day(row.last_checked_at)}${row.checks > 1 ? ` (${row.checks.toLocaleString('en-US')} times)` : ''}` : <span className={css.none}>Not yet</span>}</td>
                  <td className={css.rowAction}>{state === 'holds' && <Button tone="link" className={css.back} onClick={() => setAsking([row])} aria-label={`Take back ${nameOf(row)}`}>Take back</Button>}</td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      )}
      {(all.length > shown || more) && !only && <Button tone="secondary" busy={loading} onClick={() => void loadMore()}>Show more</Button>}
      {asking && <Ask rows={asking} all={rows} kind={kind} signer={signer} onClose={() => setAsking(null)} onFailed={onChanged} onDone={async (more) => { await onChanged(); setPicked(new Set()); setAsking(null); setAlso(more); }} />}
    </div>
  );
}

function Ask({ rows, all, kind, signer, onClose, onDone, onFailed }: { rows: Row[]; all: Row[]; kind: Kind; signer: Signer; onClose: () => void; onDone: (more: number) => Promise<void>; onFailed: () => Promise<void> }) {
  const box = useRef<HTMLDialogElement>(null);
  const [progress, setProgress] = useState<[number, number] | null>(null);
  const [problem, setProblem] = useState('');
  // Other versions under the same number, as they stood when the dialog opened.
  const [{ tied, other }] = useState(() => sameNumber(rows, all));
  const [too, setToo] = useState(true);
  useEffect(() => { box.current?.showModal(); }, []);
  const one = rows.length === 1;
  const what = one ? nameOf(rows[0]) : count(rows.length, kind === 'order' ? 'order' : 'account');
  const go = async () => {
    setProblem(''); setProgress([0, 0]);
    try { await onDone(await takeBack(signer, too ? [...rows, ...other] : rows, all, (done, of) => setProgress([done, of]))); }
    catch (error) {
      const still = error instanceof StillClears ? error.still : 0;
      setProblem(still ? `This did not work. ${count(still, kind === 'order' ? 'order' : 'account')} still ${still === 1 ? 'clears' : 'clear'}. Try again. If it happens twice, write to ${SUPPORT}.` : `This did not work. ${(error as Error).message}`);
      setProgress(null);
      await onFailed();
    }
  };
  return (
    <dialog ref={box} className={css.dialog} aria-labelledby="ask-title" onClose={onClose} onCancel={(event) => { if (progress !== null) event.preventDefault(); }}>
      <h3 id="ask-title">Take back {what}?</h3>
      <p>From now on {one ? 'it does' : 'they do'} not clear. Whoever checks {one ? 'it' : 'them'} is told you took {one ? 'it' : 'them'} back. To undo this, put {one ? 'it' : 'them'} in again.</p>
      {other.length > 0 && (
        <div className={css.warn}>
          <p><strong>{other.length === 1 ? 'Another version has the same order number and still clears:' : 'Other versions have the same order number and still clear:'}</strong></p>
          <Versions rows={other} />
          <label className={css.tick}><input type="checkbox" checked={too} disabled={progress !== null} onChange={(event) => setToo(event.target.checked)} />Take {other.length === 1 ? 'it' : 'them'} back too</label>
        </div>
      )}
      {tied.length > 0 && <div className={css.quiet}><p>{tied.length === 1 ? 'This one stops too, since it has' : 'These stop too, since they have'} the same number and total:</p><Versions rows={tied} /></div>}
      {problem && <p role="alert" className={css.error}>{problem}</p>}
      {progress !== null && progress[1] > 200 && <p role="status">{progress[0].toLocaleString('en-US')} of {progress[1].toLocaleString('en-US')}</p>}
      <div className={css.actions}><Button tone="danger" busy={progress !== null} onClick={() => void go()}>Yes, take {one ? 'it' : 'them'} back</Button><Button tone="secondary" disabled={progress !== null} onClick={() => box.current?.close()}>Keep {one ? 'it' : 'them'}</Button></div>
    </dialog>
  );
}

function Versions({ rows }: { rows: Row[] }) {
  return <ul className={css.rows} tabIndex={0} aria-label="Same order number">{rows.map((row) => <li key={row.id}>Order {row.said?.number}, {totalOf(row.said ?? {})}{row.said?.postcode ? ` to ${row.said.postcode}` : ', no ZIP'}</li>)}</ul>;
}
