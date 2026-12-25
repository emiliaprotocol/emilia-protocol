'use client';
// SPDX-License-Identifier: Apache-2.0
// Putting in orders or bank details: from a file, from cells pasted out of a
// spreadsheet, or one by one. What will be signed is shown before it is signed.

import { useEffect, useMemo, useState } from 'react';
import { entryPrint, type Kind, type Signer } from '@/lib/clearing/entry';
import { ACCOUNT_FIELDS, decodeFile, findColumns, MAX_ROWS, ORDER_FIELDS, readAccount, readAccounts, readOrder, readOrders, readTable, type AccountRow, type Columns, type Field as Column, type Line, type OrderRow, type Read } from '@/lib/clearing/orders-file';
import { formValue, money, useSend } from '@/app/company/account';
import { factsOf, oldVersions, putIn, Stopped, type Item, type OldVersion, type Row, type Sent } from './data';
import { Button, Field } from './parts';
import { count, masked, NO_ZIP, SUPPORT } from './words';
import css from './desk.module.css';

const CURRENCIES = ['USD', 'CAD', 'EUR', 'GBP', 'AUD', 'NZD', 'CHF', 'JPY', 'CNY', 'HKD', 'SGD', 'INR', 'MXN', 'BRL', 'SEK', 'NOK', 'DKK', 'PLN', 'ZAR', 'AED'];
const NAMES: Record<Column, string> = { number: 'Order number', total: 'Total', currency: 'Currency', postcode: 'ZIP or postal code it goes to', supplier: 'Supplier', account: 'Account number or IBAN', bank: 'Routing number, sort code or SWIFT code', name: 'Your name for it' };
const ACCOUNT_DAYS = 400;
const WORD: Record<Kind, [string, string]> = { order: ['order', 'orders'], account: ['bank account', 'bank accounts'] };

export interface Room { most: number | null; live: number; /** Fingerprints that hold now. They take no new room. */ prints: Set<string> }

export const itemOf = (row: OrderRow | AccountRow): Item => ('number' in row
  ? { facts: row.facts, note: { number: row.number, total: row.total.amount, currency: row.total.currency, postcode: row.postcode, ...(row.supplier ? { supplier: row.supplier } : {}) } }
  : { facts: row.facts, note: { account: row.account, bank: row.bank, ...(row.name ? { name: row.name } : {}) } });

export function Days({ value, onChange }: { value?: number; onChange?: (days: number) => void }) {
  return (
    <label className={css.field}><span>Holds for</span>
      <select name="days" {...(onChange ? { value, onChange: (event) => onChange(Number(event.target.value)) } : { defaultValue: 90 })}>{[30, 90, 180].map((n) => <option key={n} value={n}>{n} days</option>)}</select>
      <small>After that an order stops clearing, unless you put it in again.</small>
    </label>
  );
}

export function PlanFull({ company }: { company: string }) {
  return <>Take back orders that are done, or <a href={`mailto:${SUPPORT}?subject=${encodeURIComponent(`Switch ${company} to Business`)}`}>write to us to switch to Business</a>.</>;
}

/** The order numbers or account endings of a few items, to name them. */
export function numbers(items: Item[]): string {
  const all = items.map(({ note }) => (note.number !== undefined ? String(note.number) : `the account ending ${String(note.account).slice(-4)}`));
  return all.length > 10 ? `${all.slice(0, 10).join(', ')} and ${all.length - 10} more` : all.join(', ');
}

/** Says which old versions still clear, and offers to take them back. `other` when they may well be the newer ones. */
function Older({ old, take, onTake, disabled, other = false }: { old: OldVersion[]; take: boolean; onTake: (on: boolean) => void; disabled?: boolean; other?: boolean }) {
  const which = other ? 'other' : 'old';
  const line = ({ row, number }: OldVersion) => `Order ${number} is in already for ${money({ amount: String(row.said!.total), currency: String(row.said!.currency) })}${row.said!.postcode ? ` to ${row.said!.postcode}` : ''}.`;
  return (
    <div className={css.warn} role="status">
      {old.length === 1 ? <p><strong>{line(old[0])} The {which} version still clears.</strong></p> : (
        <>
          <p><strong>Some of these orders are in already with another total or ZIP. The {which} versions still clear.</strong></p>
          <ul className={css.rows} tabIndex={0} aria-label={other ? 'Other versions' : 'Old versions'}>{old.slice(0, 200).map((each) => <li key={each.row.id}>{line(each)}</li>)}</ul>
          {old.length > 200 && <p>And {(old.length - 200).toLocaleString('en-US')} more.</p>}
        </>
      )}
      <label className={css.tick}><input type="checkbox" checked={take} disabled={disabled} onChange={(event) => onTake(event.target.checked)} />Take back the {which} {old.length === 1 ? 'version' : 'versions'}</label>
    </div>
  );
}

/** Puts these in, and takes back in the same step what they replace. */
export const replace = async (signer: Signer, items: Item[], rows: Row[], days: number, onProgress?: (done: number) => void): Promise<Sent> =>
  putIn(signer, items, days, onProgress, { old: await oldVersions(signer.company, items, rows) });

/** What was canceled or replaced before stays out until a person asks for exactly these again. */
function LeftOut({ kind, signer, items, rows, days, onDone, onFailed }: { kind: Kind; signer: Signer; items: Item[]; /** The orders on the desk, read again since. Another version may be in. */ rows: Row[]; days: number; onDone: (result: Sent | null) => void; onFailed: () => Promise<void> | void }) {
  const [asked, setAsked] = useState(false);
  const [old, setOld] = useState<OldVersion[]>([]);
  const [take, setTake] = useState(true);
  useEffect(() => {
    let here = true;
    oldVersions(signer.company, items, rows).then((found) => { if (here) setOld(found); });
    return () => { here = false; };
  }, [signer.company, items, rows]);
  const { busy, run, problem } = useSend();
  const [single, many] = WORD[kind];
  const one = items.length === 1;
  const put = () => run(async () => {
    try { onDone(await putIn(signer, items, days, undefined, { again: true, old: take ? old : [] })); } catch (error) { await onFailed(); throw error; }
  });
  return (
    <div className={css.warn} role="alert">
      <p><strong>{count(items.length, single, many)} {one ? 'was' : 'were'} canceled{kind === 'order' ? ' or replaced' : ''} before and {one ? 'stays' : 'stay'} out:</strong> {numbers(items)}.</p>
      {old.length > 0 && <Older other old={old} take={take} onTake={setTake} disabled={busy} />}
      {asked && <p>Put {one ? 'it' : `these ${items.length}`} in again? {one ? 'It clears' : 'They clear'} again from then on.</p>}
      {problem}
      <div className={css.actions}>
        {asked
          ? <><Button tone="danger" busy={busy} onClick={() => void put()}>Yes, put {one ? 'it' : 'them'} in again</Button><Button tone="secondary" disabled={busy} onClick={() => setAsked(false)}>No, go back</Button></>
          : <><Button tone="secondary" onClick={() => setAsked(true)}>Put {one ? 'this one' : `these ${items.length}`} in again</Button><Button tone="link" onClick={() => onDone(null)}>Leave {one ? 'it' : 'them'} out</Button></>}
      </div>
    </div>
  );
}

export default function Import({ kind, signer, room, rows = [], onSent }: { kind: Kind; signer: Signer; room: Room; /** The orders on the desk, to find old versions. */ rows?: Row[]; onSent: () => Promise<void> | void }) {
  const [leftOut, setLeftOut] = useState<{ items: Item[]; days: number } | null>(null);
  const [lines, setLines] = useState<Line[] | null>(null);
  const [one, setOne] = useState(false);
  const [problem, setProblem] = useState('');
  const [done, setDone] = useState('');
  const [over, setOver] = useState(false);
  const [pasted, setPasted] = useState('');
  const [, plural] = WORD[kind];

  const read = (text: string) => {
    const table = readTable(text);
    setDone('');
    if (table.ok === false) { setProblem(table.why); return; }
    setProblem(''); setLines(table.lines);
  };
  const open = async (file: File | undefined) => {
    if (!file) return;
    const text = decodeFile(new Uint8Array(await file.arrayBuffer()));
    if (text.ok === false) { setProblem(text.why); setDone(''); return; }
    read(text.text);
  };
  const sent = async (result: Sent, days: number) => {
    const [single, many] = WORD[kind];
    setLines(null); setOne(false); setPasted('');
    setLeftOut(result.takenBack.length ? { items: result.takenBack, days } : null);
    setDone([result.kept && `${count(result.kept, single, many)} put in. ${result.kept === 1 ? 'It clears' : 'They clear'} from now.`, result.already && `${count(result.already, single, many)} ${result.already === 1 ? 'was' : 'were'} already in.`, result.ended && `${count(result.ended, 'other version')} taken back.`].filter(Boolean).join(' ') || (result.takenBack.length ? '' : 'Nothing new to put in.'));
    await onSent();
  };

  if (lines) return <Review kind={kind} signer={signer} room={room} rows={rows} lines={lines} onCancel={() => setLines(null)} onSent={sent} onPartly={onSent} />;
  if (one) return <One kind={kind} signer={signer} room={room} rows={rows} onCancel={() => setOne(false)} onSent={sent} onPartly={onSent} />;
  return (
    <div>
      {kind === 'order' && <p><strong>Put an order in before you send it, or the same day. Until then it does not clear.</strong></p>}
      {done && <p role="status" className={css.good}>{done}</p>}
      {leftOut && <LeftOut kind={kind} signer={signer} items={leftOut.items} rows={rows} days={leftOut.days} onFailed={onSent} onDone={(result) => { if (result) void sent(result, leftOut.days); else setLeftOut(null); }} />}
      {problem && <p role="alert" className={css.error}>{problem}</p>}
      <div className={css.intake} data-over={over || undefined}
        onDragOver={(event) => { event.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
        onDrop={(event) => { event.preventDefault(); setOver(false); void open(event.dataTransfer.files[0]); }}>
        <div>
          <label className={`${css.button} ${css.primary} ${css.pick}`}>Choose a CSV file
            <input type="file" accept=".csv,.tsv,.txt,text/csv,text/tab-separated-values,text/plain" onChange={(event) => { const file = event.target.files?.[0]; event.target.value = ''; void open(file); }} />
          </label>
          <p>or drop it here</p>
        </div>
        <label className={css.field}><span>or paste from a spreadsheet</span>
          <textarea value={pasted} rows={3} spellCheck={false}
            placeholder={kind === 'order' ? 'PO number   Total      ZIP\nPO-1042     18,400.00  02138' : 'Account number   Routing number   Name\n000123456789     021000021        Main'}
            onChange={(event) => setPasted(event.target.value)}
            onPaste={(event) => { const text = event.clipboardData.getData('text'); if (text.trim().includes('\n') || text.includes('\t')) { event.preventDefault(); setPasted(text); read(text); } }} />
        </label>
      </div>
      <div className={css.actions}>
        {pasted.trim() && <Button onClick={() => read(pasted)}>Read what I pasted</Button>}
        <Button tone="secondary" onClick={() => { setOne(true); setDone(''); setProblem(''); }}>{kind === 'order' ? 'Put in one order' : 'Put in one account'}</Button>
      </div>
      <p className={css.quiet}>{kind === 'order' ? `We look for columns with the order number, total, currency and ZIP or postal code. Up to ${MAX_ROWS.toLocaleString('en-US')} ${plural} at a time.` : 'We look for columns with the account number and the routing number, sort code or SWIFT code. An IBAN needs no other code.'} The file is read in your browser and is not sent to us.</p>
    </div>
  );
}

const letter = (i: number) => (i >= 26 ? letter(Math.floor(i / 26) - 1) : '') + String.fromCharCode(65 + (i % 26));

function Review({ kind, signer, room, rows, lines, onCancel, onSent, onPartly }: { kind: Kind; signer: Signer; room: Room; rows: Row[]; lines: Line[]; onCancel: () => void; onSent: (result: Sent, days: number) => void; onPartly: () => Promise<void> | void }) {
  const found = useMemo(() => findColumns(lines, kind), [lines, kind]);
  const [columns, setColumns] = useState<Columns>(found.columns);
  const [header, setHeader] = useState<number | null>(found.header);
  const [currency, setCurrency] = useState('USD');
  const [days, setDays] = useState(90);
  const [progress, setProgress] = useState<number | null>(null);
  const [failed, setFailed] = useState<{ why: string; full: boolean; done: number } | null>(null);
  const [known, setKnown] = useState<{ read: unknown; fresh: boolean[]; old: OldVersion[] } | null>(null);
  const [take, setTake] = useState(true);
  const [single, many] = WORD[kind];

  const read = useMemo<Read<OrderRow | AccountRow>>(() => (kind === 'order' ? readOrders(lines, { header, columns }, currency) : readAccounts(lines, { header, columns })), [kind, lines, header, columns, currency]);
  // Which rows are not in yet. Only those need room in the plan.
  useEffect(() => {
    let here = true;
    Promise.all([
      Promise.all(read.good.map(async (row) => !room.prints.has(await entryPrint(signer.company, row.facts)))),
      oldVersions(signer.company, read.good.map(itemOf), rows),
    ]).then(([fresh, old]) => { if (here) setKnown({ read, fresh, old }); });
    return () => { here = false; };
  }, [read, room.prints, rows, signer.company]);

  const fresh = known?.read === read ? known.fresh : null;
  const old = (known?.read === read ? known.old : []);
  // What replaces an old version takes its place in the plan. Only the rest needs room.
  const sending: (OrderRow | AccountRow)[] = [];
  const replaced = new Set(take ? old.map(({ row }) => factsOf(row)?.number) : []);
  const instead = read.good.map((row, i) => Boolean(fresh?.[i]) && 'number' in row && replaced.has(row.facts.number));
  const space = room.most === null ? Infinity : Math.max(0, room.most - room.live + (take ? old.length : 0) - instead.filter(Boolean).length);
  let newOnes = 0;
  read.good.forEach((row, i) => { if (!fresh?.[i] || instead[i] || (newOnes += 1) <= space) sending.push(row); });
  const fields = kind === 'order' ? ORDER_FIELDS : ACCOUNT_FIELDS;
  const width = Math.max(0, ...lines.map((line) => line.cells.length));
  const headings = header === null ? null : lines[header].cells;
  const sample = lines[header === null ? 0 : header + 1]?.cells ?? [];
  const missing = kind === 'order' ? (['number', 'total'] as const).filter((field) => columns[field] === undefined) : (['account'] as const).filter((field) => columns[field] === undefined);
  const bodyRows = lines.length - (header === null ? 0 : header + 1);
  const tooMany = bodyRows > MAX_ROWS;
  const needsCurrency = kind === 'order' && (columns.currency === undefined || lines.slice((header ?? -1) + 1).some((line) => !line.cells[columns.currency!]));

  const placeless = read.good.filter((row) => 'number' in row && !row.postcode).length;

  const send = async () => {
    setFailed(null); setProgress(0);
    try {
      const held = kind === 'order' ? days : ACCOUNT_DAYS;
      onSent(await (take && old.length ? replace(signer, sending.map(itemOf), rows, held, setProgress) : putIn(signer, sending.map(itemOf), held, setProgress)), held);
    } catch (error) {
      const stopped = error as Stopped;
      setFailed({ why: stopped.code === 'out_of_date' ? 'An order you are replacing was canceled or changed at another desk, so nothing was put in. We have read your list again. If this file is still right, choose the button again.' : `${stopped.message} Choose the button again.`, full: stopped.code === 'plan_full', done: stopped.done?.kept ?? 0 });
      setProgress(null);
      // Old versions may be taken back or changed by now, so the desk is read again.
      if (stopped.done?.kept || (take && old.length)) await onPartly();
    }
  };

  return (
    <div className={css.review}>
      <h3>Check what we read</h3>
      <fieldset disabled={progress !== null} className={css.mapping}>
        <legend>Columns</legend>
        {fields.map((field) => (
          <label key={field} className={css.field}><span>{NAMES[field]}</span>
            <select value={columns[field] ?? ''} onChange={(event) => setColumns((was) => ({ ...was, [field]: event.target.value === '' ? undefined : Number(event.target.value) }))}>
              <option value="">Not in this file</option>
              {Array.from({ length: width }, (_unused, i) => <option key={i} value={i}>{headings?.[i] || `Column ${letter(i)}`}{sample[i] ? ` (${sample[i].slice(0, 24)})` : ''}</option>)}
            </select>
          </label>
        ))}
        <label className={css.tick}><input type="checkbox" checked={header !== null} onChange={(event) => setHeader(event.target.checked ? found.header ?? 0 : null)} />The first row holds headings{header !== null && header > 0 ? ` (row ${lines[header].row})` : ''}</label>
        {needsCurrency && (
          <label className={css.field}><span>Currency {columns.currency === undefined ? 'for the whole file' : 'where the cell is empty'}</span>
            <select value={currency} onChange={(event) => setCurrency(event.target.value)}>{CURRENCIES.map((code) => <option key={code}>{code}</option>)}</select>
          </label>
        )}
        {kind === 'order' ? <Days value={days} onChange={setDays} /> : <p className={css.quiet}>Bank details hold for {ACCOUNT_DAYS} days. Put them in again before then.</p>}
      </fieldset>

      {tooMany ? <p role="alert" className={css.error}>This has {bodyRows.toLocaleString('en-US')} rows. Put in at most {MAX_ROWS.toLocaleString('en-US')} at a time. Split the file and use it in parts.</p>
        : missing.length > 0 ? <p role="alert" className={css.error}>Choose which column holds the {missing.map((field) => NAMES[field].toLowerCase()).join(' and the ')}.</p>
          : (
            <>
              {read.good.length > 0 && (
                <div className={css.tableWrap}>
                  <table className={css.table}>
                    <caption>{read.good.length > 8 ? `The first 8 of ${count(read.good.length, single, many)}` : count(read.good.length, single, many)}, as they will be signed</caption>
                    <thead><tr><th scope="col">Row</th>{kind === 'order' ? <><th scope="col">Order number</th><th scope="col" className={css.num}>Total</th><th scope="col">ZIP or postal code</th><th scope="col">Supplier</th></> : <><th scope="col">Account</th><th scope="col">Bank code</th><th scope="col">Name</th></>}</tr></thead>
                    <tbody>{read.good.slice(0, 8).map((row) => (
                      <tr key={row.row}><td data-label="Row">{row.row}</td>{'number' in row
                        ? <><td data-label="Order">{row.number}</td><td data-label="Total" className={css.num}>{money(row.total)}</td><td data-label="ZIP">{row.postcode || 'Not given'}</td><td data-label="Supplier">{row.supplier || 'Not given'}</td></>
                        : <><td data-label="Account">{masked(row.account)}</td><td data-label="Bank code">{row.bank || 'In the IBAN'}</td><td data-label="Name">{row.name || 'Not given'}</td></>}</tr>
                    ))}</tbody>
                  </table>
                </div>
              )}
              {old.length > 0 && <Older old={old} take={take} onTake={setTake} disabled={progress !== null} />}
              {placeless > 0 && <p className={css.warn}><strong>{placeless === read.good.length ? (placeless === 1 ? 'This order has no ZIP or postal code.' : 'These orders have no ZIP or postal code.') : `${count(placeless, 'order')} ${placeless === 1 ? 'has' : 'have'} no ZIP or postal code.`}</strong> {NO_ZIP}</p>}
              <Rows title={(n) => `${count(n, 'row')} cannot be read and will stay out`} rows={read.problems} tone="error" />
              <Rows title={(n) => `${count(n, 'row')} worth a second look`} rows={read.notes} tone="warn" />
              <Rows title={(n) => (n === 1 ? '1 row says the same as an earlier row and counts once' : `${n.toLocaleString('en-US')} rows say the same as an earlier row and count once`)} rows={read.repeats} tone="quiet" />
              {newOnes > space && <p role="alert" className={css.error}>{kind === 'order'
                ? <>Your free plan keeps {room.most} orders open and you have {room.live}. {space > 0 ? `Only the first ${count(space, 'new one')} will go in. ` : 'Your plan is full. '}<PlanFull company={signer.company} /></>
                : <>Your free plan keeps {room.most} bank accounts and you have {room.live}. {space > 0 ? `Only the first ${count(space, 'new one')} will go in.` : 'Take one back first.'}</>}</p>}
            </>
          )}
      {failed && <p role="alert" className={css.error}>{failed.done > 0 ? `${count(failed.done, single, many)} went in before this stopped. ` : ''}{failed.full ? <>Your free plan is full. <PlanFull company={signer.company} /></> : failed.why}</p>}
      {progress !== null && <p role="status" className={css.progress}><progress max={sending.length} value={progress} />Signing and putting in: {progress.toLocaleString('en-US')} of {sending.length.toLocaleString('en-US')}. Keep this page open.</p>}
      <div className={css.actions}>
        <Button busy={progress !== null} disabled={tooMany || missing.length > 0 || sending.length === 0 || fresh === null} onClick={() => void send()}>{sending.length ? `Sign and put in ${count(sending.length, single, many)}` : `No ${many} to put in`}</Button>
        <Button tone="secondary" disabled={progress !== null} onClick={onCancel}>Start again</Button>
      </div>
    </div>
  );
}

function Rows({ title, rows, tone }: { title: (n: number) => string; rows: { row: number; why: string }[]; tone: 'error' | 'warn' | 'quiet' }) {
  if (rows.length === 0) return null;
  return (
    <div className={css[tone]}>
      <p>{title(rows.length)}</p>
      <ul className={css.rows} tabIndex={0} aria-label={title(rows.length)}>{rows.slice(0, 200).map(({ row, why }) => <li key={row}><b>Row {row}</b> {why}</li>)}</ul>
      {rows.length > 200 && <p>And {(rows.length - 200).toLocaleString('en-US')} more.</p>}
    </div>
  );
}

function One({ kind, signer, room, rows, onCancel, onSent, onPartly }: { kind: Kind; signer: Signer; room: Room; rows: Row[]; onCancel: () => void; onSent: (result: Sent, days: number) => void; onPartly: () => Promise<void> | void }) {
  const { busy, run, problem } = useSend();
  // Old versions of what was typed. A second press puts it in, with the choice as it stands.
  const [older, setOlder] = useState<{ about: string; old: OldVersion[] } | null>(null);
  const [take, setTake] = useState(true);
  const send = (at: (name: string) => string) => run(async () => {
    const line = { row: 1, cells: kind === 'order' ? [at('number'), at('total'), at('currency'), at('postcode'), at('supplier')] : [at('account'), at('bank'), at('name')] };
    const read = kind === 'order' ? readOrder(line, { number: 0, total: 1, currency: 2, postcode: 3, supplier: 4 }, '') : readAccount(line, { account: 0, bank: 1, name: 2 });
    if ('why' in read) throw new Error(read.why);
    const item = itemOf(read.good);
    const about = JSON.stringify(item.facts);
    const old = await oldVersions(signer.company, [item], rows);
    if (old.length && older?.about !== about) { setOlder({ about, old }); return; }
    const replacing = take && old.length > 0;
    if (!replacing && room.most !== null && room.live >= room.most && !room.prints.has(await entryPrint(signer.company, item.facts))) {
      throw new Error(kind === 'order' ? 'Your free plan is full. Take back an order that is done, or switch to Business below.' : 'Your free plan is full. Take back an account first.');
    }
    const days = kind === 'order' ? Number(at('days')) : ACCOUNT_DAYS;
    try { onSent(await (replacing ? replace(signer, [item], rows, days) : putIn(signer, [item], days)), days); } catch (error) {
      // The old version may be gone by now, so the desk is read again and the choice is asked anew.
      if (replacing) { setOlder(null); await onPartly(); }
      throw error;
    }
  });
  return (
    <form noValidate className={css.one} onSubmit={(event) => void send(formValue(event))}>
      <h3>{kind === 'order' ? 'One order' : 'One bank account'}</h3>
      {problem}
      {kind === 'order' ? (
        <div className={css.pairs}>
          <Field label="Order number" name="number" autoComplete="off" spellCheck={false} autoFocus />
          <Field label="Total" name="total" inputMode="decimal" autoComplete="off" placeholder="18400.00" />
          <label className={css.field}><span>Currency</span><select name="currency" defaultValue="USD">{CURRENCIES.map((code) => <option key={code}>{code}</option>)}</select></label>
          <Field label="ZIP or postal code it goes to" name="postcode" autoComplete="off" hint={NO_ZIP} />
          <Field label="Supplier (only you see this)" name="supplier" autoComplete="off" maxLength={100} />
          <Days />
        </div>
      ) : (
        <div className={css.pairs}>
          <Field label="Account number or IBAN" name="account" autoComplete="off" spellCheck={false} autoFocus />
          <Field label="Routing number, sort code or SWIFT code" name="bank" autoComplete="off" spellCheck={false} hint="Leave empty for an IBAN." />
          <Field label="Your name for it (only you see this)" name="name" autoComplete="off" maxLength={100} placeholder="Main account" />
        </div>
      )}
      {older && <Older old={older.old} take={take} onTake={setTake} disabled={busy} />}
      <div className={css.actions}><Button type="submit" busy={busy}>{kind === 'order' ? 'Sign and put in this order' : 'Sign and put in this account'}</Button><Button tone="secondary" onClick={onCancel}>Cancel</Button></div>
    </form>
  );
}
