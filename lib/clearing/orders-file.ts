// SPDX-License-Identifier: Apache-2.0
// Reads the orders or bank accounts a company drops in or pastes: a CSV file or
// cells copied from a spreadsheet. Whatever could be read two ways is refused
// with a reason, because a signature on a guess would be worth nothing.
import { accountFacts, orderFacts, type AccountFacts, type OrderFacts } from './entry.js';
import { typedMoney, type Money } from '../exchange/details.js';

export const MAX_ROWS = 5000;
export const MAX_FILE_BYTES = 5_000_000;
const MAX_WRITTEN = 100;

export interface Line { row: number; cells: string[] }
export type Table = { ok: true; lines: Line[] } | { ok: false; why: string };

/** The bytes of a file as text. Excel saves UTF-8, UTF-16 or, on older Windows, Windows-1252. */
export function decodeFile(bytes: Uint8Array): { ok: true; text: string } | { ok: false; why: string } {
  if (bytes.length > MAX_FILE_BYTES) return { ok: false, why: `This file is too big. Put in at most ${MAX_ROWS.toLocaleString('en-US')} rows at a time.` };
  if ((bytes[0] === 0x50 && bytes[1] === 0x4b) || (bytes[0] === 0xd0 && bytes[1] === 0xcf)) {
    return { ok: false, why: 'This is an Excel file. In Excel, choose Save as, then CSV, and use that file. Or select the cells and paste them here.' };
  }
  if (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) return { ok: false, why: 'This is a PDF. We need a CSV file, or cells pasted from a spreadsheet.' };
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return { ok: true, text: new TextDecoder('utf-16le').decode(bytes) };
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return { ok: true, text: new TextDecoder('utf-16be').decode(bytes) };
  try { return { ok: true, text: new TextDecoder('utf-8', { fatal: true }).decode(bytes) }; }
  catch { return { ok: true, text: new TextDecoder('windows-1252').decode(bytes) }; }
}

function split(text: string, separator: string): { rows: string[][]; open: number | null } {
  const rows: string[][] = [];
  let row: string[] = [], cell = '', quoted = false, openedAt = 0;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (quoted) {
      if (c !== '"') cell += c;
      else if (text[i + 1] === '"') { cell += '"'; i += 1; }
      else quoted = false;
    } else if (c === '"' && cell.trim() === '') { quoted = true; cell = ''; openedAt = rows.length + 1; }
    else if (c === separator) { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i += 1;
      row.push(cell); rows.push(row); row = []; cell = '';
    } else cell += c;
  }
  if (cell !== '' || row.length > 0) { row.push(cell); rows.push(row); }
  return { rows, open: quoted ? openedAt : null };
}

/** How many of the first rows have the same number of cells, when there is more than one cell. */
function fit(rows: string[][]): number {
  const widths = rows.filter((cells) => cells.some((cell) => cell.trim())).slice(0, 20).map((cells) => cells.length);
  const split = widths.filter((width) => width > 1);
  if (split.length === 0) return 0;
  const common = [...split].sort((a, b) => split.filter((w) => w === b).length - split.filter((w) => w === a).length)[0];
  return split.filter((w) => w === common).length / widths.length;
}

export function readTable(input: string): Table {
  const text = input.replace(/^﻿/, '');
  if (text.includes('\u0000')) return { ok: false, why: 'This does not look like a text file. Save it as CSV and try again.' };
  // Cells copied from a spreadsheet are divided by tabs. A tab is never part of an amount.
  const scored = ['\t', ';', ','].map((separator) => ({ ...split(text, separator), separator, score: 0 }));
  for (const each of scored) each.score = fit(each.rows);
  const best = scored[0].score >= 0.5 ? scored[0] : scored.reduce((a, b) => (b.score > a.score ? b : a));
  if (best.open !== null) return { ok: false, why: `A quote mark opens on row ${best.open} and never closes. Remove it and try again.` };
  const lines = best.rows.map((cells, index) => {
    const kept = cells.map((cell) => cell.trim());
    while (kept.length && !kept.at(-1)) kept.pop();
    return { row: index + 1, cells: kept };
  }).filter((line) => line.cells.length > 0);
  if (lines.length === 0) return { ok: false, why: 'There is nothing to read. Paste the rows, or choose a file with rows in it.' };
  if (lines.length > MAX_ROWS + 10) return { ok: false, why: `That is more than ${MAX_ROWS.toLocaleString('en-US')} rows. Split the file and put it in in parts.` };
  return { ok: true, lines };
}

// --- Finding the columns ---------------------------------------------------

export type Field = 'number' | 'total' | 'currency' | 'postcode' | 'supplier' | 'account' | 'bank' | 'name';
export type Columns = Partial<Record<Field, number>>;
export interface Found { /** Index into `lines` of the heading row, or null. */ header: number | null; columns: Columns }

type Heading = [RegExp, number][];
const tidy = (value: string) => value.toLowerCase().replace(/[_./()\-:]+/g, ' ').replace(/#/g, ' number ').replace(/\s+/g, ' ').trim();
const HEADINGS: Record<Field, Heading> = {
  number: [[/^(po|p o|purchase order|order) ?(number|num|no|nbr|id|ref|reference)?$/, 9], [/\b(po|purchase order|order) (number|num|no|nbr|id)\b/, 8], [/^(number|reference|document number|doc number)$/, 5], [/\b(po|order)\b(?!.*\b(date|total|amount|value|status|type|by)\b)/, 3]],
  total: [[/^(order |po |grand )?total( amount| value| price)?$/, 9], [/^(total|order|po) (amount|value)/, 8], [/^(amount|value)$/, 7], [/\b(total|amount)\b(?!.*\b(unit|tax|line|qty|quantity|paid)\b)/, 5], [/\b(net|gross|value)\b/, 3]],
  currency: [[/^(currency|currency code|curr|ccy|cur)$/, 9], [/\bcurrency\b/, 6]],
  postcode: [[/\b(ship|deliver\w*)\b.*\b(zip|postal|post ?code)/, 9], [/\b(zip|postal code|post ?code|postcode)\b(?!.*\bbill)/, 7], [/\b(zip|postal|postcode)\b/, 4]],
  supplier: [[/^(supplier|vendor|payee)( name)?$/, 9], [/^(goes to|sold by|order to|to)$/, 8], [/\b(supplier|vendor)\b(?!.*\b(number|no|id|code|zip|postal)\b)/, 5]],
  account: [[/^(bank )?(account|acct)( number| no| num)?$/, 9], [/^iban$/, 9], [/\b(account|acct|iban)\b(?!.*\b(name|holder|type)\b)/, 6]],
  bank: [[/^(routing( number| no)?|aba( number)?|sort code|swift( code)?|bic( code)?|bank code)$/, 9], [/\b(routing|aba|sort code|swift|bic|bank code)\b/, 7], [/^bank$/, 4]],
  name: [[/^(name|label|description|account name|account holder|holder|bank name)$/, 7], [/\bname\b/, 3]],
};
export const ORDER_FIELDS: readonly Field[] = ['number', 'total', 'currency', 'postcode', 'supplier'];
export const ACCOUNT_FIELDS: readonly Field[] = ['account', 'bank', 'name'];

function byHeading(cells: string[], fields: readonly Field[]): Columns {
  const found = fields.flatMap((field) => cells.map((cell, column) => ({ field, column, rank: Math.max(0, ...HEADINGS[field].filter(([pattern]) => pattern.test(tidy(cell))).map(([, rank]) => rank)) })));
  const columns: Columns = {};
  const taken = new Set<number>();
  for (const { field, column, rank } of found.sort((a, b) => b.rank - a.rank)) {
    if (rank === 0 || columns[field] !== undefined || taken.has(column)) continue;
    columns[field] = column; taken.add(column);
  }
  return columns;
}

const SIGNS = /^(?:US\$|CA\$|C\$|AU\$|A\$|NZ\$|HK\$|S\$|\$|€|£|¥|₹)/;
const looks = {
  currency: (v: string) => /^[A-Z]{3}$/.test(v.toUpperCase()) && CODES.has(v.toUpperCase()),
  total: (v: string) => SIGNS.test(v) || /^-?\d{1,3}(,\d{3})+(\.\d{1,2})?$|^\d+\.\d{2}$/.test(v),
  postcode: (v: string) => /^\d{5}(-\d{4})?$|^[A-Z]\d[A-Z] ?\d[A-Z]\d$|^[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}$/i.test(v),
  number: (v: string) => /\d/.test(v) && /^[A-Za-z0-9 ._/#-]{2,64}$/.test(v),
  account: (v: string) => /^[A-Z]{2}\d{2}[A-Z0-9 ]{11,40}$|^[\d -]{6,34}$/i.test(v),
  bank: (v: string) => /^\d{9}$|^[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?$|^\d{2}-\d{2}-\d{2}$/i.test(v),
};
const CODES = new Set('AED ARS AUD BDT BGN BHD BRL CAD CHF CLP CNY COP CZK DKK DOP EGP EUR GBP HKD HUF IDR ILS INR ISK JMD JOD JPY KES KRW KWD LKR MAD MXN MYR NGN NOK NZD OMR PEN PHP PKR PLN QAR RON RSD SAR SEK SGD THB TND TRY TTD TWD UAH USD UYU VND ZAR'.split(' '));

/** The heading row, when there is one, and which column holds what. */
export function findColumns(lines: Line[], kind: 'order' | 'account'): Found {
  const fields = kind === 'order' ? ORDER_FIELDS : ACCOUNT_FIELDS;
  const main = kind === 'order' ? ['number', 'total'] : ['account', 'bank'];
  let header: number | null = null, columns: Columns = {};
  // A report often has a title above the headings.
  for (let i = 0; i < Math.min(lines.length, 10) && header === null; i += 1) {
    const found = byHeading(lines[i].cells, fields);
    if (Object.keys(found).length >= 2 && main.some((field) => found[field as Field] !== undefined)) { header = i; columns = found; }
  }
  if (header === null && lines[0].cells.every((cell) => !/\d/.test(cell))) { header = 0; columns = byHeading(lines[0].cells, fields); }

  const body = lines.slice(header === null ? 0 : header + 1, (header ?? 0) + 51);
  const width = Math.max(0, ...body.map((line) => line.cells.length));
  const taken = () => new Set(Object.values(columns));
  const order: (keyof typeof looks & Field)[] = kind === 'order' ? ['currency', 'postcode', 'total', 'number'] : ['bank', 'account'];
  for (const field of order) {
    if (columns[field] !== undefined || body.length === 0) continue;
    let best = -1, score = 0.6;
    for (let column = 0; column < width; column += 1) {
      if (taken().has(column)) continue;
      const values = body.map((line) => line.cells[column] ?? '').filter(Boolean);
      const share = values.filter(looks[field]).length / (values.length || 1) * (values.length / body.length);
      if (share > score) { best = column; score = share; }
    }
    if (best >= 0) columns[field] = best;
  }
  // Whole amounts with no sign look like any other number: take the column that is left.
  if (kind === 'order' && columns.total === undefined) {
    for (let column = 0; column < width; column += 1) {
      if (!taken().has(column) && body.length > 0 && body.every((line) => /^[\d,]+(\.\d+)?$/.test(line.cells[column] ?? ''))) { columns.total = column; break; }
    }
  }
  return { header, columns };
}

// --- One row ----------------------------------------------------------------

export interface OrderRow { row: number; number: string; total: Money; postcode: string; supplier: string; facts: OrderFacts }
export interface AccountRow { row: number; account: string; bank: string; name: string; facts: AccountFacts }
export interface Problem { row: number; why: string }
export interface Read<T> { good: T[]; problems: Problem[]; /** Rows that say the same as an earlier one. Signed once. */ repeats: Problem[]; /** Rows that are kept but worth a look. */ notes: Problem[] }

const DOLLARS = new Set(['USD', 'CAD', 'AUD', 'NZD', 'SGD', 'HKD', 'MXN', 'ARS', 'CLP', 'COP', 'UYU', 'TTD', 'JMD', 'DOP']);
const signFits = (sign: string, currency: string): boolean => ({
  $: DOLLARS.has(currency), 'US$': currency === 'USD', 'CA$': currency === 'CAD', C$: currency === 'CAD', 'AU$': currency === 'AUD', A$: currency === 'AUD',
  'NZ$': currency === 'NZD', 'HK$': currency === 'HKD', S$: currency === 'SGD', '€': currency === 'EUR', '£': currency === 'GBP', '¥': currency === 'JPY' || currency === 'CNY', '₹': currency === 'INR',
} as Record<string, boolean>)[sign] === true;
const SIGN_NAMES: Record<string, string> = { '€': 'EUR', '£': 'GBP', '₹': 'INR', 'US$': 'USD', 'CA$': 'CAD', C$: 'CAD', 'AU$': 'AUD', A$: 'AUD', 'NZ$': 'NZD', 'HK$': 'HKD', S$: 'SGD' };

/** The currency in a currency column. A bare $ or ¥ belongs to several countries, so it is not enough. */
export function currencyCode(value: string): string | null {
  const text = value.trim().toUpperCase();
  return SIGN_NAMES[text] ?? (/^[A-Z]{3}$/.test(text) ? text : null);
}

/** An amount as it stands in a cell, in the currency of that row. `column` is what the currency column says, `whole` the currency chosen for the file. */
export function readAmount(written: string, column: string, whole: string): Money | { why: string } {
  let text = written.trim();
  if (!text) return { why: 'The total is empty.' };
  if (/^\(.*\)$|^-|-$/.test(text)) return { why: `${written} is below zero. Only orders with a total above zero can go in.` };
  let code = /^([A-Za-z]{3})[ \u00a0]*(?=[\d$€£¥₹])/.exec(text)?.[1] ?? /(?<=[\d ])[ \u00a0]*([A-Za-z]{3})$/.exec(text)?.[1] ?? '';
  if (!CODES.has(code.toUpperCase())) code = '';
  if (code) { code = code.toUpperCase(); text = text.replace(new RegExp(`^${code}|${code}$`, 'i'), '').trim(); }
  const sign = SIGNS.exec(text)?.[0] ?? (/[€£₹]$/.exec(text)?.[0] ?? '');
  if (sign) text = (text.startsWith(sign) ? text.slice(sign.length) : text.slice(0, -sign.length)).trim();

  let said = '';
  if (column.trim()) {
    const read = currencyCode(column);
    if (!read) return { why: `${column.trim()} is not a currency. Write it like USD.` };
    said = read;
  }
  if (said && code && said !== code) return { why: `The total says ${code} and the currency column says ${said}.` };
  const currency = said || code || SIGN_NAMES[sign] || currencyCode(whole) || '';
  if (!currency) return { why: 'No currency. Add a currency column, or choose one for the whole file.' };
  if (sign && !signFits(sign, currency)) return { why: `The total has ${sign}, but the currency is ${currency}.` };
  if (/e\+?\d+$/i.test(text)) return { why: `${written} is shortened by the spreadsheet. Format the column as a number and copy it again.` };
  if (/\d\.\d{3}(\D|$)|,\d{1,2}$|\d[ \u00a0']\d/.test(text)) return { why: `${written} can be read two ways. Write it like 1200.00.` };
  const money = typedMoney(text, currency);
  if (money) return money;
  return { why: /^[0.,]+$/.test(text) ? 'The total is zero.' : `${written} is not an amount we can read. Write it like 1200.00.` };
}

const cell = (line: Line, column: number | undefined) => (column === undefined ? '' : line.cells[column] ?? '');

export function readOrder(line: Line, columns: Columns, whole: string): { good: OrderRow; note?: string } | { why: string } {
  const number = cell(line, columns.number);
  if (!number) return { why: 'The order number is empty.' };
  if (/^\d+(\.\d+)?e\+\d+$/i.test(number)) return { why: `${number} is shortened by the spreadsheet. Format the column as text and copy it again.` };
  if (/^\d+\.0{1,2}$/.test(number)) return { why: `${number} has a decimal point added by the spreadsheet. Write the order number without it.` };
  const total = readAmount(cell(line, columns.total), cell(line, columns.currency), whole);
  if ('why' in total) return total;
  let place = cell(line, columns.postcode);
  if (total.currency === 'USD' && /^\d{3,4}$/.test(place)) return { why: `ZIP ${place} is too short. A spreadsheet often drops the first zero. Write ${place.padStart(5, '0')} if that is right.` };
  if (total.currency === 'USD') place = place.replace(/^(\d{5})\d{4}$/, '$1');
  const facts = orderFacts(number, total, place);
  if ('wrong' in facts) {
    return { why: facts.wrong === 'number' ? `${number} is not an order number. Use letters and digits.` : facts.wrong === 'postcode' ? `${place} is not a ZIP or postal code.` : 'The total is not an amount we can read.' };
  }
  const supplier = cell(line, columns.supplier);
  if (number.length > MAX_WRITTEN) return { why: 'The order number is too long.' };
  return { good: { row: line.row, number, total, postcode: place, supplier: supplier.slice(0, MAX_WRITTEN), facts } };
}

export function readAccount(line: Line, columns: Columns): { good: AccountRow } | { why: string } {
  const [account, bank] = [cell(line, columns.account), cell(line, columns.bank)];
  if (!account) return { why: 'The account number is empty.' };
  if (/e\+\d+$/i.test(account)) return { why: 'The spreadsheet shortened this account number. Format the column as text and copy it again.' };
  if (/^\d{8}$/.test(bank)) return { why: `Routing number ${bank} has 8 digits. A spreadsheet often drops the first zero. Check it and write all 9.` };
  const facts = accountFacts(account, bank);
  if ('wrong' in facts) return { why: facts.wrong === 'bank' ? (bank ? `${bank} is not a routing number, sort code or SWIFT code.` : 'Add the routing number, sort code or SWIFT code. An IBAN does not need one.') : 'This is not an account number. An IBAN may have a typing mistake.' };
  return { good: { row: line.row, account: account.slice(0, 50), bank: facts.bank === null ? '' : bank.slice(0, 20), name: cell(line, columns.name).slice(0, MAX_WRITTEN), facts } };
}

// --- All rows ---------------------------------------------------------------

function collect<T extends { row: number; facts: object }>(lines: Line[], found: Found, one: (line: Line) => { good: T; note?: string } | { why: string }): Read<T> {
  const read: Read<T> = { good: [], problems: [], repeats: [], notes: [] };
  const body = lines.slice(found.header === null ? 0 : found.header + 1);
  const width = found.header === null ? null : lines[found.header].cells.length;
  const seen = new Map<string, number>();
  for (const line of body) {
    if (width !== null && line.cells.length > width && line.cells.slice(width).some(Boolean)) {
      read.problems.push({ row: line.row, why: 'This row has more columns than the headings. A comma inside a cell, such as 1,200, needs quote marks around the cell.' });
      continue;
    }
    const result = one(line);
    if ('why' in result) { read.problems.push({ row: line.row, why: result.why }); continue; }
    const key = JSON.stringify(result.good.facts);
    const first = seen.get(key);
    if (first !== undefined) { read.repeats.push({ row: line.row, why: `Same as row ${first}.` }); continue; }
    seen.set(key, line.row);
    read.good.push(result.good);
    if (result.note) read.notes.push({ row: line.row, why: result.note });
  }
  return read;
}

export function readOrders(lines: Line[], found: Found, whole: string): Read<OrderRow> {
  const numbers = new Map<string, number>();
  return collect(lines, found, (line) => {
    const result = readOrder(line, found.columns, whole);
    if ('why' in result) return result;
    const { number } = result.good.facts;
    const first = numbers.get(number);
    if (first === undefined) numbers.set(number, line.row);
    const changed = first !== undefined;
    return changed ? { ...result, note: `Order ${result.good.number} is also on row ${first} with a different total or ZIP. Both will clear.` } : result;
  });
}

export const readAccounts = (lines: Line[], found: Found): Read<AccountRow> => collect(lines, found, (line) => readAccount(line, found.columns));
