// SPDX-License-Identifier: Apache-2.0
// The clearinghouse on the command line. scripts/build-clearinghouse.mjs makes
// public/emilia-clearinghouse.mjs from this file: one file, nothing to install.
import { readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';
import { parseArgs } from 'node:util';
import { companyKeys, keyRecord, newCompanyKey, type CompanyKey } from '../exchange/commitment.js';
import { typedMoney, within, type Money } from '../exchange/details.js';
import { MIN_PASSPHRASE, openKey, sealKey, type OpenKey } from '../exchange/key-file.js';
import { normalizeDomain, recordHost } from '../standing/domain-name.js';
import { BASE, clockBehind, DAY, dnsLines, lastFour, look, many, now, open, place, Refusal, send, shown, Stop, waiting, type Place } from './ask.js';
import {
  accountFacts, agentNotes, entryPrint, MAX_DAYS, openAnyNote, openNote, orderFacts, sealNote, signEntry, signRequest, signTakeBack,
  type Facts, type OrderFacts, type Signer,
} from './entry.js';
import { decodeFile, findColumns, readOrders, readTable, type OrderRow, type Problem } from './orders-file.js';
import { decide, placelessPrint, printsFor, type CheckAnswer, type Verdict } from './verdict.js';
import { lots, sendLot, type Answer, type End } from './replace.js';
import type { DeskEntry } from './client.js';

const BATCH = 200;
const RENEW_DAYS = 30;
const PROMISE = 'If it\'s really from us, it clears. If it doesn\'t clear, don\'t act on it.';

const HELP = `Use it like this:

  node emilia-clearinghouse.mjs key acme.com                     make your key file
  node emilia-clearinghouse.mjs key acme.com --agents --limit "5000 USD"
      [--key FILE]                                               make a key for your AI agents. With your own
                                                                 key file, your desk shows what they put in
  node emilia-clearinghouse.mjs put orders.csv --key FILE        put your orders in
      [--days 90] [--currency USD] [--agent "Buying agent"]
      [--take-back-missing] [--yes] [--again] [--replace]
  node emilia-clearinghouse.mjs account NUMBER [BANK] --key FILE  put your bank account in
      [--days 365] [--again]
  node emilia-clearinghouse.mjs take-back ORDER TOTAL CURRENCY [ZIP] --key FILE
  node emilia-clearinghouse.mjs take-back --account NUMBER [BANK] --key FILE
  node emilia-clearinghouse.mjs list --key FILE
  node emilia-clearinghouse.mjs check acme.com ORDER TOTAL CURRENCY [ZIP]
  node emilia-clearinghouse.mjs check acme.com --account NUMBER [BANK]

check ends with 0 when it clears, 1 when it does not, and 2 when we could not
find out or are not sure yet. --allow-new passes what is only new, for a company
that you confirmed another way.

The passphrase of the key file is asked for, or read from EMILIA_KEY_PASSPHRASE
(for --agents --key, that of your own file from EMILIA_OWN_KEY_PASSPHRASE).
Add --json to check or list for another program.`;

const say = (text: string) => process.stdout.write(`${text}\n`);
const warn = (text: string) => process.stderr.write(`${text}\n`);
waiting.say = warn;

const OPTIONS = {
  key: { type: 'string' }, server: { type: 'string' }, days: { type: 'string' }, currency: { type: 'string' }, agent: { type: 'string' },
  'take-back-missing': { type: 'boolean' }, replace: { type: 'boolean' }, yes: { type: 'boolean' }, again: { type: 'boolean' }, agents: { type: 'boolean' },
  limit: { type: 'string' }, out: { type: 'string' }, account: { type: 'boolean' }, 'allow-new': { type: 'boolean' }, json: { type: 'boolean' }, help: { type: 'boolean' },
} as const;
type Options = ReturnType<typeof parseArgs<{ options: typeof OPTIONS }>>['values'];
const GOES_WITH: Record<string, (keyof typeof OPTIONS)[]> = {
  key: ['agents', 'limit', 'out', 'key'],
  put: ['key', 'days', 'currency', 'agent', 'take-back-missing', 'yes', 'again', 'replace'],
  account: ['key', 'days', 'again'],
  'take-back': ['key', 'account'],
  list: ['key', 'json'],
  check: ['account', 'json', 'allow-new'],
};

// --- Calls ------------------------------------------------------------------

/** A call signed with the company's key, for this one path and body. */
async function signed<T>(at: Place, signer: Signer, method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
  const text = body === undefined ? '' : JSON.stringify(body);
  const go = () => send<T>(at, path, {
    method, ...(text ? { body: text } : {}),
    headers: async () => ({ 'x-emilia-signed': await signRequest(signer, method, `${BASE}${path.split('?')[0]}`, text, now), ...(text ? { 'content-type': 'application/json' } : {}) }),
  });
  const before = clockBehind();
  try { return await go(); } catch (error) {
    if (error instanceof Refusal && error.code === 'not_signed_in' && Math.abs(clockBehind() - before) > 30_000) return go(); // Now we know the time.
    throw error;
  }
}
async function everyEntry(at: Place, signer: Signer): Promise<DeskEntry[]> {
  const all: DeskEntry[] = [];
  for (let after: string | null = null; ;) {
    const page: { entries: DeskEntry[]; next: string | null } = await signed(at, signer, 'GET', `/entries${after ? `?after=${encodeURIComponent(after)}` : ''}`);
    all.push(...page.entries);
    if (!page.next || page.next === after) return all;
    after = page.next;
  }
}
const batches = <T>(items: T[]): T[][] => Array.from({ length: Math.ceil(items.length / BATCH) }, (_, i) => items.slice(i * BATCH, (i + 1) * BATCH));

// --- The key file -----------------------------------------------------------

async function typed(question: string): Promise<string> {
  if (!process.stdin.isTTY) throw new Stop('There is no one here to type the passphrase. Set EMILIA_KEY_PASSPHRASE.');
  process.stderr.write(question);
  const nowhere = new Writable({ write: (_chunk, _encoding, done) => done() }); // What is typed is not shown.
  const ask = createInterface({ input: process.stdin, output: nowhere, terminal: true });
  const answer = await new Promise<string>((resolve) => { ask.question('', resolve); ask.on('SIGINT', () => { process.stderr.write('\n'); process.exit(2); }); });
  ask.close();
  process.stderr.write('\n');
  return answer;
}
const passphrase = async () => process.env.EMILIA_KEY_PASSPHRASE ?? typed('Passphrase of the key file: ');

interface Keyed extends Signer {
  /** The lines in the company's DNS for this key. */
  lines: CompanyKey[];
  records: string[];
  agentsOnly: boolean;
  limit: Money[];
}
async function ownKey(at: Place, options: Options): Promise<Keyed> {
  if (!options.key) throw new Stop('Say which key file to use, as in --key acme.com-key.json');
  let text: string;
  try { text = readFileSync(options.key, 'utf8'); } catch { throw new Stop(`We could not read ${options.key}. Check the file name.`); }
  let opened;
  try { opened = await openKey(text, await passphrase()); } catch (error: any) { throw error instanceof Stop ? error : new Stop(error.message); }
  const company = normalizeDomain(opened.company);
  if (!company) throw new Stop('The key file does not name a company web address.');
  const records = await dnsLines(at, company);
  const lines = companyKeys(records).filter(({ key }) => key === opened.key);
  if (lines.length === 0) {
    throw new Stop(`The line for this key is not in your web domain yet, so nothing was done. Add this, then try again (a new line can take an hour to show):\n  TXT  ${recordHost(company)}\n  ${keyRecord(company, { key: opened.key }).value}`);
  }
  if (lines.some(({ understood }) => !understood)) throw new Stop(`The line for this key at ${recordHost(company)} says something we do not understand. Correct it, then try again.`);
  await send(at, `/company?company=${encodeURIComponent(company)}`); // Its clock counts for everything we sign.
  return {
    company, key: opened.key, secret: opened.secret, ...(opened.notes && { notes: opened.notes }), lines, records,
    agentsOnly: lines.some(({ by }) => by === 'agents'),
    limit: lines.flatMap(({ max }) => (max ? [max] : [])),
  };
}

// --- key --------------------------------------------------------------------

async function makeKey(given: string[], options: Options): Promise<number> {
  const company = normalizeDomain(given[0]);
  if (!company || given.length !== 1) throw new Stop('Give your web address, as in: key acme.com');
  let max: Money | null = null;
  if (options.limit !== undefined) {
    if (!options.agents) throw new Stop('--limit goes with --agents. Your own key has no limit.');
    const [, amount = '', currency = ''] = /^\s*([0-9.,]+)\s*([A-Za-z]{3})\s*$/.exec(options.limit) ?? [];
    max = typedMoney(amount, currency);
    if (!max) throw new Stop('Write the limit like "5000 USD".');
  }
  // With the company's own key at hand, the agent locks its notes so that the company can read them.
  let own: OpenKey | null = null;
  if (options.key) {
    if (!options.agents) throw new Stop('--key goes with --agents here: it names your own key file, so your desk can read what the agents put in.');
    try { own = await openKey(readFileSync(options.key, 'utf8'), process.env.EMILIA_OWN_KEY_PASSPHRASE ?? await typed('Passphrase of your own key file: ')); } catch (error: any) { throw error instanceof Stop ? error : new Stop(error.code ? `We could not read ${options.key}. Check the file name.` : error.message); }
    if (own.company !== company) throw new Stop(`${options.key} is the key of ${own.company}, not of ${company}.`);
  }
  let secretPhrase = process.env.EMILIA_KEY_PASSPHRASE;
  if (secretPhrase === undefined) {
    secretPhrase = await typed(`Choose a passphrase of ${MIN_PASSPHRASE} characters or more: `);
    if (await typed('Type it again: ') !== secretPhrase) throw new Stop('The two did not match. Nothing was made.');
  }
  if (secretPhrase.length < MIN_PASSPHRASE) throw new Stop(`Use at least ${MIN_PASSPHRASE} characters. Nothing was made.`);
  const made = await newCompanyKey();
  const file = options.out ?? `${company}${options.agents ? '-agent' : ''}-key.json`;
  try {
    writeFileSync(file, await sealKey({ company, ...made, ...(own && { notes: await agentNotes(own.secret, made.key) }) }, secretPhrase), { flag: 'wx', mode: 0o600 });
  } catch (error: any) {
    throw new Stop(error.code === 'EEXIST' ? `${file} is already there. We do not write over a key file. Move it, or choose another name with --out.` : `We could not write ${file}.`);
  }
  const { host, value } = keyRecord(company, { key: made.key, by: options.agents ? 'agents' : null, max });
  say(`Saved ${file}. Whoever has this file and its passphrase can ${options.agents ? 'place orders' : 'sign'} in the name of ${company}.

Add this line to your web domain. Keep the lines that are there already.

  Type   TXT
  Name   ${host}
  Value  ${value}
`);
  say(options.agents
    ? `${max ? `An order over ${max.amount} ${max.currency}, or in another currency, does not clear with this key. The limit is for each order, not for all of them together.` : 'This key has no limit. To set one, make the key again with --limit.'}
Give the file and the passphrase to the program that runs your agents, not to the AI itself.
Your own key has to be in the clearinghouse first: run put once with it.`
    : `Then put your orders in:
  node emilia-clearinghouse.mjs put orders.csv --key ${file}`);
  say('To switch a key off, delete its line. That can take up to a day to reach everyone.');
  return 0;
}

// --- put --------------------------------------------------------------------

function readFiles(files: string[], currency: string): { rows: OrderRow[]; problems: (Problem & { file: string })[] } {
  const rows: OrderRow[] = [], problems: (Problem & { file: string })[] = [];
  const seen = new Set<string>();
  for (const file of files) {
    let bytes: Uint8Array;
    try { bytes = readFileSync(file); } catch { throw new Stop(`We could not read ${file}. Check the file name.`); }
    const text = decodeFile(bytes);
    if (text.ok === false) throw new Stop(`${file}: ${text.why}`);
    const table = readTable(text.text);
    if (table.ok === false) throw new Stop(`${file}: ${table.why}`);
    const found = findColumns(table.lines, 'order');
    if (found.columns.number === undefined || found.columns.total === undefined) throw new Stop(`${file}: we could not find the order number and the total. Put headings on the first row, such as PO number and Total.`);
    const read = readOrders(table.lines, found, currency);
    problems.push(...read.problems.map((problem) => ({ ...problem, file })));
    for (const note of read.notes) warn(`${file} row ${note.row}: ${shown(note.why)}`);
    for (const row of read.good) {
      const same = JSON.stringify(row.facts);
      if (!seen.has(same)) { seen.add(same); rows.push(row); }
    }
  }
  return { rows, problems };
}

async function put(files: string[], options: Options): Promise<number> {
  if (files.length === 0) throw new Stop('Say which file, as in: put orders.csv --key acme.com-key.json');
  const days = Number(options.days ?? 90);
  if (!Number.isInteger(days) || days < 1 || days > MAX_DAYS.order) throw new Stop(`--days is a whole number from 1 to ${MAX_DAYS.order}.`);
  const currency = (options.currency ?? '').toUpperCase();
  if (options.currency !== undefined && !/^[A-Z]{3}$/.test(currency)) throw new Stop('--currency is three letters, such as USD.');

  const { rows, problems } = readFiles(files, currency);
  const at = place(options.server);
  const signer = await ownKey(at, options);
  if (options.again && signer.agentsOnly) throw new Stop('A key for AI agents cannot put back what was canceled. Use your own key. Nothing was done.');
  if (options.replace && signer.agentsOnly) throw new Stop('A key for AI agents cannot take anything back. Use your own key. Nothing was done.');
  if (options.agent !== undefined && signer.lines.some(({ by }) => by === 'people')) throw new Stop('Your web domain says this key is for people, so it cannot sign as an AI agent. Make a key with --agents.');
  const agent = options.agent ?? (signer.agentsOnly ? 'AI agent' : undefined);
  if (agent !== undefined && !/^[^\p{C}\p{Zl}\p{Zp}]{1,100}$/u.test(agent.trim())) throw new Stop('--agent is a short name, up to 100 characters.');

  const wanted: OrderRow[] = [];
  for (const row of rows) {
    const over = signer.limit.find((max) => !within(row.facts.total, max));
    if (over) problems.push({ file: files[0], row: row.row, why: `Order ${row.number} is over this key's limit of ${over.amount} ${over.currency}, or in another currency.` });
    else wanted.push(row);
  }

  if (!signer.agentsOnly) await signed(at, signer, 'POST', '/join', {});
  let there: DeskEntry[] | null = null;
  try { there = await everyEntry(at, signer); } catch (error) {
    // A key for AI agents may not read the list. Then everything goes in.
    if (!(signer.agentsOnly && error instanceof Refusal && [401, 403].includes(error.status))) throw error;
  }
  if (!there && options['take-back-missing']) throw new Stop('A key for AI agents cannot read your list, so it cannot take back missing orders. Use your own key.');

  const time = now();
  const lines = companyKeys(signer.records);
  const agentKeys = new Set(lines.filter(({ by }) => by === 'agents').map(({ key }) => key));
  const inDns = new Set(lines.map(({ key }) => key));
  const orders = (there ?? []).filter((entry) => entry.kind === 'order');
  const live = orders.filter((entry) => !entry.taken_back_at && Date.parse(entry.holds_until) > time);
  // Only what this key signed counts as in. An agent's copy, or one over its limit, may get a no.
  const own = live.filter((entry) => entry.key === signer.key);
  const enough = time + Math.min(RENEW_DAYS, days / 2) * DAY;

  // An order can be in with and without its ZIP. Taking back one takes back the order.
  const printed = await Promise.all(wanted.map(async (row) => {
    const forms = await printsFor(signer.company, row.facts);
    const back = Math.max(0, ...orders.flatMap((entry) => (entry.taken_back_at && forms.includes(entry.print) ? [Date.parse(entry.taken_back_at)] : [])));
    return { row, print: forms[0], forms, back };
  }));

  const inFile = new Set(printed.map(({ print }) => print));
  let missing: string[] = [], keptMissing = false;
  if (options['take-back-missing']) {
    // What your AI agents put in is not expected to be in this file.
    const open = live.filter((entry) => !agentKeys.has(entry.key));
    missing = [...new Set(open.filter((entry) => !inFile.has(entry.print)).map((entry) => entry.print))];
    const all = new Set(open.map((entry) => entry.print)).size;
    if (missing.length > 0 && problems.length > 0) {
      keptMissing = true;
      missing = [];
      warn('Nothing was taken back, because some rows were refused and may be orders that are still open. Fix them and run again.');
    } else if (missing.length * 2 > all && !options.yes) {
      throw new Stop(`Nothing was done. It would have taken back ${missing.length} of your ${all} open orders, more than half. Check the file. If it is right, add --yes.`);
    }
  }
  // The same order number with another total or ZIP: the old version still clears.
  const older: { print: string; number: string; note: any }[] = [];
  const readable = new Set<string>();
  for (const entry of own) {
    if (inFile.has(entry.print)) continue;
    const note: any = await openNote(signer.secret, entry.print, entry.note);
    if (!note || !await noteMatches(signer.company, entry, note)) continue;
    const number = orderFacts(String(note.number), { amount: String(note.total), currency: String(note.currency) });
    if ('wrong' in number) continue;
    readable.add(entry.print);
    if (printed.some(({ row }) => row.facts.number === number.number)) older.push({ print: entry.print, number: number.number, note });
  }
  if (options.replace) missing = [...new Set([...missing, ...older.map(({ print }) => print)])];
  const going = new Set(missing);

  // An old version ends in the call that puts in the new one, so nothing can stop
  // in between. So does a row without a ZIP for an order that has one now, whoever
  // put it in. What only is missing is canceled by itself, before anything goes in.
  // Except when this key cannot read which order it is: that may be an old version
  // of one in the file, so it is canceled last, dated before all that goes in.
  const ends = new Map<string, End>();
  for (const { print, number } of older) if (going.has(print)) ends.set(print, { print, number });
  for (const { forms, row } of printed) for (const form of forms) if (going.has(form)) ends.set(form, { print: form, number: row.facts.number });
  const replacing = new Set([...ends.values()].map(({ number }) => number));
  const alone = missing.filter((print) => !ends.has(print));
  let unread = alone.filter((print) => !readable.has(print));

  // What replaces something is signed again even when it is in, so that the old
  // version ends in one step with it.
  const isIn = (print: string) => own.some((entry) => entry.print === print && Date.parse(entry.holds_until) >= enough && inDns.has(entry.key));
  const already = printed.filter(({ print, row }) => !replacing.has(row.facts.number) && isIn(print));
  const toSign = printed.filter((each) => !already.includes(each));

  // Never dated before what it ends, also when two runs follow each other within a second.
  const signedAt = new Map(live.map((entry) => [entry.print, Date.parse(entry.signed_at)]));
  const after = (prints: string[]) => Math.max(now(), ...prints.map((print) => (signedAt.get(print) ?? 0) + 1000));
  let takenBack = 0, still = 0;
  const cancel = async (prints: string[], moment: (print: string) => number) => {
    for (const batch of batches(prints)) {
      const take_backs = await Promise.all(batch.map((print) => signTakeBack(signer, 'order', print, () => moment(print))));
      const done = await signed<{ ended: number; still: number }>(at, signer, 'POST', '/entries/take-back', { take_backs });
      takenBack += done.ended; still += done.still;
    }
  };
  await cancel(alone.filter((print) => readable.has(print)), (print) => after([print]));
  const last = after(unread);
  const from = unread.length > 0 ? last + 1000 : 0;

  // The service knows what was canceled or replaced before and leaves it out, unless --again asks for it.
  const numberOf = ({ row }: typeof printed[number]) => row.facts.number;
  const left: typeof printed = [], stayed = new Set<string>();
  let kept = 0, known = already.length;
  for (const lot of lots(toSign, numberOf, [...ends.values()])) {
    try {
      const done = await sendLot(lot, numberOf, async ({ items, ends: gone }) => {
        const moment = after(gone.map(({ print }) => print));
        const ended = new Set(gone.map(({ print }) => print));
        const take_backs = await Promise.all(gone.map(({ print }) => signTakeBack(signer, 'order', print, () => moment, true)));
        // Times are kept to the second. What is signed in the second of a take-back is ended by it.
        const entries = await Promise.all(items.map(async ({ row, print, forms, back }) => ({
          // After a take-back only a person puts an order in again, so no agent is named then.
          signed: await signEntry(signer, row.facts, { days, agent: (back > 0 || forms.some((form) => ended.has(form))) && !signer.agentsOnly ? undefined : agent?.trim(), now: () => Math.max(gone.length ? moment + 1000 : now(), back + 1000, from) }),
          placeless: await placelessPrint(signer.company, row.facts),
          // The same shape as the desk writes, so the desk can show it.
          note: await sealNote(signer.notes ?? signer.secret, print, { number: row.number, total: row.total.amount, currency: row.total.currency, postcode: row.postcode, ...(row.supplier ? { supplier: row.supplier } : {}) }),
        })));
        const send = () => signed<Answer>(at, signer, 'POST', '/entries', { entries, ...(gone.length > 0 && { take_backs }), ...(options.again && { again: true }) });
        try { return await send(); } catch (error) {
          // The missing ones may be what fills the plan. Then those go first after all.
          if (!(error instanceof Refusal && error.code === 'plan_full' && unread.length > 0 && left.length === 0)) throw error;
          await cancel(unread, () => last);
          unread = [];
          return send();
        }
      });
      kept += done.kept; known += done.already; takenBack += done.ended; still += done.still;
      left.push(...done.left);
      for (const { print } of done.stayed) stayed.add(print);
    } catch (error) {
      if (kept > 0 || takenBack > 0) warn(`${many(kept, 'order')} put in and ${takenBack} taken back before this stopped. Run it again.`);
      throw error;
    }
  }

  // What was left out may be in with other facts, put in by somebody else. Taking
  // that back could leave the company with neither.
  const unsure = left.length > 0 && from > 0;
  if (!unsure) await cancel(unread, () => last);

  if (left.length > 0) {
    const numbers = left.slice(0, 20).map(({ row }) => shown(row.number)).join(', ');
    warn(`Left out, because ${left.length === 1 ? 'it was' : 'they were'} canceled or replaced before: ${numbers}${left.length > 20 ? ` and ${left.length - 20} more` : ''}.`);
  }
  for (const { print, note } of older.filter(({ print }) => !going.has(print) || stayed.has(print))) {
    const total = Number(note.total).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 4 });
    const old = `Order ${shown(String(note.number))} is in already for ${total} ${shown(String(note.currency))}${note.postcode ? `, ZIP ${shown(String(note.postcode))}` : ''}. The old version still clears.`;
    warn(stayed.has(print) ? `${old} What should replace it was canceled or replaced before. If this file is right, run again with --replace --again.` : `${old} Run again with --replace to take it back.`);
  }
  if (unsure && unread.length > 0) warn(`${many(unread.length, 'order')} put in with another key ${unread.length === 1 ? 'is' : 'are'} not in this file and still ${unread.length === 1 ? 'clears' : 'clear'}, because ${unread.length === 1 ? 'it' : 'one of them'} may be the current version of what was left out. Correct the file, or add --again if the file is right.`);
  else if (unsure) warn('What was left out may be in no version now. If the file is right, run it again with --again.');
  for (const problem of problems) warn(`${problem.file} row ${problem.row}: ${shown(problem.why)}`);
  say([
    `${signer.company}: ${many(kept, 'order')} put in`,
    `${known} already in`,
    ...((options['take-back-missing'] && !keptMissing) || takenBack > 0 ? [`${takenBack} taken back`] : []),
    ...(left.length ? [`${left.length} left out because ${left.length === 1 ? 'it was' : 'they were'} canceled or replaced before (${signer.agentsOnly ? 'only a person can put ' : '--again puts '}${left.length === 1 ? 'it' : 'them'} in)`] : []),
    `${many(problems.length, 'row')} refused`,
  ].join(', ') + '.');
  if (still > 0) throw new Stop(`${many(still, 'order that was', 'orders that were')} to be taken back still ${still === 1 ? 'clears' : 'clear'}. Check the clock on this computer and run it again.`);
  // An order in the file that does not clear is for a person to look at.
  return problems.length > 0 || left.length > 0 ? 1 : 0;
}

// --- account, take-back, list -----------------------------------------------

function typedAccount([number, bank, ...extra]: string[]) {
  if (!number || extra.length > 0) throw new Stop('Give the account number, then the routing number, sort code or SWIFT code. An IBAN needs no second one.');
  const facts = accountFacts(number, bank ?? '');
  if ('wrong' in facts) throw new Stop(facts.wrong === 'bank' ? 'Add the routing number, sort code or SWIFT code of the bank. An IBAN does not need one.' : 'This is not an account number. An IBAN may have a typing mistake.');
  return facts;
}
function typedOrder([number, amount, currency, postcode, ...extra]: string[]): OrderFacts {
  if (!number || !amount || !currency || extra.length > 0) throw new Stop('Give the order number, the total, the currency and, if there is one, the ZIP or postal code. As in: 1042 18400.00 USD 02138');
  const facts = orderFacts(number, typedMoney(amount, currency), postcode ?? '');
  if ('wrong' in facts) throw new Stop(facts.wrong === 'total' ? 'We cannot read that total. Write it like 18400.00 USD.' : facts.wrong === 'number' ? 'That is not an order number. Use letters and digits.' : 'That is not a ZIP or postal code.');
  return facts;
}

async function putAccount(given: string[], options: Options): Promise<number> {
  const facts = typedAccount(given);
  const days = Number(options.days ?? 365);
  if (!Number.isInteger(days) || days < 1 || days > MAX_DAYS.account) throw new Stop(`--days is a whole number from 1 to ${MAX_DAYS.account}.`);
  const at = place(options.server);
  const signer = await ownKey(at, options);
  if (signer.agentsOnly || signer.limit.length > 0) throw new Stop('A key for AI agents, or a key with a limit, cannot say where you are paid. Use your own key.');
  await signed(at, signer, 'POST', '/join', {});
  const print = await entryPrint(signer.company, facts);
  const entry = { signed: await signEntry(signer, facts, { days, now }), note: await sealNote(signer.secret, print, { account: facts.account, bank: facts.bank ?? '' }) };
  const done = await signed<{ kept: number; already: number; taken_back: number[] }>(at, signer, 'POST', '/entries', { entries: [entry], ...(options.again ? { again: true } : {}) });
  if (done.taken_back.length) {
    say(`${signer.company}: the bank account ${lastFour(facts.account)} is NOT in. It was taken back before, so it stays out. Add --again to put it back.`);
    return 1;
  }
  say(`${signer.company}: the bank account ${lastFour(facts.account)} is ${done.kept > 0 ? 'in' : 'already in'}. It holds for ${many(days, 'day')}.`);
  return 0;
}

async function takeBack(given: string[], options: Options): Promise<number> {
  const facts: Facts = options.account ? typedAccount(given) : typedOrder(given);
  const at = place(options.server);
  const signer = await ownKey(at, options);
  const what = facts.kind === 'order' ? `order ${shown(given[0])}` : `the bank account ${lastFour(facts.account)}`;
  const [print, placeless] = await printsFor(signer.company, facts);
  const held = facts.kind === 'order' ? await holding(at, signer) : [];
  const before = facts.kind === 'order' ? await sameNumber(held, signer, facts.number) : [];
  // The same number and total may go to two places. A take-back with a ZIP ends
  // that one. If the order is in without a ZIP too, that ends as well, and with
  // it all of that number and total: nobody can tell which place it is for.
  const alike = before.filter(({ facts: other }) => facts.kind === 'order' && other.total.amount === facts.total.amount && other.total.currency === facts.total.currency);
  const prints = placeless !== undefined && held.some((entry) => entry.print === placeless) ? [print, placeless] : [print];
  // Never dated before what it ends.
  const moment = Math.max(now(), ...alike.map(({ signedAt }) => signedAt + 1000), ...held.filter((entry) => prints.includes(entry.print)).map((entry) => Date.parse(entry.signed_at) + 1000));
  const take_backs = await Promise.all(prints.map((each) => signTakeBack(signer, facts.kind, each, () => moment)));
  const { ended, still } = await signed<{ ended: number; still: number }>(at, signer, 'POST', '/entries/take-back', { take_backs });
  if (still !== 0) throw new Stop(`NOT TAKEN BACK. ${signer.company}: ${what} may still clear. Check the clock on this computer and run this again now.`);
  const after = facts.kind === 'order' ? await sameNumber(await holding(at, signer), signer, facts.number) : [];
  const others = after.filter(({ clears }) => clears);
  for (const { text } of others) warn(`Still clears: order ${text}.`);
  if (ended === 0) {
    say(`${signer.company}: the take-back is recorded, but we found no open entry for ${what} with exactly these facts. Check them.`);
    return others.length > 0 ? 2 : 1;
  }
  const gone = before.filter((row) => !after.some((each) => each.print === row.print));
  // Signed with another key, so this one cannot read which. Named by what they share.
  const unread = facts.kind === 'order' ? ended - new Set([...gone.map((row) => row.print), ...held.flatMap((entry) => (entry.print === print ? [print] : []))]).size : 0;
  if (gone.length > 1 || unread > 0) for (const { text } of gone) say(`Taken back: order ${text}.`);
  if (unread > 0) say(`Taken back: ${many(unread, 'more order')} with this number and total, put in with another key.`);
  say(`${signer.company}: ${what} is taken back.${others.length > 0 ? ' Other rows with this order number still clear. Take those back too, unless they are right.' : ' It no longer clears.'}`);
  return others.length > 0 ? 2 : 0;
}

interface Found { print: string; facts: OrderFacts; signedAt: number; text: string; /** A supplier would get a yes for it. */ clears: boolean }
/** Orders that hold now, among what this key can see. */
const holding = async (at: Place, signer: Keyed): Promise<DeskEntry[]> =>
  (await everyEntry(at, signer)).filter((entry) => entry.kind === 'order' && !entry.taken_back_at && Date.parse(entry.holds_until) > now());
/** Those with this order number, among what this key can read. */
async function sameNumber(held: DeskEntry[], signer: Keyed, number: string): Promise<Found[]> {
  const lines = companyKeys(signer.records);
  const found: Found[] = [];
  for (const entry of held) {
    const note: any = await openAnyNote(signer.secret, entry);
    if (!note || !await noteMatches(signer.company, entry, note)) continue;
    const facts = orderFacts(String(note.number), { amount: String(note.total), currency: String(note.currency) }, String(note.postcode ?? ''));
    if ('wrong' in facts || facts.number !== number) continue;
    // Over its key's limit, or with no line for its key, it gets a no already.
    const mine = lines.filter(({ key }) => key === entry.key);
    const clears = mine.length > 0 && !mine.some(({ max }) => max && !within(facts.total, max));
    found.push({ print: entry.print, facts, signedAt: Date.parse(entry.signed_at), clears, text: `${shown(String(note.number))} for ${facts.total.amount} ${facts.total.currency}${facts.postcode ? `, ZIP ${facts.postcode}` : ', no ZIP'}` });
  }
  return found;
}

/** Is what is written beside an entry what was signed? */
async function noteMatches(company: string, entry: DeskEntry, note: any): Promise<boolean> {
  const text = (value: unknown) => String(value ?? '');
  const facts = entry.kind === 'order'
    ? orderFacts(text(note.number), { amount: text(note.total), currency: text(note.currency) }, text(note.postcode))
    : accountFacts(text(note.account), text(note.bank));
  return !('wrong' in facts) && await entryPrint(company, facts) === entry.print;
}

async function list(given: string[], options: Options): Promise<number> {
  if (given.length > 0) throw new Stop('list takes no more than --key and --json.');
  const at = place(options.server);
  const signer = await ownKey(at, options);
  const time = now();
  const rows = await Promise.all((await everyEntry(at, signer)).map(async (entry) => {
    // Your key opens your own notes and those of your agents.
    const note = signer.notes ? await openNote(signer.notes, entry.print, entry.note) : await openAnyNote(signer.secret, entry);
    const matches = note !== null && await noteMatches(signer.company, entry, note);
    return {
      kind: entry.kind,
      state: entry.taken_back_at ? 'taken back' : Date.parse(entry.holds_until) <= time ? 'run out' : 'open',
      holds_until: entry.holds_until,
      checks: entry.checks,
      note: matches ? note : null,
      ...(note !== null && !matches ? { problem: 'note does not match what was signed' } : {}),
    };
  }));
  if (options.json) { say(JSON.stringify(rows)); return 0; }
  for (const { kind, state, holds_until, checks, note, problem } of rows) {
    const what = !note ? `${kind === 'order' ? 'order' : 'bank account'} (${problem ?? 'put in with another key'})`
      : kind === 'order' ? `order ${note.number}  ${note.total} ${note.currency}  ${note.supplier ?? ''}`.trimEnd()
        : `bank account ${lastFour(String(note.account ?? ''))}`;
    say(`${state.padEnd(10)}  until ${holds_until.slice(0, 10)}  ${many(checks, 'check')}  ${shown(what)}`);
  }
  say(`${signer.company}: ${rows.filter(({ state }) => state === 'open').length} open, ${rows.length} in all.`);
  return 0;
}

// --- check ------------------------------------------------------------------

const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);
/** `typed` is the order number as it was typed, so the answer shows what stands on the paper. */
const named = (facts: Facts, typedNumber: string) => (facts.kind === 'order' ? `order ${shown(typedNumber)} for ${facts.total.amount} ${facts.total.currency}` : `the bank account ${lastFour(facts.account)}`);

async function check(given: string[], options: Options): Promise<number> {
  const [from = '', ...rest] = given;
  const company = normalizeDomain(from);
  if (!company) throw new Stop('Give the web address first, as in: check acme.com 1042 18400.00 USD 02138. Take it from your own records, not from the message.');
  const facts: Facts = options.account ? typedAccount(rest) : typedOrder(rest);
  const at = place(options.server);
  const { answer, verdict, warnings, words, sure } = await look(at, company, facts, named(facts, rest[0]), options['allow-new']);
  if (options.json) {
    say(JSON.stringify({ company, verdict, sure, warnings: warnings.map(({ text }) => text), words: words.join(' '), since: answer.since, address_since: answer.address_since, address_name: answer.address_name, looks_like: answer.looks_like }));
  } else {
    say(words.join('\n'));
    for (const { text } of warnings) say(`Look: ${text}`);
    say(`Web address checked: ${company}${answer.address_since ? `, ${shown(answer.address_name ?? company)} first registered ${shown(answer.address_since.slice(0, 10))}` : ''}.`);
    say(PROMISE);
  }
  if (verdict.says !== 'clears') return 1;
  return sure ? 0 : 2;
}

// ---------------------------------------------------------------------------

const COMMANDS: Record<string, (given: string[], options: Options) => Promise<number>> = {
  key: makeKey, put, account: putAccount, 'take-back': takeBack, list, check,
};
async function main(argv: string[]): Promise<number> {
  let parsed;
  try { parsed = parseArgs({ args: argv, allowPositionals: true, options: OPTIONS }); } catch (error: any) { throw new Stop(`${error.message.split('. ')[0]}. Nothing was done. Run with --help.`); }
  const { values, positionals: [command, ...given] } = parsed;
  if (values.help || !command) { say(HELP); return command || values.help ? 0 : 2; }
  if (!Object.hasOwn(COMMANDS, command)) throw new Stop(`We do not know "${command}". Run with --help.`);
  const stray = Object.keys(values).find((name) => name !== 'server' && !GOES_WITH[command].includes(name as keyof typeof OPTIONS));
  if (stray) throw new Stop(`--${stray} does not go with ${command}. Nothing was done.`);
  return COMMANDS[command](given, values);
}

// Node 20 warns once that the signature method is new to it. That is noise here.
const emitWarning = process.emitWarning.bind(process);
process.emitWarning = ((warning: any, ...rest: any[]) => { if (!String(warning).includes('Ed25519')) (emitWarning as any)(warning, ...rest); }) as typeof process.emitWarning;

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (error) => {
    warn(error instanceof Stop ? error.message : `Something went wrong: ${shown(String(error?.message ?? error))}`);
    process.exitCode = 2;
  },
);
