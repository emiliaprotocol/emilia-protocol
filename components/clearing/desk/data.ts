// SPDX-License-Identifier: Apache-2.0
// What the desk reads and sends. Everything is signed, and every note is locked
// and opened here, so the service never sees an order or an account number.
import { clock, signedCall, type DeskEntry } from '@/lib/clearing/client';
import { companyKeys } from '@/lib/exchange/commitment';
import { lots, sendLot, type Answer, type End as Replaced } from '@/lib/clearing/replace';
import { placelessPrint } from '@/lib/clearing/verdict';
import { accountFacts, entryPrint, openAnyNote, orderFacts, sealNote, signEntry, signTakeBack, type Facts, type Kind, type OrderFacts, type Signer } from '@/lib/clearing/entry';

export const BATCH = 200;
/** `said` is the note of the company or its agent. It is null when another key locked it, or when it `lies`: it does not match what was signed. */
export interface Row extends DeskEntry { said: Record<string, any> | null; lies?: boolean }

/** What a note says was signed. Null when it is not shaped like a note. An agent writes its own, so nothing in it is taken on trust. */
export function noteFacts(kind: Kind, said: any): Facts | null {
  if (typeof said !== 'object' || said === null) return null;
  const names = kind === 'order' ? ['number', 'total', 'currency', 'postcode', 'supplier'] : ['account', 'bank', 'name'];
  if (names.some((name) => said[name] !== undefined && (typeof said[name] !== 'string' || said[name].length > 200))) return null;
  const facts = kind === 'order'
    ? orderFacts(said.number ?? '', { amount: said.total ?? '', currency: said.currency ?? '' }, said.postcode ?? '')
    : accountFacts(said.account ?? '', said.bank ?? '');
  return 'wrong' in facts ? null : facts;
}

export async function readRow(signer: Signer, entry: DeskEntry): Promise<Row> {
  const said = await openAnyNote(signer.secret, entry);
  if (said === null) return { ...entry, said: null };
  const facts = noteFacts(entry.kind, said);
  return facts && await entryPrint(signer.company, facts) === entry.print ? { ...entry, said } : { ...entry, said: null, lies: true };
}

export async function loadEntries(signer: Signer, atLeast: number, after: string | null = null): Promise<{ rows: Row[]; next: string | null }> {
  const rows: Row[] = [];
  let next = after;
  do {
    const page: { entries: DeskEntry[]; next: string | null } = await signedCall(signer, 'GET', `/entries${next ? `?after=${encodeURIComponent(next)}` : ''}`);
    rows.push(...await Promise.all(page.entries.map((entry) => readRow(signer, entry))));
    next = page.next;
  } while (next && rows.length < atLeast);
  return { rows, next };
}

export interface Item { facts: Facts; note: Record<string, unknown> }
/** `takenBack`: canceled or replaced before, so the service left them out. `ended`: old versions that these replaced. */
export interface Sent { kept: number; already: number; takenBack: Item[]; ended: number }
interface End { kind: Kind; print: string; after: number }
export class Stopped extends Error { constructor(message: string, public readonly code: string | undefined, public readonly done: Sent) { super(message); } }
const numberOf = ({ facts }: Item): string | null => (facts.kind === 'order' ? facts.number : null);

/**
 * Signs and sends in lots of 200, so a long list shows how far it is. `again`
 * puts in what was ended before: only after a person was asked about exactly
 * those. `old` are versions that these replace: they end in the same call.
 */
export async function putIn(signer: Signer, items: Item[], days: number, onProgress: (done: number) => void = () => undefined, { again = false, old = [] as OldVersion[] } = {}): Promise<Sent> {
  const done: Sent = { kept: 0, already: 0, takenBack: [], ended: 0 };
  const stay = new Set(old.length ? await Promise.all(items.map(({ facts }) => entryPrint(signer.company, facts))) : []);
  // What goes in now is never on the list of what ends.
  const ends = old.flatMap((version): (Replaced & { signed: number })[] => {
    const number = factsOf(version.row)?.number;
    return number === undefined || stay.has(version.row.print) ? [] : [{ number, print: version.row.print, signed: Date.parse(version.row.signed_at) }];
  });
  let sent = 0;
  for (const lot of lots(items, numberOf, ends)) {
    try {
      const out = await sendLot(lot, numberOf, async (part) => {
        const at = Math.max(clock(), ...part.ends.map(({ signed }) => signed + 1000));
        const take_backs = await Promise.all(part.ends.map(({ print }) => signTakeBack(signer, 'order', print, () => at, true)));
        const now = () => (part.ends.length ? at + 1000 : clock());
        const entries = await Promise.all(part.items.map(async ({ facts, note }) => ({
          signed: await signEntry(signer, facts, { days, now }), placeless: await placelessPrint(signer.company, facts),
          note: await sealNote(signer.secret, await entryPrint(signer.company, facts), note),
        })));
        return signedCall<Answer>(signer, 'POST', '/entries', { entries, ...(take_backs.length ? { take_backs } : {}), ...(again ? { again: true } : {}) });
      });
      done.kept += out.kept; done.already += out.already; done.ended += out.ended;
      done.takenBack.push(...out.left);
    } catch (error) {
      throw new Stopped((error as Error).message, (error as { code?: string }).code, done);
    }
    onProgress(sent += lot.items.length);
  }
  return done;
}

export class StillClears extends Error { constructor(public readonly still: number) { super('still clears'); } }

/** The same order number and the same total: one order, or parts of one that go to two places. */
const sameCore = (a: OrderFacts, b: OrderFacts): boolean => a.number === b.number && a.total.amount === b.total.amount && a.total.currency === b.total.currency;
/** Is this order in without a ZIP too? Then nobody can tell which place that row is for. */
const inWithoutPlace = (facts: OrderFacts, all: Row[], now: number): boolean =>
  !facts.postcode || all.some((row) => { const other = factsOf(row); return other !== null && !other.postcode && sameCore(facts, other) && stateOf(row, now) === 'holds'; });

/**
 * Every fingerprint that has to be taken back so the chosen rows stop clearing.
 * An order with a ZIP ends by itself: the same number and total may go to
 * another place too, and that one goes on. If it is in without a ZIP as well,
 * that row ends too, and with it all of that number and total. `after` is when
 * the newest of what it ends was signed.
 */
export async function takeBackList(company: string, chosen: Row[], all: Row[] = chosen, now = clock()): Promise<End[]> {
  const list = new Map<string, End>();
  const add = (kind: Kind, print: string, rows: Row[]) => list.set(print, { kind, print, after: Math.max(list.get(print)?.after ?? 0, ...rows.map((row) => Date.parse(row.signed_at))) });
  for (const row of chosen) {
    add(row.kind, row.print, [row]);
    const facts = factsOf(row);
    if (!facts || !inWithoutPlace(facts, all, now)) continue;
    add('order', await entryPrint(company, { ...facts, postcode: null }), [row, ...all.filter((other) => { const same = factsOf(other); return same !== null && sameCore(facts, same); })]);
  }
  return [...list.values()];
}

/** Answers how many ended besides the chosen ones and those that sameNumber() calls tied: rows this key cannot read, or that the desk has not loaded. */
export async function takeBack(signer: Signer, chosen: Row[], all: Row[] = chosen, onProgress: (done: number, of: number) => void = () => undefined): Promise<number> {
  const list = await takeBackList(signer.company, chosen, all);
  const named = new Set([...chosen.filter((row) => stateOf(row) === 'holds'), ...sameNumber(chosen, all).tied].map(({ kind, print }) => `${kind} ${print}`)).size;
  let still = 0, ended = 0;
  for (let from = 0; from < list.length; from += BATCH) {
    // Never earlier than what it ends, whatever this computer's clock says.
    const take_backs = await Promise.all(list.slice(from, from + BATCH).map(({ kind, print, after }) => signTakeBack(signer, kind, print, () => Math.max(clock(), after + 1000))));
    const answer = await signedCall<{ ended: number; still?: number }>(signer, 'POST', '/entries/take-back', { take_backs });
    still += answer.still ?? 0; ended += answer.ended;
    onProgress(Math.min(from + BATCH, list.length), list.length);
  }
  if (still > 0) throw new StillClears(still);
  return Math.max(0, ended - named);
}

export const factsOf = (row: Row): OrderFacts | null => {
  const facts = row.kind === 'order' ? noteFacts('order', row.said) : null;
  return facts?.kind === 'order' ? facts : null;
};

/** Orders that hold now under the same number as a chosen one. `tied` stop with it whatever is chosen: see takeBackList. */
export function sameNumber(chosen: Row[], all: Row[], now = clock()): { tied: Row[]; other: Row[] } {
  const taken = chosen.flatMap((row) => factsOf(row) ?? []);
  const found = { tied: [] as Row[], other: [] as Row[] };
  for (const row of all) {
    const facts = factsOf(row);
    if (!facts || stateOf(row, now) !== 'holds' || chosen.some((each) => each.id === row.id)) continue;
    const same = taken.filter((each) => each.number === facts.number);
    if (same.length === 0) continue;
    found[same.some((each) => sameCore(each, facts) && inWithoutPlace(each, all, now)) ? 'tied' : 'other'].push(row);
  }
  return found;
}

export interface OldVersion { row: Row; number: string }
/** Orders that hold now under a number that is being put in with another total or ZIP. */
export async function oldVersions(company: string, items: Item[], all: Row[], now = clock()): Promise<OldVersion[]> {
  const numbers = new Set(items.flatMap(({ facts }) => (facts.kind === 'order' ? [facts.number] : [])));
  const prints = new Set(await Promise.all(items.map(({ facts }) => entryPrint(company, facts))));
  return all.flatMap((row) => {
    const facts = factsOf(row);
    return facts && numbers.has(facts.number) && !prints.has(row.print) && stateOf(row, now) === 'holds' ? [{ row, number: String(row.said!.number) }] : [];
  });
}

export type State = 'holds' | 'back' | 'over';
export const stateOf = (row: Pick<DeskEntry, 'taken_back_at' | 'holds_until'>, now = clock()): State =>
  (row.taken_back_at ? 'back' : Date.parse(row.holds_until) <= now ? 'over' : 'holds');

/** The keys that the web domain shows for AI agents only, other than the company's own. */
export function agentKeys(lines: string[], own: string): Set<string> {
  const shown = companyKeys(lines);
  return new Set(shown.filter(({ key }) => key !== own && shown.every((line) => line.key !== key || line.by === 'agents')).map(({ key }) => key));
}

/** One row for each order or account: the newest signature speaks. Rows come newest first. */
export function onePerThing(rows: Row[], now = clock()): Row[] {
  const seen = new Map<string, Row>();
  for (const row of rows) {
    const key = `${row.kind} ${row.print}`;
    const had = seen.get(key);
    if (!had || (stateOf(had, now) !== 'holds' && stateOf(row, now) === 'holds')) seen.set(key, row);
  }
  // Rows of one upload are signed within a minute. Those go by number.
  return [...seen.values()].sort((a, b) => b.signed_at.slice(0, 16).localeCompare(a.signed_at.slice(0, 16)) || String(a.said?.number ?? '').localeCompare(String(b.said?.number ?? ''), 'en', { numeric: true }));
}
/**
 * The same order as it stands in the note, to sign it again. Null when another
 * key put it in, since this key must never sign for that one, or when the note
 * does not match what was signed.
 */
export async function sameAgain(signer: { company: string; key: string }, row: Row): Promise<Item | null> {
  const said = row.said;
  if (row.key !== signer.key || row.kind !== 'order' || !said) return null;
  const facts = orderFacts(String(said.number ?? ''), { amount: String(said.total ?? ''), currency: String(said.currency ?? '') }, String(said.postcode ?? ''));
  return 'wrong' in facts || await entryPrint(signer.company, facts) !== row.print ? null : { facts, note: said };
}
export const endingSoon = (rows: Row[], now = clock()): Row[] =>
  rows.filter((row) => row.kind === 'order' && stateOf(row, now) === 'holds' && Date.parse(row.holds_until) - now <= 7 * 86_400_000);

/** A key line in the web domain, and whether the company should look at it. */
export interface KeyLine { key: string; who: 'own' | 'agent' | 'other'; limit: { amount: string; currency: string } | null; since: string | null; warn: boolean }
export const NEW_KEY_DAYS = 14;
export function keyLines(lines: string[], own: string, seen: { key: string; first_seen: string }[], now = clock()): KeyLine[] {
  const shown = companyKeys(lines);
  return [...new Set(shown.map(({ key }) => key))].map((key) => {
    const about = shown.filter((line) => line.key === key);
    const who = key === own ? 'own' : about.every((line) => line.understood && line.by === 'agents') ? 'agent' : 'other';
    const since = seen.find((each) => each.key === key)?.first_seen ?? null;
    const fresh = since !== null && now - Date.parse(since) < NEW_KEY_DAYS * 86_400_000;
    return { key, who, limit: about.find((line) => line.max)?.max ?? null, since, warn: who === 'other' || (who === 'agent' && fresh) };
  });
}
