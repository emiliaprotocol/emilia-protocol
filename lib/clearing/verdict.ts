// SPDX-License-Identifier: Apache-2.0
/**
 * What the service answers about one order or bank account, and what the person
 * who asked should do. The person's own computer decides, from the company's
 * signature and the key in its DNS, which that computer looks up itself. We
 * could still hide an entry or a take-back, but not make up an entry.
 */
import { entryPrint, readEntry, saidTakeBack, type Entry, type Facts, type Kind, type OrderFacts, type TakeBack } from './entry.js';

/** The answer of GET /api/v1/clearing/company, about a company and nothing else. */
export interface CompanyAnswer {
  company: string;
  /** The key lines in its own DNS, as they stand there. */
  keys: string[];
  /** What it says, in its own DNS, about orders that it did not sign. */
  rule: 'all' | 'agents' | null;
  /** Since when it is in the clearinghouse. Null when it is not. */
  since: string | null;
  /** Whether it has entries of a kind that hold now. */
  has: { order: boolean; account: boolean };
  /** When a web address was first registered, if the registry says so, and which one: this very one, or acme.com for orders.acme.com. */
  address_since: string | null;
  address_name: string | null;
  /** Companies here whose web address looks like this one. */
  looks_like: string[];
  /** The real address this one is built to copy, when that address exists. */
  stands_for?: string | null;
  /** The organization this address poses as lists it as a fake. */
  listed_fake?: { address: string; real: string; name: string; source: string; read: string; verify: string | null } | null;
  /** This is the organization's own address, and it has a notice about fakes. */
  notice?: { real: string; name: string; source: string; read: string; verify: string | null; fakes: number } | null;
}
/** What we hold for one of the fingerprints. The dates are ours, since a signer writes its own. */
export interface HeldEntry { signed: string; taken_back: string | null; /** When it first came in. */ put_in: string; /** When we first saw the key that signed it. */ key_since: string | null }
/** The answer of POST /api/v1/clearing/check: the same, and what we hold for the fingerprints. */
export interface CheckAnswer extends CompanyAnswer { entries: HeldEntry[]; /** Every take-back for them, also one without an entry. */ take_backs: string[] }

export type Verdict =
  | { says: 'clears'; entry: Entry; /** The company did not say where this order goes. */ addressOpen: boolean; putIn: number; keySince: number | null }
  /** `replaced` when the company put another version in its place, and did not cancel it since. */
  | { says: 'taken_back'; at: number; replaced: boolean }
  | { says: 'ran_out'; at: number }
  /** The company is here, and did not sign this. `firm` when it also says that it answers for nothing else. */
  | { says: 'does_not_clear'; firm: boolean }
  /** The company is here and has put in nothing of this kind, so a no says nothing about this one. */
  | { says: 'nothing_in' }
  | { says: 'not_here' };

const withoutPlace = (facts: OrderFacts): OrderFacts => ({ ...facts, postcode: null });
/** Sent beside an order, so that taking it back without its address ends this one too. */
export const placelessPrint = (company: string, facts: Facts): Promise<string> => entryPrint(company, facts.kind === 'order' && !('destination' in facts) ? withoutPlace(facts) : facts);
/** The fingerprints to ask for. A company may have left out where the order goes, so that is asked too. */
export async function printsFor(company: string, facts: Facts): Promise<string[]> {
  const every: Facts[] = facts.kind === 'order' && !('destination' in facts) && facts.postcode ? [facts, withoutPlace(facts)] : [facts];
  return Promise.all(every.map((each) => entryPrint(company, each)));
}

/** The take-backs among these answers that are about what was asked. */
export const endsOf = (answer: Pick<CheckAnswer, 'entries' | 'take_backs'>, from: string, kind: Kind, prints: string[]): TakeBack[] =>
  [...answer.take_backs, ...answer.entries.flatMap(({ taken_back: ended }) => ended ?? [])].flatMap((signed) => saidTakeBack(signed, from) ?? [])
    .filter((end) => end.kind === kind && prints.includes(end.print));
/**
 * When the last of them ended an entry with this fingerprint. An order can be in
 * twice, with and without its address. Canceling one cancels the order. Where one
 * was only replaced, the other goes on.
 */
export const endedAt = (ends: TakeBack[], print: string): number => Math.max(-Infinity, ...ends.flatMap((end) => (!end.replaced || end.print === print ? [end.at] : [])));

/** `keys` are the key lines the reader's own computer saw. Without them the lines in our answer count. */
export async function decide(answer: CheckAnswer, facts: Facts, now = Date.now, keys = answer.keys): Promise<Verdict> {
  const from = answer.company;
  const ways: { facts: Facts; addressOpen: boolean }[] = [{ facts, addressOpen: facts.kind === 'order' && !facts.postcode }];
  if (facts.kind === 'order' && !('destination' in facts) && facts.postcode) ways.push({ facts: withoutPlace(facts), addressOpen: true });
  const prints = await printsFor(from, facts);
  const ends = endsOf(answer, from, facts.kind, prints);
  let back = Math.max(-Infinity, ...ends.map(({ at }) => at));
  let ranOut = -Infinity;
  for (const [index, way] of ways.entries()) {
    const ended = endedAt(ends, prints[index]);
    for (const { signed, taken_back: withIt, put_in: putIn, key_since: keySince } of answer.entries) {
      const read = await readEntry(signed, { from, facts: way.facts, records: keys, now });
      if (!read.ok && read.why !== 'over') continue;
      const { entry } = read;
      // What comes with a take-back that nobody can read is no yes either. After a take-back only a person puts an order in again.
      const unread = withIt !== null && !saidTakeBack(withIt, from);
      if (unread || ended >= entry.signedAt || (ended > -Infinity && entry.agent)) { back = Math.max(back, entry.signedAt); continue; }
      if (!read.ok) { ranOut = Math.max(ranOut, entry.holdsUntil); continue; }
      return { says: 'clears', entry, addressOpen: way.addressOpen, putIn: Date.parse(putIn), keySince: keySince === null ? null : Date.parse(keySince) };
    }
  }
  const last = (replaced: boolean) => Math.max(-Infinity, ...ends.flatMap((end) => (end.replaced === replaced ? [end.at] : [])));
  if (back > -Infinity) return { says: 'taken_back', at: back, replaced: last(true) > last(false) };
  if (ranOut > -Infinity) return { says: 'ran_out', at: ranOut };
  if (keys.length === 0) return { says: 'not_here' };
  const firm = facts.kind === 'order' ? answer.rule === 'all' : answer.has.account;
  return !firm && !answer.has[facts.kind] ? { says: 'nothing_in' } : { says: 'does_not_clear', firm };
}
