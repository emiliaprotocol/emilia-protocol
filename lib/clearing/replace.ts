// SPDX-License-Identifier: Apache-2.0
/**
 * One order number, put in again with another total or ZIP. The old version ends
 * in the same call that puts in the new one, so nothing can stop in between and
 * leave a company with neither. What replaces something goes first: it needs no
 * more room in the plan than there was.
 */
export const MOST = 200;
/** A row that ends when the order with this number goes in. */
export interface End { number: string; print: string }
export interface Lot<Item, Old extends End> { items: Item[]; ends: Old[] }

/**
 * `ends` are the rows to replace, for numbers that are among the items. All
 * items of such a number go in one call, so a number is changed as a whole or not
 * at all. Only a number with more rows than a call can hold is split, and its old
 * versions go first.
 */
export function lots<Item, Old extends End>(items: Item[], numberOf: (item: Item) => string | null, ends: Old[], most = MOST): Lot<Item, Old>[] {
  const gone = new Map<string, Old[]>();
  for (const end of ends) gone.set(end.number, [...(gone.get(end.number) ?? []), end]);
  const replacing = new Map<string, Item[]>();
  const rest: Item[] = [];
  for (const item of items) {
    const number = numberOf(item);
    if (number === null || !gone.has(number)) rest.push(item);
    else replacing.set(number, [...(replacing.get(number) ?? []), item]);
  }
  const all: Lot<Item, Old>[] = [];
  let lot: Lot<Item, Old> = { items: [], ends: [] };
  for (const [number, group] of replacing) {
    const old = gone.get(number)!.slice(0, most);
    const first = group.slice(0, most);
    if (lot.items.length && (lot.items.length + first.length > most || lot.ends.length + old.length > most)) { all.push(lot); lot = { items: [], ends: [] }; }
    lot.items.push(...first); lot.ends.push(...old);
    rest.unshift(...group.slice(most));
  }
  if (lot.items.length) all.push(lot);
  for (let from = 0; from < rest.length; from += most) all.push({ items: rest.slice(from, from + most), ends: [] });
  return all;
}

export interface Answer { kept: number; already: number; taken_back?: number[]; ended?: number; still?: number }
/** `left` were canceled or replaced before, so the service left them out. `stayed` are the old versions that still clear because of that. */
export interface Outcome<Item, Old> { kept: number; already: number; ended: number; still: number; left: Item[]; stayed: Old[] }
/**
 * Sends one lot. The service does nothing at all when something in a replacing
 * call was canceled or replaced before. Then that one stays out, its old versions stay as
 * they are, and the others go again.
 */
export async function sendLot<Item, Old extends End>(lot: Lot<Item, Old>, numberOf: (item: Item) => string | null, send: (lot: Lot<Item, Old>) => Promise<Answer>): Promise<Outcome<Item, Old>> {
  const out: Outcome<Item, Old> = { kept: 0, already: 0, ended: 0, still: 0, left: [], stayed: [] };
  let { items, ends } = lot;
  while (items.length > 0) {
    const answer = await send({ items, ends });
    const skipped = new Set(answer.taken_back ?? []);
    out.left.push(...items.filter((_item, index) => skipped.has(index)));
    if (ends.length === 0 || skipped.size === 0) {
      out.kept += answer.kept; out.already += answer.already; out.ended += answer.ended ?? 0; out.still += answer.still ?? 0;
      break;
    }
    const numbers = new Set(items.filter((_item, index) => skipped.has(index)).map(numberOf));
    out.stayed.push(...ends.filter(({ number }) => numbers.has(number)));
    ends = ends.filter(({ number }) => !numbers.has(number));
    items = items.filter((_item, index) => !skipped.has(index));
  }
  return out;
}
