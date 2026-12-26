// SPDX-License-Identifier: Apache-2.0
/**
 * A web address that looks made to pass for another company's, told from its
 * form alone. It works for companies that never joined. Many honest companies
 * have such an address too, so it is a reason to look twice and no more.
 */
import { registrableName } from './look-alike.js';

const DOOR = new Set(['order', 'orders', 'ordering', 'purchase', 'purchases', 'purchasing', 'procurement', 'buying', 'payment', 'payments', 'pay', 'billing', 'invoice', 'invoices',
  'account', 'accounts', 'accounting', 'ap', 'ar', 'finance', 'supplier', 'suppliers', 'vendor', 'vendors', 'official', 'secure', 'portal', 'edu', 'gov', 'com', 'org', 'net', 'usa', 'inc', 'corp', 'llc']);
const LONG = [...DOOR].filter((word) => word.length >= 6);
const ENDS = new Set(['com', 'org', 'net', 'edu', 'gov', 'co', 'ac']);

export type Oddness = { why: 'letters' } | { why: 'word'; word: string } | { why: 'inside'; name: string };
export function oddAddress(domain: string): Oddness | null {
  const labels = domain.split('.');
  if (labels.some((label) => label.startsWith('xn--'))) return { why: 'letters' };
  const two = labels.length > 2 && labels.at(-1)!.length === 2 && ENDS.has(labels.at(-2)!);
  const [own, before] = [labels.at(two ? -3 : -2)!, labels.slice(0, two ? -3 : -2)];
  // acme.com.evil.net and acme.com-orders.net: another address stands inside this one.
  const cut = before.findIndex((label, at) => at > 0 && ENDS.has(label));
  if (cut > 0) return { why: 'inside', name: before.slice(cut - 1, cut + 1).join('.') };
  const pieces = own.split('-');
  if (before.length && pieces.length > 1 && ENDS.has(pieces[0])) return { why: 'inside', name: `${before.at(-1)}.${pieces[0]}` };
  const word = (pieces.length > 1 ? pieces.find((piece) => DOOR.has(piece)) : undefined) ?? LONG.find((each) => own.length - each.length >= 3 && (own.startsWith(each) || own.endsWith(each)))
    // northernuedu.org, with no dash. Eight letters or more, so that a short name such as schedu.com stays out.
    ?? (own.length >= 8 && own.endsWith('edu') && !labels.slice(-2).includes('edu') ? 'edu' : undefined);
  return word ? { why: 'word', word } : null;
}

/** What is known about an address: when it, or the name above it, was registered, and since when it is here. */
interface Known { company: string; address_since: string | null; address_name: string | null; since: string | null }
const days = (date: string | null, now: number): number => (date === null ? 0 : (now - Date.parse(date)) / 86_400_000);

/** Endings that nobody gets without showing who they are: schools, the US government and its military. */
const VETTED = new Set(['edu', 'gov', 'mil']);
export const vetted = (domain: string): boolean => VETTED.has(domain.slice(domain.lastIndexOf('.') + 1));
/**
 * A track record: a vetted ending, an address two years old, or half a year
 * here. Without this a thief could join with a look-alike first and so hold back
 * every yes of the real company. A look-alike is still named, but as a warning.
 */
export function established({ company, address_since: registered, address_name: name, since }: Known, now: number): boolean {
  return vetted(company) || (name === company && days(registered, now) >= 730) || days(since, now) >= 180;
}
/**
 * harvard.us.com is given out by whoever runs us.com, and has none of its age.
 * This never wears off: no list of the endings that sell such names is complete,
 * and time here says nothing about who got one.
 */
export function givenOutBy(company: string): string | null {
  const { registrable } = registrableName(company);
  return registrable === company || vetted(company) ? null : registrable;
}

/** Ordering words that are glued to a name, the longest first. */
const GLUED = [...LONG].sort((a, b) => b.length - a.length);
const MARKERS = ['ac', 'gov', 'mil', 'edu'] as const;
/**
 * The real addresses this one may be built to copy, the most likely first, as
 * westernu-edu.org copies westernu.edu and bathac.co.uk copies bath.ac.uk. It is
 * worked out from the form alone, so the caller has to see that one exists.
 */
export function standsFor(domain: string): string[] {
  const { registrable, label } = registrableName(domain);
  const above = registrable.split('.');
  // An address under .ac.uk or .gov.au is as hard to get as a vetted one.
  if (vetted(domain) || label.startsWith('xn--') || (above.length === 3 && (MARKERS as readonly string[]).includes(above[1]))) return [];
  const country = /\.([a-z]{2})$/.exec(domain)?.[1];
  const found = new Set<string>();
  const pieces = label.split('-').flatMap((piece) => {
    const marker = MARKERS.find((each) => piece.endsWith(each) && (each !== 'ac' || country !== undefined) && (piece === each || each !== 'edu' || label.length >= 8));
    if (!marker) return [piece];
    found.add(marker);
    return piece === marker ? [] : [piece.slice(0, -marker.length)];
  });
  const bare = pieces.filter((piece) => !DOOR.has(piece)).map((piece) => {
    const word = GLUED.find((each) => piece.length - each.length >= 3 && (piece.startsWith(each) || piece.endsWith(each)));
    return word ? (piece.startsWith(word) ? piece.slice(word.length) : piece.slice(0, -word.length)) : piece;
  });
  const names = [...new Set([pieces.join(''), bare.join('')])].filter((name) => name.length >= 3);
  const local = (kind: string): string[] => (country ? [`${kind}.${country}`] : []);
  const ends = MARKERS.filter((marker) => found.has(marker)).flatMap((marker) => {
    if (marker === 'ac') return local('ac');
    if (marker === 'mil') return ['mil'];
    if (marker === 'gov') return country === 'us' ? ['gov', 'gov.us'] : [...local('gov'), 'gov'];
    // .us is an American's ending, and there the school is under .edu itself.
    return country === 'us' ? ['edu', 'edu.us'] : [...local('ac'), ...local('edu'), 'edu'];
  });
  return [...new Set(ends.flatMap((end) => names.map((name) => `${name}.${end}`)))].filter((each) => each !== registrable).slice(0, 4);
}
