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
