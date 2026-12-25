// SPDX-License-Identifier: Apache-2.0
// The browser's side of the clearinghouse. It makes the fingerprint and checks
// the company's signature itself, so what somebody types never leaves the page.
import type { Facts, Signer } from './entry.js';
import { signRequest } from './entry.js';
import { askOwnDns, bothShow, type SeenBy } from './own-dns.js';
import { decide, printsFor, type CheckAnswer, type CompanyAnswer, type Verdict } from './verdict.js';

const BASE = '/api/v1/clearing';
export class ClearingError extends Error {
  constructor(message: string, public readonly code: string, public readonly status: number) { super(message); this.name = 'ClearingError'; }
}
/** How far this computer's clock is behind ours. A signed call with the wrong time on it is refused. */
let behind = 0;
/** The time by our clock, for everything a company signs. */
export const clock = (): number => Date.now() + behind;
async function send<T>(path: string, init: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${BASE}${path}`, { cache: 'no-store', ...init });
  } catch {
    throw new ClearingError('We could not reach the clearinghouse. Check your connection and try again.', 'unreachable', 0);
  }
  const theirs = Date.parse(response.headers.get('date') ?? '');
  if (Number.isFinite(theirs)) behind = Math.abs(theirs - Date.now()) > 30_000 ? theirs - Date.now() : 0;
  const value = await response.json().catch(() => null);
  if (response.status === 429) throw new ClearingError('Too many tries in a short time. Wait a minute and try again.', 'too_many_requests', 429);
  if (!response.ok) throw new ClearingError(value?.detail || 'Something went wrong. Try again.', String(value?.type ?? '').split('/').at(-1) || 'unknown', response.status);
  return value as T;
}
const post = <T>(path: string, body: unknown) => send<T>(path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

export const askCompany = (company: string): Promise<CompanyAnswer> => send(`/company?company=${encodeURIComponent(company)}`);

export interface Checked {
  answer: CheckAnswer; verdict: Verdict;
  /** Who saw the company's key in its web domain. */
  seenBy: SeenBy;
  /** How far this computer's clock and ours are apart. Far apart, no date here means much. */
  apart: number;
}
/** Does this order or bank account belong to this company? The answer is decided here, from the company's signature and the key in its web domain. */
export async function check(company: string, facts: Facts): Promise<Checked> {
  const [answer, own] = await Promise.all([printsFor(company, facts).then((prints) => post<CheckAnswer>('/check', { company, kind: facts.kind, prints })), askOwnDns(company)]);
  const { keys, seenBy } = bothShow(answer.keys, own);
  const verdict = await decide(answer, facts, clock, keys);
  const apart = Math.abs(behind);
  // A key we see and this computer does not is no yes. It is no proof of a fake either: a new line takes a while.
  if (verdict.says !== 'clears' && seenBy === 'you' && (await decide(answer, facts, clock)).says === 'clears') return { answer, seenBy: 'not_yet', apart, verdict: { says: 'not_here' } };
  return { answer, seenBy, apart, verdict };
}
/** Tells a company that somebody used its name. */
export const report = (company: string, kind: Facts['kind'], what: string, contact?: string): Promise<{ saved: true }> => post('/reports', { company, kind, what, ...(contact ? { contact } : {}) });

/** A call that a company signs with its key. Our clock counts, so a wrong one on this computer does no harm. */
export async function signedCall<T>(signer: Signer, method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
  const text = body === undefined ? '' : JSON.stringify(body);
  const go = async () => send<T>(path, { method, headers: { 'x-emilia-signed': await signRequest(signer, method, `${BASE}${path.split('?')[0]}`, text, clock), ...(text ? { 'content-type': 'application/json' } : {}) }, ...(text ? { body: text } : {}) });
  const before = behind;
  try { return await go(); } catch (error) {
    if (error instanceof ClearingError && error.code === 'not_signed_in' && Math.abs(behind - before) > 30_000) return go(); // Now we know the time.
    throw error;
  }
}

// --- What the company's desk gets back --------------------------------------
export interface DeskEntry { id: string; kind: 'order' | 'account'; print: string; note: string; key: string; signed_at: string; holds_until: string; taken_back_at: string | null; checks: number; last_checked_at: string | null }
export interface DeskAnswer {
  company: string; since: string; plan: 'free' | 'business' | 'enterprise'; plan_until: string | null;
  /** Entries that hold now. `most` is how many orders the plan keeps, null for no limit. */
  live: { order: number; account: number }; most: number | null;
  /** Orders that run out in the next 7 days. */
  ending: number;
  /** Entries that hold but went in before this key first signed in. They are not shown to it. */
  earlier: number;
  /** The last 30 days, newest first. `refused` counts questions about this company that did not clear. */
  days: { day: string; kind: 'order' | 'account'; cleared: number; refused: number }[];
  /** The keys that signed in for this company, and since when. */
  keys: { key: string; first_seen: string }[];
  reports: { id: string; at: string; kind: 'order' | 'account'; what: string; contact: string | null; seen: boolean }[];
  /** Where to pay for the business plan. Null while that is not switched on. */
  pay_at: string | null;
}
