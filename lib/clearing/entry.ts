// SPDX-License-Identifier: Apache-2.0
/**
 * An entry is one thing that a company says is its own: an order it placed, or a
 * bank account it takes payments in. The company signs it with the key in its own
 * DNS (../exchange/commitment) and gives it to us to keep. Whoever gets an order
 * in that company's name types what stands on it and learns whether the company
 * signed exactly that.
 *
 * We get a fingerprint and never the order or the account number. The person who
 * asks checks the company's signature on their own computer. So we cannot make a
 * company answer for something it did not sign. When we are wrong, the answer is
 * no.
 *
 * Runs in Node and in a browser. The only thing it uses is WebCrypto.
 */
import { destinationText, type DestinationOrder } from './destination.js';
import { companyKeys, fromBase64url, minute, parts, signedWith, signParts, toBase64url } from '../exchange/commitment.js';
import { cleanText, isMoney, isZero, within, type Money } from '../exchange/details.js';
import { normalizeDomain } from '../standing/domain-name.js';

export const ENTRY_TYPE = 'emilia-entry+jwt';
export const TAKE_BACK_TYPE = 'emilia-take-back+jwt';
export const REQUEST_TYPE = 'emilia-request+jwt';
/** Who a signed request to this service is for, so it is no use anywhere else. */
export const SERVICE = 'emiliaprotocol.ai';
export const KINDS = ['order', 'account'] as const;
export type Kind = (typeof KINDS)[number];
/** The longest that one signature on an entry holds. */
export const MAX_DAYS: Readonly<Record<Kind, number>> = Object.freeze({ order: 180, account: 400 });
export const MAX_ENTRY_LENGTH = 2048;
const REQUEST_SECONDS = 120;
const CLOCK_SKEW_SECONDS = 300;

// --- What stands on an order, written in one way ---------------------------

export interface OrderFacts { kind: 'order'; number: string; total: Money; postcode: string | null }
export interface AccountFacts { kind: 'account'; account: string; bank: string | null }
export type Facts = OrderFacts | DestinationOrder | AccountFacts;

/** Capital letters and digits only. Null when it holds anything besides those and the usual separators. */
const squeeze = (value: string): string | null => {
  const text = value.normalize('NFKC').toUpperCase().replace(/[\s\p{Pd}._/\\#:,()]/gu, '');
  return /^[A-Z0-9]+$/.test(text) ? text : null;
};
/** People write PO-1042, P.O. 1042, #1042 and 0001042 for the same order. */
export function orderNumber(value: string): string | null {
  const text = squeeze(value)?.replace(/^(PO|PURCHASEORDER)(NUMBER|NUM|NO|NR)?(?=\d)/, '');
  if (!text || text.length > 64) return null;
  return /^\d+$/.test(text) ? text.replace(/^0+(?=\d)/, '') : text;
}
/** 02138 and 02138-1234 are one place. */
export function postcode(value: string): string | null {
  const text = squeeze(value.trim().replace(/^(\d{5})\p{Pd}\d{4}$/u, '$1'));
  return text && text.length >= 3 && text.length <= 12 ? text : null;
}
const IBAN = /^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/;
/** False for an IBAN with a typing mistake in it. */
const ibanHolds = (iban: string): boolean => {
  const digits = `${iban.slice(4)}${iban.slice(0, 4)}`.replace(/[A-Z]/g, (letter) => String(letter.charCodeAt(0) - 55));
  return [...digits].reduce((rest, digit) => (rest * 10 + Number(digit)) % 97, 0) === 1;
};

export const orderFacts = (number: string, total: Money | null, place = ''): OrderFacts | { wrong: 'number' | 'total' | 'postcode' } => {
  const [written, where] = [orderNumber(number), place.trim() ? postcode(place) : null];
  if (!written) return { wrong: 'number' };
  if (!total || !isMoney(total) || isZero(total)) return { wrong: 'total' };
  if (place.trim() && !where) return { wrong: 'postcode' };
  const amount = total.amount.includes('.') ? total.amount.replace(/\.?0+$/, '') : total.amount;
  return { kind: 'order', number: written, total: { amount, currency: total.currency }, postcode: where };
};
/** An IBAN already names the bank, so whatever was typed beside it does not count. */
export const accountFacts = (account: string, bank = ''): AccountFacts | { wrong: 'account' | 'bank' } => {
  const [number, code] = [squeeze(account), bank.trim() ? squeeze(bank) : null];
  if (!number || number.length < 4 || number.length > 34) return { wrong: 'account' };
  if (IBAN.test(number)) return ibanHolds(number) ? { kind: 'account', account: number, bank: null } : { wrong: 'account' };
  if (!code || code.length < 5 || code.length > 12) return { wrong: 'bank' };
  return { kind: 'account', account: number, bank: code };
};

const utf8 = (text: string) => new TextEncoder().encode(text);
const sha256 = async (text: string): Promise<string> => toBase64url(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(text))));
export const isPrint = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);
/** There are few enough bank accounts to try them all, so each try is made slow. */
export const ACCOUNT_ROUNDS = 200_000;
async function slowly(text: string, salt: string): Promise<string> {
  const typed = await crypto.subtle.importKey('raw', utf8(text), 'PBKDF2', false, ['deriveBits']);
  return toBase64url(new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: utf8(salt), iterations: ACCOUNT_ROUNDS }, typed, 256)));
}
/** The fingerprint of these facts for this company. The same facts for another company give another one. */
export function entryPrint(company: string, facts: Facts): Promise<string> {
  if (facts.kind === 'account') return slowly(JSON.stringify([facts.account, facts.bank]), JSON.stringify(['emilia-entry-v1', company, 'account']));
  if ('destination' in facts) return sha256(destinationText(company, facts));
  return sha256(JSON.stringify(['emilia-entry-v1', company, 'order', facts.number, facts.total.amount, facts.total.currency, facts.postcode]));
}

// --- The company's side ----------------------------------------------------

export interface Signer { company: string; key: string; secret: string; /** Only in the key file of an AI agent. */ notes?: string }
const SAYS: Readonly<Record<Kind, string>> = Object.freeze({
  order: 'We placed the order that has this fingerprint.',
  account: 'We take payments in the bank account that has this fingerprint.',
});
const words = ({ iss, iat, exp, kind }: { iss: string; iat: number; exp: number; kind: Kind }) =>
  `${iss}, signed ${minute(iat)}. ${SAYS[kind]} This holds until ${minute(exp)}, unless we take it back before.`;

export async function signEntry({ company, key, secret }: Signer, facts: Facts, { days, agent, now = Date.now }: { days: number; agent?: string; now?: () => number }): Promise<string> {
  const iat = Math.floor(now() / 1000);
  const base = { iss: company, iat, exp: iat + Math.round(days * 86400), kind: facts.kind, print: await entryPrint(company, facts), ...(agent ? { agent } : {}) };
  const entry = { ...base, says: words(base) };
  if (!isEntry(entry)) throw new Error('This cannot be signed.');
  return signParts({ key, secret }, ENTRY_TYPE, entry);
}
/**
 * Ends every entry with these facts that was signed until now. Two kinds: the
 * order was canceled, or it was `replaced`, when only this one version ends and
 * another took its place. That is signed too, so a reader can tell them apart.
 */
export const signTakeBack = async ({ company, key, secret }: Signer, kind: Kind, print: string, now = Date.now, replaced = false): Promise<string> =>
  signParts({ key, secret }, TAKE_BACK_TYPE, { iss: company, iat: Math.floor(now() / 1000), kind, print, ...(replaced ? { replaced: true } : {}) });

/**
 * A company has no password here. It signs each call with its key, for this one
 * path and body, and that signature is of no use two minutes later.
 */
export const signRequest = async ({ company, key, secret }: Signer, method: string, path: string, body = '', now = Date.now): Promise<string> =>
  signParts({ key, secret }, REQUEST_TYPE, { iss: company, aud: SERVICE, iat: Math.floor(now() / 1000), jti: crypto.randomUUID(), method, path, body: await sha256(body) });

/** The company's own list, in its own words, locked so that only this key opens it. We keep it and cannot read it. */
const noteLock = async (secret: string) => crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: utf8('emilia-note-v1') },
  await crypto.subtle.importKey('raw', fromBase64url(secret), 'HKDF', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
export const MAX_NOTE_LENGTH = 1024;
export async function sealNote(secret: string, print: string, note: unknown): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(print) }, await noteLock(secret), utf8(JSON.stringify(note)));
  return `${toBase64url(iv)}.${toBase64url(new Uint8Array(sealed))}`;
}
/** Goes into the key file of an AI agent. The company can always make it again from its own key, so it can read what its agents put in. */
export async function agentNotes(secret: string, agentKey: string): Promise<string> {
  const own = await crypto.subtle.importKey('raw', fromBase64url(secret), 'HKDF', false, ['deriveBits']);
  return toBase64url(new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: utf8(`emilia-agent-notes-v1\n${agentKey}`) }, own, 256)));
}
/** Opens a note of the company itself or of one of its agents. Null when another key locked it. */
export async function openAnyNote(secret: string, entry: { print: string; key: string; note: string }): Promise<any> {
  return (await openNote(secret, entry.print, entry.note)) ?? openNote(await agentNotes(secret, entry.key), entry.print, entry.note);
}
/** Null when another key of the same company locked it. */
export async function openNote(secret: string, print: string, sealed: string): Promise<any> {
  try {
    const [iv, text] = sealed.split('.').map(fromBase64url);
    return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8(print) }, await noteLock(secret), text)));
  } catch { return null; }
}

// --- Checking --------------------------------------------------------------

type Raw = { iss: string; iat: number; exp: number; kind: Kind; print: string; agent?: string; says: string };
const isDomain = (value: unknown): value is string => typeof value === 'string' && normalizeDomain(value) === value;
const isTime = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) < 1e11;
const isKind = (value: unknown): value is Kind => KINDS.includes(value as Kind);
function isEntry(p: Record<string, any>): p is Raw {
  const { iss, iat, exp, kind, print, agent, says, ...rest } = p;
  return Object.keys(rest).length === 0 && isDomain(iss) && isTime(iat) && isTime(exp) && isKind(kind) && isPrint(print)
    && exp > iat && exp - iat <= MAX_DAYS[kind] * 86400
    // An AI agent places orders. It does not say where a company is paid.
    && (!Object.hasOwn(p, 'agent') || (cleanText(agent, 100) && kind === 'order'))
    && says === words({ iss, iat, exp, kind });
}
/** The company whose statement this is, and the lines in its DNS for the key that signed it. Null when the signature does not hold. */
async function opened(signed: unknown, type: string, records: string[]) {
  const read = typeof signed === 'string' ? parts(signed, MAX_ENTRY_LENGTH) : null;
  if (!read || JSON.stringify(read.header) !== JSON.stringify({ alg: 'EdDSA', typ: type, kid: read.header.kid })) return null;
  const lines = companyKeys(records).filter(({ key }) => key === read.header.kid);
  return { payload: read.payload, key: read.header.kid as string, lines, holds: lines.length > 0 && await signedWith(read.header.kid, read) };
}

export interface Entry { company: string; kind: Kind; print: string; agent: string | null; signedAt: number; holdsUntil: number; key: string; says: string }
/** `over` comes only for an entry that held until then. */
export type EntryChecked = { ok: true; entry: Entry } | { ok: false; why: 'not_readable' | 'other_company' | 'other_facts' | 'no_key' | 'not_signed' | 'not_allowed' | 'from_the_future' } | { ok: false; why: 'over'; entry: Entry };

/**
 * `from` is the company the reader believes to deal with. `facts` is what the
 * reader typed, from the order they hold. `records` are the TXT records at
 * `_emilia.<from>`. Without `facts` a limit in the company's DNS cannot be
 * checked, so only the service itself, when it takes an entry in, leaves them out.
 */
export async function readEntry(signed: unknown, { from, facts, records, now = Date.now }: { from: string; facts?: Facts; records: string[]; now?: () => number }): Promise<EntryChecked> {
  const read = await opened(signed, ENTRY_TYPE, records);
  if (!read || !isEntry(read.payload)) return { ok: false, why: 'not_readable' };
  const { payload: p, lines, key } = read;
  if (p.iss !== normalizeDomain(from)) return { ok: false, why: 'other_company' };
  if (facts && (p.kind !== facts.kind || p.print !== await entryPrint(p.iss, facts))) return { ok: false, why: 'other_facts' };
  if (companyKeys(records).length === 0) return { ok: false, why: 'no_key' };
  if (!read.holds) return { ok: false, why: 'not_signed' };
  // Two lines for one key both count, and a line we do not understand may be a limit.
  const allowed = lines.every(({ understood, by, max }) => understood && (!by || by === (p.agent ? 'agents' : 'people'))
    && (!max || (p.kind === 'order' && (!facts || (facts.kind === 'order' && within(facts.total, max))))));
  if (!allowed) return { ok: false, why: 'not_allowed' };
  if (p.iat * 1000 > now() + CLOCK_SKEW_SECONDS * 1000) return { ok: false, why: 'from_the_future' };
  const entry: Entry = { company: p.iss, kind: p.kind, print: p.print, agent: p.agent ?? null, signedAt: p.iat * 1000, holdsUntil: p.exp * 1000, key, says: p.says };
  return p.exp * 1000 <= now() ? { ok: false, why: 'over', entry } : { ok: true, entry };
}

export interface TakeBack { kind: Kind; print: string; at: number; replaced: boolean }
export async function readTakeBack(signed: unknown, { from, records, now = Date.now }: { from: string; records: string[]; now?: () => number }): Promise<TakeBack | null> {
  const read = await opened(signed, TAKE_BACK_TYPE, records);
  if (!read?.holds) return null;
  const { iss, iat, kind, print, replaced, ...rest } = read.payload;
  if (Object.keys(rest).length > 0 || iss !== normalizeDomain(from) || !isTime(iat) || !isKind(kind) || !isPrint(print) || iat * 1000 > now() + CLOCK_SKEW_SECONDS * 1000) return null;
  if (replaced !== undefined && !(replaced === true && kind === 'order')) return null;
  return { kind, print, at: iat * 1000, replaced: replaced === true };
}

/**
 * What a take-back says, without looking at who signed it. A company can delete
 * the key that signed one, and the order must not come back to life by that. We
 * keep only take-backs that held when they came in, and all this can do is turn
 * a yes into a no.
 */
export function saidTakeBack(signed: unknown, from: string): TakeBack | null {
  const read = typeof signed === 'string' ? parts(signed, MAX_ENTRY_LENGTH) : null;
  if (!read || read.header.typ !== TAKE_BACK_TYPE) return null;
  const { iss, iat, kind, print, replaced } = read.payload;
  return iss === normalizeDomain(from) && isTime(iat) && isKind(kind) && isPrint(print) ? { kind, print, at: iat * 1000, replaced: replaced === true } : null;
}

/** Which company a signed request says it is from. Nothing is checked yet: it only tells whose DNS to read. */
export function requestFrom(token: unknown): string | null {
  const read = typeof token === 'string' ? parts(token, MAX_ENTRY_LENGTH) : null;
  return read && isDomain(read.payload.iss) ? read.payload.iss : null;
}
/** Is this call from that company, for this path and body, within the last two minutes? A key that only AI agents may use does not manage the account. */
export async function requestHolds(token: unknown, { from, method, path, body = '', records, now = Date.now }: { from: string; method: string; path: string; body?: string; records: string[]; now?: () => number }): Promise<{ key: string; id: string; until: number } | null> {
  const read = await opened(token, REQUEST_TYPE, records);
  if (!read?.holds || !read.lines.every(({ understood, by }) => understood && by !== 'agents')) return null;
  const p = read.payload;
  const fresh = isTime(p.iat) && Math.abs(now() / 1000 - p.iat) <= REQUEST_SECONDS;
  return fresh && p.iss === from && p.aud === SERVICE && p.method === method && p.path === path && p.body === await sha256(body) && typeof p.jti === 'string' && /^[0-9a-f-]{36}$/.test(p.jti)
    && Object.keys(p).length === 7 ? { key: read.key, id: p.jti, until: (p.iat + REQUEST_SECONDS) * 1000 } : null;
}
