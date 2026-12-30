// SPDX-License-Identifier: Apache-2.0
/**
 * A commitment is one exact request that a company signs itself, with its own
 * key, for one other company. The public half of that key is in the signing
 * company's own DNS. So the other company can check it with the text and the
 * domain name alone. It needs nothing from us, and it goes on working if this
 * service is down or gone.
 *
 * It says who placed the request, a person or an AI agent acting for one, what
 * exactly it is, the most it may cost, and until when the company will not take
 * it back. Until then nobody has to ask whether it still holds.
 *
 * Runs in Node, in a browser and in the checker people can keep. The only thing
 * it uses is WebCrypto.
 */
import { normalizeDomain, recordHost } from '../standing/domain-name.js';
import { amounts, cleanText, isFields, isJob, isMoney, isZero, misfit, plain, readsOneWay, within, type Details, type Fields, type Money } from './details.js';

export const COMMITMENT_TYPE = 'emilia-commitment+jwt';
export const KEY_PREFIX = 'emilia-key=';
/** Well inside the three months for which US law (UCC 2-205) lets a signed offer for goods be held open without payment. */
export const MAX_HOLD_DAYS = 60;
const MAX_LENGTH = 16 * 1024;
const CLOCK_SKEW_SECONDS = 300;

/** What a company can say, in its own voice. The words are part of what it signs. `{of}` is the number of an earlier order. */
export const SAYS: Readonly<Record<string, string>> = Object.freeze({
  'order.place': 'We place this order.',
  'order.change': 'We change our order {of} to what is written here. If we signed two changes, the newer one counts.',
  'order.cancel': 'We cancel our order {of}.',
  'quote.accept': 'We accept your quote.',
  'return.request': 'We ask to return these goods.',
  'supplier.bank_account.change': 'Pay us into this bank account from now on. If we signed a newer one, the newer one counts.',
  'terms.agree': 'We agree to the document with this fingerprint.',
});
/** These cost something, so they say how much, and never 0. The exchange reads the same list: see ./instruction. */
export const COSTS_MONEY = ['order.place', 'order.change', 'quote.accept'];
/**
 * An AI agent cannot say these for a company, whatever its key allows. A change
 * can send somebody else's order to another address, however little it costs. In
 * the exchange a person approves every one of them.
 */
export const PEOPLE_ONLY = ['order.change', 'supplier.bank_account.change', 'terms.agree'];
/** About an earlier order, so they name it. */
export const ABOUT_AN_ORDER = ['order.change', 'order.cancel'];
export const sentence = (action: string, of = '…'): string => SAYS[action].replace('{of}', () => of);

export interface Commitment {
  from: string; to: string; action: string; job: string; fields: Fields; details: Details;
  /** The number of the earlier order that this changes or cancels. */
  of: string | null;
  /** The most this may cost the company that signed. Null for a request that spends nothing. */
  total: Money | null;
  /** `agent` is there when an AI agent placed it, acting for this person. */
  by: { person: string; agent?: string };
  approvedBy: string | null;
  /** The whole of it in words, as signed. */
  says: string;
  signedAt: number; heldUntil: number;
  /** The company's public key. Keep it: if a later request comes with another one, ask that company why. */
  key: string;
}

export interface CompanyKey {
  key: string;
  /** Who may use this key. Null when the company did not say. */
  by: 'people' | 'agents' | null;
  /** The most one request signed with it may cost. */
  max: Money | null;
  /** False when the record says something this version does not understand. */
  understood: boolean;
}

/** The line a company puts in its own DNS. It says what this key may commit the company to. */
export function keyRecord(domain: string, { key, by = null, max = null }: { key: string; by?: CompanyKey['by']; max?: Money | null }) {
  return { type: 'TXT', host: recordHost(domain), value: `${KEY_PREFIX}${key}${by ? `;by=${by}` : ''}${max ? `;max=${max.amount}${max.currency}` : ''}` };
}
/** The keys a company shows, from the TXT records at `_emilia.<its domain>`. */
export function companyKeys(records: string[]): CompanyKey[] {
  return records.flatMap((record) => {
    const [, key, rest] = /^emilia-key=([A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])(.*)$/.exec(record.trim()) ?? [];
    if (!key) return [];
    const tags = rest.split(';').map((tag) => tag.trim()).filter(Boolean).map((tag) => tag.split('='));
    const found: CompanyKey = { key, by: null, max: null, understood: /^\s*(;|$)/.test(rest) && new Set(tags.map(([name]) => name)).size === tags.length };
    for (const [name, value = '', ...more] of tags) {
      const [, amount, currency] = /^([0-9.]+) ?([A-Z]{3})$/.exec(value) ?? [];
      if (more.length === 0 && name === 'by' && (value === 'people' || value === 'agents')) found.by = value;
      else if (more.length === 0 && name === 'max' && isMoney({ amount, currency }) && readsOneWay({ amount, currency })) found.max = { amount, currency };
      else found.understood = false; // It may be a limit. Never read past one.
    }
    return [found];
  });
}

/** The lines that are about this key, as they stand there. */
export const linesFor = (key: string, records: string[]): string[] => records.filter((record) => companyKeys([record]).some((line) => line.key === key));

// --- Bytes and keys --------------------------------------------------------

const utf8 = (text: string) => new TextEncoder().encode(text);
export const toBase64url = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
export function fromBase64url(text: string): Uint8Array<ArrayBuffer> {
  const bytes = Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
  if (toBase64url(bytes) !== text) throw new Error('not base64url'); // One way to write each value.
  return bytes;
}
const jwk = (key: string, secret?: string) => ({ kty: 'OKP', crv: 'Ed25519', x: key, ...(secret ? { d: secret } : {}) });

/** A new key for a company. `secret` stays with that company and is never sent to anyone. */
export async function newCompanyKey(): Promise<{ key: string; secret: string }> {
  const { privateKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']) as CryptoKeyPair;
  const { x, d } = await crypto.subtle.exportKey('jwk', privateKey);
  return { key: x!, secret: d! };
}
/** The fingerprint of a document that both companies have, for `terms.agree`. */
export const fingerprint = async (bytes: Uint8Array<ArrayBuffer>): Promise<string> =>
  `sha256:${[...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;

// --- Signing ---------------------------------------------------------------

/** Signs one statement of this type with a company's key. */
export async function signParts({ key, secret }: { key: string; secret: string }, type: string, payload: object): Promise<string> {
  const text = [{ alg: 'EdDSA', typ: type, kid: key }, payload].map((part) => toBase64url(utf8(JSON.stringify(part)))).join('.');
  const signer = await crypto.subtle.importKey('jwk', jwk(key, secret), 'Ed25519', false, ['sign']);
  return `${text}.${toBase64url(new Uint8Array(await crypto.subtle.sign('Ed25519', signer, utf8(text))))}`;
}
export const minute = (seconds: number) => `${new Date(seconds * 1000).toISOString().slice(0, 16).replace('T', ' ')} UTC`;
type Signed = { iss: string; aud: string; iat: number; exp: number; action: string; job: string; of?: string; total?: Money };
/** The sentence a court would read. It is made from the rest, so it cannot say something else. */
const words = ({ iss, aud, iat, exp, action, job, of, total }: Signed): string =>
  `${iss} to ${aud}, number ${job}, signed ${minute(iat)}. ${sentence(action, of)} ${total
    ? `It may cost us at most ${total.amount} ${total.currency}. We will not change it or take it back before ${minute(exp)}. If you accept it by then, it binds us.`
    : `Check this signature before ${minute(exp)}. What we say here does not end then.`}`;

/** Null when this is a whole request. Otherwise the part that is missing or wrong, the words last. */
function flaw(p: Record<string, unknown>): string | null {
  const { iss, aud, iat, exp, jti, says, action, job, of, fields, details, total, by, approved_by: approved, ...rest } = p as any;
  if (Object.keys(rest).length > 0) return Object.keys(rest)[0];
  if (typeof iss !== 'string' || normalizeDomain(iss) !== iss) return 'from';
  if (typeof aud !== 'string' || normalizeDomain(aud) !== aud || aud === iss) return 'to';
  if (typeof action !== 'string' || !Object.hasOwn(SAYS, action)) return 'action';
  if (!isJob(job)) return 'job';
  if (ABOUT_AN_ORDER.includes(action) ? !isJob(of) : of !== undefined) return 'of';
  if (!isFields(fields)) return 'fields';
  if (!plain(details)) return 'details';
  const wrong = misfit(fields, details);
  if (wrong !== null) return wrong;
  if (COSTS_MONEY.includes(action) ? !isMoney(total) || isZero(total) || !readsOneWay(total) : total !== undefined) return 'total';
  const twice = Object.keys(details).find((name) => isMoney(details[name]) && !readsOneWay(details[name] as Money));
  if (twice !== undefined) return twice;
  if (!plain(by) || !cleanText(by.person, 200) || !Object.keys(by).every((k) => ['person', 'agent'].includes(k)) || (Object.hasOwn(by, 'agent') && !cleanText(by.agent, 200))) return 'by';
  if (Object.hasOwn(by, 'agent') && PEOPLE_ONLY.includes(action)) return 'by';
  if (approved !== undefined && !cleanText(approved, 200)) return 'approved_by';
  if (!Number.isSafeInteger(iat) || !Number.isSafeInteger(exp) || iat < 0 || iat > 1e11 || exp <= iat || exp - iat > MAX_HOLD_DAYS * 86400) return 'held until';
  if (typeof jti !== 'string' || !/^[0-9a-f-]{36}$/.test(jti)) return 'id';
  return says === words({ iss, aud, iat, exp, action, job, of, total }) ? null : 'words';
}

/**
 * The signing company's side, run on its own computers. `job` is its own number
 * for the work, such as the purchase order. `of` is the number of the earlier
 * order that it changes or cancels. `total` is the most it may cost.
 * `holdDays` is for how long the company will not take it back.
 */
export async function signCommitment({ key, secret, from, to, action, job, of, fields, details, total, by, approvedBy, holdDays, now = Date.now }: {
  key: string; secret: string; from: string; to: string; action: string; job: string; of?: string; fields: Fields; details: Details; total?: Money;
  by: { person: string; agent?: string }; approvedBy?: string; holdDays: number; now?: () => number;
}): Promise<string> {
  const iat = Math.floor(now() / 1000);
  const base = { iss: normalizeDomain(from) ?? from, aud: normalizeDomain(to) ?? to, iat, exp: iat + Math.round(holdDays * 86400), jti: crypto.randomUUID(), action, job, ...(of ? { of } : {}), fields, details,
    ...(total ? { total } : {}), by, ...(approvedBy ? { approved_by: approvedBy } : {}) };
  const wrong = flaw(base);
  if (wrong !== 'words') throw new Error(`This cannot be signed. Look at: ${wrong}`);
  const signed = await signParts({ key, secret }, COMMITMENT_TYPE, { ...base, says: words(base) });
  if (signed.length > MAX_LENGTH) throw new Error('This is too long to sign. Shorten the details.');
  return signed;
}

// --- Checking --------------------------------------------------------------

/** Every reason not to act, in words for the person who has to decide. */
export const WHY = Object.freeze({
  not_readable: 'This is not a signed request, or it was changed on the way. Do not act on it.',
  other_company: 'The company you typed did not sign this. Do not act on it. Call the company on a number you already have.',
  not_for_you: 'This was signed for another company, not for yours. Do not act on it.',
  no_key: 'The company does not show any key in its web domain, so nobody can tell whether this is real. Do not act on it. Call the company on a number you already have.',
  not_signed: 'This was not signed with a key that the company shows now. It may be false, or the company may have replaced its key. Do not act on it. Call the company on a number you already have.',
  not_allowed: 'The company says that this key may not be used for a request like this. Do not act on it. Call the company on a number you already have.',
  from_the_future: 'This was signed later than the time on this computer. Check the clock, then try again.',
  over: 'This has run out. Do not act on it. If the company still wants it, it has to sign a new one.',
});
export type Checked = { ok: true; commitment: Commitment } | { ok: false; why: keyof typeof WHY; commitment?: Commitment };

const joined = (text: string) => text.replace(/\s+/g, '');
const pieces = (text: string) => text.split(/\r?\n[ \t]*\r?\n/).map(joined).filter(Boolean);
export const looksSigned = (text: string): boolean => /^[\w-]+(\.[\w-]+){2}$/.test(text);
/** The signed request in a file or an email, with whatever a mail program did to its lines. In a proof file our record stands under it. */
export function signedText(value: string): string {
  const [whole, [first = '']] = [joined(value), pieces(value)];
  return !looksSigned(whole) && looksSigned(first) ? first : whole;
}

export interface Parts { header: any; payload: any; body: string; signature: Uint8Array<ArrayBuffer> }
/** Null unless it is written the way we write it: three parts, each value in one form only. */
export function parts(signed: string, most: number): Parts | null {
  try {
    const pieces = signed.split('.');
    if (signed.length > most || pieces.length !== 3) return null;
    const [header, payload] = pieces.slice(0, 2).map((piece) => {
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(fromBase64url(piece));
      const value = JSON.parse(text);
      // So no other program can read something else in it, such as the second of two totals.
      if (!plain(value) || JSON.stringify(value) !== text) throw new Error('written in another way');
      return value;
    });
    return { header, payload, body: pieces.slice(0, 2).join('.'), signature: fromBase64url(pieces[2]) };
  } catch { return null; }
}
export async function signedWith(key: string, { body, signature }: Parts): Promise<boolean> {
  try {
    return await crypto.subtle.verify('Ed25519', await crypto.subtle.importKey('jwk', jwk(key), 'Ed25519', false, ['verify']), signature, utf8(body));
  } catch { return false; }
}

/**
 * The receiving company's side. `from` is the company you believe you deal with,
 * from your own records and never from the message. `to` is your own domain.
 * `records` are the TXT records at `_emilia.<from>`, which you look up yourself.
 * Act only on `ok`, and only on what is in `commitment`. A commitment next to
 * `ok: false` is there to show what was refused.
 */
export async function readCommitment(signed: string, { from, to, records, now = Date.now }: { from: string; to?: string; records: string[]; now?: () => number }): Promise<Checked> {
  const read = parts(signed, MAX_LENGTH);
  const { header, payload: p } = read ?? {} as Parts;
  if (!read || JSON.stringify(header) !== JSON.stringify({ alg: 'EdDSA', typ: COMMITMENT_TYPE, kid: header.kid }) || flaw(p)) return { ok: false, why: 'not_readable' };
  // Nothing about the contents before we know that this company signed it.
  if (p.iss !== normalizeDomain(from)) return { ok: false, why: 'other_company' };
  const shown = companyKeys(records);
  if (shown.length === 0) return { ok: false, why: 'no_key' };
  const lines = shown.filter(({ key }) => key === header.kid);
  if (lines.length === 0 || !await signedWith(header.kid, read)) return { ok: false, why: 'not_signed' };

  const commitment: Commitment = {
    from: p.iss, to: p.aud, action: p.action, job: p.job, of: p.of ?? null, fields: p.fields, details: p.details, total: p.total ?? null,
    by: p.by, approvedBy: p.approved_by ?? null, says: p.says, signedAt: p.iat * 1000, heldUntil: p.exp * 1000, key: header.kid,
  };
  const refuse = (why: keyof typeof WHY): Checked => ({ ok: false, why, commitment });
  if (to !== undefined && p.aud !== normalizeDomain(to)) return refuse('not_for_you');
  // Two lines for one key both count. A limit holds for every amount in it, whatever the amount is called.
  const all = amounts(p.details);
  if (!lines.every(({ by, max, understood }) => understood && (!by || by === (p.by.agent ? 'agents' : 'people')) && (!max || (p.total && [p.total, ...all].every((amount) => within(amount, max)))))) return refuse('not_allowed');
  if (commitment.signedAt > now() + CLOCK_SKEW_SECONDS * 1000) return refuse('from_the_future');
  if (commitment.heldUntil <= now()) return refuse('over');
  return { ok: true, commitment };
}

/** One file with the request, and with what we say about its key. For a request we never got to see. */
export const proofFile = (signed: string, record: string): string => `${signed}\n\n${record}\n`;

/**
 * For later, when the company has replaced its key or this service is gone. A
 * record holds what the company's own domain said about the key that signed the
 * request, and when we saw that. The same limits hold then as before. The record
 * of an acceptance also holds the request. Any other stands under the request in
 * one file, and names its fingerprint.
 * `emiliaKey` is our public key, which you kept or took from our public code.
 * `freedAt` is when the company freed the number, if it had by the time we made
 * the record. Then a stolen key may have signed this. Ask that company.
 * Null when it proves nothing.
 */
export async function readRecord(file: string, { from, to, emiliaKey }: { from: string; to?: string; emiliaKey: string }): Promise<{ commitment: Commitment; keySeenAt: number; accepted: { at: number; typedName: string; confirmation: string; freedAt: number | null } | null } | null> {
  const held = pieces(file);
  const read = parts(held.at(-1) ?? '', 4 * MAX_LENGTH);
  if (!read || held.length > 2 || read.header.typ !== 'emilia-record+jwt' || read.header.alg !== 'EdDSA' || !await signedWith(emiliaKey, read)) return null;
  const { from: company, commitment: inside, commitment_hash: hash, key_lines: lines, key_seen_at: seen, reported_at: accepted, typed_name: name, released_at: freed, sub } = read.payload;
  const signed = held.length === 2 ? held[0] : inside;
  // We say in whose domain we saw it. Without this, anyone could show us their own.
  if (!plain(company) || company.company !== normalizeDomain(from)) return null;
  if (typeof signed !== 'string' || !Array.isArray(lines) || !lines.every((line) => typeof line === 'string') || !Number.isSafeInteger(seen)) return null;
  if (held.length === 2 && hash !== await fingerprint(utf8(signed))) return null;
  const checked = await readCommitment(signed, { from, to, records: lines, now: () => seen * 1000 });
  return checked.ok ? { commitment: checked.commitment, keySeenAt: seen * 1000, accepted: name ? { at: accepted * 1000, typedName: name, confirmation: sub, freedAt: freed ? freed * 1000 : null } : null } : null;
}
