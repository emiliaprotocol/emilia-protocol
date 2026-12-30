// SPDX-License-Identifier: Apache-2.0
/**
 * An instruction is one exact thing one company's agent asks another company to
 * do. The agent signs it with its own key and sends it straight to that company.
 * The company then asks the exchange to clear it: see ./service.
 *
 * This file is what both sides and the exchange share. It has no database.
 */
import crypto from 'node:crypto';
import { decodeProtectedHeader, importJWK, jwtVerify, SignJWT, type JWK } from 'jose';
import { canonicalizeFinite } from '../canonical-json.js';
import { normalizeDomain } from '../standing/domain.js';
import { COSTS_MONEY, PEOPLE_ONLY } from './commitment.js';
import { cleanText, isFields, isJob, isMoney, isZero, misfit, only, plain, within, type Details, type Fields, type FieldType, type Money } from './details.js';

export { cleanText, isFields, isJob, isMoney, misfit, within, type Details, type Fields, type FieldType, type Money };

export const INSTRUCTION_TYPE = 'emilia-instruction+jwt';
export const CLEARING_TYPE = 'emilia-clearing+jwt';
export const RECORD_TYPE = 'emilia-record+jwt';
/** A clearing is permission to start now. After this it is only a record. */
export const CLEARING_SECONDS = 300;
const MAX_LIFETIME_SECONDS = 7 * 24 * 60 * 60;
const CLOCK_SKEW_SECONDS = 30;

/** When a named person has to approve the exact instruction. */
export type PersonRule = 'always' | 'never' | { over: Money };

export interface Instruction {
  agentId: string; from: string; to: string; action: string; job: string; details: Details;
  /** The most this can cost the sending company. Null when the agent did not say. */
  total: Money | null;
  /** Which form the agent filled in: the hash of the fields it read, names and labels included. */
  terms: string;
  /** Signed to go out as a link (see ./orders). Then it is no use at the other company's own system, and the other way round. */
  link: boolean;
  signedAt: number; expiresAt: number; hash: string;
}

/** What one company can ask another to do. The same word means the same thing everywhere, so one job is counted once everywhere. */
export const EXCHANGE_ACTIONS: Readonly<Record<string, string>> = Object.freeze({
  'order.place': 'place an order',
  'order.change': 'change an order',
  'order.cancel': 'cancel an order',
  'return.request': 'return goods',
  'quote.accept': 'accept a quote',
  'supplier.bank_account.change': 'change the bank account they are paid into',
});

export const isPersonRule = (value: unknown): value is PersonRule => value === 'always' || value === 'never'
  || (plain(value) && only(value, ['over']) && isMoney(value.over));

/**
 * A person approves every one of these, whatever the two companies chose: what a
 * request costs says nothing about where a changed order goes, or where later
 * payments do. In a request that a company signs itself, an agent cannot say them
 * at all. That is where the list comes from: see ./commitment.
 */
export const ALWAYS_A_PERSON: readonly string[] = Object.freeze(PEOPLE_ONLY.filter((action) => Object.hasOwn(EXCHANGE_ACTIONS, action)));

/** The rule that counts for this action, of the one a company chose and our own. The stricter one does. */
export const countingRule = (action: string, chosen: PersonRule): PersonRule => (ALWAYS_A_PERSON.includes(action) ? 'always' : chosen);

/**
 * A limit is compared with the total the agent signed, and with every other
 * amount in the details. What the receiving company calls a field, or which type
 * it gives it, makes no difference. No total means the person is needed. So does
 * a total of 0 for something that costs money: it does not say how much.
 */
export function needsPerson(chosen: PersonRule, { action, total, details }: { action: string; total: Money | null; details: Record<string, unknown> }): boolean {
  const rule = countingRule(action, chosen);
  if (typeof rule === 'string') return rule !== 'never';
  if (!total || (COSTS_MONEY.includes(action) && isZero(total))) return true;
  return ![total, ...Object.values(details).filter(isMoney)].every((sum) => within(sum, rule.over));
}

const sha256 = (text: string) => `sha256:${crypto.createHash('sha256').update(text, 'utf8').digest('hex')}`;
/** Of what was signed, not of the signature: one signature can be written in more than one way. */
export const instructionHash = (signed: string): string => sha256(signed.slice(0, signed.lastIndexOf('.')));
export const detailsHash = (details: Details): string => sha256(canonicalizeFinite(details));
export const termsHash = (fields: Fields): string => sha256(canonicalizeFinite(fields));

/** The public half of an agent's key: Ed25519 or P-256, and nothing private. Returns only the members that matter. */
export async function agentPublicKey(value: unknown): Promise<JWK | null> {
  if (!plain(value) || Object.hasOwn(value, 'd')) return null;
  const { kty, crv, x, y } = value as Record<string, string>;
  const jwk = kty === 'OKP' && crv === 'Ed25519' ? { kty, crv, x } : kty === 'EC' && crv === 'P-256' ? { kty, crv, x, y } : null;
  if (!jwk) return null;
  try { crypto.createPublicKey({ key: jwk, format: 'jwk' }); return jwk; } catch { return null; }
}
const algorithm = (jwk: JWK): string => (jwk.kty === 'EC' ? 'ES256' : 'EdDSA');

/**
 * The agent's side. `job` is your own number for the work, such as the purchase
 * order. One job is done once. `fields` are the ones you read from the other
 * company's terms and filled in. `total` is the most this can cost your company,
 * 0 when it costs nothing, such as a return. Where there is a limit, an order or
 * a quote for 0 needs the person. `link` is for an order that goes out as a link.
 */
export async function signInstruction({ key, agentId, from, to, action, job, fields, details, total, link = false, lifetimeSeconds = 24 * 60 * 60, now = Date.now }: {
  key: JWK; agentId: string; from: string; to: string; action: string; job: string; fields: Fields; details: Details; total?: Money; link?: boolean; lifetimeSeconds?: number; now?: () => number;
}): Promise<string> {
  const iat = Math.floor(now() / 1000);
  return new SignJWT({ action, job, details, terms: termsHash(fields), ...(total ? { total } : {}), ...(link ? { link } : {}) })
    .setProtectedHeader({ typ: INSTRUCTION_TYPE, alg: algorithm(key), kid: agentId })
    .setIssuer(normalizeDomain(from) ?? from).setAudience(normalizeDomain(to) ?? to).setIssuedAt(iat).setExpirationTime(iat + lifetimeSeconds).setJti(crypto.randomUUID())
    .sign(await importJWK(key, algorithm(key)));
}

/** Which agent says it signed this. Nothing is verified yet. */
export function claimedAgent(signed: unknown): string | null {
  if (typeof signed !== 'string' || signed.length > 16 * 1024) return null;
  try {
    const { kid, typ } = decodeProtectedHeader(signed);
    return typ === INSTRUCTION_TYPE && typeof kid === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(kid) ? kid : null;
  } catch { return null; }
}

/** Null unless the agent signed exactly this, for this company, and it has not run out. */
export async function readInstruction(signed: string, publicJwk: JWK, { from, to, now = Date.now }: { from: string; to?: string; now?: () => number }): Promise<Instruction | null> {
  try {
    const { payload, protectedHeader } = await jwtVerify(signed, await importJWK(publicJwk, algorithm(publicJwk)), {
      typ: INSTRUCTION_TYPE, algorithms: [algorithm(publicJwk)], issuer: from, ...(to ? { audience: to } : {}),
      requiredClaims: ['iat', 'exp', 'jti', 'aud'], clockTolerance: CLOCK_SKEW_SECONDS, currentDate: new Date(now()),
    });
    const { action, job, details, total = null, terms, link = false, iat, exp, aud } = payload as Record<string, any>;
    if (typeof aud !== 'string' || normalizeDomain(aud) !== aud || typeof action !== 'string' || !isJob(job) || !plain(details)) return null;
    if ((total !== null && !isMoney(total)) || typeof terms !== 'string' || typeof link !== 'boolean') return null;
    if (iat > now() / 1000 + CLOCK_SKEW_SECONDS || exp - iat > MAX_LIFETIME_SECONDS) return null;
    return { agentId: protectedHeader.kid!, from, to: aud, action, job, details: details as Details, total, terms, link, signedAt: iat, expiresAt: exp, hash: instructionHash(signed) };
  } catch { return null; }
}

/** What stood behind a person's passkey when it was made. */
export type VouchedBy =
  /** The one they had before, a colleague's passkey, or a record in the company's own web domain. */
  | 'own_passkey' | 'colleague' | 'domain'
  /** Only the key of the company's account: the very first passkey of a company. Or it is from before this was written down. */
  | 'company_key' | 'not_recorded';

export interface Clearing {
  id: string; job: string; action: string; details: Details;
  /** The most the sending company agreed to pay. Never charge more. Null when its agent did not say. */
  total: Money | null;
  /** `account` stays the same for as long as you deal with the same account. `since` is when it proved the domain. */
  from: { company: string; account: string; since: number; person: { name: string; email: string }; agent: string };
  /** In milliseconds. Do not start the job after this. */
  expiresAt: number;
  /** When the person approved this exact instruction, if they did. */
  approvedAt: number | null;
  /**
   * The passkey they approved it with: since when they have it, what stood behind
   * it at that moment, and the colleague who confirmed it, if one did. Null when
   * nobody approved, or when the exchange could not find out.
   */
  passkey: { since: number; vouchedBy: VouchedBy; confirmedBy: { name: string; email: string } | null } | null;
  /** Other jobs from this company with the same details. Worth a look before you act. */
  similar: { job: string; at: number }[];
}
export type ClearingResult =
  | { outcome: 'go'; clearing: Clearing; evidence: string }
  /** `earlier` is there when the job was already cleared for you: look in your own system for its id. */
  | { outcome: 'stop'; code: string; detail: string; earlier?: { id: string; clearedAt: number; sameInstruction: boolean }; account?: string }
  | { outcome: 'unknown' };

/**
 * The receiving company's side. Act only on `go`, and only on `clearing.details`.
 * `stop` is a definite refusal. `unknown` never permits the action: ask again,
 * and if the job was already cleared for you, look in your own system first.
 */
export async function clearInstruction({ exchange, key, authorization, me, from: customer, instruction, action, acceptAccount, now = Date.now, fetch = globalThis.fetch, timeoutMs = 10_000 }: {
  /** Address and public key of the exchange, from its setup page. Never taken from an answer. */
  exchange: string; key: JWK; authorization: string;
  /** Your own domain. */
  me: string;
  /** The company this request belongs to, from your own records and not from the agent. */
  from: string; instruction: string; action: string;
  /**
   * After `sender_account_changed`: the new account, once you have asked that
   * company, another way, whether it is theirs. Never send this automatically.
   */
  acceptAccount?: string;
  now?: () => number; fetch?: typeof globalThis.fetch; timeoutMs?: number;
}): Promise<ClearingResult> {
  try {
    const askedAt = Math.floor(now() / 1000);
    const from = normalizeDomain(customer);
    const response = await fetch(`${exchange}/clear`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
      headers: { authorization, 'content-type': 'application/json' }, body: JSON.stringify({ instruction, from, accept_account: acceptAccount }),
    });
    const body = await response.json() as Record<string, any>;
    if (response.status === 200) {
      const { payload } = await jwtVerify(body.clearing, await importJWK(key, algorithm(key)), {
        typ: CLEARING_TYPE, algorithms: [algorithm(key)], issuer: exchange, audience: normalizeDomain(me) ?? me,
        currentDate: new Date(now()), clockTolerance: CLOCK_SKEW_SECONDS, requiredClaims: ['iat', 'exp', 'jti'],
      });
      const said = payload as Record<string, any>;
      if (said.iat < askedAt - CLOCK_SKEW_SECONDS || said.action !== action || said.from.company !== from || said.instruction !== instructionHash(instruction)) return { outcome: 'unknown' };
      return { outcome: 'go', evidence: body.clearing, clearing: { id: said.jti, job: said.job, action, details: said.details, total: said.total ?? null, from: said.from, expiresAt: said.exp * 1000, approvedAt: said.approved_at ?? null, passkey: said.passkey ? { since: said.passkey.since, vouchedBy: said.passkey.vouched_by, confirmedBy: said.passkey.confirmed_by ?? null } : null, similar: said.similar } };
    }
    if (response.status >= 400 && response.status < 500 && response.status !== 429 && typeof body.type === 'string') {
      return { outcome: 'stop', code: body.type.split('/').at(-1)!, detail: String(body.detail ?? ''), ...(typeof body.clearing_id === 'string' ? { earlier: { id: body.clearing_id, clearedAt: Date.parse(body.cleared_at), sameInstruction: body.same_instruction === true } } : {}),
        ...(typeof body.account === 'string' ? { account: body.account } : {}) };
    }
    return { outcome: 'unknown' };
  } catch { return { outcome: 'unknown' }; }
}

/**
 * Say what happened. `not_done` gives the job number back, so say it only when
 * you are sure you will not do the job later. True when the exchange has it.
 */
export async function reportOutcome({ exchange, authorization, clearingId, outcome, reference, fetch = globalThis.fetch, timeoutMs = 10_000 }: {
  exchange: string; authorization: string; clearingId: string; outcome: 'done' | 'not_done' | 'unknown';
  /** Your own number for it, such as the order number. */
  reference?: string; fetch?: typeof globalThis.fetch; timeoutMs?: number;
}): Promise<boolean> {
  try {
    const response = await fetch(`${exchange}/outcome`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
      headers: { authorization, 'content-type': 'application/json' }, body: JSON.stringify({ clearing_id: clearingId, outcome, reference }),
    });
    return response.status === 200;
  } catch { return false; }
}
