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
import { canonicalize } from '../canonical-json.js';

export const INSTRUCTION_TYPE = 'emilia-instruction+jwt';
export const CLEARING_TYPE = 'emilia-clearing+jwt';
export const RECORD_TYPE = 'emilia-record+jwt';
/** A clearing is permission to start now. After this it is only a record. */
export const CLEARING_SECONDS = 300;
const MAX_LIFETIME_SECONDS = 7 * 24 * 60 * 60;
const CLOCK_SKEW_SECONDS = 30;

export interface Money { amount: string; currency: string }
/** When a named person has to approve the exact instruction. */
export type PersonRule = 'always' | 'never' | { over: Money };
export type FieldType = 'text' | 'number' | 'date' | 'money';
export type Fields = Record<string, { type: FieldType; label: string }>;
export type Details = Record<string, string | number | Money>;

export interface Instruction {
  agentId: string; from: string; to: string; action: string; job: string; details: Details;
  expiresAt: number; hash: string;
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

const JOB = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/;
const AMOUNT = /^(0|[1-9][0-9]{0,11})(\.[0-9]{1,4})?$/;
const HIDDEN = /[\p{C}\p{Zl}\p{Zp}]/u; // Control, invisible and direction-changing characters.
const plain = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const only = (value: Record<string, unknown>, keys: string[]) => Object.keys(value).length === keys.length && keys.every((k) => Object.hasOwn(value, k));
const cleanText = (value: unknown, max: number): value is string => typeof value === 'string' && value.trim() === value && value.length > 0 && value.length <= max && !HIDDEN.test(value);

export const isJob = (value: unknown): value is string => typeof value === 'string' && JOB.test(value);
export const isMoney = (value: unknown): value is Money => plain(value) && only(value, ['amount', 'currency'])
  && typeof value.amount === 'string' && AMOUNT.test(value.amount) && typeof value.currency === 'string' && /^[A-Z]{3}$/.test(value.currency);
export const isPersonRule = (value: unknown): value is PersonRule => value === 'always' || value === 'never'
  || (plain(value) && only(value, ['over']) && isMoney(value.over));

export function isFields(value: unknown): value is Fields {
  if (!plain(value)) return false;
  const entries = Object.entries(value);
  return entries.length >= 1 && entries.length <= 30 && entries.every(([name, field]) => /^[a-z][a-z0-9_]{0,39}$/.test(name)
    && plain(field) && only(field, ['type', 'label']) && ['text', 'number', 'date', 'money'].includes(field.type as string) && cleanText(field.label, 100));
}

const FITS: Record<FieldType, (value: unknown) => boolean> = {
  text: (value) => cleanText(value, 2000),
  number: (value) => typeof value === 'number' && Number.isFinite(value) && Math.abs(value) <= 1e12,
  date: (value) => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) && !Number.isNaN(Date.parse(value)) && new Date(value).toISOString().startsWith(value),
  money: isMoney,
};
/** Null when the details are exactly what the terms ask for. Otherwise the first field that is missing, wrong or unknown. */
export function misfit(fields: Fields, details: Record<string, unknown>): string | null {
  for (const [name, { type }] of Object.entries(fields)) if (!Object.hasOwn(details, name) || !FITS[type](details[name])) return name;
  return Object.keys(details).find((name) => !Object.hasOwn(fields, name)) ?? null;
}

const units = (amount: string): bigint => { const [whole, part = ''] = amount.split('.'); return BigInt(whole + part.padEnd(4, '0')); };
/** Anything a limit cannot be compared with, such as another currency or no amount at all, needs the person. */
export function needsPerson(rule: PersonRule, fields: Fields, details: Record<string, unknown>): boolean {
  if (typeof rule === 'string') return rule !== 'never';
  const sums = Object.keys(fields).filter((name) => fields[name].type === 'money').map((name) => details[name] as Money);
  return sums.length === 0 || sums.some((sum) => sum.currency !== rule.over.currency || units(sum.amount) > units(rule.over.amount));
}

const sha256 = (text: string) => `sha256:${crypto.createHash('sha256').update(text, 'utf8').digest('hex')}`;
export const instructionHash = (signed: string): string => sha256(signed);
export const detailsHash = (details: Details): string => sha256(canonicalize(details));

/** The public half of an agent's key: Ed25519 or P-256, and nothing private. Returns only the members that matter. */
export async function agentPublicKey(value: unknown): Promise<JWK | null> {
  if (!plain(value) || Object.hasOwn(value, 'd')) return null;
  const { kty, crv, x, y } = value as Record<string, string>;
  const jwk = kty === 'OKP' && crv === 'Ed25519' ? { kty, crv, x } : kty === 'EC' && crv === 'P-256' ? { kty, crv, x, y } : null;
  if (!jwk) return null;
  try { crypto.createPublicKey({ key: jwk, format: 'jwk' }); return jwk; } catch { return null; }
}
const algorithm = (jwk: JWK): string => (jwk.kty === 'EC' ? 'ES256' : 'EdDSA');

/** The agent's side. `job` is your own number for the work, such as the purchase order. One job is done once. */
export async function signInstruction({ key, agentId, from, to, action, job, details, lifetimeSeconds = 24 * 60 * 60, now = Date.now }: {
  key: JWK; agentId: string; from: string; to: string; action: string; job: string; details: Details; lifetimeSeconds?: number; now?: () => number;
}): Promise<string> {
  const iat = Math.floor(now() / 1000);
  return new SignJWT({ action, job, details })
    .setProtectedHeader({ typ: INSTRUCTION_TYPE, alg: algorithm(key), kid: agentId })
    .setIssuer(from).setAudience(to).setIssuedAt(iat).setExpirationTime(iat + lifetimeSeconds).setJti(crypto.randomUUID())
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
    const { action, job, details, iat, exp, aud } = payload as Record<string, any>;
    if (typeof aud !== 'string' || typeof action !== 'string' || !isJob(job) || !plain(details)) return null;
    if (iat > now() / 1000 + CLOCK_SKEW_SECONDS || exp - iat > MAX_LIFETIME_SECONDS) return null;
    return { agentId: protectedHeader.kid!, from, to: aud, action, job, details: details as Details, expiresAt: exp, hash: instructionHash(signed) };
  } catch { return null; }
}

export interface Clearing {
  id: string; job: string; action: string; details: Details;
  from: { company: string; person: { name: string; email: string }; agent: string };
  /** In milliseconds. Do not start the job after this. */
  expiresAt: number;
  /** When the person approved this exact instruction, if they did. */
  approvedAt: number | null;
  /** Other jobs from this company with the same details. Worth a look before you act. */
  similar: { job: string; at: number }[];
}
export type ClearingResult =
  | { outcome: 'go'; clearing: Clearing; evidence: string }
  /** `earlier` is there when the job was already cleared for you: look in your own system for its id. */
  | { outcome: 'stop'; code: string; detail: string; earlier?: { id: string; clearedAt: number } }
  | { outcome: 'unknown' };

/**
 * The receiving company's side. Act only on `go`, and only on `clearing.details`.
 * `stop` is a definite refusal. `unknown` never permits the action: ask again,
 * and if the job was already cleared for you, look in your own system first.
 */
export async function clearInstruction({ exchange, key, authorization, me, from, instruction, action, now = Date.now, fetch = globalThis.fetch, timeoutMs = 10_000 }: {
  /** Address and public key of the exchange, from its setup page. Never taken from an answer. */
  exchange: string; key: JWK; authorization: string;
  /** Your own domain. */
  me: string;
  /** The company this request belongs to, from your own records and not from the agent. */
  from: string; instruction: string; action: string;
  now?: () => number; fetch?: typeof globalThis.fetch; timeoutMs?: number;
}): Promise<ClearingResult> {
  try {
    const askedAt = Math.floor(now() / 1000);
    const response = await fetch(`${exchange}/clear`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
      headers: { authorization, 'content-type': 'application/json' }, body: JSON.stringify({ instruction, from }),
    });
    const body = await response.json() as Record<string, any>;
    if (response.status === 200) {
      const { payload } = await jwtVerify(body.clearing, await importJWK(key, algorithm(key)), {
        typ: CLEARING_TYPE, algorithms: [algorithm(key)], issuer: exchange, audience: me,
        currentDate: new Date(now()), clockTolerance: CLOCK_SKEW_SECONDS, requiredClaims: ['iat', 'exp', 'jti'],
      });
      const said = payload as Record<string, any>;
      if (said.iat < askedAt - CLOCK_SKEW_SECONDS || said.action !== action || said.from.company !== from || said.instruction !== instructionHash(instruction)) return { outcome: 'unknown' };
      return { outcome: 'go', evidence: body.clearing, clearing: { id: said.jti, job: said.job, action, details: said.details, from: said.from, expiresAt: said.exp * 1000, approvedAt: said.approved_at ?? null, similar: said.similar } };
    }
    if (response.status >= 400 && response.status < 500 && response.status !== 429 && typeof body.type === 'string') {
      return { outcome: 'stop', code: body.type.split('/').at(-1)!, detail: String(body.detail ?? ''), ...(typeof body.clearing_id === 'string' ? { earlier: { id: body.clearing_id, clearedAt: Date.parse(body.cleared_at) } } : {}) };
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
