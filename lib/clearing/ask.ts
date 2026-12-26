// SPDX-License-Identifier: Apache-2.0
/**
 * Asking the clearinghouse from a program: the command line tool and the check
 * before a payment. The answer is worked out here, from the company's own
 * signature and the key in its own DNS, which this computer looks up itself.
 */
import { Resolver } from 'node:dns/promises';
import { readFileSync } from 'node:fs';
import { recordHost } from '../standing/domain-name.js';
import type { Facts } from './entry.js';
import { established, givenOutBy, oddAddress } from './odd-address.js';
import { decide, printsFor, type CheckAnswer, type Verdict } from './verdict.js';

export const SERVER = 'https://www.emiliaprotocol.ai';
export const BASE = '/api/v1/clearing';
export const DAY = 86_400_000;
/** How new is new: a company, a key or a bank account here, and a web address anywhere. */
const NEW_HERE_DAYS = 14;
const NEW_ADDRESS_DAYS = 90;

/** Anything that stops the job. It ends with 2: not done. */
export class Stop extends Error {}
export class Refusal extends Stop {
  constructor(message: string, public readonly code: string, public readonly status: number) { super(message); }
}

export const many = (n: number, one: string, more = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : more}`;
/** Text from a file or from a server, never able to move the cursor or hide lines. */
export const shown = (text: string) => text.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, ' ');
export const lastFour = (account: string) => `ending ${account.slice(-4)}`;

// --- Where we are talking to ----------------------------------------------

export interface Place {
  server: string;
  local: boolean;
  /** Before a payment: never wait long, and go by this computer's clock. */
  careful: boolean;
  /** How far this computer's clock is behind this server's. */
  behind: number;
}
export function place(server?: string, careful = false): Place {
  const given = server ?? process.env.EMILIA_SERVER ?? SERVER;
  let url: URL;
  try { url = new URL(given); } catch { throw new Stop(`${given} is not a web address for a server.`); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(local && url.protocol === 'http:')) throw new Stop('The server address has to start with https://');
  return { server: url.origin, local, careful, behind: 0 };
}

/** Every TXT line at _emilia.<company>. Throws when DNS gives no answer. "No such line" is an answer. */
export async function dnsLines({ local }: Place, company: string): Promise<string[]> {
  const host = recordHost(company);
  // Only for tests of a server on this computer.
  if (local && process.env.EMILIA_TEST_DNS) {
    let map: Record<string, string[]>;
    try { map = JSON.parse(readFileSync(process.env.EMILIA_TEST_DNS, 'utf8')); } catch { throw new Stop('The test DNS file could not be read.'); }
    return (map[host] ?? []).map((line) => line.trim());
  }
  try {
    return (await new Resolver({ timeout: 3000, tries: 3 }).resolveTxt(host)).map((chunks) => chunks.join('').trim());
  } catch (error: any) {
    if (['ENOTFOUND', 'ENODATA'].includes(error?.code)) return [];
    throw new Stop(`We could not look up ${host} in DNS, so we could not find out. Check your connection and try again.`);
  }
}

// --- Calls ------------------------------------------------------------------

/** How far this computer's clock is behind the server's. */
let behind = 0;
export const clockBehind = () => behind;
export const now = () => Date.now() + behind;
/** Where to say that we are waiting. A payment system hears nothing. */
export const waiting = { say: (_text: string): void => {} };
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export async function send<T>(at: Place, path: string, init: { method?: string; headers?: () => Promise<Record<string, string>>; body?: string } = {}): Promise<T> {
  for (let tries = 1; ; tries += 1) {
    let response: Response;
    try {
      response = await fetch(`${at.server}${BASE}${path}`, {
        method: init.method ?? 'GET', body: init.body, cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(at.careful ? 10_000 : 60_000),
        headers: await init.headers?.() ?? {},
      });
    } catch {
      throw new Refusal(`We could not reach ${at.server}. Check your connection and try again.`, 'unreachable', 0);
    }
    const theirs = Date.parse(response.headers.get('date') ?? '');
    if (Number.isFinite(theirs)) at.behind = behind = Math.abs(theirs - Date.now()) > 30_000 ? theirs - Date.now() : 0;
    // What we send is for this server only.
    if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) throw new Refusal(`${at.server} sends us to another address, and we do not follow it. Give the address of the clearinghouse itself.`, 'redirected', response.status);
    if (response.status === 429) {
      const wait = Number(response.headers.get('retry-after') ?? 60);
      if (tries < 4 && wait <= 120 && !at.careful) { waiting.say(`Too many calls. Waiting ${wait} seconds.`); await sleep(wait * 1000); continue; }
      throw new Refusal('Too many tries in a short time. Wait a minute and try again.', 'too_many_requests', 429);
    }
    const value: any = await response.json().catch(() => null);
    if (!response.ok) throw new Refusal(shown(String(value?.detail || `The server answered ${response.status}. Try again later.`)), String(value?.type ?? '').split('/').at(-1) || 'unknown', response.status);
    if (value === null) throw new Refusal(`${at.server} did not answer the way the clearinghouse does.`, 'unknown', response.status);
    return value as T;
  }
}
export const open = <T>(at: Place, path: string, body: unknown) => send<T>(at, path, { method: 'POST', body: JSON.stringify(body), headers: async () => ({ 'content-type': 'application/json' }) });


// --- The answer ---------------------------------------------------------------

const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);
/** A reason to look before acting. `onlyNew` ones pass with --allow-new. */
export interface Warning { text: string; onlyNew: boolean }
function warningsFor(answer: CheckAnswer, verdict: Verdict, company: string, facts: Facts, now: () => number, behind: number): Warning[] {
  const list: Warning[] = [];
  const add = (text: string, onlyNew = false) => list.push({ text, onlyNew });
  const age = (ms: number) => Math.max(0, Math.floor((now() - ms) / DAY));
  const newer = (ms: number, days: number) => !Number.isFinite(ms) || now() - ms < days * DAY;
  // A time that we do not know is not the same as new.
  const came = (ms: number, what: string) => add(`${what} ${since(ms)}.`, Number.isFinite(ms));
  const since = (ms: number) => (Number.isFinite(ms) ? `${many(age(ms), 'day')} ago` : 'at a time we do not know');
  if (answer.since === null ? verdict.says === 'clears' : newer(Date.parse(answer.since), NEW_HERE_DAYS)) came(Date.parse(answer.since ?? ''), `${company} joined the clearinghouse`);
  if (verdict.says === 'clears') {
    if (verdict.keySince === null || newer(verdict.keySince, NEW_HERE_DAYS)) came(verdict.keySince ?? NaN, 'The key that signed this came in');
    if (facts.kind === 'account' && newer(verdict.putIn, NEW_HERE_DAYS)) came(verdict.putIn, 'This bank account came in');
    if (facts.kind === 'order' && verdict.addressOpen) add(`${company} did not sign where this order goes. Check the delivery address another way.`);
  }
  if (answer.address_since && newer(Date.parse(answer.address_since), NEW_ADDRESS_DAYS)) came(Date.parse(answer.address_since), `The web address ${shown(answer.address_name ?? company)} was registered`);
  if (answer.looks_like?.length && !established(answer, now())) add(`Other web addresses here look like this one: ${shown(answer.looks_like.join(', '))}.`);
  const off = Math.abs(behind) > DAY ? Math.round(Math.abs(behind) / DAY) : 0;
  if (off > 0) add(`This computer's clock is ${many(off, 'day')} off. Set it, then check again.`);
  const { listed_fake: fake, stands_for: copied } = answer;
  if (fake) add(`${shown(fake.name)} lists ${shown(fake.address)} as a fake used in its name. Its own address is ${shown(fake.real)}. Source: ${shown(fake.source)}`);
  else if (copied && !established(answer, now())) add(`${company} looks like ${shown(copied)}, which is a real address and another one.`);
  const giver = givenOutBy(company);
  if (giver) add(`${company} is a name under ${giver}. Whoever runs ${giver} gives such names out.`);
  const odd = oddAddress(company);
  if (odd?.why === 'inside') add(`The address ${odd.name} stands inside ${company}. They are not the same company.`);
  if (odd?.why === 'letters') add(`${company} is written with letters that can pass for others.`);
  return list;
}

function inWords(verdict: Verdict, company: string, what: string, answer: CheckAnswer, holding: Warning[]): string[] {
  const call = 'Call them on a number you already have.';
  if (verdict.says === 'clears') {
    return [
      holding.length
        ? `NOT SURE YET. ${company} signed that ${what} is its own, on ${day(verdict.entry.signedAt)}, but look into what is below before you act.`
        : `CLEARS. ${company} signed that ${what} is its own, on ${day(verdict.entry.signedAt)}.`,
      // Its name for the agent is only what somebody wrote, so it is not repeated here.
      ...(verdict.entry.agent ? ['It was placed by an AI agent.'] : []),
      `This does not say that ${company} will pay or is honest.`,
    ];
  }
  if (verdict.says === 'taken_back') return [verdict.replaced ? `DOES NOT CLEAR. ${company} changed ${what} on ${day(verdict.at)}, so this version is out of date. Do not act on it. Ask for the current one.` : `DOES NOT CLEAR. ${company} canceled ${what} and took it back on ${day(verdict.at)}. Do not act on it.`];
  if (verdict.says === 'ran_out') return [`DOES NOT CLEAR. ${company} signed ${what}, but that ran out on ${day(verdict.at)}. Ask them to put it in again before you act. ${call}`];
  if (verdict.says === 'not_here') return [`DOES NOT CLEAR. ${company} shows no key in its web domain, so nothing can clear in its name. ${call}`];
  if (answer.since === null && !(verdict.says === 'does_not_clear' && verdict.firm)) return [`DOES NOT CLEAR. ${company} is not in the clearinghouse, so we cannot tell if this is real. ${call}`];
  if (verdict.says === 'nothing_in') return [`DOES NOT CLEAR. ${company} joined but has put in no ${answer.has.order ? 'bank accounts' : 'orders or none of this kind'}, so we cannot tell if this is real. ${call}`];
  return [
    `DOES NOT CLEAR. ${company} has not signed ${what} with these facts.`,
    !verdict.firm ? `Do not act on it. ${call}`
      : what.startsWith('order') ? `${company} says that only what it signed counts. Do not act on it.`
        : `${company} lists its bank accounts here, and this is not one of them. Do not pay into it. ${call}`,
  ];
}

export interface Looked { answer: CheckAnswer; verdict: Verdict; warnings: Warning[]; words: string[]; /** It clears, and there is nothing to look into first. */ sure: boolean }
export async function look(at: Place, company: string, facts: Facts, what: string, allowNew = false): Promise<Looked> {
  const answer = await open<CheckAnswer>(at, '/check', { company, kind: facts.kind, prints: await printsFor(company, facts) });
  if (at.careful && Math.abs(at.behind) > 600_000) throw new Stop(`This computer's clock is ${many(Math.round(Math.abs(at.behind) / 60_000), 'minute')} off, or ours is. Set it, then check again.`);
  const time = () => Date.now() + (at.careful ? 0 : at.behind);
  if (answer.company !== company || !Array.isArray(answer.entries) || !Array.isArray(answer.keys) || !Array.isArray(answer.take_backs)) throw new Stop('The server did not answer the way we expect. We could not find out. Get the newest version of this file.');
  const records = await dnsLines(at, company);
  const keys = records.filter((line) => line.startsWith('emilia-key='));
  const set = (lines: string[]) => JSON.stringify([...new Set(lines.map((line) => line.trim()))].sort());
  if (set(keys) !== set(answer.keys)) {
    throw new Stop(`UNKNOWN. The key lines that ${company} shows in DNS are not the ones that the server sent. A change can take a while to reach everyone. Try again later. Until it clears, do not act on it.`);
  }
  // Our word is never enough: the lines and the rule come from the company's own DNS.
  const rule = records.includes('emilia-orders=all') ? 'all' : records.includes('emilia-orders=agents') ? 'agents' : null;
  const verdict = await decide({ ...answer, rule }, facts, time, keys);
  const warnings = warningsFor(answer, verdict, company, facts, time, at.behind);
  const holding = warnings.filter(({ onlyNew }) => !(onlyNew && allowNew));
  const words = inWords(verdict, company, what, answer, holding);
  const sure = verdict.says === 'clears' && holding.length === 0;
  return { answer, verdict, warnings, words, sure };
}
