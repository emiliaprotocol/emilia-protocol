// SPDX-License-Identifier: Apache-2.0
/**
 * The hosted clearinghouse. A company is known by its domain only: its keys and
 * what it says about orders always come from its DNS as it is now, never from
 * our database. A call for a company is signed with one of those keys. Routes
 * stay thin and call this.
 */
import crypto from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { companyKeys, parts, signedText } from '../exchange/commitment.js';
import { typedMoney } from '../exchange/details.js';
import { seal, open, secretFor } from '../crypto/secret-box.js';
import { epProblem } from '../errors.js';
import { readLimitedText } from '../http/body-limit.js';
import { logger } from '../logger.js';
import { checkRateLimit } from '../rate-limit.js';
import { companySays, normalizeDomain } from '../standing/domain.js';
import { recordHost } from '../standing/domain-name.js';
import { json } from '../standing/service.js';
import { strictJsonGate } from '../strict-json.js';
import { getGuardedClient } from '../write-guard.js';
import { addressSince } from './address-age.js';
import { payAt } from './billing.js';
import { dnsHost, type DnsHost } from './dns-host.js';
import { accountFacts, entryPrint, isPrint, KINDS, MAX_ENTRY_LENGTH, orderFacts, readEntry, readTakeBack, requestFrom, requestHolds, type Facts, type Kind } from './entry.js';
import { asked, kept, ownName, registrableName, sharedEnding } from './look-alike.js';
import { standsFor, vetted } from './odd-address.js';
import { noticeOf, publishedFake } from './published-fakes.js';
import { decide, endedAt, endsOf, printsFor, type CheckAnswer, type CompanyAnswer, type HeldEntry } from './verdict.js';

const REFUSALS: Record<string, [number, string]> = {
  invalid_request: [400, 'Something in the request is not valid.'],
  invalid_domain: [400, 'Type the web address of the company, for example acme.com.'],
  not_signed_in: [401, 'Sign this call with a key that is in your web domain now, and check that the clock on your computer is right.'],
  too_many_requests: [429, 'Too many tries in a short time. Wait a minute and try again.'],
  not_joined: [409, 'Your company has not joined the clearinghouse yet. Join first.'],
  not_here: [409, 'This company is not in the clearinghouse, so we cannot pass this on. Call them on a number you already have.'],
  out_of_date: [409, 'One of the old versions was canceled or changed since you looked, so nothing was put in and nothing taken back. Look again, then try again.'],
  plan_full: [409, 'The free plan keeps 25 orders and 5 bank accounts at a time. Take some back, or move to the business plan.'],
  too_many_reports: [429, 'This company has too many reports it has not read yet. Call them on a number you already have.'],
};

export class Refusal extends Error {
  constructor(public readonly code: string, public readonly extras: Record<string, unknown> = {}, public readonly detail?: string) {
    super(code);
    this.name = 'Refusal';
  }
}
const refuse = (code: string, extras?: Record<string, unknown>, detail?: string): never => { throw new Refusal(code, extras, detail); };

export async function call<T = any>(name: string, args: Record<string, unknown>): Promise<T> {
  const { data, error } = await getGuardedClient().rpc(name, args);
  if (!error) return data as T;
  if (error.code === 'P0001' && Object.hasOwn(REFUSALS, error.message)) refuse(error.message);
  throw error;
}

export async function answer(work: () => Promise<Response | object>, trouble = 'We could not finish this just now. Try again.'): Promise<Response> {
  try {
    const result = await work();
    return result instanceof Response ? result : json(result);
  } catch (error) {
    if (error instanceof Refusal) return epProblem(REFUSALS[error.code][0], error.code, error.detail ?? REFUSALS[error.code][1], error.extras);
    logger.error('[clearing] request failed:', (error as Error)?.message);
    return epProblem(503, 'temporarily_unavailable', trouble);
  }
}

const domainOf = (value: unknown): string => normalizeDomain(value) ?? refuse('invalid_domain');
const object = (value: unknown): Record<string, any> => (value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, any> : refuse('invalid_request'));
const list = (value: unknown, most: number): any[] => (Array.isArray(value) && value.length >= 1 && value.length <= most ? value : refuse('invalid_request'));
const iso = (value: string | number | null): string | null => (value === null ? null : new Date(value).toISOString());

/** A small JSON body from anybody. */
export async function readBody(request: Request, most: number): Promise<{ text: string; value: Record<string, any> } | Response> {
  const read = await readLimitedText(request, most);
  if (!read.ok) return epProblem(read.status, read.code, read.detail);
  return parsed(read.text);
}
function parsed(text: string): { text: string; value: Record<string, any> } | Response {
  if (!text) return { text, value: {} };
  if (strictJsonGate(text).ok) {
    const value = JSON.parse(text);
    if (value && typeof value === 'object' && !Array.isArray(value)) return { text, value };
  }
  return epProblem(400, 'invalid_json', 'The body must be a JSON object.');
}

// --- Signed calls -----------------------------------------------------------

/** The keys the web address shows now, leaving out one with a line we do not understand. */
const shownKeys = (records: string[]): string[] => {
  const lines = companyKeys(records);
  return [...new Set(lines.map((line) => line.key))].filter((key) => lines.every((line) => line.key !== key || line.understood));
};

export interface Signed { company: string; key: string; /** The key is one that only AI agents may use. */ agent: boolean; keys: string[]; body: Record<string, any> }

/**
 * requestHolds() turns away a key that only AI agents may use, since such a key
 * does not manage the account. Where an agent is allowed, the same token is
 * checked again with the "by=" taken off the lines of that one key. Every other
 * limit still stands, here and on each entry.
 */
async function agentHolds(token: string, check: Parameters<typeof requestHolds>[1]) {
  const key = parts(token, MAX_ENTRY_LENGTH)?.header.kid;
  const lines = companyKeys(check.records).filter((line) => line.key === key);
  if (!lines.length || !lines.every((line) => line.understood && line.by !== 'people') || !lines.some((line) => line.by === 'agents')) return null;
  const records = check.records.map((record) => (companyKeys([record])[0]?.key === key ? `emilia-key=${key}` : record));
  return requestHolds(token, { ...check, records });
}

async function signedIn(request: Request, most: number, agents: boolean): Promise<Signed | Response> {
  const token = request.headers.get('x-emilia-signed');
  const company = requestFrom(token);
  if (!token || !company) return refuse('not_signed_in');
  const read = await readLimitedText(request, most);
  if (!read.ok) return epProblem(read.status, read.code, read.detail);
  const { keys } = await companySays(company);
  const check = { from: company, method: request.method, path: new URL(request.url).pathname, body: read.text, records: keys };
  let held = await requestHolds(token, check);
  const agent = !held && agents;
  if (agent) held = await agentHolds(token, check);
  if (!held) return refuse('not_signed_in');
  if (!(await checkRateLimit(company, 'clearing_company_signed')).allowed) return refuse('too_many_requests');
  const body = parsed(read.text);
  if (body instanceof Response) return body;
  // Before anything is shown or changed: is this still the company that joined?
  await call('clearing_arrive', { p_domain: company, p_key: held.key, p_keys_now: companyKeys(keys).map(({ key }) => key), p_agent: agent });
  return { company, key: held.key, agent, keys, body: body.value };
}

/** A call that one company signs. Everything it does is for that company only. */
export function signedCall(request: Request, work: (who: Signed) => Promise<object>, { most = 64 * 1024, agents = false } = {}): Promise<Response> {
  return answer(async () => {
    const who = await signedIn(request, most, agents);
    return who instanceof Response ? who : work(who);
  });
}

// --- Public calls -----------------------------------------------------------

/** When the web address was registered. A name below it was never registered, so the name above it answers. */
async function age(domain: string): Promise<{ address_since: string | null; address_name: string | null }> {
  const name = registrableName(domain).registrable;
  const date = await addressSince(name);
  return { address_since: date, address_name: date === null ? null : name };
}

/** When the name of an address was registered. Names under a shared one are given out to anybody, so its date is not theirs. */
const nameSince = async (domain: string): Promise<string | null> => (sharedEnding(domain) ? null : addressSince(registrableName(domain).registrable));

/**
 * A company here is named beside an address that looks like its own, unless we
 * know that the address asked about is the older one. So whoever copies a name
 * later casts no doubt on the company that had it first. Who joined first says
 * nothing: a thief is often faster. And a name below another has no date of its
 * own, so for that one every look-alike is named.
 */
async function looksLike(company: string, alike: { domain: string }[], registered: string | null): Promise<string[]> {
  if (vetted(company)) return [];
  const names = alike.map((other) => other.domain);
  // So many alike that some are left out: then someone may be crowding the list,
  // and which of them is older cannot be told from what we have.
  if (registered === null || registrableName(company).registrable !== company || names.length >= 50) return names.slice(0, 5);
  const older = await Promise.all(names.map(async (other) => {
    const theirs = vetted(other) ? null : await nameSince(other);
    return theirs !== null && Date.parse(registered) < Date.parse(theirs);
  }));
  return names.filter((_other, index) => !older[index]).slice(0, 5);
}

type ResolveNs = (name: string) => Promise<string[]>;
const resolveNs: ResolveNs = (name) => new Resolver({ timeout: 1500, tries: 1 }).resolveNs(name);
/** The first address this one may copy that has name servers. Not knowing is no error: then there is none. */
export async function realBehind(company: string, resolve: ResolveNs = resolveNs): Promise<string | null> {
  const names = standsFor(company);
  const there = await Promise.all(names.map(async (name) => {
    try { return (await resolve(registrableName(name).registrable)).length > 0; } catch { return false; }
  }));
  return names.find((_name, index) => there[index]) ?? null;
}

/** What organizations have published themselves about this address. */
function published(company: string): Pick<CompanyAnswer, 'listed_fake' | 'notice'> {
  const fake = publishedFake(company);
  const own = noticeOf(company);
  return {
    listed_fake: fake ? { address: fake.address, real: fake.notice.real, name: fake.notice.name, source: fake.notice.source, read: fake.notice.read, verify: fake.notice.verify } : null,
    notice: own ? { real: own.real, name: own.name, source: own.source, read: own.read, verify: own.verify, fakes: own.fakes.length } : null,
  };
}

export async function companyAnswer(company: string): Promise<CompanyAnswer> {
  const said = published(company);
  const forms = asked(company);
  const [[says, row], address, standing] = await Promise.all([
    companySays(company).then(async (found) => [found, await call('clearing_company', {
      p_domain: company, p_registrable: ownName(company).registrable, p_exact: forms.exact, p_any: forms.any, p_near: forms.near, p_keys: shownKeys(found.keys),
    })] as const),
    age(company),
    said.listed_fake ? said.listed_fake.real : realBehind(company).catch(() => null),
  ]);
  return { company, keys: says.keys, rule: says.rule, since: iso(row.since), has: { order: row.order, account: row.account }, ...address,
    looks_like: await looksLike(company, row.alike, address.address_since), stands_for: standing, ...said };
}
export const company = (value: unknown) => answer(() => companyAnswer(domainOf(value)), 'We could not look this company up just now. Try again.');

const lookupFor = (domain: string, kind: Kind, print: string): string =>
  crypto.createHmac('sha256', secretFor('clearing-lookup')).update(JSON.stringify([domain, kind, print])).digest('base64url');

const WRONG: Record<string, string> = {
  number: 'Check the order number. Use the letters and numbers as they stand on the order.',
  total: 'Check the total and the currency. Type the total like 1,250.00 and the currency as three letters, such as USD.',
  postcode: 'Check the ZIP or postal code of the delivery address.',
  account: 'Check the bank account number or IBAN. One of the digits may be wrong.',
  bank: 'Check the routing number or SWIFT code of the bank. An IBAN needs none.',
};
const text = (value: unknown, most = 100): string => (typeof value === 'string' && value.length <= most ? value : '');
/** For programs that send what stands on the order instead of fingerprints. */
function typedFacts(body: Record<string, any>): Facts {
  const facts = body.kind === 'order'
    ? orderFacts(text(body.number), typedMoney(text(typeof body.total === 'number' ? String(body.total) : body.total), text(body.currency)), text(body.postcode))
    : accountFacts(text(body.account), text(body.bank));
  if ('wrong' in facts) return refuse('invalid_request', { field: facts.wrong }, WRONG[facts.wrong]);
  return facts;
}

/** For the count, when only fingerprints came: would the reader get a yes? As decide() has it. */
async function anyHolds(answer: CheckAnswer, from: string, kind: Kind, prints: string[]): Promise<boolean> {
  const ends = endsOf(answer, from, kind, prints);
  const holds = await Promise.all(answer.entries.map(async ({ signed, taken_back: withIt }) => {
    const read = await readEntry(signed, { from, records: answer.keys });
    const ended = read.ok ? endedAt(ends, read.entry.print) : 0;
    return !withIt && read.ok && ended < read.entry.signedAt && !(ended > -Infinity && read.entry.agent);
  }));
  return holds.includes(true);
}

export async function check(body: Record<string, any>): Promise<object> {
  const domain = domainOf(body.company);
  const kind: Kind = KINDS.includes(body.kind) ? body.kind : refuse('invalid_request', { field: 'kind' }, 'Say what to check: "order" or "account".');
  const asked = body.prints;
  if (asked !== undefined && !(Array.isArray(asked) && asked.length >= 1 && asked.length <= 2 && asked.every(isPrint))) {
    return refuse('invalid_request', { field: 'prints' });
  }
  const facts = asked === undefined ? typedFacts(body) : null;
  const prints: string[] = facts ? await printsFor(domain, facts) : asked;
  const [about, held] = await Promise.all([
    companyAnswer(domain),
    call<{ entries: (HeldEntry & { id: string })[]; take_backs: string[] }>('clearing_find', { p_domain: domain, p_kind: kind, p_lookups: prints.map((print) => lookupFor(domain, kind, print)) }),
  ]);
  const found: CheckAnswer = {
    ...about,
    entries: held.entries.map((row) => ({ signed: open(row.signed), taken_back: row.taken_back === null ? null : open(row.taken_back), put_in: iso(row.put_in)!, key_since: iso(row.key_since) })),
    take_backs: held.take_backs.map((signed) => open(signed)),
  };
  const verdict = facts ? await decide(found, facts) : null;
  const cleared = verdict ? verdict.says === 'clears' : await anyHolds(found, domain, kind, prints);
  // Counting is for the company. It never stands in the way of the answer.
  await call('clearing_count', { p_domain: domain, p_kind: kind, p_cleared: cleared, p_ids: held.entries.map((row) => row.id) })
    .catch((error) => logger.error('[clearing] count failed:', error?.message));
  return verdict ? { ...found, verdict } : found;
}

/** Every line we would read, and who runs the company's DNS. */
export async function dnsLines(value: unknown): Promise<{ company: string; lines: string[]; host: DnsHost | null; too_many?: true }> {
  const domain = domainOf(value);
  const resolver = new Resolver({ timeout: 1500, tries: 2 });
  const none = (error: unknown) => ['ENOTFOUND', 'ENODATA'].includes((error as NodeJS.ErrnoException)?.code ?? '');
  const lines = async () => {
    try {
      return (await resolver.resolveTxt(recordHost(domain))).map((chunks) => chunks.join('').trim()).filter((line) => line.startsWith('emilia-'));
    } catch (error) {
      if (none(error)) return [];
      throw error;
    }
  };
  // A subdomain often has no name servers of its own. Not knowing who runs them is no error.
  const host = async () => {
    for (const labels = domain.split('.'); labels.length >= 2; labels.shift()) {
      try {
        return dnsHost(await resolver.resolveNs(labels.join('.')));
      } catch (error) {
        if (!none(error)) break;
      }
    }
    return null;
  };
  const [shown, runs] = await Promise.all([lines(), host()]);
  // A cut list could leave out a key that should not be there, so there is none.
  return shown.length > 50 ? { company: domain, lines: [], host: runs, too_many: true } : { company: domain, lines: shown, host: runs };
}

export async function report(body: Record<string, any>, from: string): Promise<{ saved: true }> {
  const domain = domainOf(body.company);
  const [what, contact] = [typeof body.what === 'string' ? body.what.trim() : '', typeof body.contact === 'string' ? body.contact.trim() : ''];
  if (!KINDS.includes(body.kind)) return refuse('invalid_request', { field: 'kind' });
  if (!what || what.length > 2000) return refuse('invalid_request', { field: 'what' }, 'Say what happened, in at most 2,000 characters.');
  if (contact.length > 200 || (body.contact !== undefined && typeof body.contact !== 'string')) return refuse('invalid_request', { field: 'contact' }, 'Keep how to reach you to 200 characters.');
  // Where no header we trust says who is asking, there is no address to count.
  if (from !== 'unknown' && !(await checkRateLimit(`${from} ${domain}`, 'clearing_report_company')).allowed) {
    return refuse('too_many_requests', {}, 'You have sent this company a few reports today already. Call them on a number you already have.');
  }
  await call('clearing_report', { p_domain: domain, p_kind: body.kind, p_what: seal(what), p_contact: contact ? seal(contact) : null });
  return { saved: true };
}

// --- A company's own calls ---------------------------------------------------

export async function join(who: Signed): Promise<{ company: string; since: string }> {
  const { company: domain } = who;
  const forms = kept(domain);
  const { since } = await call('clearing_join', { p_domain: domain, p_skeletons: forms.skeletons, p_near: forms.near, p_registrable: ownName(domain).registrable, p_key: who.key });
  return { company: domain, since: iso(since)! };
}

// The shape of sealNote(). So a program cannot put a bank account here unlocked by mistake.
const NOTE = /^([A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+)?$/;

export async function addEntries({ company: domain, key, agent, keys, body }: Signed): Promise<{ kept: number; already: number; taken_back: number[]; ended?: number; still?: number }> {
  const items = list(body.entries, 200);
  if (body.again !== undefined && typeof body.again !== 'boolean') return refuse('invalid_request', { field: 'again' });
  // The versions that these replace. An agent's key takes nothing back.
  const ends = body.take_backs === undefined ? [] : agent ? refuse('invalid_request', { field: 'take_backs' }) : await takeBacksOf(domain, keys, body.take_backs, true);
  const kept: object[] = [];
  // All are checked before any is kept.
  for (const [index, item] of items.entries()) {
    const bad = (why: string) => refuse('invalid_request', { index, why }, `Entry ${index + 1} is not valid, so nothing was kept.`);
    const { signed, note = '', placeless } = object(item);
    if (typeof signed !== 'string') return bad('not_readable');
    if (typeof note !== 'string' || note.length > 1024 || !NOTE.test(note)) return bad('note');
    const read = await readEntry(signed, { from: domain, records: keys });
    if (!read.ok) return bad(read.why);
    const { entry } = read;
    // An agent's key puts in only what it signed itself and says an agent placed.
    if (agent && (entry.key !== key || !entry.agent)) return bad('not_allowed');
    // Asked of every order, also one without a ZIP: otherwise a take-back could be missed without a word.
    if (entry.kind === 'order' && !isPrint(placeless)) return bad('placeless');
    kept.push({ kind: entry.kind, lookup: lookupFor(domain, entry.kind, entry.print), placeless: lookupFor(domain, entry.kind, entry.kind === 'order' ? placeless : entry.print), signed: seal(signed), key: entry.key, agent: entry.agent !== null, signed_at: iso(entry.signedAt), holds_until: iso(entry.holdsUntil), note });
  }
  // An agent's key cannot bring back what was taken back, whatever it sends.
  return call('clearing_keep', { p_domain: domain, p_key: key, p_agent: agent, p_entries: kept, p_keys: shownKeys(keys), p_again: !agent && body.again === true, p_take_backs: ends });
}

export async function deskEntries({ company: domain, key }: Signed, after: string | null) {
  if (after !== null && !isUuid(after)) return refuse('invalid_request');
  const rows = await call<any[]>('clearing_list', { p_domain: domain, p_after: after, p_key: key });
  return {
    entries: rows.slice(0, 200).map(({ signed, created_at: _created, ...row }) => ({
      ...row, print: parts(open(signed), MAX_ENTRY_LENGTH)!.payload.print as string,
      signed_at: iso(row.signed_at), holds_until: iso(row.holds_until), taken_back_at: iso(row.taken_back_at), last_checked_at: iso(row.last_checked_at),
    })),
    next: rows.length > 200 ? rows[199].id as string : null,
  };
}
const isUuid = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value);

/** One is signed at the moment it is sent. An old date would end nothing and still tell what is in. */
async function takeBacksOf(domain: string, keys: string[], value: unknown, replaced: boolean): Promise<object[]> {
  const items: object[] = [];
  for (const [index, signed] of list(value, 200).entries()) {
    const read = typeof signed === 'string' ? await readTakeBack(signedText(signed), { from: domain, records: keys }) : null;
    // To replace and to cancel are two calls, and what is signed has to say which it is.
    if (!read || read.replaced !== replaced || read.at < Date.now() - 86_400_000) return refuse('invalid_request', { index }, `Take-back ${index + 1} is not valid, so nothing was taken back.`);
    items.push({ kind: read.kind, lookup: lookupFor(domain, read.kind, read.print), signed: seal(signedText(signed)), at: iso(read.at), replaced });
  }
  return items;
}
export const takeBack = async ({ company: domain, key, keys, body }: Signed): Promise<{ ended: number; still: number }> =>
  call('clearing_take_back', { p_domain: domain, p_key: key, p_items: await takeBacksOf(domain, keys, body.take_backs, false) });

export async function desk({ company: domain, key, keys }: Signed) {
  const row = await call('clearing_desk', { p_domain: domain, p_key: key, p_keys: shownKeys(keys) });
  return {
    company: domain, since: iso(row.since), plan: row.plan, plan_until: iso(row.plan_until),
    live: row.live, ending: row.ending as number, earlier: row.earlier as number, most: row.plan === 'free' ? 25 : null, days: row.days,
    keys: row.keys.map((known: any) => ({ key: known.key as string, first_seen: iso(known.first_seen) })),
    reports: row.reports.map((report: any) => ({ ...report, at: iso(report.at), what: open(report.what), contact: report.contact === null ? null : open(report.contact) })),
    pay_at: payAt(domain),
  };
}

export async function reportsSeen({ company: domain, body }: Signed): Promise<{ seen: number }> {
  const ids = list(body.ids, 200);
  if (!ids.every(isUuid)) return refuse('invalid_request');
  return call('clearing_reports_seen', { p_domain: domain, p_ids: ids });
}

/** Whether the badge is on: the company joined, and its web address shows a key used here. */
export const badgeLive = async (domain: string): Promise<boolean> => call<boolean>('clearing_badge', { p_domain: domain, p_keys: shownKeys((await companySays(domain)).keys) });
