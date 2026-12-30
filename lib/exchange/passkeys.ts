// SPDX-License-Identifier: Apache-2.0
/**
 * A person at the sending company approves one exact instruction with a passkey.
 *
 * Two random challenges are stored before the person sees anything, one that
 * means yes and one that means no. Which one the person signed is the answer.
 *
 * The company key speaks for the company, and only a person's own passkey speaks
 * for that person. What has to stand behind a new one is in toConfirm().
 */
import crypto from 'node:crypto';
import { decodeJwt } from 'jose';
import { generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
import { assertSameOriginWebAuthnResponse } from '../webauthn-client-data.js';
import { getRpConfig } from '../webauthn.js';
import { epProblem } from '../errors.js';
import { getGuardedClient } from '../write-guard.js';
import { domainShows, passkeyRecord, proofRecordValue } from '../standing/domain.js';
import { call, callIfThere, hostedDirectory, read, Refusal } from '../standing/service.js';
import { EXCHANGE_ACTIONS, type Fields, type VouchedBy } from './instruction.js';

export const random = () => crypto.randomBytes(32).toString('base64url');
export const secretHash = (secret: unknown): string => {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(secret)) throw new Refusal('invite_not_usable');
  return `sha256:${crypto.createHash('sha256').update(secret, 'utf8').digest('hex')}`;
};
const db = () => getGuardedClient();
/** The library returns or throws; either way only a verified result counts. */
const verified = async <T extends { verified: boolean }>(response: unknown, check: () => Promise<T>, otherwise = 'passkey_not_usable'): Promise<T> => {
  try {
    assertSameOriginWebAuthnResponse(response);
    const result = await check();
    if (result.verified) return result;
  } catch { /* Every reason means the same thing here. */ }
  throw new Refusal(otherwise);
};

interface Invite { token_hash: string; organization_id: string; subject_ref: string; directory_user_id: string; challenge: string; name: string; domain: string; proof_hash: string; verified_at: string }
async function openInvite(token: unknown): Promise<Invite> {
  const invite = await read(db().from('company_passkey_invites').select('token_hash, organization_id, subject_ref, directory_user_id, challenge, expires_at, used_at').eq('token_hash', secretHash(token)).maybeSingle());
  if (!invite || invite.used_at || Date.parse(invite.expires_at) <= Date.now()) throw new Refusal('invite_not_usable');
  const [person, account] = await Promise.all([
    read(db().from('company_people').select('display_name, directory_user_id').eq('organization_id', invite.organization_id).eq('subject_ref', invite.subject_ref).maybeSingle()),
    read(db().from('company_accounts').select('domain, proof_hash, verified_at').eq('organization_id', invite.organization_id).maybeSingle()),
  ]);
  // The link was made for whoever had this address then.
  if (person.directory_user_id !== invite.directory_user_id) throw new Refusal('invite_not_usable');
  return { ...invite, name: person.display_name, ...account };
}

// --- The passkeys of a company -------------------------------------------------

const VOUCHED = 'company.passkey.vouched';
const ENDED = 'company.passkey.ended';
interface Person { name: string; email: string }
interface Passkey {
  credential_id: string; subject_ref: string; directory_user_id: string; public_key: string; counter: number | string; created_at: string;
  /** What stood behind it when it was made, and which colleague confirmed it. */
  vouched_by: VouchedBy; confirmed_by: Person | null;
  /** Since when it no longer works. */
  ended_at: string | null;
  /** It works, or its owner put the next one in its place with it, and that one stands. */
  stands: boolean;
}
const stored = (company: string) => db().from('company_passkeys').select('credential_id, subject_ref, directory_user_id, public_key, counter, created_at, ended_at').eq('organization_id', company);
/** The ids go into an address, and a single one can be long. */
const IDS_PER_QUERY = 10;

/**
 * These passkeys, with what was written down about them. Our role can store a
 * passkey and nothing else, so ending one is written down as well. Everything
 * that reads a passkey therefore comes through here, and
 * tests/company-passkeys-one-reader.test.ts holds that. When what was written
 * down cannot be read, this throws: then no passkey counts for anything. Whether
 * one stands is known only when `query` finds all passkeys of its address.
 */
async function noted(company: string, query: PromiseLike<{ data: any; error: any }>): Promise<Passkey[]> {
  const rows = await read<any[]>(query);
  const parts = Array.from({ length: Math.ceil(rows.length / IDS_PER_QUERY) }, (_, i) => rows.slice(i * IDS_PER_QUERY, (i + 1) * IDS_PER_QUERY).map((row) => row.credential_id));
  const notes = (await Promise.all(parts.map((ids) => read<any[]>(db().from('audit_events').select('event_type, target_id, after_state, created_at')
    .eq('target_type', 'passkey').eq('actor_id', company).in('target_id', ids))))).flat().sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));
  const about = ({ credential_id: id }: any, event: string) => notes.filter((note) => note.target_id === id && note.event_type === event);
  // Written down for this person, just before the passkey was stored. A later one belongs to a try that failed.
  const madeWith = (row: any) => about(row, VOUCHED)
    .filter((note) => note.after_state.subject_ref === row.subject_ref && Date.parse(note.created_at) <= Date.parse(row.created_at)).at(-1)?.after_state;
  const next = (row: any) => rows.filter((other) => other.subject_ref === row.subject_ref && Date.parse(other.created_at) > Date.parse(row.created_at))
    .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at))[0];
  const stands = (row: any): boolean => {
    if (about(row, ENDED).length > 0) return false;
    if (!row.ended_at) return true;
    const after = next(row);
    const made = after && madeWith(after);
    return made?.by === 'own_passkey' && made.credential_id === row.credential_id && stands(after);
  };
  return rows.map((row) => {
    const made = madeWith(row);
    return { ...row, vouched_by: made?.by ?? 'not_recorded', confirmed_by: made?.confirmed_by ?? null, ended_at: about(row, ENDED)[0]?.created_at ?? row.ended_at, stands: stands(row) };
  });
}
const nameOf = async (company: string, address: string): Promise<{ display_name: string; directory_user_id: string } | null> =>
  read(db().from('company_people').select('display_name, directory_user_id').eq('organization_id', company).eq('subject_ref', address).maybeSingle());

/** For the company's own page: the latest 200, whoever they belong to, so that none can be there unseen. */
export async function companyPasskeys(company: string): Promise<Record<string, unknown>[]> {
  const [all, people] = await Promise.all([
    noted(company, stored(company).order('created_at', { ascending: false }).range(0, 199)),
    read<{ subject_ref: string; display_name: string }[]>(db().from('company_people').select('subject_ref, display_name').eq('organization_id', company)),
  ]);
  return all.map(({ credential_id, subject_ref, created_at, vouched_by, confirmed_by, ended_at }) =>
    ({ credential_id, subject_ref, name: people.find((person) => person.subject_ref === subject_ref)?.display_name ?? subject_ref, created_at, vouched_by, confirmed_by, ended_at }));
}
/** The company ends a passkey that is lost or not genuine. What it approved, and nobody has done yet, no longer counts. */
export async function endPasskey(company: string, id: unknown): Promise<{ ended: true }> {
  const [passkey] = typeof id === 'string' ? await noted(company, stored(company).eq('credential_id', id)) : [];
  if (!passkey) throw new Refusal('passkey_not_found');
  if (!passkey.ended_at) {
    // The database ends it and writes that down. Before migration 20261230130000 the note is all there is.
    await callIfThere('end_company_passkey', { p_organization_id: company, p_credential_id: passkey.credential_id }, () => read(db().from('audit_events').insert({
      event_type: ENDED, actor_id: company, actor_type: 'principal', target_type: 'passkey', target_id: passkey.credential_id, action: 'ended', before_state: null,
      after_state: { organization_id: company, subject_ref: passkey.subject_ref },
    })));
  }
  return { ended: true };
}

/** The passkey behind an approval, as the other company sees it. Times are in seconds. `ended_at` only when it does not stand any more. */
export interface ApprovedWith { since: number; vouched_by: VouchedBy; confirmed_by?: Person; ended_at?: number }
export interface Answer { decision: 'yes' | 'no'; decided_at: string; counts: boolean; passkey: ApprovedWith }
/**
 * What the person who was asked said about this exact instruction. A yes counts
 * while the passkey it was given with stands. Once that was ended in another way,
 * for example because it was lost, nobody can say who gave that yes.
 */
export async function answerOn(instruction: string): Promise<Answer | null> {
  const asked = await read(db().from('exchange_approvals').select('organization_id, subject_ref, decision, decided_at, credential_id').eq('instruction_hash', instruction).maybeSingle());
  if (!asked?.decision) return null;
  const { created_at: since, vouched_by, confirmed_by, ended_at: ended, stands } = (await noted(asked.organization_id, stored(asked.organization_id).eq('subject_ref', asked.subject_ref)))
    .find((passkey) => passkey.credential_id === asked.credential_id)!;
  const seconds = (value: string) => Math.floor(Date.parse(value) / 1000);
  return { decision: asked.decision, decided_at: asked.decided_at, counts: asked.decision === 'no' || stands,
    passkey: { since: seconds(since), vouched_by, ...(confirmed_by ? { confirmed_by } : {}), ...(stands ? {} : { ended_at: seconds(ended!) }) } };
}

// --- What stands behind a new passkey ----------------------------------------

/** As many as a browser is given to choose from. With more, it offers whatever it finds. */
const MOST_LISTED = 50;
/** For so long the proof that opened the account is fresh enough to stand behind its first passkey. */
const FIRST_DAY_MS = 24 * 60 * 60 * 1000;
interface Needs { by: 'own_passkey' | 'colleague' | 'domain'; ids: string[] }

/**
 * Who has to confirm the passkey made with this link. Null: nobody.
 *
 *   nobody here ever had a passkey          nobody, on the first day of the account
 *   this person has one or had one          they do, with that one
 *   this person never had one, others did   a colleague does, with theirs
 *
 * The company's web domain can stand in for each of them, and is all that is left
 * when no such passkey works. One that was ended still counts as one they had: so
 * taking a passkey away never makes the next one easier.
 */
async function toConfirm({ organization_id: company, subject_ref: address, directory_user_id: user, verified_at: opened }: Invite): Promise<Needs | null> {
  const working = (list: Passkey[]) => list.filter((passkey) => !passkey.ended_at).map((passkey) => passkey.credential_id);
  const needs = (by: 'own_passkey' | 'colleague', ids: string[]): Needs => (ids.length > 0 ? { by, ids } : { by: 'domain', ids });
  // As the directory knows them. An address can change, and can go to somebody else.
  const own = await noted(company, stored(company).eq('directory_user_id', user));
  if (own.length > 0) return needs('own_passkey', working(own));
  const others = await noted(company, stored(company).is('ended_at', null).range(0, MOST_LISTED));
  if (others.length > MOST_LISTED) return { by: 'colleague', ids: [] };
  if (others.length === 0 && Date.now() - Date.parse(opened) < FIRST_DAY_MS && (await noted(company, stored(company).range(0, 0))).length === 0) return null;
  return needs('colleague', working(others.filter((passkey) => passkey.subject_ref !== address)));
}

/** For the company's page and the person's, before the passkey is made: who has to be at hand. */
const told = (needs: Needs | null): Pick<Needs, 'by'> | null => needs && { by: needs.by };
export const linkNeeds = async (token: unknown) => told(await toConfirm(await openInvite(token)));

/** Is this colleague still there, and still somebody who may approve anything? A passkey alone does not say so. */
async function mayVouch(company: string, passkey: Passkey): Promise<Person | null> {
  const [person, authorities] = await Promise.all([
    nameOf(company, passkey.subject_ref),
    read<{ valid_to: string }[]>(db().from('authorities').select('valid_to').eq('organization_id', company).eq('subject_type', 'human_approver').eq('subject_ref', passkey.subject_ref).eq('status', 'active')),
  ]);
  const may = person?.directory_user_id === passkey.directory_user_id && authorities.some((a) => Date.parse(a.valid_to) > Date.now())
    && (await hostedDirectory.confirm(company, passkey.subject_ref)).enabled;
  return may ? { name: person!.display_name, email: passkey.subject_ref } : null;
}

interface Vouched { by: VouchedBy; credential_id?: string; confirmed_by?: Person; assertion?: unknown }
/**
 * Who stands behind this new passkey. With the company key alone somebody could
 * otherwise make one for anybody, and approve in that name.
 *
 * What a passkey signs here, and what a record in the domain names, is one hash:
 * of the company, the person, this link, and the id and key of the new passkey. So
 * it stands behind nothing else, and nothing has to be stored for it.
 */
async function vouched(invite: Invite, made: { id: string; publicKey: Uint8Array }, confirmation: any): Promise<Vouched | Response> {
  const needs = await toConfirm(invite);
  if (!needs) return { by: 'company_key' };
  const { organization_id: company, subject_ref: address, directory_user_id: user, domain, name } = invite;
  const { rpID, origin } = getRpConfig();
  const challenge = crypto.createHash('sha256').update(['emilia-new-passkey-v1', company, address, user, invite.challenge, made.id, Buffer.from(made.publicKey).toString('base64url')].join('\n'), 'utf8').digest('base64url');
  const record = passkeyRecord(domain, address, challenge);
  if (confirmation === undefined || confirmation === null) {
    // Beside the account's own proof, because one domain can have several accounts. No answer from DNS is no.
    if (await domainShows(domain, [proofRecordValue(invite.proof_hash), record.value]).catch(() => false)) return { by: 'domain' };
    const instead = `${domain} can confirm it with the TXT record given here.`;
    return epProblem(409, 'passkey_needs_confirmation', {
      own_passkey: `${name} has a passkey already. It has to confirm the new one. If it is lost, ${instead}`,
      colleague: `Somebody at ${domain} who already has a passkey has to confirm this one. If nobody can, ${instead}`,
      domain: `No passkey can confirm this one. ${instead}`,
    }[needs.by], { confirm: { by: needs.by, challenge, rpId: rpID, credential_ids: needs.ids, record } });
  }
  const cannot = 'passkey_cannot_confirm';
  const [passkey] = needs.by !== 'domain' && typeof confirmation.id === 'string' ? await noted(company, stored(company).eq('credential_id', confirmation.id)) : [];
  // Asked of this very passkey before anything else is: is it one of those that may confirm? With
  // too many colleagues to list, that is every one that works and is at another address.
  const named = passkey && (needs.ids.length > 0 ? needs.ids.includes(passkey.credential_id) : needs.by === 'colleague' && passkey.subject_ref !== address);
  if (!passkey || passkey.ended_at || !named) throw new Refusal(cannot);
  await verified(confirmation, () => verifyAuthenticationResponse({
    response: confirmation, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
    credential: { id: passkey.credential_id, publicKey: new Uint8Array(Buffer.from(passkey.public_key, 'base64url')), counter: Number(passkey.counter) },
  }), cannot);
  const signed = { credential_id: passkey.credential_id, assertion: confirmation };
  if (needs.by === 'own_passkey') return { by: 'own_passkey', ...signed };
  const colleague = await mayVouch(company, passkey);
  if (!colleague) throw new Refusal(cannot);
  return { by: 'colleague', confirmed_by: colleague, ...signed };
}

export async function invitation(token: unknown) {
  const invite = await openInvite(token);
  const { rpName, rpID } = getRpConfig();
  const options = await generateRegistrationOptions({
    rpName, rpID, userName: invite.subject_ref, userDisplayName: invite.name, attestationType: 'none', supportedAlgorithmIDs: [-7],
    challenge: Buffer.from(invite.challenge, 'base64url'), authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
  return { company: invite.domain, person: { name: invite.name, email: invite.subject_ref }, options, confirm: told(await toConfirm(invite)) };
}

/** `confirmation` is what the passkey that has to confirm this one signed. The answer without it says which one, and what to sign. */
export async function register(token: unknown, response: any, confirmation?: unknown): Promise<Response | { registered: true }> {
  const invite = await openInvite(token);
  const { rpID, origin } = getRpConfig();
  const { registrationInfo } = await verified(response, () => verifyRegistrationResponse({
    response, expectedChallenge: invite.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true, supportedAlgorithmIDs: [-7],
  }));
  const { id, publicKey, counter } = registrationInfo!.credential;
  // Asked here and not when the link is made: a link can be older than the passkeys the company has by now.
  const behind = await vouched(invite, { id, publicKey }, confirmation);
  if (behind instanceof Response) return behind;
  // First, so that there is never a passkey without it.
  await read(db().from('audit_events').insert({
    event_type: VOUCHED, actor_id: invite.organization_id, actor_type: 'principal', target_type: 'passkey', target_id: id, action: 'vouched', before_state: null,
    after_state: { organization_id: invite.organization_id, subject_ref: invite.subject_ref, token_hash: invite.token_hash, ...behind },
  }));
  // The database holds the rule as well, under a name of its own, once migration 20261230130000 is applied.
  const stored = { p_token_hash: invite.token_hash, p_credential_id: id, p_public_key: Buffer.from(publicKey).toString('base64url'), p_counter: counter };
  await callIfThere('register_company_passkey_confirmed', stored, () => call('register_company_passkey', stored));
  return { registered: true };
}

async function openApproval(id: string) {
  const asked = await read(db().from('exchange_approvals').select('approval_id, organization_id, authority_id, subject_ref, instruction, instruction_hash, fields, yes_challenge, no_challenge, expires_at, decision').eq('approval_id', id).maybeSingle());
  if (!asked || Date.parse(asked.expires_at) <= Date.now()) throw new Refusal('approval_not_open');
  if (asked.decision) throw new Refusal('approval_already_answered');
  // An order that was replaced, taken back or taken by another company needs no answer any more.
  const order = await read(db().from('exchange_orders').select('order_id').eq('instruction_hash', asked.instruction_hash).maybeSingle());
  if (order && (await call('exchange_order_state', { p_order_id: order.order_id })).state !== 'waiting') throw new Refusal('approval_not_open');
  const passkeys = await noted(asked.organization_id, stored(asked.organization_id).eq('subject_ref', asked.subject_ref));
  return { ...asked, passkey: passkeys.find((p) => !p.ended_at) ?? null, order };
}

/** Everything the page shows. The agent signed the details, the total, and which labels it was given for them. */
export async function question(id: string) {
  const asked = await openApproval(id);
  // Its signature was checked when it was stored, and the row cannot be changed.
  const { aud, action, job, details, total } = decodeJwt(asked.instruction) as Record<string, any>;
  const fields = asked.fields as Fields;
  const [person, agent] = await Promise.all([
    read(db().from('company_people').select('display_name').eq('organization_id', asked.organization_id).eq('subject_ref', asked.subject_ref).maybeSingle()),
    read(db().from('authorities').select('subject_ref').eq('authority_id', asked.authority_id).maybeSingle()),
  ]);
  return {
    person: person.display_name, agent: agent.subject_ref, to: aud, action, means: EXCHANGE_ACTIONS[action], job, total: total ?? null, expires_at: asked.expires_at,
    // In an order sent as a link the agent also chose the names of the details.
    names_by: asked.order ? 'agent' : 'receiver',
    details: Object.entries(details as object).map(([name, value]) => ({ label: fields[name].label, value })),
    passkey: asked.passkey ? { rpId: getRpConfig().rpID, credential_id: asked.passkey.credential_id, yes: asked.yes_challenge, no: asked.no_challenge } : null,
  };
}

export async function decide(id: string, decision: unknown, response: any) {
  if (decision !== 'yes' && decision !== 'no') throw new Refusal('invalid_request');
  const asked = await openApproval(id);
  const { passkey } = asked;
  if (!passkey || response?.id !== passkey.credential_id) throw new Refusal('passkey_not_usable');
  const { rpID, origin } = getRpConfig();
  const { authenticationInfo } = await verified(response, () => verifyAuthenticationResponse({
    response, expectedChallenge: decision === 'yes' ? asked.yes_challenge : asked.no_challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
    credential: { id: passkey.credential_id, publicKey: new Uint8Array(Buffer.from(passkey.public_key, 'base64url')), counter: Number(passkey.counter) },
  }));
  await call('answer_exchange_approval', { p_approval_id: id, p_decision: decision, p_credential_id: passkey.credential_id, p_counter: authenticationInfo.newCounter, p_assertion: response });
  return { decision };
}
