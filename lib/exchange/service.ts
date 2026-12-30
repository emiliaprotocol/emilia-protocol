// SPDX-License-Identifier: Apache-2.0
/**
 * The exchange. One company's agent brings a signed instruction to another
 * company, and that company asks here, once, before it acts:
 *
 *   who sent this, what exactly may they do, does that still hold right now,
 *   has the job already been done, and who answers for it.
 *
 * Everything that is not a definite yes stops the action.
 */
import crypto from 'node:crypto';
import { SignJWT } from 'jose';
import { answerStanding } from '../authority/standing.js';
import { supabaseAuthorityStore } from '../authority/store.js';
import { epProblem } from '../errors.js';
import { getPublicBaseUrl } from '../env.js';
import { getGuardedClient } from '../write-guard.js';
import { checkRateLimit } from '../rate-limit.js';
import { domainShows, normalizeDomain, proofRecordValue, provenNow } from '../standing/domain.js';
import { call, companyAccount, hostedDirectory, json, read, Refusal, standingSigner } from '../standing/service.js';
import {
  CLEARING_SECONDS, CLEARING_TYPE, claimedAgent, detailsHash, EXCHANGE_ACTIONS, misfit, needsPerson, readInstruction, RECORD_TYPE, termsHash,
  type Fields, type Instruction, type PersonRule,
} from './instruction.js';
import { answerOn, type ApprovedWith } from './passkeys.js';

export const exchangeAddress = () => `${getPublicBaseUrl()}/api/v1/exchange`;
export const agentAction = (value: unknown): string => {
  if (typeof value !== 'string' || !Object.hasOwn(EXCHANGE_ACTIONS, value)) throw new Refusal('invalid_request');
  return value;
};

/** The company still controls the domain it goes by. Without this an earlier owner could go on using its old account. */
export const ownDomain = async (company: string): Promise<{ domain: string; proved: boolean }> => {
  const { domain, proof_hash: proof } = await companyAccount(company);
  return { domain, proved: await domainShows(domain, proofRecordValue(proof)) };
};
export const lostDomain = (domain: string): Response =>
  epProblem(409, 'own_record_missing', `We can no longer see the DNS record that proves ${domain} is yours. Put it back, then try again.`);

export interface Terms { action_type: string; fields: Fields; person_rule: PersonRule; updated_at: string }
const termsOf = async (company: string, action: string): Promise<Terms | null> => read(getGuardedClient().from('exchange_terms')
  .select('action_type, fields, person_rule, updated_at').eq('organization_id', company).eq('action_type', action).maybeSingle());

/** What a company accepts, for anyone who asks by its domain. Only accounts whose proof is in that domain's DNS now can speak for it. */
export async function publishedTerms(domain: string): Promise<Terms[]> {
  const db = getGuardedClient();
  const speaking = (await Promise.all((await provenNow(domain)).map((proof) =>
    read(db.from('company_accounts').select('organization_id').eq('domain', domain).eq('proof_hash', proof).maybeSingle())))).filter((account) => account !== null);
  const all = (await Promise.all(speaking.map(({ organization_id: id }) => read<Terms[]>(db.from('exchange_terms').select('action_type, fields, person_rule, updated_at').eq('organization_id', id))))).flat();
  return all.sort((a, b) => b.updated_at.localeCompare(a.updated_at)).filter((t, i) => all.findIndex((other) => other.action_type === t.action_type) === i);
}

export interface Agent { authority_id: string; organization_id: string; public_jwk: any; person_rule: PersonRule }
interface Sender { domain: string; verified_at: string }
/** The agent and company behind an instruction, with its signature checked. */
export async function signedInstruction(signed: unknown, from: string, to?: string): Promise<{ agent: Agent; sender: Sender; instruction: Instruction } | Response> {
  const bad = () => epProblem(400, 'instruction_not_valid', 'This is not an instruction signed by an agent we know, addressed to this company and still in date.');
  const id = claimedAgent(signed);
  if (!id) return bad();
  const agent = await read<Agent | null>(getGuardedClient().from('exchange_agents').select('authority_id, organization_id, public_jwk, person_rule').eq('authority_id', id).maybeSingle());
  if (!agent) return bad();
  const sender = await companyAccount(agent.organization_id);
  if (sender.domain !== from) {
    return epProblem(409, 'different_company', `This instruction does not come from ${from}. Do not act on it.`);
  }
  const instruction = await readInstruction(signed as string, agent.public_jwk, { from, to });
  return instruction ? { agent, sender, instruction } : bad();
}

/**
 * Null when the instruction gives exactly what the terms ask for, and the agent
 * signed for these very fields. So nobody can rename or retype a detail between
 * the signature, the person's answer and the clearing.
 */
export function misfitting(terms: Terms | null | undefined, instruction: Instruction): Response | null {
  if (!terms) throw new Refusal('no_terms');
  if (instruction.terms !== termsHash(terms.fields)) throw new Refusal('terms_changed');
  const field = misfit(terms.fields, instruction.details);
  return field === null ? null : epProblem(409, 'details_do_not_fit', `The details do not match the terms at "${field}".`, { field });
}

/** A name for an account that says nothing else about it. */
const accountName = (organizationId: string): string => crypto.createHash('sha256').update(`emilia-exchange-account\n${organizationId}`, 'utf8').digest('hex').slice(0, 32);
/** Has this receiving company only ever dealt with another account at that domain? The domain may have changed hands. */
async function changedAccount(receiver: string, sender: string, domain: string): Promise<boolean> {
  const met = async (column: string, value: string) => (await read<unknown[]>(getGuardedClient().from('exchange_jobs').select('clearing_id').eq('receiver_id', receiver).eq(column, value).range(0, 0))).length > 0;
  return !(await met('organization_id', sender)) && met('sender_domain', domain);
}
export const jobTaken = (known: Record<string, unknown>, from: string): Response => {
  if (known.withdrawn) throw new Refusal('instruction_withdrawn');
  const { taken: _taken, ...rest } = known;
  return epProblem(409, 'job_already_taken', rest.clearing_id
    ? 'This job was already cleared for you. Look in your own system for what happened, and report it. Do not do it again.'
    : `Another agent has already taken this job for ${from}. Do not do it again.`, rest);
};

/** Does the sending company's own directory still stand behind the agent and the person it acts for? */
export async function confirmedNow(agent: Agent, action: string): Promise<{ at: number } | 'no' | 'unknown'> {
  const db = getGuardedClient();
  const { subject_ref: name } = await read(db.from('authorities').select('subject_ref').eq('authority_id', agent.authority_id).maybeSingle());
  const answer = await answerStanding({
    handle: agent.authority_id, clientId: 'exchange', issuer: exchangeAddress(), store: supabaseAuthorityStore(db), directory: hostedDirectory,
    handles: { find: async () => ({ audience: 'exchange', organization_id: agent.organization_id, authority_id: agent.authority_id, action_type: action, subject: 'person', actor: name }) },
  });
  if (answer.outcome === 'active') return { at: answer.claims.confirmed_at as number };
  return answer.outcome === 'inactive' ? 'no' : 'unknown';
}

const seconds = (value: string | null): number | null => (value ? Math.floor(Date.parse(value) / 1000) : null);
export const notKnown = () => epProblem(503, 'temporarily_unavailable', 'We could not find out just now. Nothing was cleared. Do not act. Ask again.');

/** The one call the receiving company makes. */
export async function clear(receiver: string, body: Record<string, any>): Promise<Response> {
  const from = normalizeDomain(body.from);
  if (!from) return epProblem(400, 'invalid_domain', 'Say which company this request belongs to, by the web domain in your own records.');
  const signer = await standingSigner();
  if (!signer) return epProblem(503, 'temporarily_unavailable', 'This service is not switched on yet.');
  const { domain } = await companyAccount(receiver);
  const signed = await signedInstruction(body.instruction, from, domain);
  if (signed instanceof Response) return signed;
  const { agent, sender, instruction } = signed;
  if (agent.organization_id === receiver) throw new Refusal('invalid_request');
  if (instruction.link) throw new Refusal('sent_as_link');
  const signedAt = new Date(instruction.signedAt * 1000).toISOString();
  // First, so that a repeat costs nobody anything, and still finds the earlier
  // clearing when the terms have changed since.
  const taken = await call('exchange_job_taken', { p_receiver_id: receiver, p_sender_domain: from, p_action_type: instruction.action, p_job: instruction.job, p_instruction_hash: instruction.hash, p_signed_at: signedAt });
  if (taken) return jobTaken(taken, from);
  const terms = await termsOf(receiver, instruction.action);
  const wrong = misfitting(terms, instruction);
  if (wrong) return wrong;
  const { fields, person_rule: rule } = terms!;

  const account = accountName(agent.organization_id);
  if (body.accept_account !== account && await changedAccount(receiver, agent.organization_id, from)) {
    return epProblem(409, 'sender_account_changed', `${from} is now proved by a different account than the one you dealt with before. Ask that company, another way, whether it is theirs. Then send this again with accept_account.`, { account, since: sender.verified_at });
  }

  const person = needsPerson(rule, instruction) || needsPerson(agent.person_rule, instruction);
  const said = await answerOn(instruction.hash);
  if (said?.decision === 'no') throw new Refusal('person_refused');
  // Also where nobody had to be asked: a clearing never speaks of a yes that no longer counts.
  if (said?.counts === false) throw new Refusal('approval_ended');
  if (person && !said) {
    return epProblem(409, 'person_must_approve', 'A person at the sending company has to approve this exact instruction first. Its agent can ask them.', { ask: `${exchangeAddress()}/approvals` });
  }
  // Before the count, so that an account that lost its domain cannot use up what the real owner needs.
  if (!(await ownDomain(receiver)).proved) return lostDomain(domain);
  // By domain and not by account, because one company can open many accounts.
  if (!(await checkRateLimit(`${domain}>${agent.organization_id}`, 'exchange_pair')).allowed) throw new Refusal('too_many_requests');
  const confirmed = await confirmedNow(agent, instruction.action);
  if (confirmed === 'unknown') return notKnown();
  if (confirmed === 'no') throw new Refusal('may_not_act');

  const twice = await acceptedEarlier({ from, to: domain, action: instruction.action, job: instruction.job, again: body.again });
  if (twice) return twice;

  const hash = detailsHash(instruction.details);
  const cleared = await call('clear_exchange_job', {
    p_receiver_id: receiver, p_authority_id: agent.authority_id, p_action_type: instruction.action, p_job: instruction.job,
    p_fields: fields, p_total: instruction.total, p_details: instruction.details, p_details_hash: hash, p_instruction: body.instruction, p_instruction_hash: instruction.hash, p_signed_at: signedAt,
    p_needs_person: person, p_confirmed_at: new Date(confirmed.at * 1000).toISOString(),
  });
  if (cleared.taken || cleared.withdrawn) return jobTaken(cleared, from);
  const iat = Math.floor(Date.now() / 1000);
  const clearing = await new SignJWT({
    action: instruction.action, job: instruction.job, details: instruction.details, ...(instruction.total ? { total: instruction.total } : {}),
    from: { company: from, account, since: seconds(sender.verified_at), person: cleared.person, agent: cleared.agent },
    instruction: instruction.hash, confirmed_at: confirmed.at,
    ...(cleared.approved_at ? { approved_at: seconds(cleared.approved_at), ...(said ? { passkey: said.passkey } : {}) } : {}),
    similar: cleared.similar.map((s: { job: string; at: string }) => ({ job: s.job, at: seconds(s.at) })),
  }).setProtectedHeader({ typ: CLEARING_TYPE, alg: signer.alg, kid: signer.kid })
    .setIssuer(exchangeAddress()).setAudience(domain).setJti(cleared.clearing_id).setIssuedAt(iat).setExpirationTime(iat + CLEARING_SECONDS)
    .sign(signer.key);
  return json({ clearing });
}

/**
 * This same company accepted the number before, and the other one has freed it
 * since. It may have done the work, so it has to say that it wants the number
 * again. It is not refused for good: a thief with a stolen key could then use up
 * the numbers at the company's own supplier.
 */
export async function acceptedEarlier({ from, to, action, job, again }: { from: string; to: string; action: string; job: string; again: unknown }): Promise<Response | null> {
  if (again === true) return null;
  const earlier = await call('exchange_freed_before', { p_sender_domain: from, p_receiver_domain: to, p_action_type: action, p_job: job });
  return earlier ? epProblem(409, 'accepted_earlier', `Somebody already accepted number ${job} for ${to}, and ${from} freed it since. If you did the work then, do not do it twice. Ask ${from} on a number you already have. To take it all the same, send this again with again: true.`, { earlier }) : null;
}

/** A signed account of one job, the same for both companies. */
async function sealedRecord(subject: string, claims: Record<string, unknown>): Promise<string> {
  const signer = (await standingSigner())!;
  return new SignJWT(claims).setProtectedHeader({ typ: RECORD_TYPE, alg: signer.alg, kid: signer.kid })
    .setIssuer(exchangeAddress()).setJti(crypto.randomUUID()).setSubject(subject).setIssuedAt().sign(signer.key);
}
/** For a request we do not get to see: only what we saw, and the fingerprint of what it is about. */
export const keySeenRecord = ({ from, key, lines, fingerprint, seenAt }: { from: string; key: string; lines: string[]; fingerprint: string; seenAt: string }): Promise<string> =>
  sealedRecord(fingerprint, { from: { company: from }, company_key: key, key_lines: lines, key_seen_at: seconds(seenAt), commitment_hash: fingerprint });

/** A link can be passed on, so what it opens names a person and no more. */
export const withoutAddress = ({ confirmed_by: by, ...passkey }: ApprovedWith) => ({ ...passkey, ...(by ? { confirmed_by: { name: by.name } } : {}) });
export async function signedRecord(job: any): Promise<string> {
  const sealed = (claims: Record<string, unknown>) => sealedRecord(job.clearing_id, claims);
  // The company signed the request itself, so what we add is only what we saw.
  if (job.company_key) {
    return sealed({ action: job.action_type, job: job.job, from: { company: job.sender_domain }, to: job.receiver_domain, commitment: job.instruction,
      company_key: job.company_key, key_lines: job.key_lines, key_seen_at: seconds(job.confirmed_at), outcome: job.state,
      // Whoever had the request typed this. Nobody checked who that was, or for which company.
      typed_name: job.accepted_by, reference: job.reference, reported_at: seconds(job.reported_at), released_at: seconds(job.released_at) });
  }
  const said = job.approved_at ? await answerOn(job.instruction_hash) : null;
  return sealed({
    action: job.action_type, job: job.job, fields: job.fields, details: job.details, total: job.total,
    from: { company: job.sender_domain, account: accountName(job.organization_id),
      person: { name: job.person_name, ...(job.accepted_by ? {} : { email: job.person_email }) }, agent: job.agent }, to: job.receiver_domain,
    // The agent's own signature, so nobody has to take our word for what it asked.
    signed_instruction: job.instruction, agent_key: (await read(getGuardedClient().from('exchange_agents').select('public_jwk').eq('authority_id', job.authority_id).maybeSingle())).public_jwk,
    confirmed_at: seconds(job.confirmed_at), approved_at: seconds(job.approved_at), ...(said ? { passkey: job.accepted_by ? withoutAddress(said.passkey) : said.passkey } : {}), cleared_at: seconds(job.cleared_at),
    outcome: job.state, ...(job.accepted_by ? { accepted_through_link_by: job.accepted_by } : {}), reference: job.reference, reported_at: seconds(job.reported_at), released_at: seconds(job.released_at),
  });
}

export async function record(company: string, clearingId: string): Promise<Response> {
  if (!(await standingSigner())) return epProblem(503, 'temporarily_unavailable', 'This service is not switched on yet.');
  const job = await read(getGuardedClient().from('exchange_jobs').select('*').eq('clearing_id', clearingId).maybeSingle());
  // Signed with the company's own key, it belongs to whoever has the domain.
  const signedByUs = async () => { const own = await ownDomain(company); return own.proved && job.sender_domain === own.domain; };
  if (!job || !([job.organization_id, job.receiver_id].includes(company) || (job.company_key && await signedByUs()))) throw new Refusal('job_not_found');
  return json({ record: await signedRecord(job) });
}

/**
 * Who confirmed the order with this number, for whoever is about to pay an
 * invoice for it. Counted by domain, as the numbers are. More than one record
 * means that a company said it was done after the number had been given back.
 * `freed` holds acceptances whose number the company has freed since.
 */
export async function orderRecord(company: string, number: string): Promise<Response> {
  if (!(await standingSigner())) return epProblem(503, 'temporarily_unavailable', 'This service is not switched on yet.');
  const { domain, proved } = await ownDomain(company);
  if (!proved) return lostDomain(domain);
  const all = await read<any[]>(getGuardedClient().from('exchange_jobs').select('*').eq('sender_domain', domain).eq('work', 'order.place').eq('job_key', number.toUpperCase()).eq('state', 'done'));
  if (all.length === 0) throw new Refusal('order_not_confirmed');
  // The company freed a number that was signed with a key it had deleted. Perhaps
  // a stolen one, so it is no reason to pay. Perhaps not, so it is still shown.
  const isFreed = (job: any) => Boolean(job.company_key && job.released_at);
  const [records, freed] = await Promise.all([false, true].map((which) => Promise.all(all.filter((job) => isFreed(job) === which).map(signedRecord))));
  if (records.length === 0) return epProblem(409, 'order_freed', 'A company accepted an order with this number, and your company freed the number since. Find out who really did the work before you pay anybody.', { freed });
  return json({ records, ...(freed.length > 0 ? { freed } : {}) });
}
