// SPDX-License-Identifier: Apache-2.0
/**
 * Keeps the acceptance of a request that a company signed itself (./commitment).
 *
 * Checking such a request needs nobody. What we add is what a file cannot do on
 * its own: one number is accepted once, whichever way it came, and a third party
 * saw, at that time, the company's key in the company's own domain. That matters
 * later, when the key has been replaced and somebody asks who stood behind this.
 *
 * We are not told about a request before somebody accepts it here. Our answer
 * never makes a company answer for more than it signed.
 */
import { epProblem } from '../errors.js';
import { getGuardedClient } from '../write-guard.js';
import { checkRateLimit } from '../rate-limit.js';
import { companySays, normalizeDomain } from '../standing/domain.js';
import { call, read, Refusal, standingSigner } from '../standing/service.js';
import { companyKeys, linesFor, readCommitment, WHY } from './commitment.js';
import { cleanText, detailsHash, instructionHash } from './instruction.js';
import { acceptedEarlier, keySeenRecord, signedRecord } from './service.js';

/** Nobody has to give us a bank account, or a contract, to check it. */
const NOT_KEPT = ['supplier.bank_account.change', 'terms.agree'];

const acceptance = async (clearingId: string) => {
  const job = await read(getGuardedClient().from('exchange_jobs').select('*').eq('clearing_id', clearingId).maybeSingle());
  return { confirmation: clearingId, accepted_at: job.reported_at, accepted_by: job.accepted_by, reference: job.reference, released_at: job.released_at, key_seen_at: job.confirmed_at, record: await signedRecord(job) };
};

/** Accept a signed request, or without a name ask whether it was accepted. */
export async function signed(body: Record<string, any>): Promise<Response | Record<string, unknown>> {
  const from = normalizeDomain(body.company);
  if (!from) return epProblem(400, 'invalid_domain', 'Type the web address of the company, for example acme.com.');
  if (typeof body.commitment !== 'string' || body.commitment.length > 16 * 1024) throw new Refusal('invalid_request');
  if (!(await standingSigner())) return epProblem(503, 'temporarily_unavailable', 'This service is not switched on yet.');
  const hash = instructionHash(body.commitment);
  // First, so that an acceptance is still found after the request ran out or the key was replaced.
  const kept = await read(getGuardedClient().from('exchange_jobs').select('clearing_id, sender_domain, instruction, company_key').eq('instruction_hash', hash).maybeSingle());
  if (kept?.company_key && kept.instruction === body.commitment && kept.sender_domain === from) return { state: 'accepted', before: true, accepted: await acceptance(kept.clearing_id) };

  if (!(await checkRateLimit(hash, 'exchange_order')).allowed) throw new Refusal('too_many_requests');
  // In whole seconds, as in the record. Whoever checks that later has to come to the same answer.
  const seenAt = new Date(Math.floor(Date.now() / 1000) * 1000);
  const { keys } = await companySays(from);
  const checked = await readCommitment(body.commitment, { from, records: keys, now: () => seenAt.getTime() });
  if (!checked.ok) return epProblem(409, checked.why, WHY[checked.why]);
  const { commitment: c } = checked;
  if (NOT_KEPT.includes(c.action)) throw new Refusal('not_kept');
  if (body.name === undefined) {
    const taken = await call('exchange_job_taken', { p_receiver_id: null, p_sender_domain: c.from, p_action_type: c.action, p_job: c.job, p_instruction_hash: hash, p_signed_at: new Date(c.signedAt).toISOString() });
    if (taken) throw new Refusal('number_taken');
    const earlier = await call('exchange_freed_before', { p_sender_domain: c.from, p_receiver_domain: c.to, p_action_type: c.action, p_job: c.job });
    return { state: 'waiting', ...(earlier ? { earlier } : {}) };
  }
  if (!cleanText(body.name, 200) || (body.reference !== undefined && !cleanText(body.reference, 200))) throw new Refusal('invalid_request');
  const twice = await acceptedEarlier({ from: c.from, to: c.to, action: c.action, job: c.job, again: body.again });
  if (twice) return twice;
  const result = await call('accept_exchange_commitment', {
    p_sender_domain: c.from, p_receiver_domain: c.to, p_company_key: c.key, p_key_lines: linesFor(c.key, keys), p_action_type: c.action, p_job: c.job, p_fields: c.fields, p_total: c.total, p_details: c.details,
    p_details_hash: detailsHash(c.details), p_commitment: body.commitment, p_commitment_hash: hash, p_signed_at: new Date(c.signedAt).toISOString(), p_held_until: new Date(c.heldUntil).toISOString(),
    p_person: c.by.person, p_agent: c.by.agent ?? null, p_seen_at: seenAt.toISOString(), p_name: body.name, p_reference: body.reference ?? null,
  });
  if (!result.clearing_id) throw new Refusal('number_taken');
  return { state: 'accepted', ...(result.before ? { before: true } : {}), accepted: await acceptance(result.clearing_id) };
}

/**
 * Say that a company shows this key in its own domain now. We get the
 * fingerprint of the request, never the request, and we keep nothing. Whoever
 * has both can still show who signed it after the company replaced its key. We
 * do not say that the request is good: that is for whoever reads it, by the
 * limits that stood there.
 */
export async function seen(body: Record<string, any>): Promise<Response | Record<string, unknown>> {
  const from = normalizeDomain(body.company);
  if (!from) return epProblem(400, 'invalid_domain', 'Type the web address of the company, for example acme.com.');
  if (typeof body.key !== 'string' || typeof body.fingerprint !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(body.fingerprint)) throw new Refusal('invalid_request');
  if (!(await standingSigner())) return epProblem(503, 'temporarily_unavailable', 'This service is not switched on yet.');
  const seenAt = new Date();
  const lines = linesFor(body.key, (await companySays(from)).keys);
  if (lines.length === 0) return epProblem(409, 'not_signed', WHY.not_signed);
  return { record: await keySeenRecord({ from, key: body.key, lines, fingerprint: body.fingerprint, seenAt: seenAt.toISOString() }) };
}

/**
 * Free a number that was accepted with a key which is no longer in the domain.
 * Otherwise whoever once had the key could use up a company's numbers for good.
 * It undoes nothing: what was accepted stands in the other company's record.
 * False when no such number is held.
 */
export async function releaseSigned(company: string, domain: string, action: string, job: string): Promise<boolean> {
  const shown = companyKeys((await companySays(domain)).keys).map(({ key }) => key);
  return call('release_exchange_commitment', { p_organization_id: company, p_action_type: action, p_job: job, p_shown_keys: shown });
}
