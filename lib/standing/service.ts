// SPDX-License-Identifier: Apache-2.0
/**
 * The hosted standing service: the parts that join the database, the company
 * directories and the signed answer. Routes stay thin and call this.
 */
import crypto from 'node:crypto';
import { calculateJwkThumbprint } from 'jose';
import { authenticateRequest } from '../supabase.js';
import { getGuardedClient } from '../write-guard.js';
import { authEntityOrganizationId } from '../auth-projections.js';
import { hasApiPermission } from '../auth-permissions.js';
import { getPublicBaseUrl, getStandingSigningKey } from '../env.js';
import { epProblem } from '../errors.js';
import { logger } from '../logger.js';
import { readEpJson } from '../http/route-body.js';
import { open } from '../crypto/secret-box.js';
import { checkRateLimit } from '../rate-limit.js';
import type { CompanyDirectory, HandleStore, StandingSigner } from '../authority/standing.js';
import { directoryRecord, domainShows, proofRecordValue } from './domain.js';
import { DirectorySetupError, lookUpPerson, type DirectoryConnection, type DirectoryPerson } from './directory.js';

/** What one company can currently ask another to confirm. */
export const STANDING_ACTIONS = Object.freeze({
  'supplier.bank_account.change': 'approve a change to the bank account we are paid into',
});

const REFUSALS: Record<string, [number, string]> = {
  invalid_request: [400, 'Something in the request is not valid.'],
  proof_already_used: [409, 'This proof has already opened an account. Start again to get a new one.'],
  too_many_requests: [429, 'Too many tries in a short time. Wait and try again.'],
  company_not_found: [403, 'This key does not belong to a company account.'],
  too_many_directories: [409, 'This account has reached its limit of directory connections.'],
  directory_not_waiting: [409, 'This connection does not exist or is already set up. Add a new one to use a different directory.'],
  directory_not_connected: [409, 'Finish connecting the directory first.'],
  person_outside_domain: [400, "The person's sign-in address must be at your verified domain."],
  already_granted: [409, 'This person can already do that.'],
  authority_not_active: [409, 'That permission has ended or does not exist.'],
  link_not_found: [404, 'There is no such link for your company.'],
  link_not_usable: [410, 'This link was already used, has ended or has expired. Ask your supplier for a new one.'],
  different_supplier: [409, 'This link is not from the supplier domain you entered. Do not use it. Call your supplier on a number you already have.'],
  terms_changed: [409, 'This company changed what it accepts after the agent read it. The agent has to read it again and sign a new instruction.'],
  instruction_withdrawn: [409, 'This job number was given back after the agent signed this instruction, which ended the instruction. If the job is still wanted, the agent signs a new one.'],
  no_terms: [409, 'This company has not said that it accepts this from agents.'],
  may_not_act: [409, 'This agent cannot act for its company right now.'],
  person_must_approve: [409, 'A person has to approve this exact instruction first.'],
  person_refused: [409, 'The person who was asked said no to this instruction.'],
  person_not_named: [409, 'Name this person on your company page first.'],
  invite_not_usable: [410, 'This link was already used or has expired. Ask your company for a new one.'],
  approval_not_open: [410, 'There is no such question, or it needs no answer any more.'],
  approval_already_answered: [409, 'This was already answered.'],
  approval_ended: [409, 'The passkey that approved this has been ended since, so the approval no longer counts. The agent has to sign a new instruction and ask again.'],
  passkey_not_usable: [409, 'This passkey cannot answer for that person.'],
  passkey_needs_confirmation: [409, 'This new passkey has to be confirmed first: with the passkey it replaces, by a colleague who has one, or in the web domain of the company.'],
  passkey_cannot_confirm: [409, 'That passkey cannot confirm this one.'],
  passkey_not_found: [404, 'There is no such passkey for your company.'],
  job_not_found: [404, 'There is no such job for your company.'],
  job_done: [409, 'The other company says this job was done. Use a new job number.'],
  job_too_recent: [409, 'The other company may still be working on this. Wait ten minutes after it was cleared, and ask them first.'],
  order_not_found: [404, 'We have no order for this link. Do not fill it. Call the company on a number you already have.'],
  order_not_open: [410, 'This order is no longer open. Do not fill it. If they still want it, they have to send a new one.'],
  order_taken: [409, 'This order is already taken, by another company or by a colleague of yours. Do not fill it.'],
  order_already_accepted: [409, 'This order was already accepted, so it can no longer be taken back or declined here. Talk to the other company.'],
  order_not_confirmed: [404, 'No company has confirmed an order with this number.'],
  sent_as_link: [409, 'The agent sent this order as a link. It can only be accepted there.'],
  takes_orders_here: [409, 'This company takes orders from agents with its own system. Read its terms, and bring the order there instead of sending a link.'],
  different_buyer: [409, 'The company you typed did not send this order. Check what you typed. If it is right, do not fill the order. Call the company on a number you already have.'],
  fields_not_signed: [409, 'The agent did not sign for these fields. Send the same fields that it signed.'],
  total_missing: [409, 'Sign the most this order may cost. The other company has to see it before it accepts.'],
  number_taken: [409, 'This number was already used for something else, by this company or for another one. Do not act on it. Call the company on a number you already have.'],
  account_too_new: [409, 'An account can free this number one day after it was opened. Otherwise somebody who has your domain for a moment could do it.'],
  key_still_shown: [409, 'The key that signed this is still in your domain, so whoever has it could take the number again. Delete its line there first. It can take a while until everybody sees that.'],
  not_kept: [409, 'We do not keep requests of this kind. You can check it without sending it to us.'],
  outcome_already_reported: [409, 'You already reported a different outcome for this job.'],
  supplier_account_changed: [409, 'You already have a link for this domain from a different account. Call your supplier on a number you already have, then end the old link first.'],
};

export class Refusal extends Error {
  constructor(public readonly code: string) { super(code); this.name = 'Refusal'; }
}

export async function call<T = any>(name: string, args: Record<string, unknown>): Promise<T> {
  const { data, error } = await getGuardedClient().rpc(name, args);
  if (!error) return data as T;
  if (error.code === 'P0001' && Object.hasOwn(REFUSALS, error.message)) throw new Refusal(error.message);
  throw error;
}
/**
 * Calls a function that a pending migration adds. Until that migration is
 * applied the Data API does not know the function (PGRST202), and `otherwise`
 * does the work as before. So the service runs before the migration and after it.
 */
export async function callIfThere<T = any>(name: string, args: Record<string, unknown>, otherwise: () => Promise<T>): Promise<T> {
  try {
    return await call<T>(name, args);
  } catch (error) {
    if ((error as { code?: string } | null)?.code !== 'PGRST202') throw error;
    return otherwise();
  }
}
export async function read<T = any>(query: PromiseLike<{ data: any; error: any }>): Promise<T> {
  const { data, error } = await query;
  if (error) throw error;
  return data as T;
}

type Handler = (company: string, body: Record<string, any>) => Promise<Response | Record<string, unknown>>;

export const json = (value: unknown, status = 200): Response => Response.json(value, { status, headers: { 'cache-control': 'no-store' } });

/** One place that turns what went wrong into an answer without inner detail. It may have gone wrong after something was saved. */
export async function answer(work: () => Promise<Response | Record<string, unknown>>, trouble = 'We could not finish this just now. Try again.'): Promise<Response> {
  try {
    const result = await work();
    return result instanceof Response ? result : json(result);
  } catch (error) {
    if (error instanceof Refusal) return epProblem(REFUSALS[error.code][0], error.code, REFUSALS[error.code][1]);
    if (error instanceof DirectorySetupError) return epProblem(409, error.code, error.message);
    logger.error('[standing] request failed:', (error as Error)?.message);
    return epProblem(503, 'temporarily_unavailable', trouble);
  }
}

/** The organization behind the key, if the key may do this. */
export async function companyFor(request: Request, permission: 'company.manage' | 'company.ask'): Promise<{ company: string } | { response: Response }> {
  const auth = await authenticateRequest(request);
  if (auth.error) return { response: epProblem(auth.status || 401, auth.code || 'unauthorized', auth.error) };
  const company = authEntityOrganizationId(auth);
  if (!company || !hasApiPermission(auth, permission)) {
    return { response: epProblem(403, 'insufficient_permissions', `This needs a company key with ${permission}.`) };
  }
  return { company };
}

/** A signed-in POST with a small JSON body. */
export async function companyPost(request: Request, permission: 'company.manage' | 'company.ask', handler: Handler): Promise<Response> {
  const who = await companyFor(request, permission);
  if ('response' in who) return who.response;
  const parsed = await readEpJson(request, 32 * 1024);
  if (!parsed.ok) return parsed.response;
  const body = parsed.value;
  if (!body || typeof body !== 'object' || Array.isArray(body)) return epProblem(400, 'invalid_request', REFUSALS.invalid_request[1]);
  return answer(() => handler(who.company, body));
}

export const uuid = (value: unknown): string => {
  if (typeof value !== 'string' || !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)) throw new Refusal('invalid_request');
  return value;
};

export async function companyAccount(company: string): Promise<{ domain: string; proof_hash: string; verified_at: string }> {
  const row = await read(getGuardedClient().from('company_accounts').select('domain, proof_hash, verified_at').eq('organization_id', company).maybeSingle());
  if (!row) throw new Refusal('company_not_found');
  return row;
}

// --- Directories -----------------------------------------------------------

/** Setting up asks an address the caller typed in, so it is kept slow. */
export async function limitSetup(company: string): Promise<void> {
  if (!(await checkRateLimit(company, 'standing_setup')).allowed) throw new Refusal('too_many_requests');
}

/**
 * Does the company's own DNS, now, vouch for this account and name this
 * directory? Both, because two accounts of one company can name the same
 * directory, and removing one proof has to shut out that account alone.
 */
export const namedInDns = ({ domain, proof_hash: proof }: { domain: string; proof_hash: string }, directory: { provider: string; host: string }): Promise<boolean> =>
  domainShows(domain, [proofRecordValue(proof), directoryRecord(domain, directory.provider, directory.host).value]);

export async function loadDirectory(company: string, directoryId: string): Promise<DirectoryConnection & { connected_at: string | null }> {
  const row = await read(getGuardedClient().from('company_directories')
    .select('directory_id, provider, host, client_id, signing_key, connected_at')
    .eq('organization_id', company).eq('directory_id', directoryId).maybeSingle());
  if (!row) throw new Refusal('directory_not_connected');
  const { signing_key: sealed, ...rest } = row;
  return { ...rest, signingKey: open(sealed) };
}

export const personInDirectory = (connection: DirectoryConnection, who: string): Promise<DirectoryPerson | null> =>
  lookUpPerson(connection, who, getPublicBaseUrl());

export const hostedDirectory: CompanyDirectory = {
  async confirm(company, subjectRef) {
    const known = await read(getGuardedClient().from('company_people')
      .select('directory_id, directory_user_id').eq('organization_id', company).eq('subject_ref', subjectRef).maybeSingle());
    if (!known) throw new Error('nobody vouches for this person');
    const connection = await loadDirectory(company, known.directory_id);
    if (!connection.connected_at) throw new Error('directory is not connected');
    // Each question costs the supplier two requests to its own directory.
    if (!(await checkRateLimit(company, 'standing_directory')).allowed) throw new Error('this directory has been asked too often');
    const account = await companyAccount(company);
    const at = Date.now();
    const [named, person] = await Promise.all([namedInDns(account, connection), personInDirectory(connection, known.directory_user_id)]);
    // The domain no longer vouches for this account and directory; or the person is gone, shut
    // off, or no longer the one who was named.
    const enabled = named && person !== null && person.enabled && person.id === known.directory_user_id && person.login === subjectRef;
    return { enabled, at };
  },
};

// --- Answers ---------------------------------------------------------------

export const hostedHandles: HandleStore = {
  async find(handleHash) {
    const link = await read(getGuardedClient().from('company_links')
      .select('audience, organization_id, authority_id, action_type, subject, actor, company:supplier_domain, ended_at').eq('handle_hash', handleHash).maybeSingle());
    if (!link) return null;
    const { ended_at: revokedAt, ...handle } = link;
    return { ...handle, revoked_at: revokedAt };
  },
};

export const standingAddress = () => {
  const issuer = `${getPublicBaseUrl()}/api/v1/standing`;
  return { issuer, endpoint: `${issuer}/introspect`, jwksUri: `${issuer}/jwks` };
};

/** Null when this deployment has no key, so the service is off rather than unsigned. */
export async function standingSigner(): Promise<(StandingSigner & { publicJwk: Record<string, unknown> }) | null> {
  const pkcs8 = getStandingSigningKey();
  if (!pkcs8) return null;
  const key = crypto.createPrivateKey({ key: Buffer.from(pkcs8, 'base64'), format: 'der', type: 'pkcs8' });
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('EP_STANDING_SIGNING_KEY must be an Ed25519 key');
  const jwk = crypto.createPublicKey(key).export({ format: 'jwk' }) as Record<string, any>;
  const kid = await calculateJwkThumbprint(jwk);
  return { issuer: standingAddress().issuer, key, kid, alg: 'EdDSA', publicJwk: { ...jwk, alg: 'EdDSA', use: 'sig', kid } };
}
