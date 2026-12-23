// SPDX-License-Identifier: Apache-2.0
/**
 * A person at the sending company approves one exact instruction with a passkey.
 *
 * Two random challenges are stored before the person sees anything, one that
 * means yes and one that means no. Which one the person signed is the answer.
 */
import crypto from 'node:crypto';
import { decodeJwt } from 'jose';
import { generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
import { assertSameOriginWebAuthnResponse } from '../webauthn-client-data.js';
import { getRpConfig } from '../webauthn.js';
import { getGuardedClient } from '../write-guard.js';
import { call, read, Refusal } from '../standing/service.js';
import { EXCHANGE_ACTIONS, type Fields } from './instruction.js';

export const random = () => crypto.randomBytes(32).toString('base64url');
export const secretHash = (secret: unknown): string => {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(secret)) throw new Refusal('invite_not_usable');
  return `sha256:${crypto.createHash('sha256').update(secret, 'utf8').digest('hex')}`;
};
const db = () => getGuardedClient();
/** The library returns or throws; either way only a verified result counts. */
const verified = async <T extends { verified: boolean }>(response: unknown, check: () => Promise<T>): Promise<T> => {
  try {
    assertSameOriginWebAuthnResponse(response);
    const result = await check();
    if (result.verified) return result;
  } catch { /* Every reason means the same thing here. */ }
  throw new Refusal('passkey_not_usable');
};

async function openInvite(token: unknown) {
  const invite = await read(db().from('company_passkey_invites').select('token_hash, organization_id, subject_ref, challenge, expires_at, used_at').eq('token_hash', secretHash(token)).maybeSingle());
  if (!invite || invite.used_at || Date.parse(invite.expires_at) <= Date.now()) throw new Refusal('invite_not_usable');
  const [person, account] = await Promise.all([
    read(db().from('company_people').select('display_name').eq('organization_id', invite.organization_id).eq('subject_ref', invite.subject_ref).maybeSingle()),
    read(db().from('company_accounts').select('domain').eq('organization_id', invite.organization_id).maybeSingle()),
  ]);
  return { ...invite, name: person.display_name as string, domain: account.domain as string };
}

export async function invitation(token: unknown) {
  const invite = await openInvite(token);
  const { rpName, rpID } = getRpConfig();
  const options = await generateRegistrationOptions({
    rpName, rpID, userName: invite.subject_ref, userDisplayName: invite.name, attestationType: 'none', supportedAlgorithmIDs: [-7],
    challenge: Buffer.from(invite.challenge, 'base64url'), authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
  return { company: invite.domain, person: { name: invite.name, email: invite.subject_ref }, options };
}

export async function register(token: unknown, response: any) {
  const invite = await openInvite(token);
  const { rpID, origin } = getRpConfig();
  const { registrationInfo } = await verified(response, () => verifyRegistrationResponse({
    response, expectedChallenge: invite.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true, supportedAlgorithmIDs: [-7],
  }));
  const { id, publicKey, counter } = registrationInfo!.credential;
  await call('register_company_passkey', { p_token_hash: invite.token_hash, p_credential_id: id, p_public_key: Buffer.from(publicKey).toString('base64url'), p_counter: counter });
  return { registered: true };
}

async function openApproval(id: string) {
  const asked = await read(db().from('exchange_approvals').select('approval_id, organization_id, authority_id, subject_ref, instruction, instruction_hash, fields, yes_challenge, no_challenge, expires_at, decision').eq('approval_id', id).maybeSingle());
  if (!asked || Date.parse(asked.expires_at) <= Date.now()) throw new Refusal('approval_not_open');
  if (asked.decision) throw new Refusal('approval_already_answered');
  // An order that was replaced, taken back or taken by another company needs no answer any more.
  const order = await read(db().from('exchange_orders').select('order_id').eq('instruction_hash', asked.instruction_hash).maybeSingle());
  if (order && (await call('exchange_order_state', { p_order_id: order.order_id })).state !== 'waiting') throw new Refusal('approval_not_open');
  const passkeys = await read<any[]>(db().from('company_passkeys').select('credential_id, public_key, counter, ended_at').eq('organization_id', asked.organization_id).eq('subject_ref', asked.subject_ref));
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
