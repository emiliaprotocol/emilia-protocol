// SPDX-License-Identifier: Apache-2.0
// The approval service: the WebAuthn relying party that shows a person exactly
// what another company is about to do, and collects a passkey-signed yes or no.
//
// For every request it makes two random challenges, one that means yes and one
// that means no, and gives both to the asking company before the person sees
// anything. Nothing is encoded in a challenge. What it stands for is written
// down on both sides first, so neither side can change its meaning afterwards.
//
// Reference only. State is in memory, and the host has already signed the
// person in and authenticated the asking company.
import crypto from 'node:crypto';
import { verifyAuthenticationResponse } from '@simplewebauthn/server';

export class ApprovalError extends Error {
  constructor(code) { super(code); this.code = code; }
}
const refuse = (code) => { throw new ApprovalError(code); };

/** Standard WebAuthn verification, plus the rules the library leaves to us. */
export async function verifyAssertion({ response, challenge, credential, rpId, origin }) {
  if (response?.id !== credential.id) refuse('unknown_credential');
  const { userHandle } = response.response ?? {};
  if (userHandle !== undefined && userHandle !== null && userHandle !== credential.userHandle) refuse('unknown_credential');
  let client;
  try { client = JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url').toString('utf8')); } catch { refuse('bad_assertion'); }
  if ((client.crossOrigin !== undefined && client.crossOrigin !== false) || client.topOrigin !== undefined) refuse('cross_origin');
  try {
    const { verified, authenticationInfo } = await verifyAuthenticationResponse({ response, expectedChallenge: challenge,
      expectedOrigin: origin, expectedRPID: rpId, requireUserVerification: true, credential });
    if (verified) return { counter: authenticationInfo.newCounter };
  } catch { /* Every library error means the same thing here. */ }
  return refuse('bad_assertion');
}

export function createApprovalService({ rpId, origin, people, now = Date.now, answerSeconds = 300 }) {
  const approvals = new Map();
  const random = () => crypto.randomBytes(32).toString('base64url');

  /** The asking company calls this. The challenges go back before anyone is asked. */
  function create({ clientId, clientName, approver, action }) {
    if (!people.has(approver)) refuse('unknown_approver');
    const approval = {
      id: `apr_${crypto.randomBytes(12).toString('base64url')}`, clientId, clientName, approver,
      action: structuredClone(action), challenges: { approved: random(), refused: random() },
      answerBy: Math.floor(now() / 1000) + answerSeconds, choice: null, assertion: null,
    };
    approvals.set(approval.id, approval);
    return { approval: approval.id, approve_challenge: approval.challenges.approved,
      refuse_challenge: approval.challenges.refused, answer_by: approval.answerBy };
  }

  /** The asking company collects the signed answer. It works out yes or no itself. */
  function result({ clientId, approval: id }) {
    const approval = approvals.get(id);
    if (!approval || approval.clientId !== clientId) refuse('not_found');
    return { assertion: structuredClone(approval.assertion) };
  }

  function open(id, person) {
    const approval = approvals.get(id);
    if (!approval || approval.approver !== person) refuse('not_found');
    if (approval.assertion) refuse('already_answered');
    if (now() / 1000 >= approval.answerBy) refuse('too_late');
    return approval;
  }

  // The page. `person` is whoever is signed in to it.
  const page = {
    show({ approval: id, person }) {
      const { clientName, action, answerBy } = open(id, person);
      return structuredClone({ asked_by: clientName, action, answer_by: answerBy });
    },
    /** A person may change their mind until they sign. Only the latest choice counts. */
    choose({ approval: id, person, decision }) {
      const approval = open(id, person);
      if (!Object.hasOwn(approval.challenges, decision)) refuse('bad_choice');
      approval.choice = decision;
      return { challenge: approval.challenges[decision], rpId, userVerification: 'required',
        allowCredentials: [{ type: 'public-key', id: people.get(person).id }] };
    },
    async answer({ approval: id, person, response }) {
      const before = open(id, person);
      const { choice } = before;
      if (!choice) refuse('nothing_chosen');
      const credential = people.get(person);
      const { counter } = await verifyAssertion({ response, challenge: before.challenges[choice], credential, rpId, origin });
      // Verification waits, so make sure nothing was answered or changed meanwhile.
      const approval = open(id, person);
      if (approval.choice !== choice) refuse('choice_changed');
      credential.counter = counter;
      approval.assertion = structuredClone(response);
      return { decision: choice };
    },
  };
  return { create, result, page };
}
