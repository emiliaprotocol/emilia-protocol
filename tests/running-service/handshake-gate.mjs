// SPDX-License-Identifier: Apache-2.0
//
// An accepted handshake lets its initiator through the gate once, and nobody
// else. The unit tests mock the database; this asks the real one. See service.mjs
// for how to run it.
import { randomUUID } from 'node:crypto';

import { check, finish, giveEvidence, register, registerIssuer, request, sql } from './service.mjs';

const [agent, counterparty, stranger] = [await register('agent'), await register('counterparty'), await register('stranger')];
for (const entity of [agent, counterparty]) giveEvidence(entity);
const issuer = registerIssuer();
const policy = sql(`SELECT policy_id FROM handshake_policies WHERE policy_key = 'mutual_counterparty_high_value_v1'`);

/** A handshake for one purchase that both sides have passed. */
async function acceptedHandshake() {
  const { body: handshake } = await request('/api/handshake', agent.key, {
    mode: 'mutual', policy_id: policy, action_type: 'transact', resource_ref: 'order-1',
    parties: [
      { role: 'initiator', entity_ref: agent.id, assurance_level: 'high' },
      { role: 'responder', entity_ref: counterparty.id, assurance_level: 'substantial' },
    ],
  });
  const id = handshake.handshake_id;
  const present = (role, entity, claims) =>
    request(`/api/handshake/${id}/present`, entity.key, issuer.presentation(id, role, entity, claims));
  await present('initiator', agent, { authorized_signer: true, legal_entity: 'Agent, Inc.' });
  await present('responder', counterparty, { legal_name: 'Counterparty Ltd.', sanctions_screened: true });
  const { body: verdict } = await request(`/api/handshake/${id}/verify`, agent.key, {
    nonce: handshake.binding.nonce, action_hash: handshake.action_hash, policy_hash: handshake.policy_hash, payload: {},
  });
  if (verdict.outcome !== 'accepted') throw new Error(`the handshake was not accepted: ${JSON.stringify(verdict)}`);
  return { id, binding: handshake.binding.binding_hash };
}

/** Asks the gate for the purchase, or for `changes` to it. */
async function ask(handshake, changes = {}, entity = agent) {
  const { body } = await request('/api/trust/gate', entity.key, {
    entity_id: entity.id, counterparty_entity_id: counterparty.id, action: 'transact', policy: 'standard',
    resource_ref: 'order-1', handshake_id: handshake.id, ...changes,
  });
  return body;
}
const uses = (handshake) => Number(sql(`SELECT count(*) FROM handshake_consumptions WHERE handshake_id = '${handshake.id}'`));
function refused(what, answer, reason, handshake) {
  check(`refused: ${what}`,
    answer.decision === 'deny' && !answer.commit_ref && answer.reasons.some((text) => text.includes(reason))
      && (!handshake || uses(handshake) === 0),
    JSON.stringify(answer));
}

console.log('An accepted handshake at the gate');
const used = await acceptedHandshake();
const permission = await ask(used);
check('is allowed, with its use on record',
  permission.decision === 'allow' && permission.handshake_verified === true && uses(used) === 1, JSON.stringify(permission));
refused('the same request again', await ask(used), 'already consumed');

const contested = await acceptedHandshake();
const race = await Promise.all(Array.from({ length: 20 }, () => ask(contested)));
check('twenty requests at the same moment: one is allowed',
  race.filter((answer) => answer.decision === 'allow').length === 1 && uses(contested) === 1,
  JSON.stringify(race.map((answer) => answer.decision)));

const fresh = await acceptedHandshake();
refused('for another action', await ask(fresh, { action: 'connect' }), "does not match requested action", fresh);
refused('for another resource', await ask(fresh, { resource_ref: 'order-2' }), 'resource_ref mismatch', fresh);
refused('without its resource', await ask(fresh, { resource_ref: undefined }), 'action_hash mismatch', fresh);
refused('for another intent', await ask(fresh, { intent_ref: 'other' }), 'action_hash mismatch', fresh);
refused('with another counterparty', await ask(fresh, { counterparty_entity_id: stranger.id }), 'does not include the counterparty', fresh);
refused('by the other side, for an action of its own',
  await ask(fresh, { counterparty_entity_id: undefined }, counterparty), 'initiated by another entity', fresh);
giveEvidence(stranger);
refused('by somebody who is not a party', await ask(fresh, {}, stranger), 'Could not verify handshake', fresh);

// Elsewhere first, then here: the record is the same one.
sql(`SELECT consume_handshake_atomic('${fresh.id}', '${fresh.binding}', 'signoff', '${randomUUID()}', '${agent.id}', 'transact')`);
refused('after another route has used it', await ask(fresh), 'already consumed');
const challenge = await request('/api/signoff/challenge', agent.key, {
  handshakeId: used.id, bindingHash: used.binding, expiresAt: new Date(Date.now() + 120_000).toISOString(),
});
check('refused: a sign-off on a handshake that the gate has used', challenge.status >= 400, JSON.stringify(challenge));

const revoked = await acceptedHandshake();
await request(`/api/handshake/${revoked.id}/revoke`, agent.key, { reason: 'changed my mind' });
refused('after it was revoked', await ask(revoked), "status is 'revoked'", revoked);

const expired = await acceptedHandshake();
sql(`UPDATE handshake_bindings SET expires_at = now() - interval '1 second' WHERE handshake_id = '${expired.id}'`);
refused('after it has expired', await ask(expired), 'expired', expired);

const unrecorded = await acceptedHandshake();
sql('ALTER TABLE handshake_consumptions RENAME COLUMN consumed_by_action TO consumed_by_action_away');
const answer = await ask(unrecorded);
sql('ALTER TABLE handshake_consumptions RENAME COLUMN consumed_by_action_away TO consumed_by_action');
refused('while its use cannot be recorded', answer, 'could not be issued', unrecorded);
check('the same handshake is allowed once its use can be recorded', (await ask(unrecorded)).decision === 'allow', 'still denied');
finish();
