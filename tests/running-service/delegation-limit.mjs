// SPDX-License-Identifier: Apache-2.0
//
// The value limit of a delegation holds at the gate and when a commit is issued.
// The unit tests mock the database; this asks the real one. See service.mjs for
// how to run it.
import { check, finish, giveEvidence, register, request, sql } from './service.mjs';

const answered = (answer, status, text) => answer.status === status && JSON.stringify(answer.body).includes(text);
const shown = (answer) => `${answer.status} ${JSON.stringify(answer.body)}`;

console.log('The value limit of a delegation');
// Delegations and commit issuance share a limit of five requests an hour.
const anew = () => sql('DELETE FROM rate_limit_private.buckets');
anew();
const [owner, agent] = [await register('owner'), await register('agent')];
giveEvidence(owner);
const delegate = (max_value_usd) => request('/api/delegations/create', owner.key, {
  agent_entity_id: agent.id, scope: ['install', 'transact'], max_value_usd,
});
let asked = 0;
/** Another package each time: the gate answers the same request with the same commit. */
const gate = (delegation_id, value_usd, changes = {}) => request('/api/trust/gate', agent.key, {
  entity_id: owner.id, action: 'install', delegation_id, value_usd, resource_ref: `package-${asked += 1}`, ...changes,
});
const commit = async (id) => (await request(`/api/commit/${id}`, owner.key)).body.commit;
const denied = (what, answer, reason) => check(`the gate denies ${what}`,
  answer.body.decision === 'deny' && !answer.body.commit_ref && answer.body.reasons.join(' ').includes(reason), shown(answer));

const { body: limited } = await delegate(1000);
denied('a value above the limit', await gate(limited.delegation_id, 1500), 'exceeds the delegation limit of 1000 USD');
denied('a request that states no value', await gate(limited.delegation_id, undefined), 'states no value');
const allowed = await gate(limited.delegation_id, 1000);
check('the gate allows a value at the limit, and the commit carries it',
  allowed.body.decision === 'allow' && Number((await commit(allowed.body.commit_ref)).max_value_usd) === 1000, shown(allowed));

const issue = (changes) => request('/api/commit/issue', agent.key, {
  entity_id: owner.id, action_type: 'install', delegation_id: limited.delegation_id, ...changes,
});
for (const [what, max_value_usd, reason] of [['above the limit', 1500, 'exceeds the delegation limit'], ['with no value', undefined, 'states no value']]) {
  const answer = await issue({ max_value_usd });
  check(`no commit is issued ${what}`, answered(answer, 403, reason), shown(answer));
}
const within = await issue({ max_value_usd: 900 });
check('a commit within the limit is issued', within.status === 201, shown(within));

anew();
const paid = await gate(limited.delegation_id, 900, { action: 'transact', resource_ref: 'order-1' });
const follow = await issue({ action_type: 'transact', max_value_usd: 900, resource_ref: 'order-1', gate_ref: paid.body.commit_ref });
check('a permission of the gate still leads to its commit', follow.status === 201, `${shown(paid)} then ${shown(follow)}`);

const { body: nothing } = await delegate(0);
check('a limit of 0 is stored as 0', nothing.max_value_usd !== null && Number(nothing.max_value_usd) === 0, JSON.stringify(nothing));
denied('any value under it', await gate(nothing.delegation_id, 1), 'exceeds the delegation limit of 0 USD');
const free = await gate(nothing.delegation_id, 0);
check('and allows what costs nothing', free.body.decision === 'allow', shown(free));
const unreadable = await delegate('all of it');
check('a limit that is no number is refused', unreadable.status === 400, shown(unreadable));
finish();
