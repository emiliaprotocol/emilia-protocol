// SPDX-License-Identifier: Apache-2.0
//
// A commit is fulfilled only by a receipt that exists and is about its entity, or
// about the agent that acted for that entity, and it names only a delegation that
// its asker acts under. The unit tests mock the database; this asks the real one.
// See service.mjs for how to run it.
import { check, finish, giveEvidence, register, request, sql } from './service.mjs';

const [owner, helper, customer, bystander] = [
  await register('owner'), await register('helper'), await register('customer'), await register('bystander'),
];
giveEvidence(owner);

let permissions = 0;
/**
 * The gate's permission for an installation by `owner`, asked by `asker`. Each is
 * for another package: the gate answers the same request with the same commit.
 */
async function permission(asker = owner, changes = {}) {
  const { body } = await request('/api/trust/gate', asker.key, {
    entity_id: owner.id, action: 'install', resource_ref: `package-${permissions += 1}`, ...changes,
  });
  if (body.decision !== 'allow') throw new Error(`the gate did not allow: ${JSON.stringify(body)}`);
  return body.commit_ref;
}
let receipts = 0;
/** What `customer` reports about an entity. */
async function receiptAbout(entity) {
  const { status, body } = await request('/api/receipts/submit', customer.key, {
    entity_id: entity.id, transaction_ref: `job-${receipts += 1}`, transaction_type: 'service', agent_behavior: 'completed',
  });
  if (status !== 201) throw new Error(`no receipt: ${status} ${JSON.stringify(body)}`);
  return body.receipt.receipt_id;
}
const bind = (commit, receipt_id) => request(`/api/commit/${commit}/receipt`, owner.key, { receipt_id });
const stored = async (commit) => (await request(`/api/commit/${commit}`, owner.key)).body.commit;

async function refused(what, commit, receipt_id, status, code) {
  const answer = await bind(commit, receipt_id);
  const { status: state, receipt_id: bound } = await stored(commit);
  check(`refused: ${what}`,
    answer.status === status && answer.body.type?.endsWith(`/${code}`) && state === 'active' && bound === null,
    `${answer.status} ${JSON.stringify(answer.body)}, and the commit is ${state} with ${bound}`);
}
async function fulfilled(what, commit, receipt_id) {
  const answer = await bind(commit, receipt_id);
  const { status: state, receipt_id: bound } = await stored(commit);
  check(what, answer.status === 200 && answer.body.status === 'fulfilled' && state === 'fulfilled' && bound === receipt_id,
    `${answer.status} ${JSON.stringify(answer.body)}, and the commit is ${state} with ${bound}`);
}

console.log('A receipt for a commit');
const own = await permission();
await refused('a receipt that does not exist', own, 'ep_rcpt_00000000000000000000000000000000', 404, 'receipt_not_found');
await refused('a receipt about somebody else', own, await receiptAbout(bystander), 409, 'receipt_entity_mismatch');
await fulfilled('is taken when it is about the entity of the commit', own, await receiptAbout(owner));

// These routes share a limit of five requests an hour, and there are more to come.
sql('DELETE FROM rate_limit_private.buckets');

console.log('\nA receipt for a commit that an agent asked for');
const { body: delegation } = await request('/api/delegations/create', owner.key, { agent_entity_id: helper.id, scope: ['install'] });
const delegated = { delegation_id: delegation.delegation_id };
const first = await permission(helper, delegated);
await refused('a receipt about somebody else', first, await receiptAbout(bystander), 409, 'receipt_entity_mismatch');
await fulfilled('is taken when it is about that agent', first, await receiptAbout(helper));
await fulfilled('is taken when it is about the entity itself', await permission(helper, delegated), await receiptAbout(owner));
const other = await permission();
await refused('a receipt about the agent, for a commit that the agent did not ask for', other, await receiptAbout(helper), 409, 'receipt_entity_mismatch');

console.log('\nThe delegation a commit names');
sql('DELETE FROM rate_limit_private.buckets');
const issue = (asker, changes) => request('/api/commit/issue', asker.key,
  { entity_id: asker.id, action_type: 'install', ...delegated, ...changes });
for (const [what, asker, changes] of [
  ['somebody else\'s, for a commit of one\'s own', bystander, {}],
  ['one the asker granted and does not act under', owner, {}],
  ['one of another principal than principal_id', helper, { principal_id: bystander.id }],
]) {
  const answer = await issue(asker, changes);
  check(`no commit names ${what}`, answer.status === 403 && !answer.body.commit, `${answer.status} ${JSON.stringify(answer.body)}`);
}
for (const [what, changes] of [['for itself', { principal_id: owner.id }], ['for the principal', { entity_id: owner.id }]]) {
  const answer = await issue(helper, changes);
  check(`the delegate gets a commit ${what}`, answer.status === 201, `${answer.status} ${JSON.stringify(answer.body)}`);
}
finish();
