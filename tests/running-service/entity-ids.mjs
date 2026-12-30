// SPDX-License-Identifier: Apache-2.0
//
// No entity ID has the form of a row ID, because some lookups read that form as
// the row of an entity. The unit tests mock the database; this asks the real one.
// See service.mjs for how to run it.
import { check, finish, giveEvidence, register, request, sql } from './service.mjs';

const answered = (answer, status, text) => answer.status === status && JSON.stringify(answer.body).includes(text);
const shown = (answer) => `${answer.status} ${JSON.stringify(answer.body)}`;

console.log('An entity ID in the form of a row ID');
const known = await register('known');
giveEvidence(known);
const row = sql(`SELECT id FROM entities WHERE entity_id = '${known.id}'`);
for (const [what, entity_id] of [['a row ID', row], ['a row ID in capitals', row.toUpperCase()]]) {
  const answer = await request('/api/entities/register', null, {
    entity_id, display_name: `Named ${entity_id}`, entity_type: 'agent', description: 'Registered by a test',
  });
  check(`is refused at registration: ${what}`, answered(answer, 400, 'must not have the form of a UUID'), shown(answer));
}
const namesake = await register('namesake');
let stored = 'stored';
try {
  sql(`UPDATE entities SET entity_id = '${row}' WHERE entity_id = '${namesake.id}'`);
} catch (error) {
  stored = String(error.stderr ?? error.message);
}
check('is refused by the database', stored.includes('entity_id_has_row_id_form'), stored);

// One that was stored before this rule.
sql(`ALTER TABLE entities DISABLE TRIGGER entity_id_is_not_a_row_id`);
sql(`UPDATE entities SET entity_id = '${row}' WHERE entity_id = '${namesake.id}'`);
sql(`ALTER TABLE entities ENABLE TRIGGER entity_id_is_not_a_row_id`);
for (const [what, path, body] of [
  ['at the gate', '/api/trust/gate', { entity_id: row, action: 'install' }],
  ['for a trust profile', `/api/trust/profile/${row}`, undefined],
]) {
  const answer = await request(path, namesake.key, body);
  // Each route words the refusal its own way, and none of them answers with data.
  check(`an older one does not authenticate ${what}`,
    answer.status === 401 && !JSON.stringify(answer.body).includes(known.id), shown(answer));
}
const own = await request('/api/trust/gate', known.key, { entity_id: known.id, action: 'install' });
check('the entity whose row it names is not affected', own.body.decision === 'allow', shown(own));

// A delegation that such an account made before this rule is still stored.
const helper = await register('helper');
const delegationFrom = (principal) => {
  const id = `ep_dlg_${principal.replace(/[^a-z0-9]/g, '')}`;
  sql(`INSERT INTO delegations (delegation_id, principal_id, agent_entity_id, scope, expires_at)
       VALUES ('${id}', '${principal}', '${helper.id}', '{install}', now() + interval '1 hour')`);
  return id;
};
const older = delegationFrom(row);
const verified = await request(`/api/delegations/${older}/verify`);
check('a delegation from an older one is not valid', verified.body.valid === false, shown(verified));
const gated = await request('/api/trust/gate', helper.key, { entity_id: row, action: 'install', delegation_id: older });
check('the gate denies under it',
  gated.body.decision === 'deny' && gated.body.delegation_verified === false && !gated.body.commit_ref, shown(gated));
const issued = await request('/api/commit/issue', helper.key, { entity_id: row, action_type: 'install', delegation_id: older });
check('and no commit is issued under it', issued.status === 403, shown(issued));
const usual = await request('/api/trust/gate', helper.key,
  { entity_id: known.id, action: 'install', delegation_id: delegationFrom(known.id) });
check('a delegation from any other entity still works',
  usual.body.decision === 'allow' && usual.body.delegation_verified === true, shown(usual));
sql(`UPDATE entities SET status = 'suspended' WHERE entity_id = '${row}'`);
check('and it can still be suspended', sql(`SELECT status FROM entities WHERE entity_id = '${row}'`) === 'suspended', 'not suspended');
finish();
