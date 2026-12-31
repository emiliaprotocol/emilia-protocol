// SPDX-License-Identifier: Apache-2.0
//
// Runs examples 1 to 3 of docs/api/EXAMPLES.md, step by step, and compares the
// answers and the event trail with the ones shown. Then makes the mistakes that a
// caller can make. Every request to a handshake endpoint or the trust gate, and
// every answer, has to be as openapi.yaml describes it. See service.mjs for how to
// run it.
import { readFileSync } from 'node:fs';

import { differences, isExample } from './guide.mjs';
import { deviations, neverSeen } from './reference.mjs';
import { check, finish, giveEvidence, register, registerIssuer, request, sql } from './service.mjs';

const COVERED = /^\/api\/(handshake|trust\/gate)/;
const [agent, other, stranger] = [await register('agent'), await register('other'), await register('stranger')];
for (const entity of [agent, stranger]) giveEvidence(entity);
const issuer = registerIssuer();

/** Sends a request, and notes how it or its answer differs from openapi.yaml. */
async function call(path, entity, body, mistake = false) {
  const answer = await request(path, entity?.key, body);
  const problems = COVERED.test(path) ? deviations({ path, body, mistake }, answer) : [];
  if (problems.length) check(`${path} is as openapi.yaml describes it`, false, problems.join('\n      '));
  return answer;
}

// ── The examples ────────────────────────────────────────────────────────────

const accounts = {
  'acme-tools': agent, 'vendor-corp': agent, alice: stranger, 'buyer-inc': other, 'alice-bot': other,
};
// What stands in the document → what it is here. Grows with each answer.
const names = Object.fromEntries(Object.entries(accounts).map(([name, { id }]) => [name, id]));

/** A request of the document, with the names and IDs that are real here. */
const translate = (value) => {
  if (Array.isArray(value)) return value.map(translate);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, translate(item)]));
  if (isExample(value) && !names[value]) throw new Error(`a request has ${value}, but no answer before it shows that`);
  return names[value] ?? value;
};
function learn(shown, actual) {
  if (shown && typeof shown === 'object') Object.keys(shown).forEach((key) => learn(shown[key], actual?.[key]));
  else if (isExample(shown)) names[shown] ??= actual;
}

/** [{ title, caller, path, body, status, answer, trail }] of one example. */
function steps(example) {
  const [intro, ...parts] = example.split(/^### /m);
  const caller = (text) => /uthenticated as `([^`]+)`/.exec(text)?.[1];
  return parts.map((text) => {
    const [, method, path] = /^```\n(GET|POST) (\S+)\n```$/m.exec(text);
    const blocks = [...text.matchAll(/^```json\n([\s\S]*?)\n```$/gm)].map(([, block]) => JSON.parse(block));
    const trail = [...text.matchAll(/`(handshake_events|protocol_events)`: ((?:`\w+`(?:, )?)+)/g)]
      .flatMap(([, table, events]) => events.match(/\w+/g).map((event) => `${table}|${event}`));
    return {
      title: text.slice(0, text.indexOf('\n')),
      caller: caller(text) ?? caller(intro),
      path,
      body: method === 'POST' ? blocks[0] : undefined,
      status: Number(/^Response \((\d+)\):$/m.exec(text)[1]),
      answer: blocks.at(-1),
      trail: trail.sort().join(' '),
    };
  });
}

const document = readFileSync(new URL('../../docs/api/EXAMPLES.md', import.meta.url), 'utf8');
for (const example of document.split(/^## /m).slice(1, 4)) {
  console.log(`\n${example.slice(0, example.indexOf('\n'))}`);
  for (const step of steps(example)) {
    const path = step.path.split('/').map(translate).join('/');
    let body = translate(step.body);
    if (body?.issuer_proof) {
      body = issuer.presentation(path.split('/')[3], body.party_role, accounts[step.caller], body.claims);
      names[step.body.issuer_ref] = body.issuer_ref;
    }
    const since = sql('SELECT clock_timestamp()');
    const { status, body: answer } = await call(path, accounts[step.caller], body);
    const trail = sql(`
      SELECT 'handshake_events', event_type FROM handshake_events WHERE created_at > '${since}' UNION ALL
      SELECT 'protocol_events', command_type FROM protocol_events WHERE created_at > '${since}' ORDER BY 1, 2`)
      .split('\n').join(' ');
    const problems = [
      ...(status === step.status ? [] : [`status: expected ${step.status}, got ${status} ${JSON.stringify(answer)}`]),
      ...differences(step.answer, answer, names),
      ...(trail === step.trail ? [] : [`events: expected "${step.trail}", got "${trail}"`]),
    ];
    check(step.title, problems.length === 0, problems.join('\n      '));
    learn(step.answer, answer);
  }
}

// ── What else the reference says ────────────────────────────────────────────

const { policies } = (await call('/api/handshake-policies?policy_key=authorized_signer_basic_v1', agent)).body;
const order = {
  mode: 'basic', policy_id: policies[0].policy_id, action_type: 'install', resource_ref: 'npm:some-package@2.0.0',
  parties: [{ role: 'initiator', entity_ref: agent.id, assurance_level: 'medium' }, { role: 'verifier', entity_ref: other.id }],
};
const initiate = async (changes) => (await call('/api/handshake', agent, { ...order, ...changes })).body;
const at = ({ handshake_id: id }, action = '') => `/api/handshake/${id}${action}`;
const values = ({ binding, action_hash, policy_hash }) => ({ nonce: binding.nonce, action_hash, policy_hash, payload: {} });
const vouched = ({ handshake_id: id }) => issuer.presentation(id, 'initiator', agent, { authorized_signer: 'Dana Reyes' });
async function accepted(changes) {
  const handshake = await initiate(changes);
  await call(at(handshake, '/present'), agent, vouched(handshake));
  const verdict = await call(at(handshake, '/verify'), agent, values(handshake));
  if (verdict.body.outcome !== 'accepted') throw new Error(`not accepted: ${JSON.stringify(verdict)}`);
  return handshake;
}
const gate = (changes) => call('/api/trust/gate', agent, { entity_id: agent.id, action: 'install', ...changes });

console.log('\nWhat the reference says about repeated requests');
const passed = await accepted();
const again = [await call(at(passed, '/verify'), agent, values(passed)), await call(at(passed, '/verify'), other, values(passed))];
const { body: stored } = await call(at(passed), agent);
check('verify: the same request again gets binding_already_consumed, and the handshake stays accepted',
  again.every(({ body }) => body.outcome === 'rejected' && body.reason_codes.join() === 'binding_already_consumed')
    && stored.status === 'verified' && stored.result.outcome === 'accepted', JSON.stringify([...again, stored]));
const key = { idempotency_key: `order-${agent.id}` };
const [first, second] = [await initiate(key), await initiate(key)];
check('create: the same idempotency_key returns the first handshake',
  second.handshake_id === first.handshake_id && second.idempotent === true && second.action_hash === first.action_hash
    && second.policy_hash === first.policy_hash, JSON.stringify(second));

console.log('\nWhat it says about closed handshakes');
const empty = await initiate();
const { body: verdict } = await call(at(empty, '/verify'), agent, {}, true);
check('verify: an empty request is a final "rejected" that names what is missing',
  verdict.outcome === 'rejected' && ['nonce', 'action_hash', 'policy_hash', 'payload_hash'].every((value) => verdict.reason_codes.includes(`${value}_required`)),
  JSON.stringify(verdict));
const revoked = await accepted();
await call(at(revoked, '/revoke'), other, { reason: 'Order cancelled' });
const { body: afterwards } = await call(at(revoked), agent);
check('revoke: an accepted handshake can be revoked by any party',
  afterwards.status === 'revoked' && afterwards.decision_ref === 'Order cancelled' && afterwards.revoked_by === other.id, JSON.stringify(afterwards));
const late = await initiate();
await call(at(late, '/present'), agent, vouched(late));
sql(`UPDATE handshake_bindings SET expires_at = now() - interval '1 second' WHERE handshake_id = '${late.handshake_id}'`);
const { body: expired } = await call(at(late, '/verify'), agent, values(late));
check('verify: after the binding has expired, the outcome is "expired"', expired.outcome === 'expired', JSON.stringify(expired));
const open = await initiate();
const { handshakes } = (await call('/api/handshake?status=initiated&mode=basic', agent)).body;
check('list: has the open ones, the newest first', handshakes[0]?.handshake_id === open.handshake_id, JSON.stringify(handshakes));

console.log('\nWhat it says about roles');
const both = await initiate({ mode: 'delegated', parties: [order.parties[0], { role: 'delegate', entity_ref: agent.id }] });
check('detail: an entity with two roles is a party too', (await call(at(both), agent)).status === 200, 'refused');
const { body: unnamed } = await gate({ handshake_id: (await accepted({ action_type: undefined, resource_ref: undefined })).handshake_id });
check('gate: a handshake without action_type covers no action', unnamed.decision === 'deny' && unnamed.handshake_verified === false, JSON.stringify(unnamed));
const { body: used } = await gate({ handshake_id: passed.handshake_id, resource_ref: order.resource_ref });
check('gate: a handshake lets its initiator through', used.decision === 'allow', JSON.stringify(used));

console.log('\nWhat it says about an outage');
/** Asks while the database lacks a table. */
async function without(table, ask) {
  sql(`ALTER TABLE ${table} RENAME TO ${table}_away`);
  try { return await ask(); } finally { sql(`ALTER TABLE ${table}_away RENAME TO ${table}`); }
}
for (const [table, type] of [['api_keys', 'auth_service_unavailable'], ['receipts', 'trust_evaluation_unavailable']]) {
  const { status, body } = await without(table, () => gate());
  check(`gate: 503 without ${table}, not a decision`, status === 503 && body.type.endsWith(`/${type}`), `${status} ${JSON.stringify(body)}`);
}

console.log('\nMistakes');
const claims = { party_role: 'initiator', presentation_type: 'self_asserted', claims: { authorized_signer: 'Dana Reyes' } };
const large = { reason: 'x'.repeat(300 * 1024) };
const parties = (...list) => ({ ...order, parties: list });
const [initiator, verifier] = order.parties;
const malformed = { handshake_id: 'not-a-uuid' };
const unknown = { handshake_id: '00000000-0000-4000-8000-000000000000' };
for (const [what, path, entity, body, status, named] of [
  ['list without a key', '/api/handshake', null, undefined, 401, 'Authentication required'],
  ['policies without a key', '/api/handshake-policies', null, undefined, 401, 'Authentication required'],
  ['create without a key', '/api/handshake', null, order, 401, 'Authentication required'],
  ['create with a body that is not JSON', '/api/handshake', agent, '{"mode":', 400, 'JSON'],
  ['create with a trust policy', '/api/handshake', agent, { ...order, policy_id: 'standard' }, 404, 'GET /api/handshake-policies'],
  ['create with an unknown action', '/api/handshake', agent, { ...order, action_type: 'purchase' }, 400, 'action_type must be one of'],
  ['create "mutual" without a responder', '/api/handshake', agent, { ...order, mode: 'mutual' }, 400, 'responder'],
  ['create with an unknown assurance level', '/api/handshake', agent, parties({ ...initiator, assurance_level: 'extreme' }, verifier), 400, 'assurance_level must be one of'],
  ['create for somebody else', '/api/handshake', stranger, order, 403, 'Initiator entity_ref must match'],
  ['create "delegated" for a delegate', '/api/handshake', agent, { ...parties(initiator, { role: 'delegate', entity_ref: other.id }), mode: 'delegated' }, 403, 'delegate'],
  ['create with a large body', '/api/handshake', agent, large, 413, 'too large'],
  ['detail without a key', at(open), null, undefined, 401, 'Authentication required'],
  ['detail with an ID that is not a UUID', at(malformed), agent, undefined, 400, 'must be a UUID'],
  ['detail as somebody else', at(open), stranger, undefined, 403, 'Only parties'],
  ['detail of an unknown handshake', at(unknown), agent, undefined, 403, 'Only parties'],
  ['present without a key', at(open, '/present'), null, claims, 401, 'Authentication required'],
  ['present with an unknown type', at(open, '/present'), agent, { ...claims, presentation_type: 'ep_trust_profile' }, 400, 'presentation_type must be one of'],
  ['present with an ID that is not a UUID', at(malformed, '/present'), agent, claims, 400, 'must be a UUID'],
  ['present for another party', at(open, '/present'), agent, { ...claims, party_role: 'verifier' }, 403, "'verifier'"],
  ['present after the verdict', at(empty, '/present'), agent, claims, 409, "'rejected' state"],
  ['present with a large body', at(open, '/present'), agent, large, 413, 'too large'],
  ['verify without a key', at(open, '/verify'), null, values(open), 401, 'Authentication required'],
  ['verify with an ID that is not a UUID', at(malformed, '/verify'), agent, values(open), 400, 'must be a UUID'],
  ['verify as somebody else', at(open, '/verify'), stranger, values(open), 403, 'not authorized to verify'],
  ['verify after another verdict', at(empty, '/verify'), agent, values(empty), 409, "'rejected' state"],
  ['verify with a large body', at(open, '/verify'), agent, large, 413, 'too large'],
  ['revoke without a key', at(open, '/revoke'), null, { reason: 'x' }, 401, 'API key'],
  ['revoke without a reason', at(open, '/revoke'), agent, {}, 400, 'reason is required'],
  ['revoke with an ID that is not a UUID', at(malformed, '/revoke'), agent, { reason: 'x' }, 400, 'must be a UUID'],
  ['revoke as somebody else', at(open, '/revoke'), stranger, { reason: 'x' }, 403, 'Only parties'],
  ['revoke after the verdict', at(empty, '/revoke'), agent, { reason: 'x' }, 409, 'no longer revocable'],
  ['revoke after the handshake was used', at(passed, '/revoke'), agent, { reason: 'x' }, 409, 'no longer revocable'],
  ['revoke with a large body', at(open, '/revoke'), agent, large, 413, 'too large'],
  ['gate without a key', '/api/trust/gate', null, { entity_id: agent.id, action: 'install' }, 401, 'API key'],
  ['gate without an action', '/api/trust/gate', agent, { entity_id: agent.id }, 400, 'entity_id and action are required'],
  ['gate with a value that is not a number', '/api/trust/gate', agent, { entity_id: agent.id, action: 'install', value_usd: '500' }, 400, 'value_usd must be'],
  ['gate for somebody else', '/api/trust/gate', other, { entity_id: agent.id, action: 'install' }, 403, 'unless a delegation is supplied'],
  ['gate with an unknown action', '/api/trust/gate', agent, { entity_id: agent.id, action: 'purchase' }, 200, '"deny"'],
  ['gate with a large body', '/api/trust/gate', agent, large, 413, 'too large'],
]) {
  const answer = await call(path, entity, body, true);
  const text = JSON.stringify(answer.body);
  check(`${what}: ${status}`, answer.status === status && text.includes(named), `${answer.status} ${text}`);
}
// These need a failing database, which tests/record-lookup-outage.test.ts covers.
const NEEDS_A_FAILING_DATABASE = [
  'get /api/handshake 503', 'get /api/handshake/{handshakeId} 503', 'post /api/handshake/{handshakeId}/revoke 503',
];
const missing = neverSeen(COVERED)
  .filter((answer) => !answer.endsWith(' 429') && !NEEDS_A_FAILING_DATABASE.includes(answer));
check('the reference describes no answer that never comes', missing.length === 0, missing.join(', '));
finish();
