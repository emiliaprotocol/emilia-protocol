// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'vitest';
import { MONDAY, RP, SHUT_OFF, createWorld, softwarePasskey } from '../examples/supplier-bank-change/fixture.mjs';
import { askStanding, newStandingHandle } from '../lib/authority/standing.js';
import { createApprovalService, verifyAssertion } from '../examples/supplier-bank-change/approvals.mjs';
import { ACTION, createBuyer } from '../examples/supplier-bank-change/buyer.mjs';

const account = (world) => world.suppliers.get('sup-42').account;
async function monday(setup = () => {}, { friday = {}, world: options = {} } = {}) {
  const world = createWorld(options);
  const made = await world.friday(friday);
  world.clock.at = MONDAY;
  await setup(world, made);
  return { world, made, result: await world.change(made) };
}
const refused = { status: 'declined', reason: 'no_longer_authorized' };
const held = { status: 'held', reason: 'could_not_confirm_authority' };

test('a person who still works there: the change is made once', async () => {
  const { world, made, result } = await monday();
  assert.deepEqual(result, { status: 'changed' });
  assert.equal(account(world), 'acct-0018');
  assert.deepEqual(await world.change(made), { status: 'changed' });
  assert.equal(world.written.length, 1);
});

for (const [product, message] of Object.entries(SHUT_OFF)) {
  for (const agent of [null, 'agent-7']) {
    test(`${product} shut-off after signing stops ${agent ? 'the AI agent' : 'the person'}`, async () => {
      const { world, made, result } = await monday((w) => w.receiveAccountMessage(message), { friday: { agent } });
      assert.deepEqual(result, refused);
      assert.deepEqual(await world.buyer.collect(made.operation), { status: 'approved' }); // The signature is still good.
      assert.equal(account(world), 'acct-0017');
      assert.equal(world.written.length, 0);
    });
  }
}

test('a suspended account that sent no message is caught by asking live', async () => {
  const { world, result } = await monday((w) => { w.directory.suspended = true; });
  assert.deepEqual(result, refused);
  assert.equal(world.written.length, 0);
});

test('ending only the agent stops the agent and not the person', async () => {
  const end = (w) => { w.registry.entries[1].status = 'revoked'; w.registry.entries[1].revoked_at = '2027-01-09T00:00:00Z'; };
  assert.deepEqual((await monday(end, { friday: { agent: 'agent-7' } })).result, refused);
  assert.deepEqual((await monday(end)).result, { status: 'changed' });
});

for (const [name, setup] of Object.entries({
  'service unreachable': (w) => { w.service.online = false; },
  'directory unreachable': (w) => { w.directory.online = false; },
  'registry unreachable': (w) => { w.registry.online = false; },
  'confirmation too old': (w) => { w.directory.lastSaid = MONDAY - 61_000; },
  'wrong credentials': (w) => { w.endpoint.authenticate = async () => null; },
})) {
  test(`no answer is never a yes: ${name}`, async () => {
    const { world, result } = await monday(setup);
    assert.deepEqual(result, held);
    assert.equal(world.written.length, 0);
  });
}

test('a held change can go ahead once the answer is back', async () => {
  const { world, made, result } = await monday((w) => { w.service.online = false; });
  assert.deepEqual(result, held);
  world.service.online = true;
  assert.deepEqual(await world.change(made), { status: 'changed' });
});

test('an account shut off while the question is being answered', async () => {
  const world = createWorld();
  const made = await world.friday();
  world.clock.at = MONDAY;
  let release;
  world.directory.wait = new Promise((resolve) => { release = resolve; });
  const online = world.endpoint.directory.confirm;
  world.endpoint.directory.confirm = async () => { const said = { enabled: true, at: MONDAY }; await online(); return said; };
  const pending = world.change(made);
  await new Promise((resolve) => { setImmediate(resolve); });
  world.receiveAccountMessage(SHUT_OFF.okta);
  release();
  assert.deepEqual(await pending, refused);
});

test('the signed yes covers one exact change', async () => {
  const world = createWorld();
  const made = await world.friday();
  assert.deepEqual(await world.change(made, 'acct-6666'), { status: 'declined', reason: 'not_the_approved_change' });
  world.suppliers.get('sup-42').account = 'acct-0099'; // Changed by somebody else since.
  assert.deepEqual(await world.change(made), { status: 'declined', reason: 'not_the_approved_change' });
  assert.equal(world.written.length, 0);
});

test('a signed no is a no, and an old yes runs out', async () => {
  const no = await monday(() => {}, { friday: { decision: 'refused' } });
  assert.deepEqual(no.result, { status: 'declined', reason: 'refused_by_approver' });
  const late = await monday((w) => { w.clock.at = MONDAY + 5 * 86400_000; });
  assert.deepEqual(late.result, { status: 'declined', reason: 'approval_expired' });
});

test('the approval service cannot turn a no into a yes, or answer for the person', async () => {
  const world = createWorld();
  const first = await world.friday({ decision: 'refused' });
  const real = world.wire.result;
  world.wire.result = async (query) => ({ ...(await real(query)), decision: 'approved' }); // A label is ignored.
  assert.deepEqual(await world.buyer.collect(first.operation), { status: 'refused' });

  const second = await world.buyer.request({ supplier: 'sup-42', new_account: 'acct-0018' });
  const { challenge } = world.approvals.page.choose({ approval: second.approval, person: 'dana', decision: 'approved' });
  world.wire.result = () => ({ assertion: softwarePasskey().sign({ challenge, rpId: RP.rpId }) });
  assert.equal((await world.buyer.collect(second.operation)).status, 'invalid');
  world.wire.result = () => ({ assertion: { ...world.dana.sign({ challenge, rpId: RP.rpId }), id: 'AAAA', rawId: 'AAAA' } }); // Another passkey's name.
  assert.equal((await world.buyer.collect(second.operation)).status, 'invalid');
  const response = world.dana.sign({ challenge, rpId: RP.rpId });
  world.wire.result = () => ({ assertion: { ...response, response: { ...response.response, userHandle: 'c2Ft' } } }); // Another person's account.
  assert.equal((await world.buyer.collect(second.operation)).status, 'invalid');
  world.wire.result = () => real({ approval: first.approval }); // Another change's signature.
  assert.equal((await world.buyer.collect(second.operation)).status, 'invalid');
});

test('challenges are random, separate for yes and no, and never reused', async () => {
  const people = new Map([['dana', softwarePasskey().credential()]]);
  const service = createApprovalService({ ...RP, people });
  const same = { clientId: 'a', clientName: 'A', approver: 'dana', action: { action: 'x' } };
  const seen = new Set();
  for (let i = 0; i < 50; i += 1) {
    const made = service.create(same);
    for (const c of [made.approve_challenge, made.refuse_challenge]) {
      assert.equal(Buffer.from(c, 'base64url').length, 32);
      seen.add(c);
    }
  }
  assert.equal(seen.size, 100);

  const fixed = crypto.randomBytes(32).toString('base64url');
  const other = crypto.randomBytes(32).toString('base64url');
  for (const [yes, no] of [[fixed, fixed], [fixed, 'AAAA'], [undefined, other]]) {
    const world = createWorld();
    const buyer = createBuyer({ approvals: { create: () => ({ approval: 'x', approve_challenge: yes, refuse_challenge: no }) },
      suppliers: world.suppliers });
    assert.deepEqual(await buyer.request({ supplier: 'sup-42', new_account: 'acct-0018' }), { status: 'invalid', reason: 'bad_challenges' });
  }
  const world = createWorld();
  const replay = createBuyer({ approvals: { create: () => ({ approval: 'x', approve_challenge: fixed, refuse_challenge: other }) },
    suppliers: world.suppliers });
  assert.equal((await replay.request({ supplier: 'sup-42', new_account: 'acct-0018' })).status, 'waiting');
  assert.deepEqual(await replay.request({ supplier: 'sup-42', new_account: 'acct-0018' }), { status: 'invalid', reason: 'bad_challenges' });
});

test('the page accepts only the approver\'s own verified passkey on its own site', async () => {
  for (const signing of [{ flags: 0x01 }, { flags: 0x04 }, { origin: 'https://evil.example' }, { rpId: 'evil.example' },
    { client: { crossOrigin: true } }, { client: { topOrigin: 'https://evil.example' } }, { client: { type: 'webauthn.create' } }]) {
    const world = createWorld();
    const made = await world.buyer.request({ supplier: 'sup-42', new_account: 'acct-0018' });
    await assert.rejects(world.answer(made, 'approved', { signing }), JSON.stringify(signing));
    assert.deepEqual(await world.buyer.collect(made.operation), { status: 'waiting' });
  }
  const world = createWorld();
  const made = await world.buyer.request({ supplier: 'sup-42', new_account: 'acct-0018' });
  assert.throws(() => world.approvals.page.show({ approval: made.approval, person: 'sam' }), /not_found/);
  await assert.rejects(world.approvalsAs('Bearer other-secret').result({ approval: made.approval }), /404/);
  await assert.rejects(world.approvalsAs('Bearer nobody').result({ approval: made.approval }), /401/);
  const page = world.approvals.page.show({ approval: made.approval, person: 'dana' });
  assert.equal(page.asked_by, 'Acme');
  assert.equal(page.action.new_account, 'acct-0018');
  assert.equal(page.action.current_account, 'acct-0017');
});

test('a lost reply is looked up, never sent again', async () => {
  const lost = await monday(() => {}, { world: { writes: 'lost_reply' } });
  assert.deepEqual(lost.result, { status: 'held', reason: 'outcome_unknown' });
  assert.deepEqual(await lost.world.change(lost.made), { status: 'held', reason: 'outcome_unknown' });
  assert.deepEqual(await lost.world.buyer.reconcile(lost.made.operation), { status: 'changed' });
  assert.equal(lost.world.written.length, 1);

  const never = await monday(() => {}, { world: { writes: 'lost_request' } });
  assert.deepEqual(await never.world.buyer.reconcile(never.made.operation), { status: 'not_done' });
  assert.equal(account(never.world), 'acct-0017');
  assert.deepEqual(await never.world.change(never.made), { status: 'declined', reason: 'approval_already_used' });
});

test('a write that never answers is held, then looked up', { timeout: 5000 }, async () => {
  const world = createWorld({ writes: 'hangs', writeTimeoutMs: 20 });
  const made = await world.friday();
  assert.deepEqual(await world.change(made), { status: 'held', reason: 'outcome_unknown' });
  assert.deepEqual(await world.buyer.reconcile(made.operation), { status: 'changed' });
});

test('no new request for a supplier while the last outcome is unknown', async () => {
  const { world, made } = await monday(() => {}, { world: { writes: 'lost_reply' } });
  const again = () => world.buyer.request({ supplier: 'sup-42', new_account: 'acct-0019' });
  assert.deepEqual(await again(), { status: 'held', reason: 'outcome_unknown' });
  await world.buyer.reconcile(made.operation);
  assert.equal((await again()).status, 'waiting');
});

test('a finished change never reports success for a different account', async () => {
  const { world, made } = await monday();
  assert.deepEqual(await world.change(made, 'acct-6666'), { status: 'declined', reason: 'not_the_approved_change' });
});

test('the questions are about the person who signed, even after a new contact is on file', async () => {
  const setup = (w) => {
    w.receiveAccountMessage(SHUT_OFF.okta); // Dana leaves. Sam takes over and is in good standing.
    w.registry.entries.push({ ...w.registry.entries[0], authority_id: 'auth-sam', subject_ref: 'sam@northwind.example', status: 'active', revoked_at: null });
    const sam = newStandingHandle();
    w.handles.set(sam.handleHash, { audience: w.BUYER, organization_id: 'northwind', authority_id: 'auth-sam', action_type: ACTION, subject: 'approver-2' });
    w.endpoint.directory.confirm = async () => ({ enabled: true, at: MONDAY });
    w.suppliers.get('sup-42').approver = { person: 'sam', credential: softwarePasskey().credential(), handle: sam.handle, subject: 'approver-2' };
  };
  const { world, result } = await monday(async (w) => {
    setup(w);
    assert.equal((await w.ask(w.suppliers.get('sup-42').approver)).standing, 'may_act'); // Sam could sign. Sam did not.
  });
  assert.deepEqual(result, refused);
  assert.equal(world.written.length, 0);
});

test('a new contact cannot sign for a change the old contact was asked about', async () => {
  const world = createWorld();
  const made = await world.buyer.request({ supplier: 'sup-42', new_account: 'acct-0018' });
  const { challenge } = world.approvals.page.choose({ approval: made.approval, person: 'dana', decision: 'approved' });
  const sam = softwarePasskey();
  world.suppliers.get('sup-42').approver = { ...world.suppliers.get('sup-42').approver, person: 'sam', credential: sam.credential() };
  world.wire.result = () => ({ assertion: sam.sign({ challenge, rpId: RP.rpId }) });
  assert.equal((await world.buyer.collect(made.operation)).status, 'invalid');
});

test('two workers at once make the change once', async () => {
  const world = createWorld();
  const made = await world.friday();
  world.clock.at = MONDAY;
  const results = await Promise.all([world.change(made), world.change(made)]);
  assert.equal(world.written.length, 1);
  assert.ok(results.every((r) => r.status === 'changed' || r.reason === 'outcome_unknown'), JSON.stringify(results));
});

test('the approval service refuses malformed requests', async () => {
  const world = createWorld();
  const post = async (body, method = 'POST') => (await world.answerApprovals(new Request(`${RP.origin}/approvals`,
    { method, headers: { authorization: 'Bearer acme-secret' }, ...(method === 'POST' ? { body } : {}) }))).status;
  const action = { action: 'x' };
  assert.equal(await post(JSON.stringify({ approver: 'dana', action })), 201);
  for (const body of ['', 'null', '[]', '{', JSON.stringify({ approver: 'dana' }), JSON.stringify({ approver: 'dana', action: [] }),
    JSON.stringify({ approver: 'nobody', action }), JSON.stringify({ approver: 'dana', action, asked_by: 'Your bank' }),
    JSON.stringify({ approver: 'dana', action, approve_challenge: 'mine' }), JSON.stringify({ approver: 'dana', action: { x: 'y'.repeat(20_000) } })]) {
    assert.equal(await post(body), 400, body.slice(0, 60));
  }
  assert.equal(await post('', 'GET'), 405);
});

test('the example in the draft checks out', async () => {
  const v = JSON.parse(readFileSync(new URL('../examples/supplier-bank-change/vectors.json', import.meta.url), 'utf8'));
  const credential = { id: v.credential.id, publicKey: new Uint8Array(Buffer.from(v.credential.public_key_cose, 'base64url')), counter: 0 };
  const check = (challenge) => verifyAssertion({ response: v.result.assertion, challenge, credential, ...RP });
  await check(v.response.approve_challenge);
  await assert.rejects(check(v.response.refuse_challenge), /bad_assertion/);
  const ask = (over = {}) => askStanding({ endpoint: 'https://authority.example/introspect', issuer: v.standing.issuer, alg: 'ES256',
    key: crypto.createPublicKey({ key: v.standing.public_jwk, format: 'jwk' }), clientId: v.standing.audience, handle: v.standing.handle,
    expected: { subject: 'approver-1', actor: 'agent-7', action_type: v.request.action.action }, maxAgeSeconds: 60, authorization: 'x', now: () => v.standing.at * 1000,
    fetch: async () => new Response(v.standing.signed_answer, { headers: { 'content-type': 'application/token-introspection+jwt' } }), ...over });
  assert.equal((await ask()).standing, 'may_act');
  assert.equal((await ask({ now: () => (v.standing.at + 31) * 1000 })).standing, 'unknown');
  assert.equal((await ask({ expected: { subject: 'approver-1', action_type: v.request.action.action } })).standing, 'unknown');
});
