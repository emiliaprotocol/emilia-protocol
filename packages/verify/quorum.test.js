// SPDX-License-Identifier: Apache-2.0
// Generated from quorum.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
//
// EP-QUORUM-v1 conformance test. Loads the adversarial quorum vectors (real
// multi-approver WebAuthn assertions) and asserts the verifier returns
// expect.valid for every one — proving the quorum predicate is FAIL-CLOSED:
// one bad signature, a duplicate human, an out-of-order signature, a mismatched
// action, an expired window, an under-threshold set, or an ineligible role each
// drives the whole quorum to invalid. Pure Node test (no vitest), zero-dep.
import { test } from 'node:test';
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import crypto from 'node:crypto';
import { verifyQuorum } from './quorum.js';
import { canonicalize } from './index.js';
const suite = JSON.parse(readFileSync(new URL('../../conformance/vectors/quorum.v1.json', import.meta.url), 'utf8'));
const OPTS = { rpId: 'emiliaprotocol.ai', allowedOrigins: ['https://www.emiliaprotocol.ai', 'https://emiliaprotocol.ai'] };
test('EP-QUORUM-v1: every conformance vector matches expect.valid', () => {
    for (const v of suite.vectors) {
        const { valid } = verifyQuorum(v.quorum, OPTS);
        assert.strictEqual(valid, v.expect.valid, `${v.id}: expected valid=${v.expect.valid}, got ${valid}`);
    }
});
// Belt-and-suspenders: each negative trips the SPECIFIC predicate it targets,
// so a future refactor can't accidentally pass a reject vector for the wrong reason.
const byId = Object.fromEntries(suite.vectors.map((v) => [v.id, v]));
const predicateFor = {
    reject_under_threshold: 'threshold_met',
    reject_duplicate_human: 'distinct_humans',
    reject_out_of_order: 'order_satisfied',
    reject_action_mismatch: 'action_binding',
    reject_expired_window: 'within_window',
    reject_one_bad_signature: 'all_signatures_valid',
    reject_wrong_role: 'roles_admitted',
    reject_broken_chain: 'chain_linked',
    reject_duplicate_key: 'distinct_keys',
    reject_noncanonical_spki_second_seat: 'all_signatures_valid',
    reject_required_algorithms_malformed: 'required_algorithms_satisfied',
    reject_required_algorithms_unknown: 'required_algorithms_satisfied',
    reject_quorum_of_denials: 'decisions_approved',
    reject_denial_beside_enough_approvals: 'decisions_approved',
    reject_rejected_decision: 'decisions_approved',
    reject_unknown_decision: 'decisions_approved',
    reject_mixed_authorization_instances: 'authorization_instance_shared',
    reject_partial_authorization_instance: 'authorization_instance_shared',
    reject_mixed_audiences: 'audience_shared',
};
test('EP-QUORUM-v1: each negative fails on its targeted predicate', () => {
    for (const [id, predicate] of Object.entries(predicateFor)) {
        const { valid, checks } = verifyQuorum(byId[id].quorum, OPTS);
        assert.strictEqual(valid, false, `${id} should be invalid`);
        assert.strictEqual(checks[predicate], false, `${id}: expected ${predicate}=false`);
    }
});
test('EP-QUORUM-v1: a happy quorum passes every individual check', () => {
    const { valid, checks } = verifyQuorum(byId.accept_ordered_3of3.quorum, OPTS);
    assert.strictEqual(valid, true);
    for (const [k, v] of Object.entries(checks))
        assert.strictEqual(v, true, `check ${k} should be true`);
});
test('EP-QUORUM-v1: ordered required=2 admits the signed first two slots of a three-person roster', () => {
    const { valid, checks } = verifyQuorum(byId.accept_ordered_2of3.quorum, OPTS);
    assert.strictEqual(valid, true);
    assert.strictEqual(checks.threshold_met, true);
    assert.strictEqual(checks.order_satisfied, true);
    assert.strictEqual(checks.chain_linked, true);
});
// Fail-closed on malformed input — never throws, always returns valid:false.
test('EP-QUORUM-v1: malformed input fails closed without throwing', () => {
    for (const bad of [null, {}, { policy: {}, members: [] }, { action_hash: 'x', members: [{}], policy: { mode: 'ordered', approvers: [] } }]) {
        const r = verifyQuorum(bad, OPTS);
        assert.strictEqual(r.valid, false);
    }
});
// ── Synthetic-signer harness ────────────────────────────────────────────────
// Mints REAL P-256 WebAuthn-style signoffs (the same recipe used to bake the
// conformance vectors) so the members below genuinely COUNT toward the quorum —
// proving the initiator-exclusion and unconditional key-uniqueness predicates
// reject on real counted members, not vacuously on rejected signatures.
const RP_ID = 'emiliaprotocol.ai';
const spkiB64u = (pub) => pub.export({ type: 'spki', format: 'der' }).toString('base64url');
const ACTION_HASH = 'a'.repeat(64);
function mintSignoff(context, privateKey) {
    const challenge = crypto.createHash('sha256')
        .update(canonicalize(context), 'utf8').digest().toString('base64url');
    const clientDataJson = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin: `https://${RP_ID}` }), 'utf8');
    const authData = Buffer.concat([
        crypto.createHash('sha256').update(RP_ID, 'utf8').digest(), // rpIdHash (32)
        Buffer.from([0x05, 0, 0, 0, 0]), // flags UP|UV + signCount
    ]);
    const signedData = Buffer.concat([authData, crypto.createHash('sha256').update(clientDataJson).digest()]);
    return {
        '@type': 'ep.signoff.webauthn',
        context,
        webauthn: {
            authenticator_data: authData.toString('base64url'),
            client_data_json: clientDataJson.toString('base64url'),
            signature: crypto.sign('sha256', signedData, privateKey).toString('base64url'),
        },
    };
}
const ctx = (approver, initiator, issued_at, nonce) => ({
    ep_version: '1.0', context_type: 'ep.signoff.v1', action_hash: ACTION_HASH,
    policy: 'p', nonce, approver, initiator, issued_at, expires_at: '2026-06-11T01:00:00.000Z',
});
// (A) Initiator-as-approver => reject. The action's initiator (alice) also
// occupies an approver seat; the two-person rule requires the initiator to be
// excluded from the approver set. Every other predicate is satisfied, so this
// rejects ONLY via initiator_excluded — the exact case that slipped through
// before the fix.
test('EP-QUORUM-v1: initiator sitting in an approver seat is rejected', () => {
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const k2 = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const s1 = mintSignoff(ctx('ep:approver:alice', 'ep:approver:alice', '2026-06-11T00:01:00.000Z', 'n1'), k1.privateKey);
    const s2 = mintSignoff(ctx('ep:approver:bob', 'ep:approver:alice', '2026-06-11T00:02:00.000Z', 'n2'), k2.privateKey);
    const quorum = {
        '@type': 'ep.quorum', action_hash: ACTION_HASH,
        policy: {
            mode: 'threshold', required: 2, distinct_humans: true, window_sec: 900,
            approvers: [
                { role: 'r1', approver: 'ep:approver:alice' },
                { role: 'r2', approver: 'ep:approver:bob' },
            ],
        },
        members: [
            { role: 'r1', approver_public_key: spkiB64u(k1.publicKey), signoff: s1 },
            { role: 'r2', approver_public_key: spkiB64u(k2.publicKey), signoff: s2 },
        ],
    };
    const { valid, checks } = verifyQuorum(quorum, OPTS);
    assert.strictEqual(valid, false, 'initiator-as-approver must reject');
    assert.strictEqual(checks.initiator_excluded, false, 'initiator_excluded must trip');
    // Prove it is the SOLE failing predicate (the pre-fix gap): everything else holds.
    for (const [k, v] of Object.entries(checks)) {
        if (k !== 'initiator_excluded')
            assert.strictEqual(v, true, `check ${k} should be true`);
    }
});
// (B) distinct_humans:false + one device key in two counted seats => reject.
// Key-uniqueness is a cryptographic floor, not a separation-of-duties
// preference: even with distinct_humans disabled (so distinct_humans passes),
// one signer cannot fill two seats. Rejects via distinct_keys.
test('EP-QUORUM-v1: one key in two seats is rejected even with distinct_humans:false', () => {
    const k = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); // ONE key, two seats
    const key = spkiB64u(k.publicKey);
    const s1 = mintSignoff(ctx('ep:approver:alice', 'ent_agent_7', '2026-06-11T00:01:00.000Z', 'n1'), k.privateKey);
    const s2 = mintSignoff(ctx('ep:approver:bob', 'ent_agent_7', '2026-06-11T00:02:00.000Z', 'n2'), k.privateKey);
    const quorum = {
        '@type': 'ep.quorum', action_hash: ACTION_HASH,
        policy: {
            mode: 'threshold', required: 2, distinct_humans: false, window_sec: 900,
            approvers: [
                { role: 'r1', approver: 'ep:approver:alice' },
                { role: 'r2', approver: 'ep:approver:bob' },
            ],
        },
        members: [
            { role: 'r1', approver_public_key: key, signoff: s1 },
            { role: 'r2', approver_public_key: key, signoff: s2 },
        ],
    };
    const { valid, checks } = verifyQuorum(quorum, OPTS);
    assert.strictEqual(valid, false, 'shared key must reject regardless of distinct_humans');
    assert.strictEqual(checks.distinct_keys, false, 'distinct_keys must trip unconditionally');
    // distinct_humans is DISABLED, so that check passes — proving key-uniqueness
    // is enforced independently, not as a side effect of separation-of-duties.
    assert.strictEqual(checks.distinct_humans, true, 'distinct_humans is off, so it passes');
});
test('EP-QUORUM-v1: a non-canonical SPKI encoding cannot fill a seat', () => {
    const k = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const canonicalKey = spkiB64u(k.publicKey);
    const paddedKey = `${canonicalKey}${'='.repeat((4 - canonicalKey.length % 4) % 4)}`;
    assert.notEqual(canonicalKey, paddedKey, 'fixture needs two textual encodings');
    const s1 = mintSignoff(ctx('ep:approver:alice', 'ent_agent_7', '2026-06-11T00:01:00.000Z', 'n1'), k.privateKey);
    const s2 = mintSignoff(ctx('ep:approver:bob', 'ent_agent_7', '2026-06-11T00:02:00.000Z', 'n2'), k.privateKey);
    const quorum = {
        '@type': 'ep.quorum', action_hash: ACTION_HASH,
        policy: {
            mode: 'threshold', required: 2, distinct_humans: true, window_sec: 900,
            approvers: [
                { role: 'r1', approver: 'ep:approver:alice' },
                { role: 'r2', approver: 'ep:approver:bob' },
            ],
        },
        members: [
            { role: 'r1', approver_public_key: canonicalKey, signoff: s1 },
            { role: 'r2', approver_public_key: paddedKey, signoff: s2 },
        ],
    };
    const { valid, checks } = verifyQuorum(quorum, OPTS);
    assert.equal(valid, false);
    assert.equal(checks.all_signatures_valid, false);
});
test('EP-QUORUM-v1: roster fields containing separators cannot alias another seat', () => {
    const k = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const signoff = mintSignoff(ctx('admin\u0000bob', 'ent_agent_7', '2026-06-11T00:01:00.000Z', 'n1'), k.privateKey);
    const quorum = {
        '@type': 'ep.quorum',
        action_hash: ACTION_HASH,
        policy: {
            mode: 'threshold',
            required: 1,
            distinct_humans: true,
            window_sec: 900,
            approvers: [{ role: 'finance\u0000admin', approver: 'bob' }],
        },
        members: [{
                role: 'finance',
                approver_public_key: spkiB64u(k.publicKey),
                signoff,
            }],
    };
    const { valid, checks } = verifyQuorum(quorum, OPTS);
    assert.equal(valid, false);
    assert.equal(checks.roles_admitted, false);
});
// ── What the members signed ─────────────────────────────────────────────────
// A device signs whatever its person answered, so every quorum below carries
// genuine signatures of distinct people over one action, admitted by the policy.
// Only the signed text decides whether those people approved.
function signedQuorum(extras, required = extras.length) {
    const members = extras.map((extra, index) => {
        const key = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
        const seat = index + 1;
        const context = { ...ctx(`ep:approver:p${seat}`, 'ent_agent_7', `2026-06-11T00:0${seat}:00.000Z`, `n${seat}`), ...extra };
        return { role: `r${seat}`, approver_public_key: spkiB64u(key.publicKey), signoff: mintSignoff(context, key.privateKey) };
    });
    return {
        '@type': 'ep.quorum', action_hash: ACTION_HASH, members,
        policy: {
            mode: 'threshold', required, distinct_humans: true, window_sec: 900,
            approvers: members.map((member) => ({ role: member.role, approver: member.signoff.context.approver })),
        },
    };
}
const failing = (checks) => Object.keys(checks).filter((name) => !checks[name]);
test('EP-QUORUM-v1: contexts that say approved, or predate typed decisions, make a quorum', () => {
    for (const extras of [
        [{ decision: 'approved' }, { decision: 'approved' }],
        [{}, {}],
        [{ decision: 'approved' }, {}],
    ]) {
        const result = verifyQuorum(signedQuorum(extras), OPTS);
        assert.deepEqual([result.valid, failing(result.checks)], [true, []], JSON.stringify(extras));
        assert.equal('reason' in result, false);
    }
});
test('EP-QUORUM-v1: two signed refusals are not an approval', () => {
    const { valid, checks, reason, members } = verifyQuorum(signedQuorum([{ decision: 'denied' }, { decision: 'denied' }]), OPTS);
    assert.equal(valid, false);
    assert.equal(reason, 'quorum_decision_not_approved');
    assert.equal(checks.decisions_approved, false);
    assert.equal(checks.threshold_met, false, 'a refusal fills no seat');
    // The signatures are genuine: the document is refused for what they say.
    assert.equal(checks.all_signatures_valid, true);
    assert.deepEqual(members.map((member) => member.valid), [true, true]);
});
test('EP-QUORUM-v1: one member that did not approve invalidates a document with enough approvals', () => {
    for (const decision of ['denied', 'rejected', 'Approved', 'approved ', 'yes', '', null, true, 1, ['approved'], { value: 'approved' }]) {
        const result = verifyQuorum(signedQuorum([{ decision: 'approved' }, { decision: 'approved' }, { decision }], 2), OPTS);
        assert.deepEqual([result.valid, failing(result.checks), result.reason], [false, ['decisions_approved'], 'quorum_decision_not_approved'], JSON.stringify(decision));
    }
});
test('EP-QUORUM-v1: a member whose issued_at cannot be read is inside no window', () => {
    const verify = (issued_at) => failing(verifyQuorum(signedQuorum([{}, { issued_at }]), OPTS).checks);
    assert.deepEqual(verify('2026-06-11T02:02:00.0000000001+02:00'), []);
    for (const issued_at of ['2026-06-11', '2026-06-11T00:02:00', '2026-06-11 00:02:00Z', '2026-06-11t00:02:00z', 1781136120000, null]) {
        assert.deepEqual(verify(issued_at), ['within_window'], String(issued_at));
    }
});
for (const [field, check, reason] of [
    ['authorization_instance', 'authorization_instance_shared', 'quorum_authorization_instance_mismatch'],
    ['audience', 'audience_shared', 'quorum_audience_mismatch'],
]) {
    test(`EP-QUORUM-v1: members that name an ${field} all name the same one`, () => {
        const verify = (first, second) => {
            const result = verifyQuorum(signedQuorum([{ decision: 'approved', ...first }, { decision: 'approved', ...second }]), OPTS);
            return [result.valid, failing(result.checks), result.reason];
        };
        assert.deepEqual(verify({ [field]: 'one' }, { [field]: 'one' }), [true, [], undefined]);
        for (const [first, second] of [
            [{ [field]: 'one' }, { [field]: 'two' }],
            [{ [field]: 'one' }, {}],
            [{}, { [field]: 'one' }],
            [{ [field]: '' }, { [field]: '' }],
            [{ [field]: null }, { [field]: null }],
            [{ [field]: ['one'] }, { [field]: ['one'] }],
        ])
            assert.deepEqual(verify(first, second), [false, [check], reason], JSON.stringify([first, second]));
    });
}
