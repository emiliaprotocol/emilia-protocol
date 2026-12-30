// SPDX-License-Identifier: Apache-2.0
// Generated from approval-binding.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// Gate must never credit a genuine human signature to an action that human did
// not approve. The issuer key is trusted (and here, dishonest) in every case.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createGate, mintDeviceSignoff, mintQuorumEvidence, canonicalize } from './index.js';
const SCOPE = { rpId: 'emiliaprotocol.ai', allowedOrigins: ['https://www.emiliaprotocol.ai'] };
const issuer = crypto.generateKeyPairSync('ed25519');
const issuerPub = issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
const WIRE = { action_type: 'payment.release', amount: '999999', destination: 'attacker' };
const SELECTOR = { protocol: 'mcp', tool: 'wire' };
const hash = (action) => crypto.createHash('sha256').update(canonicalize(action), 'utf8').digest('hex');
const pin = (approver, publicKey) => ({ approver_id: approver, public_key: publicKey, key_class: 'A' });
function manifest(assurance) {
    return {
        '@version': 'EP-ACTION-RISK-MANIFEST-v0.1',
        actions: [{
                id: 'w', match: SELECTOR, action_type: 'payment.release', receipt_required: true,
                risk: assurance === 'software' ? 'high' : 'critical',
                assurance_class: assurance, execution_binding: { required_fields: ['amount', 'destination'] },
            }],
    };
}
let serial = 0;
function receipt(evidence, claimExtra = {}, now = Date.now()) {
    const payload = {
        receipt_id: `r${++serial}`, subject: 'agent', created_at: new Date(now).toISOString(),
        claim: { ...WIRE, outcome: 'allow_with_signoff', approver: 'alice', ...claimExtra }, ...evidence,
    };
    const value = crypto.sign(null, Buffer.from(canonicalize(payload)), issuer.privateKey).toString('base64url');
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}
async function run(doc, options, assurance = 'class_a') {
    let effects = 0;
    const gate = createGate({
        manifest: manifest(assurance), trustedKeys: [issuerPub], allowEphemeralStore: true, ...SCOPE, ...options,
    });
    const out = await gate.run({ selector: SELECTOR, receipt: doc, observedAction: WIRE }, async () => { effects += 1; });
    return { ok: out.ok, effects, authorization: out.authorization };
}
function single(actionHash, mintOptions = {}, claimExtra = {}) {
    const s = mintDeviceSignoff({ actionHash, approver: 'alice', ...mintOptions });
    return {
        doc: receipt({ signoff: s.signoff, approver_public_key: s.approver_public_key, approver_key_id: 'k1' }, claimExtra),
        options: { approverKeys: { k1: pin('alice', s.approver_public_key) } },
    };
}
test('an approval of the exact action runs', async () => {
    const { doc, options } = single(hash(WIRE));
    const out = await run(doc, options);
    assert.equal(out.ok, true, out.authorization?.reason);
    assert.equal(out.effects, 1);
});
const refusals = [
    ['an approval of an unrelated action', () => single('0'.repeat(64)), 'assurance_action_mismatch'],
    ['an unrelated approval named as the source digest',
        () => single('0'.repeat(64), {}, { source_receipt_action_hash: `sha256:${'0'.repeat(64)}` }), 'assurance_action_mismatch'],
    ['an approval of the action TYPE without its amount', () => single(hash({ action_type: WIRE.action_type })), 'assurance_action_mismatch'],
    ['an approval of the same action for a smaller amount', () => single(hash({ ...WIRE, amount: '1' })), 'assurance_action_mismatch'],
    ['an approval that expired years ago',
        () => single(hash(WIRE), { issuedAtMs: Date.parse('2024-01-01T00:00:00Z') }), 'assurance_approval_expired'],
];
for (const [name, build, refusal] of refusals) {
    test(`REGRESSION: ${name} earns no human assurance`, async () => {
        const { doc, options } = build();
        for (const extra of [{}, { allowEmbeddedApproverKeys: true }]) {
            const out = await run(structuredClone(doc), { ...options, ...extra });
            assert.equal(out.ok, false);
            assert.equal(out.effects, 0);
            assert.equal(out.authorization.reason, 'assurance_too_low');
            assert.equal(out.authorization.evidence.have_tier, 'software');
            assert.equal(out.authorization.evidence.tier_evidence.signoff.valid, false);
            assert.equal(out.authorization.evidence.tier_evidence.signoff.refusal, refusal);
        }
    });
}
test('REGRESSION: without a list of fields, the person has to have signed every fact that was observed', async () => {
    // The issuer writes the facts of the wire into the claim, beside the action that the person
    // signed. At the software tier its word is enough. Class A exists because it is not.
    const { amount: _amount, ...withoutAmount } = WIRE;
    const beside = (action) => single(hash(action), {}, { canonical_action: action, action_hash: hash(action) });
    for (const [label, { doc, options }, detail] of [
        ['the person signed the whole action', beside(WIRE), undefined],
        ['the person signed the claim itself', single(hash(WIRE)), undefined],
        ['the person signed no amount', beside(withoutAmount), 'assurance_action_mismatch'],
        ['the person signed the type alone', beside({ action_type: WIRE.action_type }), 'assurance_action_mismatch'],
    ]) {
        for (const [assurance_class, refusal] of [['class_a', detail], ['software', undefined]]) {
            const gate = createGate({ trustedKeys: [issuerPub], allowEphemeralStore: true, allowUnrecordedApproval: true, ...SCOPE, ...options });
            const selector = { action_type: WIRE.action_type, assurance_class };
            const out = await gate.run({ selector, receipt: doc, observedAction: WIRE }, async () => 'ran');
            assert.deepEqual([out.ok, out.authorization.detail], [!refusal, refusal], `${label}, ${assurance_class}`);
            // A field that differs is still named, whoever signed what.
            const other = await gate.run({ selector, receipt: doc, observedAction: { ...WIRE, amount: '1' } }, async () => 'ran');
            assert.equal(other.ok, false);
            if (!refusal)
                assert.equal(other.authorization.detail, 'different in observedAction and in the receipt: "amount"');
        }
    }
});
// The receipt itself carries the refusal, so it is not a receipt of a lower
// tier: it is refused before the tier check, whatever tier the action needs.
test('REGRESSION: a DENIED signoff for this exact action is refused at every tier', async () => {
    const { doc, options } = single(hash(WIRE), { decision: 'denied' });
    for (const assurance of ['software', 'class_a']) {
        const out = await run(structuredClone(doc), options, assurance);
        assert.equal(out.ok, false, assurance);
        assert.equal(out.effects, 0, assurance);
        assert.equal(out.authorization.reason, 'receipt_rejected:assurance_decision_not_approved');
    }
});
test('REGRESSION: a receipt that records its signoff as pending is refused at every tier', async () => {
    const pending = { authorization: { status: 'pending_signoff', signoff_required: true } };
    const { doc, options } = single(hash(WIRE));
    for (const [assurance, evidence] of [
        ['software', {}],
        ['class_a', { signoff: doc.payload.signoff, approver_public_key: doc.payload.approver_public_key, approver_key_id: 'k1' }],
    ]) {
        const out = await run(receipt({ ...evidence, ...pending }), options, assurance);
        assert.equal(out.ok, false, assurance);
        assert.equal(out.effects, 0, assurance);
        assert.equal(out.authorization.reason, 'receipt_rejected:approval_not_granted');
    }
});
test('REGRESSION: an approval recorded as used is refused at every tier, by its own name', async () => {
    const used = { authorization: { status: 'consumed', signoff_required: true, approver_id: 'alice' } };
    const { doc, options } = single(hash(WIRE));
    const evidence = { signoff: doc.payload.signoff, approver_public_key: doc.payload.approver_public_key, approver_key_id: 'k1' };
    for (const [assurance, members, extra] of [
        ['software', {}, {}],
        ['software', {}, { allowUnrecordedApproval: true, allowConsumedApproval: true }],
        ['class_a', evidence, {}],
    ]) {
        const out = await run(receipt({ ...members, ...used }), { ...options, ...extra }, assurance);
        assert.equal(out.ok, false, assurance);
        assert.equal(out.effects, 0, assurance);
        assert.equal(out.authorization.reason, 'receipt_rejected:approval_already_consumed');
    }
});
test('at Class A a verified signoff runs although the record only says that one is required', async () => {
    const { doc, options } = single(hash(WIRE));
    const evidence = { signoff: doc.payload.signoff, approver_public_key: doc.payload.approver_public_key, approver_key_id: 'k1' };
    for (const authorization of [{ signoff_required: true }, { status: 'granted', signoff_required: true }]) {
        const out = await run(receipt({ ...evidence, authorization }), options);
        assert.equal(out.ok, true, out.authorization?.reason);
        const software = await run(receipt({ authorization }), options, 'software');
        assert.equal(software.authorization.reason, 'receipt_rejected:approval_not_recorded');
    }
});
test('an unrecorded approval is refused at the software tier, unless this gate verified it or opted out', async () => {
    const { options } = single(hash(WIRE));
    // Neither says that anyone approved: nothing at all, and an approver without an answer.
    for (const members of [{}, { authorization: { approver_id: 'alice' } }]) {
        const out = await run(receipt(members), options, 'software');
        assert.equal(out.ok, false);
        assert.equal(out.effects, 0);
        assert.equal(out.authorization.reason, 'receipt_rejected:approval_not_recorded');
    }
    const recorded = await run(receipt({ authorization: { status: 'approved', signoff_required: true } }), options, 'software');
    assert.equal(recorded.ok, true, recorded.authorization?.reason);
    const optedOut = await run(receipt({}), { ...options, allowUnrecordedApproval: true }, 'software');
    assert.equal(optedOut.ok, true, optedOut.authorization?.reason);
    // A quorum document is evidence, not the issuer's record. It counts once the
    // members' own signatures verify against the pinned roster, and not before.
    const q = quorum(hash(WIRE));
    const verified = await run(q.doc, q.options, 'software');
    assert.equal(verified.ok, true, verified.authorization?.reason);
    assert.equal(verified.authorization.evidence.allow, true);
    const unpinned = await run(quorum(hash(WIRE)).doc, { quorumPolicy: q.options.quorumPolicy }, 'software');
    assert.equal(unpinned.authorization.reason, 'receipt_rejected:approval_not_recorded');
});
test('above the software tier an unrecorded approval is still judged by its evidence', async () => {
    for (const assurance of ['class_a', 'quorum']) {
        const out = await run(receipt({}), { quorumPolicy: quorum(hash(WIRE)).options.quorumPolicy }, assurance);
        assert.equal(out.ok, false);
        assert.equal(out.effects, 0);
        assert.equal(out.authorization.reason, 'assurance_too_low', assurance);
    }
});
test('REGRESSION: an approver key counts only as a named entry of the directory itself', async () => {
    const s = mintDeviceSignoff({ actionHash: hash(WIRE), approver: 'alice' });
    const entry = pin('alice', s.approver_public_key);
    const doc = (name) => receipt({
        signoff: s.signoff, approver_public_key: s.approver_public_key, approver_key_id: name,
    });
    for (const [name, approverKeys] of [
        ['k1', Object.create({ k1: entry })],
        ['', { '': entry }],
        [' ', { ' ': entry }],
    ]) {
        const out = await run(doc(name), { approverKeys });
        assert.equal(out.ok, false, JSON.stringify(name));
        assert.equal(out.effects, 0);
        assert.equal(out.authorization.reason, 'assurance_too_low');
        assert.equal(out.authorization.evidence.have_tier, 'software');
    }
    const pinned = await run(doc('k1'), { approverKeys: Object.assign(Object.create(null), { k1: entry }) });
    assert.equal(pinned.ok, true, pinned.authorization?.reason);
});
function quorum(actionHash, issuedAtMs = Date.now()) {
    const q = mintQuorumEvidence({ actionHash, threshold: 2, issuedAtMs });
    return {
        doc: receipt({ quorum: q }),
        options: {
            quorumPolicy: structuredClone(q.policy),
            approverKeys: Object.fromEntries(q.members.map((m, i) => [`m${i}`, pin(m.signoff.context.approver, m.approver_public_key)])),
        },
    };
}
test('a quorum that approved the exact action runs', async () => {
    const { doc, options } = quorum(hash(WIRE));
    const out = await run(doc, options, 'quorum');
    assert.equal(out.ok, true, out.authorization?.reason);
});
test('REGRESSION: a quorum for an unrelated or expired action earns no quorum', async () => {
    for (const [built, refusal] of [
        [quorum('0'.repeat(64)), 'assurance_action_mismatch'],
        [quorum(hash(WIRE), Date.parse('2024-01-01T00:00:00Z')), 'assurance_approval_expired'],
    ]) {
        const out = await run(built.doc, built.options, 'quorum');
        assert.equal(out.ok, false);
        assert.equal(out.effects, 0);
        assert.equal(out.authorization.evidence.tier_evidence.quorum.refusal, refusal);
    }
});
test('REGRESSION: a key pinned as a software key stands for no person at a device', async () => {
    const { doc, options } = single(hash(WIRE));
    const { key_class: _stated, ...unclassified } = options.approverKeys.k1;
    for (const key_class of ['B', 'C', 'a', '']) {
        const out = await run(doc, { approverKeys: { k1: { ...unclassified, key_class } } });
        assert.deepEqual([out.ok, out.effects, out.authorization.reason], [false, 0, 'assurance_too_low'], JSON.stringify(key_class));
    }
    const kept = await run(doc, { approverKeys: { k1: unclassified } });
    assert.equal(kept.ok, true, 'an entry that states no class keeps counting');
    const asked = quorum(hash(WIRE));
    const approverKeys = structuredClone(asked.options.approverKeys);
    approverKeys.m0.key_class = 'B';
    const out = await run(asked.doc, { ...asked.options, approverKeys }, 'quorum');
    assert.deepEqual([out.ok, out.effects], [false, 0]);
    assert.equal(out.authorization.evidence.tier_evidence.quorum.refusal, 'quorum_member_key_unpinned');
});
test('a quorum refused by the quorum verifier is refused by its reason', async () => {
    const { doc, options } = quorum(hash(WIRE));
    const evidence = structuredClone(doc.payload.quorum);
    evidence.members[0].signoff.context.authorization_instance = 'another-ceremony';
    const out = await run(receipt({ quorum: evidence }), options, 'quorum');
    assert.deepEqual([out.ok, out.effects], [false, 0]);
    assert.equal(out.authorization.evidence.tier_evidence.quorum.refusal, 'quorum_authorization_instance_mismatch');
});
test('an approval that expires during reservation is refused at provider entry', async () => {
    const start = Date.now();
    let clock = start;
    const s = mintDeviceSignoff({ actionHash: hash(WIRE), approver: 'alice', issuedAtMs: start });
    const doc = receipt({ signoff: s.signoff, approver_public_key: s.approver_public_key, approver_key_id: 'k1' }, {}, start);
    const seen = new Set();
    const store = {
        durable: true, ownershipFenced: true, permanentConsumption: true,
        async reserve(key) { clock = start + 6 * 60_000; if (seen.has(key))
            return false; seen.add(key); return true; },
        async commit() { return true; },
        async release(key) { return seen.delete(key); },
        async consume(key) { return this.reserve(key); },
    };
    const out = await run(doc, { approverKeys: { k1: pin('alice', s.approver_public_key) }, now: () => clock, store });
    assert.equal(out.ok, false);
    assert.equal(out.effects, 0);
    assert.match(JSON.stringify(out.authorization), /assurance_approval_expired/);
});
test('REGRESSION: one approval re-wrapped under a new receipt id is spent only once', async () => {
    for (const [assurance, built] of [['class_a', single(hash(WIRE))], ['quorum', quorum(hash(WIRE))]]) {
        const evidence = built.doc.payload;
        const gate = createGate({
            manifest: manifest(assurance), trustedKeys: [issuerPub], allowEphemeralStore: true, ...SCOPE, ...built.options,
        });
        let effects = 0;
        const rewrap = () => receipt({
            ...(evidence.quorum ? { quorum: evidence.quorum } : {
                signoff: evidence.signoff, approver_public_key: evidence.approver_public_key, approver_key_id: 'k1',
            }),
        });
        const attempt = (doc) => gate.run({ selector: SELECTOR, receipt: doc, observedAction: WIRE }, async () => { effects += 1; });
        assert.equal((await attempt(rewrap())).ok, true);
        const again = await attempt(rewrap());
        assert.equal(again.ok, false);
        assert.equal(again.authorization.reason, 'replay_refused');
        assert.equal(effects, 1);
        // check() alone consumes too, and must agree.
        assert.equal((await gate.check({ selector: SELECTOR, receipt: rewrap(), observedAction: WIRE })).reason, 'replay_refused');
    }
});
test('two separate approvals of the same action each run once', async () => {
    const first = single(hash(WIRE));
    const second = single(hash(WIRE));
    const gate = createGate({
        manifest: manifest('class_a'), trustedKeys: [issuerPub], allowEphemeralStore: true, ...SCOPE,
        approverKeys: { k1: first.options.approverKeys.k1, k2: second.options.approverKeys.k1 },
    });
    for (const [keyId, built] of [['k1', first], ['k2', second]]) {
        const evidence = built.doc.payload;
        const fresh = receipt({
            signoff: evidence.signoff, approver_public_key: evidence.approver_public_key, approver_key_id: keyId,
        });
        const out = await gate.run({ selector: SELECTOR, receipt: fresh, observedAction: WIRE }, async () => 'sent');
        assert.equal(out.ok, true, out.authorization?.reason);
    }
});
test('an approval reservation follows its receipt: released before entry, burned after an attempt', async () => {
    const calls = [];
    const held = new Map();
    const store = {
        durable: true, ownershipFenced: true, permanentConsumption: true,
        async reserve(key) { if (held.has(key))
            return false; held.set(key, 'reserved'); return true; },
        async commit(key) { calls.push('commit'); held.set(key, 'committed'); return true; },
        async release(key) { calls.push('release'); return held.delete(key); },
        async consume(key) { return this.reserve(key); },
    };
    const { doc, options } = single(hash(WIRE));
    const gate = createGate({
        manifest: manifest('class_a'), trustedKeys: [issuerPub], ...SCOPE, ...options, store,
    });
    await assert.rejects(gate.run({ selector: SELECTOR, receipt: doc, observedAction: WIRE }, async () => { throw new Error('timeout'); }));
    assert.deepEqual([...held.values()], ['committed', 'committed']);
    const evidence = doc.payload;
    const rewrapped = receipt({
        signoff: evidence.signoff, approver_public_key: evidence.approver_public_key, approver_key_id: 'k1',
    });
    calls.length = 0;
    const out = await gate.run({ selector: SELECTOR, receipt: rewrapped, observedAction: WIRE }, async () => 'sent');
    assert.equal(out.authorization.reason, 'replay_refused');
    assert.deepEqual(calls, ['release'], 'only the new receipt id is handed back');
    assert.equal(held.size, 2);
});
