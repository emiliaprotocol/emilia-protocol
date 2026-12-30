// SPDX-License-Identifier: Apache-2.0
// Generated from recorded-approval.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// `allow_with_signoff` says that a person has to sign off. It does not say that
// they did. A receipt with that outcome is accepted only when its own signed
// payload records that the approval was given, or when the human evidence it
// carries verifies. Every receipt here is genuinely signed by the pinned issuer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalizeStrictJson, makeReceiptGate, recordedApprovalRefusal, requireEmiliaReceipt, verifyEmiliaReceipt, } from './index.js';
const ACTION = 'payment.release';
const APPROVER = 'ep:approver:cfo';
const APPROVED = { status: 'approved', signoff_required: true, approver_id: APPROVER };
const PENDING = { status: 'pending_signoff', signoff_required: true };
const issuer = crypto.generateKeyPairSync('ed25519');
const spki = (key) => key.export({ type: 'spki', format: 'der' }).toString('base64url');
const trustedKeys = [spki(issuer.publicKey)];
let serial = 0;
function receipt(members = {}, outcome = 'allow_with_signoff') {
    const payload = {
        receipt_id: `rcpt_${++serial}`,
        subject: 'agent:example',
        created_at: new Date().toISOString(),
        claim: { action_type: ACTION, outcome, approver: APPROVER },
        ...members,
    };
    const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), issuer.privateKey).toString('base64url');
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}
const verify = (doc, options = {}) => verifyEmiliaReceipt(doc, { trustedKeys, action: ACTION, ...options });
const NOT_GRANTED = [
    // Still open.
    ['pending signoff', PENDING],
    ['pending signoff, signoff_required not stated', { status: 'pending_signoff' }],
    ['pending', { status: 'pending', signoff_required: true }],
    ['pending, in capitals', { status: 'PENDING_SIGNOFF' }],
    ['challenge shown, not answered', { status: 'challenge_viewed', signoff_required: true }],
    // Refused, lapsed, or never an authorization.
    ['denied', { status: 'denied', signoff_required: true }],
    ['denied, signoff not required', { status: 'denied', signoff_required: false }],
    ['rejected', { status: 'rejected', signoff_required: true, approver_id: APPROVER }],
    ['expired', { status: 'expired', signoff_required: true }],
    ['revoked', { status: 'revoked', signoff_required: true, approved_at: '2026-01-01T00:00:00Z' }],
    ['cancelled', { status: 'cancelled' }],
    ['canceled, the other spelling', { status: 'canceled', signoff_required: true }],
    ['refused', { status: 'refused' }],
    ['withdrawn', { status: 'withdrawn', signoff_required: true, approver_id: APPROVER }],
    ['superseded', { status: 'superseded', signoff_required: false }],
    ['indeterminate', { status: 'indeterminate' }],
    ['observed only', { status: 'observed', signoff_required: true }],
];
// Still required: the payload asks for a signoff and records none. Nothing says
// that somebody refused, so evidence or the opt-out can still settle it.
const REQUIRED_UNRECORDED = [
    ['required, no status', { signoff_required: true }],
    ['required, empty record', { signoff_required: true, status: null, approver_id: null, approved_at: null }],
    ['required, approver named but no approval time', { signoff_required: true, approver_id: APPROVER }],
    ['required, merely issued', { status: 'issued', signoff_required: true }],
    ['required, unknown status', { status: 'escalated', signoff_required: true, approver_id: 'a', approved_at: 'b' }],
    ['required, status of the wrong type', { status: { value: 'approved' }, signoff_required: true }],
    ['required, flag of the wrong type', { signoff_required: 'true' }],
];
for (const [name, authorization] of NOT_GRANTED) {
    test(`refused: the payload records the approval as not granted (${name})`, () => {
        for (const outcome of ['allow_with_signoff', 'allow']) {
            const result = verify(receipt({ authorization }, outcome));
            assert.equal(result.ok, false, `accepted ${outcome} with ${JSON.stringify(authorization)}`);
            assert.equal(result.reason, 'approval_not_granted');
        }
    });
}
for (const [name, authorization] of REQUIRED_UNRECORDED) {
    test(`refused: the payload asks for a signoff and records none (${name})`, () => {
        for (const outcome of ['allow_with_signoff', 'allow']) {
            const doc = receipt({ authorization }, outcome);
            assert.equal(verify(doc).ok, false, `accepted ${outcome} with ${JSON.stringify(authorization)}`);
            assert.equal(verify(doc).reason, 'approval_not_recorded');
            assert.equal(verify(doc, { allowUnrecordedApproval: true }).ok, true);
        }
        // The person's own no, recorded beside it, is still a no.
        const denied = receipt({ authorization, signoff: { context: { approver: APPROVER, decision: 'denied' } } });
        for (const options of [{}, { allowUnrecordedApproval: true }]) {
            assert.equal(verify(denied, options).reason, 'assurance_decision_not_approved');
        }
    });
}
const GRANTED = [
    // `signoff_required` stays true on a granted approval, and one of the names
    // contains "pending".
    ['approved', APPROVED],
    ['approved, not yet consumed', { status: 'approved_pending_consume', signoff_required: true }],
    ['approved, flag not set', { status: 'approved_pending_consume', signoff_required: false, approver_id: null }],
    ['approver and time recorded without a status', {
            signoff_required: true, approver_id: APPROVER, approved_at: '2026-01-01T00:00:00Z',
        }],
];
for (const [name, authorization] of GRANTED) {
    test(`accepted: the payload records the approval as granted (${name})`, () => {
        const result = verify(receipt({ authorization }));
        assert.equal(result.ok, true, `refused: ${result.reason}`);
        assert.equal(result.outcome, 'allow_with_signoff');
    });
}
const CONSUMED = { status: 'consumed', signoff_required: true, approver_id: APPROVER, approved_at: '2026-01-01T00:00:00Z' };
test('an approval recorded as used is refused by name, and only a reader can waive that', () => {
    for (const outcome of ['allow_with_signoff', 'allow']) {
        for (const status of ['consumed', 'Consumed']) {
            const doc = receipt({ authorization: { ...CONSUMED, status } }, outcome);
            assert.equal(verify(doc).ok, false);
            assert.equal(verify(doc).reason, 'approval_already_consumed');
            assert.equal(verify(doc, { allowUnrecordedApproval: true }).reason, 'approval_already_consumed');
            assert.equal(verify(doc, { allowConsumedApproval: true }).ok, true);
            for (const value of [false, undefined, null, 'true', 1]) {
                assert.equal(verify(doc, { allowConsumedApproval: value }).reason, 'approval_already_consumed');
            }
        }
    }
    // Reading a used approval does not turn a recorded no into a yes.
    const denied = receipt({ authorization: CONSUMED, signoff: { context: { decision: 'denied' } } });
    assert.equal(verify(denied, { allowConsumedApproval: true }).reason, 'assurance_decision_not_approved');
    assert.equal(verify(receipt({ authorization: PENDING }), { allowConsumedApproval: true }).reason, 'approval_not_granted');
});
for (const decision of ['denied', 'declined', 'amended', 'rejected', null, 'APPROVED']) {
    test(`refused: an embedded signoff records the decision ${JSON.stringify(decision)}`, () => {
        const signoff = { context: { approver: APPROVER, decision } };
        for (const doc of [
            receipt({ signoff }),
            receipt({ claim: { action_type: ACTION, outcome: 'allow_with_signoff', signoff } }),
            // An approval recorded elsewhere does not outweigh the person's own no.
            receipt({ signoff, authorization: APPROVED }),
        ]) {
            const result = verify(doc);
            assert.equal(result.ok, false);
            assert.equal(result.reason, 'assurance_decision_not_approved');
        }
    });
}
test('accepted: an embedded signoff records the decision "approved"', () => {
    const signoff = { context: { approver: APPROVER, decision: 'approved' } };
    assert.equal(verify(receipt({ signoff })).ok, true);
    assert.equal(verify(receipt({ claim: { action_type: ACTION, outcome: 'allow_with_signoff', signoff } })).ok, true);
});
// The payload is application-defined. None of these says that anyone approved,
// or that anyone refused.
const UNRECORDED = [
    ['nothing about the approval', {}],
    ['an issued receipt that needs no signoff', { authorization: { status: 'issued', signoff_required: false } }],
    ['a named approver and no answer', { authorization: { approver_id: APPROVER } }],
    ['another vocabulary', { authorization: { scheme: 'oauth2', status: 'active', scopes: ['payments'] } }],
    ['an authorization that is null', { authorization: null }],
    ['an authorization that is a string', { authorization: 'approved' }],
    ['an authorization that is a list', { authorization: [APPROVED] }],
    // Signoffs made before `decision` existed carry none.
    ['an embedded signoff that states no decision', { signoff: { context: { approver: APPROVER } } }],
];
for (const [name, members] of UNRECORDED) {
    test(`allow_with_signoff needs a recorded approval; allow does not (${name})`, () => {
        const refused = verify(receipt(members));
        assert.equal(refused.ok, false);
        assert.equal(refused.reason, 'approval_not_recorded');
        assert.equal(verify(receipt(members, 'allow')).ok, true);
    });
}
test('allow_with_signoff that names nobody at all is refused', () => {
    const doc = receipt({ claim: { action_type: ACTION, outcome: 'allow_with_signoff' } });
    assert.equal(verify(doc).reason, 'approval_not_recorded');
});
test('allowUnrecordedApproval takes the issuer\'s word, only when it is exactly true', () => {
    for (const [, members] of UNRECORDED) {
        assert.equal(verify(receipt(members), { allowUnrecordedApproval: true }).ok, true);
    }
    for (const value of [false, undefined, null, 'true', 1, {}]) {
        assert.equal(verify(receipt(), { allowUnrecordedApproval: value }).reason, 'approval_not_recorded');
    }
});
test('allowUnrecordedApproval does not waive a recorded refusal', () => {
    const options = { allowUnrecordedApproval: true };
    assert.equal(verify(receipt({ authorization: PENDING }), options).reason, 'approval_not_granted');
    assert.equal(verify(receipt({ signoff: { context: { decision: 'denied' } } }), options).reason, 'assurance_decision_not_approved');
});
test('allowedOutcomes selects outcomes; it does not waive the approval', () => {
    for (const allowedOutcomes of [null, ['allow_with_signoff'], ['allow', 'allow_with_signoff']]) {
        assert.equal(verify(receipt({ authorization: PENDING }), { allowedOutcomes }).reason, 'approval_not_granted');
        assert.equal(verify(receipt(), { allowedOutcomes }).reason, 'approval_not_recorded');
    }
    assert.equal(verify(receipt({ authorization: PENDING }, 'permit'), { allowedOutcomes: ['permit'] }).reason, 'approval_not_granted');
    assert.equal(verify(receipt({ authorization: APPROVED }), { allowedOutcomes: ['allow'] }).reason, 'outcome_not_accepted');
});
test('a caller that asks for deny receipts can still read the record of a denial', () => {
    const denied = receipt({ authorization: { status: 'denied', signoff_required: false } }, 'deny');
    assert.equal(verify(denied).reason, 'outcome_not_accepted');
    const evidence = verify(denied, { allowedOutcomes: ['deny'] });
    assert.equal(evidence.ok, true, evidence.reason);
    assert.equal(evidence.outcome, 'deny');
});
test('recordedApprovalRefusal gives a custom verifier the same answers', () => {
    assert.equal(recordedApprovalRefusal(receipt({ authorization: APPROVED }).payload), null);
    assert.equal(recordedApprovalRefusal(receipt({ authorization: PENDING }).payload)?.reason, 'approval_not_granted');
    assert.equal(recordedApprovalRefusal(receipt().payload)?.reason, 'approval_not_recorded');
    assert.equal(recordedApprovalRefusal(receipt().payload, { allowUnrecordedApproval: true }), null);
    assert.equal(recordedApprovalRefusal(receipt({}, 'allow').payload), null);
    assert.equal(recordedApprovalRefusal(receipt({ authorization: CONSUMED }).payload)?.reason, 'approval_already_consumed');
    assert.equal(recordedApprovalRefusal(receipt({ authorization: CONSUMED }).payload, { allowConsumedApproval: true }), null);
    // What it cannot read, it does not pass. Neither can an odd prototype hide a refusal.
    for (const payload of [null, undefined, 'approved', []]) {
        assert.equal(recordedApprovalRefusal(payload, { allowUnrecordedApproval: true })?.reason, 'approval_not_recorded');
    }
    class Block {
        constructor(members) { Object.assign(this, members); }
    }
    assert.equal(recordedApprovalRefusal(new Block({ claim: new Block({ outcome: 'allow_with_signoff' }) }))?.reason, 'approval_not_recorded');
    assert.equal(recordedApprovalRefusal({ authorization: new Block(PENDING) })?.reason, 'approval_not_granted');
});
// ── A verified approval counts without a record ──────────────────────────────
const RP = { rpId: 'bank.example', allowedOrigins: ['https://bank.example'] };
const device = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const approverKeys = { k1: { approver_id: APPROVER, key_class: 'A', public_key: spki(device.publicKey) } };
const sha256 = (value) => crypto.createHash('sha256').update(value).digest();
/** A receipt that records no approval but carries the approver's own device signature over it. */
function withProof(members = {}) {
    const doc = receipt(members);
    const digest = sha256(canonicalizeStrictJson({
        '@version': 'EP-ASSURANCE-CONTEXT-v1',
        receipt_id: doc.payload.receipt_id,
        claim_hash: `sha256:${sha256(canonicalizeStrictJson(doc.payload.claim)).toString('hex')}`,
    }));
    const clientData = Buffer.from(JSON.stringify({
        type: 'webauthn.get', challenge: digest.toString('base64url'), origin: RP.allowedOrigins[0],
    }));
    const authData = Buffer.concat([sha256(RP.rpId), Buffer.from([0x05, 0, 0, 0, 0])]);
    doc.assurance_proof = {
        '@version': 'EP-ASSURANCE-PROOF-v1',
        signoffs: [{
                approver_key_id: 'k1',
                webauthn: {
                    authenticator_data: authData.toString('base64url'),
                    client_data_json: clientData.toString('base64url'),
                    signature: crypto.sign('sha256', Buffer.concat([authData, sha256(clientData)]), device.privateKey).toString('base64url'),
                },
            }],
    };
    return doc;
}
test('verified: the approver\'s own signature counts as the approval, and only under a pinned key', () => {
    assert.equal(verify(withProof(), { approverKeys, ...RP }).ok, true);
    assert.equal(verify(withProof()).reason, 'approval_not_recorded', 'no approver key is pinned');
    const stranger = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const unpinned = { k1: { ...approverKeys.k1, public_key: spki(stranger.publicKey) } };
    assert.equal(verify(withProof(), { approverKeys: unpinned, ...RP }).reason, 'approval_not_recorded');
    assert.equal(verify(withProof(), { approverKeys, ...RP, allowedOrigins: ['https://other.example'] }).reason, 'approval_not_recorded');
    const altered = withProof();
    altered.assurance_proof.signoffs[0].webauthn.signature = Buffer.alloc(70, 1).toString('base64url');
    assert.equal(verify(altered, { approverKeys, ...RP }).reason, 'approval_not_recorded');
});
test('verified: evidence that cannot be evaluated is a refusal, not an exception', () => {
    const doc = withProof();
    for (const proof of [null, [], { '@version': 'EP-ASSURANCE-PROOF-v1', signoffs: [null] }, { '@version': 7 }]) {
        assert.equal(verify({ ...doc, assurance_proof: proof }, { approverKeys, ...RP }).reason, 'approval_not_recorded');
    }
    const verifyAssurance = () => { throw new Error('verifier unavailable'); };
    assert.equal(verify(receipt(), { verifyAssurance }).reason, 'approval_not_recorded');
});
// ── The gates ────────────────────────────────────────────────────────────────
function recordingStore() {
    const touched = [];
    return {
        touched,
        async reserve(id) { touched.push(id); return true; },
        async commit() { return true; },
        async release() { return true; },
    };
}
test('makeReceiptGate refuses before reserving the receipt or running the effect', async () => {
    const store = recordingStore();
    const gate = makeReceiptGate({ action: ACTION, trustedKeys, store });
    let effects = 0;
    for (const [members, reason] of [
        [{ authorization: PENDING }, 'approval_not_granted'],
        [{ signoff: { context: { decision: 'denied' } } }, 'assurance_decision_not_approved'],
        [{ authorization: CONSUMED }, 'approval_already_consumed'],
        [{}, 'approval_not_recorded'],
    ]) {
        const refused = await gate.run(receipt(members), {}, () => { effects += 1; });
        assert.equal(refused.ok, false);
        assert.deepEqual(refused.body.rejected, { reason });
    }
    assert.equal(effects, 0);
    assert.deepEqual(store.touched, []);
    assert.equal((await gate.run(receipt({ authorization: APPROVED }), {}, () => { effects += 1; })).ok, true);
    assert.equal(effects, 1);
});
test('makeReceiptGate passes the opt-out and the pinned approver keys through', async () => {
    const optedOut = makeReceiptGate({ action: ACTION, trustedKeys, allowUnrecordedApproval: true });
    assert.equal((await optedOut.run(receipt(), {}, () => 'ran')).ok, true);
    const pinned = makeReceiptGate({ action: ACTION, trustedKeys, approverKeys, ...RP });
    assert.equal((await pinned.run(withProof(), {}, () => 'ran')).ok, true);
    assert.equal((await pinned.run(receipt(), {}, () => 'ran')).body.rejected.reason, 'approval_not_recorded');
});
test('at Class A the approval itself is verified, so a record is neither needed nor enough', async () => {
    const gate = makeReceiptGate({ action: ACTION, trustedKeys, assuranceClass: 'class_a', approverKeys, ...RP });
    assert.equal((await gate.run(withProof(), {}, () => 'ran')).ok, true);
    for (const members of [{}, { authorization: APPROVED }]) {
        const refused = await gate.run(receipt(members), {}, () => assert.fail('the effect must not run'));
        assert.equal(refused.ok, false);
        assert.equal(refused.body.rejected.reason, 'assurance_proof_required');
    }
});
test('at Class A a verified approval stands where the record only says that one is required', async () => {
    const gate = makeReceiptGate({ action: ACTION, trustedKeys, assuranceClass: 'class_a', approverKeys, ...RP });
    for (const authorization of [{ signoff_required: true }, { status: 'verified', signoff_required: true }]) {
        assert.equal((await gate.run(withProof({ authorization }), {}, () => 'ran')).ok, true, JSON.stringify(authorization));
        assert.equal(verify(withProof({ authorization }), { approverKeys, ...RP }).ok, true);
    }
    // The proof does not bring a used approval back.
    const used = await gate.run(withProof({ authorization: CONSUMED }), {}, () => assert.fail('the effect must not run'));
    assert.equal(used.body.rejected.reason, 'approval_already_consumed');
    assert.equal(verify(withProof({ authorization: CONSUMED }), { approverKeys, ...RP }).reason, 'approval_already_consumed');
});
test('requireEmiliaReceipt refuses and does not call the route', () => {
    const present = (doc, options = {}) => {
        let called = false;
        let sent = null;
        const response = {
            setHeader() { },
            status(code) { return { json(body) { sent = { code, body }; return sent; } }; },
        };
        requireEmiliaReceipt({ action: ACTION, trustedKeys, statusCode: 428, ...options })({ headers: {}, body: { emilia_receipt: doc } }, response, () => { called = true; });
        return called ? 'called' : `${sent.code} ${sent.body.rejected.reason}`;
    };
    assert.equal(present(receipt({ authorization: PENDING })), '428 approval_not_granted');
    assert.equal(present(receipt()), '428 approval_not_recorded');
    assert.equal(present(receipt({ authorization: APPROVED })), 'called');
    assert.equal(present(receipt(), { allowUnrecordedApproval: true }), 'called');
    // A route runs something, so not even the reader's option opens it again.
    for (const options of [{}, { allowConsumedApproval: true }]) {
        assert.equal(present(receipt({ authorization: CONSUMED }), options), '428 approval_already_consumed');
    }
    const classA = { assuranceClass: 'class_a', approverKeys, ...RP };
    assert.equal(present(withProof(), classA), 'called');
    assert.equal(present(receipt({ authorization: APPROVED }), classA), '428 assurance_proof_required');
});
