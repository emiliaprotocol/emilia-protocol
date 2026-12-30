// SPDX-License-Identifier: Apache-2.0
// Generated from recorded-approval.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// `allow_with_signoff` is the issuer's policy decision, not the human's answer.
// A receipt whose own signed payload records that the answer is still open, or
// was no, must not be accepted as an approval. Every receipt here is genuinely
// signed by the pinned issuer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalizeStrictJson, makeReceiptGate, requireEmiliaReceipt, verifyEmiliaReceipt, } from './index.js';
const ACTION = 'payment.release';
const issuer = crypto.generateKeyPairSync('ed25519');
const trustedKeys = [issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url')];
let serial = 0;
function receipt(members = {}, outcome = 'allow_with_signoff') {
    const payload = {
        receipt_id: `rcpt_${++serial}`,
        subject: 'agent:example',
        created_at: new Date().toISOString(),
        claim: { action_type: ACTION, outcome, approver: 'ep:approver:cfo' },
        ...members,
    };
    const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), issuer.privateKey).toString('base64url');
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}
const verify = (doc, options = {}) => verifyEmiliaReceipt(doc, { trustedKeys, action: ACTION, ...options });
const NOT_GRANTED = [
    // Still open.
    ['pending signoff', { status: 'pending_signoff', signoff_required: true }],
    ['pending signoff, signoff_required not stated', { status: 'pending_signoff' }],
    ['pending', { status: 'pending', signoff_required: true }],
    ['pending, in capitals', { status: 'PENDING_SIGNOFF' }],
    ['challenge shown, not answered', { status: 'challenge_viewed', signoff_required: true }],
    // Refused, lapsed, or never an authorization.
    ['denied', { status: 'denied', signoff_required: true }],
    ['denied, signoff not required', { status: 'denied', signoff_required: false }],
    ['rejected', { status: 'rejected', signoff_required: true, approver_id: 'ep:approver:cfo' }],
    ['expired', { status: 'expired', signoff_required: true }],
    ['revoked', { status: 'revoked', signoff_required: true, approved_at: '2026-01-01T00:00:00Z' }],
    ['cancelled', { status: 'cancelled' }],
    ['indeterminate', { status: 'indeterminate' }],
    ['observed only', { status: 'observed', signoff_required: true }],
    // Still required: the payload asks for a signoff and records none.
    ['required, no status', { signoff_required: true }],
    ['required, empty record', { signoff_required: true, status: null, approver_id: null, approved_at: null }],
    ['required, approver named but no approval time', { signoff_required: true, approver_id: 'ep:approver:cfo' }],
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
const GRANTED = [
    // The three states the EMILIA operator signs. `signoff_required` stays true
    // on a granted approval, and one of the names contains "pending".
    ['approved', { status: 'approved', signoff_required: true, approver_id: 'ep:approver:cfo' }],
    ['approved, not yet consumed', { status: 'approved_pending_consume', signoff_required: true }],
    ['consumed', { status: 'consumed', signoff_required: true }],
    ['no signoff needed', { status: 'approved_pending_consume', signoff_required: false, approver_id: null }],
    ['issued, no signoff needed', { status: 'issued', signoff_required: false }],
    ['approver and time recorded without a status', {
            signoff_required: true, approver_id: 'ep:approver:cfo', approved_at: '2026-01-01T00:00:00Z',
        }],
    // The payload is application-defined. Another issuer's vocabulary is not a
    // record of a missing approval.
    ['another vocabulary', { scheme: 'oauth2', status: 'active', scopes: ['payments'] }],
];
for (const [name, authorization] of GRANTED) {
    test(`accepted: the payload records no open or refused approval (${name})`, () => {
        const result = verify(receipt({ authorization }));
        assert.equal(result.ok, true, `refused: ${result.reason}`);
        assert.equal(result.outcome, 'allow_with_signoff');
    });
}
test('accepted: an authorization member that is not a record says nothing about approval', () => {
    for (const authorization of [null, 'Bearer example', ['pending_signoff']]) {
        assert.equal(verify(receipt({ authorization })).ok, true);
    }
});
for (const decision of ['denied', 'declined', 'amended', 'rejected', null, 'APPROVED']) {
    test(`refused: an embedded signoff records the decision ${JSON.stringify(decision)}`, () => {
        const signoff = { context: { approver: 'ep:approver:cfo', decision } };
        for (const doc of [
            receipt({ signoff }),
            receipt({ claim: { action_type: ACTION, outcome: 'allow_with_signoff', signoff } }),
        ]) {
            const result = verify(doc);
            assert.equal(result.ok, false);
            assert.equal(result.reason, 'assurance_decision_not_approved');
        }
    });
}
test('accepted: an embedded signoff that approves, or that states no decision', () => {
    assert.equal(verify(receipt({ signoff: { context: { decision: 'approved' } } })).ok, true);
    // Signoffs made before `decision` existed carry none. This verifier takes no
    // position on them; Class-A assurance still refuses them.
    assert.equal(verify(receipt({ signoff: { context: { approver: 'ep:approver:cfo' } } })).ok, true);
});
test('allowedOutcomes selects outcomes; it does not waive a recorded refusal', () => {
    const pending = { authorization: { status: 'pending_signoff', signoff_required: true } };
    for (const allowedOutcomes of [null, ['allow_with_signoff'], ['allow', 'allow_with_signoff']]) {
        assert.equal(verify(receipt(pending), { allowedOutcomes }).reason, 'approval_not_granted');
    }
    assert.equal(verify(receipt(pending, 'permit'), { allowedOutcomes: ['permit'] }).reason, 'approval_not_granted');
});
test('a caller that asks for deny receipts can still read the record of a denial', () => {
    const denied = receipt({ authorization: { status: 'denied', signoff_required: false } }, 'deny');
    assert.equal(verify(denied).reason, 'outcome_not_accepted');
    const evidence = verify(denied, { allowedOutcomes: ['deny'] });
    assert.equal(evidence.ok, true, evidence.reason);
    assert.equal(evidence.outcome, 'deny');
});
test('makeReceiptGate refuses before reserving the receipt or running the effect', async () => {
    const touched = [];
    const store = {
        async reserve(id) { touched.push(id); return true; },
        async commit() { return true; },
        async release() { return true; },
    };
    const gate = makeReceiptGate({ action: ACTION, trustedKeys, store });
    let effects = 0;
    for (const [members, reason] of [
        [{ authorization: { status: 'pending_signoff', signoff_required: true } }, 'approval_not_granted'],
        [{ signoff: { context: { decision: 'denied' } } }, 'assurance_decision_not_approved'],
    ]) {
        const refused = await gate.run(receipt(members), {}, () => { effects += 1; });
        assert.equal(refused.ok, false);
        assert.deepEqual(refused.body.rejected, { reason });
    }
    assert.equal(effects, 0);
    assert.deepEqual(touched, []);
    const granted = await gate.run(receipt({ authorization: { status: 'approved', signoff_required: true } }), {}, () => { effects += 1; });
    assert.equal(granted.ok, true);
    assert.equal(effects, 1);
});
test('requireEmiliaReceipt refuses and does not call the route', () => {
    let called = false;
    let sent;
    const response = {
        setHeader() { },
        status(code) { return { json(body) { sent = { code, body }; return sent; } }; },
    };
    requireEmiliaReceipt({ action: ACTION, trustedKeys, statusCode: 428 })({
        headers: {},
        body: { emilia_receipt: receipt({ authorization: { status: 'pending_signoff', signoff_required: true } }) },
    }, response, () => { called = true; });
    assert.equal(called, false);
    assert.equal(sent.code, 428);
    assert.equal(sent.body.rejected.reason, 'approval_not_granted');
});
// The documented default (README, "What `allow_with_signoff` means here"). If
// this changes, it changes on purpose, with the README and a version bump.
test('DEFAULT: a receipt that says nothing about its signoff is accepted on the issuer\'s word', () => {
    const namesAnApprover = receipt();
    const namesNobody = receipt({ claim: { action_type: ACTION, outcome: 'allow_with_signoff' } });
    for (const doc of [namesAnApprover, namesNobody]) {
        assert.equal(verify(doc).ok, true);
        assert.equal(verify(doc, { allowedOutcomes: ['allow'] }).reason, 'outcome_not_accepted');
    }
});
test('OPT-IN: a Class-A gate refuses a receipt that says nothing about its signoff', async () => {
    const gate = makeReceiptGate({
        action: ACTION, trustedKeys, assuranceClass: 'class_a',
        approverKeys: {}, rpId: 'bank.example', allowedOrigins: ['https://bank.example'],
    });
    const refused = await gate.run(receipt(), {}, () => assert.fail('the effect must not run'));
    assert.equal(refused.ok, false);
    assert.equal(refused.body.rejected.reason, 'assurance_proof_required');
});
