// SPDX-License-Identifier: Apache-2.0
// Generated from wrong-type-members.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// A receipt member of the wrong type is refused with a reason. It never raises
// an exception, whether the member is signed or not. hostile-input.test.ts
// covers the members that are decoded.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalizeStrictJson, evaluateReceiptAssurance, makeReceiptGate, verifyEmiliaReceipt, } from './index.js';
const ACTION = 'db.records.delete';
const issuer = crypto.generateKeyPairSync('ed25519');
const ISSUER_KEY = issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
const trusted = { trustedKeys: [ISSUER_KEY], action: ACTION };
/** Sign `payload` as the trusted issuer, whatever its members look like. */
function receipt(payloadExtra = {}) {
    const payload = {
        receipt_id: `rcpt_${crypto.randomUUID()}`,
        subject: 'agent:example',
        created_at: new Date().toISOString(),
        claim: { action_type: ACTION, outcome: 'allow' },
        ...payloadExtra,
    };
    const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), issuer.privateKey).toString('base64url');
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}
test('a receipt whose members have the right type verifies', () => {
    assert.equal(verifyEmiliaReceipt(receipt(), trusted).ok, true);
});
const WRONG_TYPES = [
    ['an object that cannot become text', { toString: 1, valueOf: 1 }],
    ['an array-like object', { length: 3 }],
    ['an array', [new Date().toISOString()]],
    ['a number', 7],
    ['null', null],
];
for (const [label, value] of WRONG_TYPES) {
    test(`signed members holding ${label} are refused with a reason`, () => {
        const claim = { action_type: ACTION, outcome: 'allow' };
        const reasons = {
            receipt_expired: [{ created_at: value }, { expires_at: value }],
            action_mismatch: [{ claim: { ...claim, action_type: value } }],
            outcome_not_accepted: [{ claim: { ...claim, outcome: value } }],
        };
        for (const [reason, payloads] of Object.entries(reasons)) {
            for (const payload of payloads) {
                const result = verifyEmiliaReceipt(receipt(payload), trusted);
                assert.equal(result.ok, false);
                assert.equal(result.reason, reason);
            }
        }
    });
    test(`an attached proof whose approver_key_id is ${label} is refused with a reason`, async () => {
        const assurance = {
            approverKeys: { 'key-a': { public_key: ISSUER_KEY, key_class: 'A', approver_id: 'approver@example.test' } },
            rpId: 'example.test',
            allowedOrigins: ['https://example.test'],
        };
        const doc = receipt();
        doc.assurance_proof = { '@version': 'EP-ASSURANCE-PROOF-v1', signoffs: [{ approver_key_id: value, signature: 'AA' }] };
        const evaluated = evaluateReceiptAssurance(doc, 'class_a', assurance);
        assert.equal(evaluated.ok, false);
        assert.equal(evaluated.reason, 'assurance_proof_invalid');
        const gate = makeReceiptGate({ ...trusted, ...assurance, assuranceClass: 'class_a' });
        const checked = await gate.check(doc);
        assert.equal(checked.ok, false);
        assert.deepEqual(checked.body.rejected, { reason: 'assurance_proof_invalid' });
    });
}
