// SPDX-License-Identifier: Apache-2.0
// Generated from malformed-receipt.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// A receipt is untrusted input until it verifies. Every malformed member must
// be refused with a reason, at a cost the sender does not choose.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import v8 from 'node:v8';
import vm from 'node:vm';
import { canonicalizeStrictJson, evaluateReceiptAssurance, makeReceiptGate, verifyEmiliaReceipt, } from './index.js';
import { verifyReceipt } from '../verify/index.js';
const ACTION = 'db.records.delete';
const issuer = crypto.generateKeyPairSync('ed25519');
const ISSUER_KEY = issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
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
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value }, public_key: ISSUER_KEY };
}
/** A receipt whose signature text holds `-` or `_`, so its base64 spelling differs. */
function receiptWithUrlSafeSignature() {
    for (;;) {
        const doc = receipt();
        if (/[-_]/.test(doc.signature.value))
            return doc;
    }
}
/** An array-like object, as JSON can carry one, that counts reads of `length`. */
function arrayLike(length) {
    let reads = 0;
    const value = Object.defineProperty({}, 'length', {
        enumerable: true,
        get() { reads += 1; return length; },
    });
    return { value, reads: () => reads };
}
const trusted = { trustedKeys: [ISSUER_KEY], action: ACTION };
const inline = { allowInlineKey: true, action: ACTION };
test('a well-formed receipt still verifies under a trusted key and under its inline key', () => {
    assert.equal(verifyEmiliaReceipt(receipt(), trusted).ok, true);
    assert.equal(verifyEmiliaReceipt(receipt(), inline).ok, true);
});
const MALFORMED_SIGNATURES = [
    ['an array-like object', () => ({ length: 64 })],
    ['an array of bytes', (value) => [...Buffer.from(value, 'base64url')]],
    ['a serialized Buffer', (value) => Buffer.from(value, 'base64url').toJSON()],
    ['a number', () => 7],
    ['a boolean', () => true],
    ['padded text', (value) => `${value}==`],
    ['the standard base64 alphabet', (value) => value.replace(/-/g, '+').replace(/_/g, '/')],
    ['text with whitespace', (value) => ` ${value.slice(1)}`],
    ['too few bytes', (value) => value.slice(0, 84)],
    ['too many bytes', (value) => `${value}AAAA`],
    ['long text', () => 'A'.repeat(4096)],
];
for (const [label, malform] of MALFORMED_SIGNATURES) {
    test(`signature.value as ${label} is refused, as the core verifier refuses it`, () => {
        const doc = receiptWithUrlSafeSignature();
        doc.signature.value = malform(doc.signature.value);
        assert.deepEqual(verifyEmiliaReceipt(doc, trusted), { ok: false, reason: 'bad_signature_encoding' });
        assert.deepEqual(verifyEmiliaReceipt(doc, inline), { ok: false, reason: 'bad_signature_encoding' });
        assert.equal(verifyReceipt(doc, ISSUER_KEY).valid, false);
    });
    test(`an inline public_key as ${label} matches nothing`, () => {
        const doc = receipt();
        doc.public_key = malform(ISSUER_KEY);
        if (doc.public_key === ISSUER_KEY)
            return; // no `-` or `_` to respell in this key
        assert.deepEqual(verifyEmiliaReceipt(doc, inline), { ok: false, reason: 'untrusted_or_invalid_signature' });
        assert.equal(verifyEmiliaReceipt(doc, trusted).ok, true, 'an unused inline key does not affect a trusted one');
    });
}
test('the size claimed by a non-string member is never read', () => {
    for (const member of ['signature', 'public_key']) {
        const probe = arrayLike(64);
        const doc = receipt();
        if (member === 'signature')
            doc.signature.value = probe.value;
        else
            doc.public_key = probe.value;
        assert.equal(verifyEmiliaReceipt(doc, inline).ok, false);
        assert.equal(probe.reads(), 0, `${member} decided how much work the verifier does`);
    }
});
test('keys that arrive with receipts are not kept', () => {
    v8.setFlagsFromString('--expose-gc');
    const gc = vm.runInNewContext('gc');
    const doc = receipt();
    gc();
    const before = process.memoryUsage().heapUsed;
    for (let index = 0; index < 300; index += 1) {
        doc.public_key = `${index}:${'A'.repeat(200_000)}`; // 60 MB in total
        assert.equal(verifyEmiliaReceipt(doc, inline).ok, false);
    }
    gc();
    const kept = process.memoryUsage().heapUsed - before;
    assert.ok(kept < 15_000_000, `${Math.round(kept / 1e6)} MB kept after 300 refused receipts`);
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
