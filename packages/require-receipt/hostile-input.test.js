// SPDX-License-Identifier: Apache-2.0
// Generated from hostile-input.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// Unsigned receipt fields are read before anything is authenticated, so a
// malformed one must be refused on its spelling alone, without being decoded.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalizeStrictJson, isStrictCanonicalJson, makeReceiptGate, parseReceiptCarrier, requireEmiliaReceipt, verifyEmiliaReceipt, } from './index.js';
import { verifyReceipt } from '../verify/index.js';
const ACTION = 'payment.release';
const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function mint(payloadExtra = {}) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const payload = {
        receipt_id: `rcpt_${crypto.randomUUID()}`,
        subject: 'agent:example',
        created_at: new Date().toISOString(),
        claim: { action_type: ACTION, outcome: 'allow' },
        ...payloadExtra,
    };
    const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), privateKey).toString('base64url');
    return {
        doc: { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } },
        pub: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    };
}
/** Run fn and report how many times Buffer.from was handed something that is neither text nor bytes. */
function countingDecodes(fn) {
    const original = Buffer.from;
    let decodes = 0;
    Buffer.from = (value, ...rest) => {
        if (value !== null && typeof value === 'object' && !ArrayBuffer.isView(value) && !(value instanceof ArrayBuffer)) {
            decodes += 1;
        }
        return original(value, ...rest);
    };
    try {
        return { result: fn(), decodes };
    }
    finally {
        Buffer.from = original;
    }
}
// `{ length: n }` is the shape that matters: Buffer.from() allocates n bytes for it.
const NOT_TEXT = [{ length: 4 }, { length: 4, 0: 65 }, ['A'], [65, 65], 42, true, { value: 'A' }];
for (const value of NOT_TEXT) {
    test(`a non-string signature value is refused without decoding: ${JSON.stringify(value)}`, () => {
        const { doc, pub } = mint();
        doc.signature.value = value;
        const { result, decodes } = countingDecodes(() => verifyEmiliaReceipt(doc, { trustedKeys: [pub] }));
        assert.deepEqual(result, { ok: false, reason: 'bad_signature_encoding' });
        assert.equal(decodes, 0);
        assert.equal(verifyReceipt(doc, pub).valid, false, 'the core verifier refuses it too');
    });
    test(`a non-string inline key is refused without decoding: ${JSON.stringify(value)}`, () => {
        const { doc } = mint();
        doc.public_key = value;
        const { result, decodes } = countingDecodes(() => verifyEmiliaReceipt(doc, { allowInlineKey: true }));
        assert.deepEqual(result, { ok: false, reason: 'malformed_receipt' });
        assert.equal(decodes, 0);
    });
}
test('a signature value of the wrong length or alphabet is refused as badly encoded', () => {
    const { doc, pub } = mint();
    const good = doc.signature.value;
    for (const value of [
        good.slice(0, -1), `${good}A`, `${good}==`, `${good}\n`, ` ${good}`, `${good.slice(0, 85)}!`,
        Buffer.from(good, 'base64url').toString('base64'), 'A'.repeat(4096), 'not-a-signature',
    ]) {
        const { ok, reason } = verifyEmiliaReceipt({ ...doc, signature: { ...doc.signature, value } }, { trustedKeys: [pub] });
        assert.deepEqual({ ok, reason }, { ok: false, reason: 'bad_signature_encoding' }, JSON.stringify(value.slice(0, 100)));
    }
});
test('exactly one spelling of a signature is accepted, and the core verifier agrees', () => {
    const { doc, pub } = mint();
    const good = doc.signature.value;
    const bytes = Buffer.from(good, 'base64url');
    // The last character of an 86-character value carries two bits of signature
    // and four unused bits, so sixteen spellings decode to the same 64 bytes.
    const spellings = [...B64URL].map((last) => good.slice(0, 85) + last)
        .filter((value) => Buffer.from(value, 'base64url').equals(bytes));
    assert.equal(spellings.length, 16);
    for (const value of spellings) {
        const candidate = { ...doc, signature: { ...doc.signature, value } };
        assert.equal(verifyEmiliaReceipt(candidate, { trustedKeys: [pub] }).ok, value === good);
        assert.equal(verifyReceipt(candidate, pub).valid, value === good);
    }
});
test('a well-encoded signature that does not verify keeps its own reason', () => {
    const { doc, pub } = mint();
    doc.signature.value = Buffer.alloc(64, 7).toString('base64url');
    assert.equal(verifyEmiliaReceipt(doc, { trustedKeys: [pub] }).reason, 'untrusted_or_invalid_signature');
});
test('an inline key is accepted at its real size, refused above it, and ignored when not allowed', () => {
    const { doc, pub } = mint();
    assert.equal(verifyEmiliaReceipt({ ...doc, public_key: pub }, { allowInlineKey: true }).ok, true);
    assert.equal(verifyEmiliaReceipt({ ...doc, public_key: pub + 'A'.repeat(64) }, { allowInlineKey: true }).reason, 'malformed_receipt');
    // A malformed inline key refuses the receipt even when a pinned key would verify it.
    assert.equal(verifyEmiliaReceipt({ ...doc, public_key: { length: 4 } }, { trustedKeys: [pub], allowInlineKey: true }).reason, 'malformed_receipt');
    // Without allowInlineKey the field is never read, so it cannot refuse a pinned receipt.
    for (const public_key of [{ length: 4 }, 'A'.repeat(4096)]) {
        const { result, decodes } = countingDecodes(() => verifyEmiliaReceipt({ ...doc, public_key }, { trustedKeys: [pub] }));
        assert.equal(result.ok, true, result.reason);
        assert.equal(decodes, 0);
    }
});
test('inline keys are parsed for one receipt and not retained; pinned keys are', () => {
    const original = crypto.createPublicKey;
    let parses = 0;
    crypto.createPublicKey = (...args) => { parses += 1; return original(...args); };
    try {
        const inline = mint();
        const presented = { ...inline.doc, public_key: inline.pub };
        for (let i = 0; i < 3; i += 1)
            assert.equal(verifyEmiliaReceipt(presented, { allowInlineKey: true }).ok, true);
        assert.equal(parses, 3, 'a presenter-supplied key must not grow the key cache');
        parses = 0;
        const pinned = mint();
        for (let i = 0; i < 3; i += 1)
            assert.equal(verifyEmiliaReceipt(pinned.doc, { trustedKeys: [pinned.pub] }).ok, true);
        assert.equal(parses, 1, 'an operator-pinned key is still parsed once');
    }
    finally {
        crypto.createPublicKey = original;
    }
});
test('the gate and the HTTP middleware refuse the same receipt from the wire', async () => {
    const { doc, pub } = mint();
    doc.signature.value = { length: 4 };
    const wire = JSON.stringify(doc);
    const carrier = Buffer.from(wire).toString('base64url');
    assert.notEqual(parseReceiptCarrier(carrier), null, 'the carrier itself is well formed');
    const gate = makeReceiptGate({ action: ACTION, trustedKeys: [pub] });
    let effects = 0;
    const refused = await gate.run(JSON.parse(wire), {}, () => { effects += 1; });
    assert.equal(refused.ok, false);
    assert.equal(refused.body.rejected.reason, 'bad_signature_encoding');
    for (const req of [
        { headers: { 'x-emilia-receipt': carrier } },
        { headers: {}, body: { emilia_receipt: JSON.parse(wire) } },
    ]) {
        let sent = null;
        const res = { setHeader() { }, status(code) { return { json(body) { sent = { code, body }; } }; } };
        const { decodes } = countingDecodes(() => requireEmiliaReceipt({ action: ACTION, trustedKeys: [pub] })(req, res, () => { effects += 1; }));
        assert.equal(sent.code, 402);
        assert.equal(sent.body.rejected.reason, 'bad_signature_encoding');
        assert.equal(decodes, 0);
    }
    assert.equal(effects, 0);
});
/** An array or object whose own-key enumerations are counted. */
function observed(target, log) {
    return new Proxy(target, { ownKeys(inner) { log.enumerations += 1; return Reflect.ownKeys(inner); } });
}
test('an array over the node budget is refused before its members are enumerated', () => {
    const log = { enumerations: 0 };
    assert.throws(() => canonicalizeStrictJson(observed(Array(9).fill(0), log), { maxNodes: 9 }), /node count exceeds 9/);
    assert.equal(log.enumerations, 0);
    assert.equal(canonicalizeStrictJson(Array(8).fill(0), { maxNodes: 9 }), `[${Array(8).fill(0).join(',')}]`);
});
test('nested arrays share one budget: a parent pays for its members before a child is enumerated', () => {
    const log = { enumerations: 0 };
    let nested = 0;
    for (let level = 0; level < 20; level += 1)
        nested = observed([nested, 0, 0, 0, 0, 0], log);
    assert.throws(() => canonicalizeStrictJson(nested, { maxNodes: 14 }), /node count exceeds 14/);
    // The root is 1 node and each level is 6 more: 1 + 6 + 6 fits 14, a third level does not.
    assert.equal(log.enumerations, 2);
});
test('the node budget still admits exactly maxNodes values, in any shape', () => {
    for (const [value, nodes] of [
        [0, 1], [[], 1], [[0], 2], [{}, 1], [{ a: 0 }, 2], [{ a: [0, { b: 0 }], c: [] }, 6], [[[[0]]], 4],
    ]) {
        assert.equal(canonicalizeStrictJson(value, { maxNodes: nodes }), JSON.stringify(value));
        if (nodes > 1) {
            assert.throws(() => canonicalizeStrictJson(value, { maxNodes: nodes - 1 }), /node count exceeds/, JSON.stringify(value));
        }
    }
});
test('an array that misreports its length cannot widen the budget', () => {
    for (const length of [-1000, Number.NaN, 1.5, '3', Number.POSITIVE_INFINITY]) {
        const lying = new Proxy([0, 0, 0], { get: (inner, key) => (key === 'length' ? length : Reflect.get(inner, key)) });
        assert.throws(() => canonicalizeStrictJson([lying, Array(20).fill(0)], { maxNodes: 10 }), TypeError);
    }
});
test('an oversized payload is refused with a reason, before the signature is considered', () => {
    const { doc, pub } = mint();
    const flat = JSON.parse(`[${Array(100_001).fill('0').join(',')}]`);
    const wide = Object.fromEntries(Array.from({ length: 100_001 }, (_, i) => [`k${i}`, 0]));
    for (const oversized of [flat, wide]) {
        assert.equal(isStrictCanonicalJson(oversized), false);
        assert.deepEqual(verifyEmiliaReceipt({ ...doc, payload: { ...doc.payload, oversized } }, { trustedKeys: [pub] }), { ok: false, reason: 'payload_outside_ijson_profile' });
    }
});
