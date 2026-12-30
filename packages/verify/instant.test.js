// SPDX-License-Identifier: Apache-2.0
// Generated from instant.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// One reading of time text in every verifier of this package. The table is
// shared with the Python and Go packages, which run the same test.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { canonicalize, verifyTrustReceipt } from './index.js';
import { parseInstant } from './instant.js';
import { verifyTimeAttestation, TIME_ATTESTATION_VERSION } from './time-attestation.js';
const load = (name) => JSON.parse(readFileSync(new URL(`../../conformance/vectors/${name}`, import.meta.url), 'utf8'));
const TABLE = load('time-text.v1.json');
const readable = TABLE.cases.filter((c) => c.ms !== null);
const unreadable = TABLE.cases.filter((c) => c.ms === null);
test('parseInstant reads the shared table of time texts', () => {
    assert.ok(readable.length > 10 && unreadable.length > 30);
    for (const { text, ms, why } of TABLE.cases) {
        assert.equal(parseInstant(text), ms ?? NaN, `${JSON.stringify(text)}: ${why}`);
    }
    for (const value of [...TABLE.not_text, undefined, new Date(0), Object('2026-06-13T11:00:00Z')]) {
        assert.ok(Number.isNaN(parseInstant(value)), String(value));
    }
});
// ── a date that cannot be read closes the window it bounds ──────────────────
const RECEIPT = load('trust-receipt.exec.v1.json').vectors.find((v) => v.id === 'accept_valid_receipt');
function withPinnedKey(change) {
    const { approver_keys, log_public_key, ...rest } = structuredClone(RECEIPT.verification);
    const [keyId] = Object.keys(approver_keys);
    Object.assign(approver_keys[keyId], change);
    return verifyTrustReceipt(RECEIPT.trust_receipt, {
        ...rest, ...RECEIPT.verify_opts, approverKeys: approver_keys, logPublicKey: log_public_key,
    }).valid;
}
test('an unreadable validity date never counts as no limit', () => {
    assert.equal(withPinnedKey({}), true);
    assert.equal(withPinnedKey({ valid_from: null, valid_to: null }), true);
    assert.equal(withPinnedKey({ valid_to: '2036-01-01T00:00:00.0000000000Z' }), true);
    assert.equal(withPinnedKey({ valid_to: '2020-01-01T00:00:00Z' }), false, 'a retired key');
    for (const bound of ['valid_from', 'valid_to']) {
        for (const { text } of unreadable)
            assert.equal(withPinnedKey({ [bound]: text }), false, `${bound} ${JSON.stringify(text)}`);
        for (const value of TABLE.not_text.filter((v) => v !== null)) {
            assert.equal(withPinnedKey({ [bound]: value }), false, `${bound} ${JSON.stringify(value)}`);
        }
    }
});
function attested(time) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const key = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
    const fields = { '@version': TIME_ATTESTATION_VERSION, hashed: 'a'.repeat(64), time, ts_authority_id: 'tsa:one' };
    const signature_b64u = crypto.sign(null, Buffer.from(canonicalize(fields), 'utf8'), privateKey).toString('base64url');
    return (bounds = {}) => verifyTimeAttestation({ ...fields, proof: { algorithm: 'Ed25519', signature_b64u, public_key: key } }, { tsaKeys: { 'tsa:one': { public_key: key } }, ...bounds });
}
test('time attestations: a genuine signature does not make an unreadable time readable', () => {
    for (const { text } of readable)
        assert.equal(attested(text)().valid, true, text);
    for (const { text } of unreadable) {
        const { valid, checks } = attested(text)();
        assert.deepEqual([valid, checks.signature_valid, checks.time_present], [false, true, false], JSON.stringify(text));
    }
});
test('time attestations: a bound that was given must be readable', () => {
    const verify = attested('2026-06-13T11:00:00Z');
    const at = Date.parse('2026-06-13T11:00:00Z');
    for (const bounds of [
        {}, { notBefore: undefined, notAfter: undefined },
        { notBefore: '2026-06-13T11:00:00Z', notAfter: '2026-06-13T13:00:00.0009+02:00' },
        { notBefore: at, notAfter: new Date(at) },
    ])
        assert.deepEqual([verify(bounds).valid, verify(bounds).errors], [true, []]);
    for (const name of ['notBefore', 'notAfter']) {
        for (const value of [...unreadable.map((c) => c.text), null, NaN, new Date(NaN), true, [], {}]) {
            const { valid, checks, errors } = verify({ [name]: value });
            assert.deepEqual([valid, checks.within_bounds, errors], [false, false, [`${name} was given but is not a readable date`]], String(value));
        }
    }
    assert.deepEqual(verify({ notBefore: at + 1 }).errors, ['attested time is before notBefore']);
    assert.deepEqual(verify({ notAfter: at - 1 }).errors, ['attested time is after notAfter']);
});
