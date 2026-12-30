// SPDX-License-Identifier: Apache-2.0
// Generated from instant.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// One reading of time text in every verifier of this package. The table is
// shared with the Python and Go packages, which run the same test.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { canonicalize } from './index.js';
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
