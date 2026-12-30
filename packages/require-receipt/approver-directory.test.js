// SPDX-License-Identifier: Apache-2.0
// Generated from approver-directory.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// A receipt names the approver key that signed it. That name is presenter input:
// it may select only an entry the relying party itself put into its directory.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalizeStrictJson, evaluateReceiptAssurance, receiptAssuranceTier } from './index.js';
const ACTION = 'deploy.production';
const SCOPE = { rpId: 'www.emiliaprotocol.ai', allowedOrigins: ['https://www.emiliaprotocol.ai'] };
const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest();
const sha256Ref = (value) => `sha256:${sha256(canonicalizeStrictJson(value)).toString('hex')}`;
/** One enrolled person: a WebAuthn key and the directory entry that pins it. */
function person(approver) {
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const public_key = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
    return { privateKey: pair.privateKey, approver, entry: { approver_id: approver, key_class: 'A', public_key } };
}
function assertion(signer, digest) {
    const clientData = Buffer.from(JSON.stringify({
        type: 'webauthn.get', challenge: digest.toString('base64url'), origin: SCOPE.allowedOrigins[0],
    }));
    const authData = Buffer.concat([sha256(SCOPE.rpId), Buffer.from([0x05, 0, 0, 0, 0])]);
    return {
        authenticator_data: authData.toString('base64url'),
        client_data_json: clientData.toString('base64url'),
        signature: crypto.sign('sha256', Buffer.concat([authData, sha256(clientData)]), signer.privateKey).toString('base64url'),
    };
}
/** A receipt whose EP-ASSURANCE-PROOF-v1 carries a genuine signature per [name, person]. */
function withProof(...signoffs) {
    const payload = {
        receipt_id: `rcpt_${crypto.randomUUID()}`,
        created_at: new Date().toISOString(),
        claim: { action_type: ACTION, outcome: 'allow_with_signoff' },
    };
    const context_hash = sha256Ref({
        '@version': 'EP-ASSURANCE-CONTEXT-v1', receipt_id: payload.receipt_id, claim_hash: sha256Ref(payload.claim),
    });
    const digest = Buffer.from(context_hash.slice('sha256:'.length), 'hex');
    payload.assurance_proof = {
        '@version': 'EP-ASSURANCE-PROOF-v1',
        context_hash,
        signoffs: signoffs.map(([approver_key_id, signer]) => ({ approver_key_id, webauthn: assertion(signer, digest) })),
    };
    return { '@version': 'EP-RECEIPT-v1', payload };
}
/** A receipt that embeds one genuine WebAuthn approval and names its key. */
function withEmbeddedSignoff(name, signer) {
    const context = {
        approver: signer.approver,
        decision: 'approved',
        action_hash: sha256Ref({ action_type: ACTION }),
        issued_at: new Date(Date.now() - 1000).toISOString(),
        expires_at: new Date(Date.now() + 300_000).toISOString(),
    };
    return {
        '@version': 'EP-RECEIPT-v1',
        payload: {
            receipt_id: `rcpt_${crypto.randomUUID()}`,
            created_at: new Date().toISOString(),
            claim: { action_type: ACTION, outcome: 'allow_with_signoff', approver: signer.approver },
            approver_key_id: name,
            signoff: { context, webauthn: assertion(signer, sha256(canonicalizeStrictJson(context))) },
        },
    };
}
const jane = person('jane@example.test');
const omar = person('omar@example.test');
const classA = (doc, approverKeys, extra = {}) => evaluateReceiptAssurance(doc, 'class_a', { approverKeys, ...SCOPE, ...extra });
test('a key the relying party pinned under its own name earns class_a', () => {
    const directories = [
        { 'key-jane': jane.entry },
        Object.assign(Object.create(null), { 'key-jane': jane.entry }),
    ];
    for (const directory of directories) {
        assert.equal(classA(withProof(['key-jane', jane]), directory).ok, true);
        assert.equal(classA(withEmbeddedSignoff('key-jane', jane), directory).ok, true);
    }
});
test('REGRESSION: an empty key name identifies nobody, even when the directory has such an entry', () => {
    for (const name of ['', ' ', '\t']) {
        const directory = { [name]: jane.entry };
        const proof = classA(withProof([name, jane]), directory);
        assert.equal(proof.ok, false, JSON.stringify(name));
        assert.equal(proof.reason, 'assurance_proof_invalid');
        const embedded = classA(withEmbeddedSignoff(name, jane), directory);
        assert.equal(embedded.ok, false, JSON.stringify(name));
        assert.equal(embedded.reason, 'assurance_proof_required');
        assert.equal(receiptAssuranceTier(withProof([name, jane]), { approverKeys: directory, ...SCOPE }), 'software');
    }
});
test('REGRESSION: a member the directory only inherits is not a pinned key', () => {
    const inherited = Object.create({ 'key-jane': jane.entry });
    assert.equal(classA(withProof(['key-jane', jane]), inherited).ok, false);
    assert.equal(classA(withEmbeddedSignoff('key-jane', jane), inherited).ok, false);
    // The same through a polluted Object.prototype, which every plain object inherits.
    Object.defineProperty(Object.prototype, 'key-jane', { value: jane.entry, configurable: true });
    try {
        assert.equal(classA(withProof(['key-jane', jane]), {}).ok, false);
        assert.equal(classA(withEmbeddedSignoff('key-jane', jane), {}).ok, false);
    }
    finally {
        delete Object.prototype['key-jane'];
    }
});
test('REGRESSION: an inherited or unnamed key cannot fill the second seat of a quorum', () => {
    const quorumPolicy = {
        mode: 'threshold', required: 2, distinct_humans: true,
        approvers: [{ role: 'release', approver: jane.approver }, { role: 'security', approver: omar.approver }],
    };
    const need = (doc, approverKeys) => evaluateReceiptAssurance(doc, 'quorum', { approverKeys, quorumPolicy, ...SCOPE });
    const directory = { 'key-jane': jane.entry, 'key-omar': omar.entry };
    assert.equal(need(withProof(['key-jane', jane], ['key-omar', omar]), directory).ok, true);
    const oneInherited = Object.assign(Object.create({ 'key-omar': omar.entry }), { 'key-jane': jane.entry });
    const oneUnnamed = { 'key-jane': jane.entry, '': omar.entry };
    for (const [doc, keys] of [
        [withProof(['key-jane', jane], ['key-omar', omar]), oneInherited],
        [withProof(['key-jane', jane], ['', omar]), oneUnnamed],
    ]) {
        const result = need(doc, keys);
        assert.equal(result.ok, false);
        assert.equal(result.have, 'class_a');
    }
});
test('names of built-in object members are refused with a reason, not an exception', () => {
    for (const name of ['constructor', '__proto__', 'toString', 'hasOwnProperty', 'length']) {
        for (const directory of [{ 'key-jane': jane.entry }, [jane.entry]]) {
            assert.equal(classA(withProof([name, jane]), directory).reason, 'assurance_proof_invalid', name);
            assert.equal(classA(withEmbeddedSignoff(name, jane), directory).reason, 'assurance_proof_required', name);
        }
    }
});
