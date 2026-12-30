// SPDX-License-Identifier: Apache-2.0
// Generated from assurance-class.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// The assurance level is the operator's answer to "how strong must the approval
// be?". A level nobody recognizes once became `software`, the weakest one, so a
// guard configured with `Class-A` accepted a receipt no person ever signed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalizeStrictJson, evaluateReceiptAssurance, makeReceiptGate, requireEmiliaReceipt, } from './index.js';
import * as requireReceipt from './index.js';
const ACTION = 'payment.release';
const APPROVER = 'approver@example.test';
const KEY_ID = 'credential-a';
const SCOPE = { rpId: 'www.emiliaprotocol.ai', allowedOrigins: ['https://www.emiliaprotocol.ai'] };
const issuer = crypto.generateKeyPairSync('ed25519');
const approver = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const spki = (key) => key.export({ type: 'spki', format: 'der' }).toString('base64url');
const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest();
const ISSUER = spki(issuer.publicKey);
const APPROVER_KEYS = { [KEY_ID]: { approver_id: APPROVER, key_class: 'A', public_key: spki(approver.publicKey) } };
/** A receipt from the trusted issuer. Only `human: true` carries a person's approval. */
function receipt({ human = false } = {}) {
    const payload = {
        receipt_id: `rcpt_${crypto.randomUUID()}`,
        subject: 'agent:example',
        created_at: new Date().toISOString(),
        claim: { action_type: ACTION, outcome: 'allow', approver: APPROVER },
    };
    if (human) {
        const context = {
            nonce: crypto.randomUUID(),
            approver: APPROVER,
            decision: 'approved',
            action_hash: `sha256:${sha256(canonicalizeStrictJson({ action_type: ACTION })).toString('hex')}`,
            issued_at: new Date(Date.now() - 1000).toISOString(),
            expires_at: new Date(Date.now() + 300_000).toISOString(),
        };
        const clientData = Buffer.from(JSON.stringify({
            type: 'webauthn.get',
            challenge: sha256(canonicalizeStrictJson(context)).toString('base64url'),
            origin: SCOPE.allowedOrigins[0],
        }));
        const authData = Buffer.concat([sha256(SCOPE.rpId), Buffer.from([0x05, 0, 0, 0, 0])]);
        payload.approver_key_id = KEY_ID;
        payload.signoff = {
            context,
            webauthn: {
                authenticator_data: authData.toString('base64url'),
                client_data_json: clientData.toString('base64url'),
                signature: crypto.sign('sha256', Buffer.concat([authData, sha256(clientData)]), approver.privateKey)
                    .toString('base64url'),
            },
        };
    }
    const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), issuer.privateKey).toString('base64url');
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}
const BASE = { action: ACTION, trustedKeys: [ISSUER], approverKeys: APPROVER_KEYS, ...SCOPE };
const MISSPELLED = [
    'Class-A', 'class-a', 'CLASS_A', 'Class_A', 'classA', 'class_a ', ' class_a', 'A', 'Quorum', 'QUORUM',
    'Software', 'human', 'toString', '', null, true, false, 0, 1, {}, ['class_a'],
];
/** Drive the HTTP middleware once and report whether the protected handler ran. */
function throughMiddleware(options, doc) {
    const seen = { ran: false, status: 200, headers: {}, body: null };
    const res = {
        setHeader(name, value) { seen.headers[name] = value; },
        status(code) { seen.status = code; return res; },
        json(body) { seen.body = body; return res; },
    };
    requireEmiliaReceipt({ ...BASE, ...options })({ headers: {}, body: { emilia_receipt: doc } }, res, () => { seen.ran = true; });
    return seen;
}
for (const name of ['assuranceClass', 'assurance_class']) {
    for (const level of MISSPELLED) {
        test(`REGRESSION: ${name}: ${JSON.stringify(level)} cannot build a guard`, () => {
            const refused = { name: 'TypeError', message: /assurance_class_unknown.*exactly "software", "class_a" or "quorum"/ };
            assert.throws(() => makeReceiptGate({ ...BASE, [name]: level }), refused);
            assert.throws(() => requireEmiliaReceipt({ ...BASE, [name]: level }), refused);
        });
    }
}
test('REGRESSION: an unknown required level is not ok, whatever the receipt or a custom verifier says', () => {
    const machine = receipt();
    const human = receipt({ human: true });
    for (const level of MISSPELLED) {
        for (const doc of [machine, human]) {
            const result = evaluateReceiptAssurance(doc, level, {
                approverKeys: APPROVER_KEYS, ...SCOPE, verifyAssurance: () => ({ ok: true, tier: 'quorum' }),
            });
            assert.equal(result.ok, false, JSON.stringify(level));
            assert.equal(result.reason, 'assurance_class_unknown');
        }
    }
});
test('the exact levels still work: a machine receipt is refused at class_a, a person\'s approval runs once', async () => {
    for (const name of ['assuranceClass', 'assurance_class']) {
        const gate = makeReceiptGate({ ...BASE, [name]: 'class_a' });
        let runs = 0;
        const machine = await gate.run(receipt(), {}, () => { runs += 1; });
        assert.equal(machine.ok, false);
        assert.equal(machine.body.rejected.reason, 'assurance_proof_required');
        assert.equal(machine.body.required.assurance_class, 'class_a', 'the challenge names the level to bring');
        assert.equal(runs, 0);
        const approved = receipt({ human: true });
        assert.equal((await gate.run(approved, {}, () => { runs += 1; })).ok, true);
        const replay = await gate.run(approved, {}, () => { runs += 1; });
        assert.equal(replay.ok, false);
        assert.equal(runs, 1);
        const refused = throughMiddleware({ [name]: 'class_a' }, receipt());
        assert.equal(refused.ran, false);
        assert.equal(refused.body.rejected.reason, 'assurance_proof_required');
        assert.equal(refused.body.required.assurance_class, 'class_a');
        assert.equal(throughMiddleware({ [name]: 'class_a' }, receipt({ human: true })).ran, true);
    }
});
test('leaving the level out keeps the documented software default', async () => {
    assert.equal(requireReceipt.requiredAssuranceClass({}, 'test'), undefined);
    assert.equal(requireReceipt.requiredAssuranceClass(undefined, 'test'), undefined);
    for (const options of [{}, { assuranceClass: undefined }, { assurance_class: undefined }, { assuranceClass: 'software' }]) {
        const gate = makeReceiptGate({ ...BASE, ...options });
        assert.equal((await gate.run(receipt(), {}, () => 'ran')).ok, true, JSON.stringify(options));
        assert.equal(throughMiddleware(options, receipt()).ran, true, JSON.stringify(options));
    }
    assert.equal(evaluateReceiptAssurance(receipt(), undefined).ok, true);
});
test('two option names that disagree cannot build a guard', () => {
    const options = { ...BASE, assuranceClass: 'software', assurance_class: 'quorum' };
    assert.throws(() => makeReceiptGate(options), /assurance_class_conflict/);
    assert.throws(() => requireEmiliaReceipt(options), /assurance_class_conflict/);
    assert.doesNotThrow(() => makeReceiptGate({ ...BASE, assuranceClass: 'class_a', assurance_class: 'class_a' }));
});
