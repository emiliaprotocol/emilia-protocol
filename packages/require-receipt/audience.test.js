// SPDX-License-Identifier: Apache-2.0
// Generated from audience.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// A signature says who issued a receipt. It does not say for whom. An issuer that
// serves several relying parties with one key names the one it means in the signed
// member `audience`, and a receipt counts only where exactly that value is set.
// Every receipt here is genuinely signed by the one issuer that both parties trust.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import * as requireReceipt from './index.js';
// The single-file gate and the edge handler are built from the same source.
import * as singleFile from './dist/emilia-gate.mjs';
import * as edge from './dist/edge.js';
const { canonicalizeStrictJson, pinnedAudience, receiptAudienceRefusal } = requireReceipt;
const ACTION = 'payment.release';
const OURS = 'ep:org:acme:production';
const THEIRS = 'ep:org:mallory:production';
const issuer = crypto.generateKeyPairSync('ed25519');
const trustedKeys = [issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url')];
let serial = 0;
/** A receipt for `audience`. Without an argument it names nobody. */
function receipt(...audience) {
    const payload = {
        receipt_id: `rcpt_${++serial}`,
        created_at: new Date().toISOString(),
        claim: { action_type: ACTION, outcome: 'allow' },
        ...(audience.length > 0 ? { audience: audience[0] } : {}),
    };
    const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), issuer.privateKey).toString('base64url');
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}
// Named, but not as exactly one of ours. Nothing is trimmed, folded or taken apart.
const NOT_OURS = [
    ['another organization', THEIRS],
    ['our organization in another environment', 'ep:org:acme:development'],
    ['our value in another case', 'ep:org:ACME:production'],
    ['our value with a space', `${OURS} `],
    ['our value as a part of a longer one', `${OURS}:x`],
    ['a part of our value', 'ep:org:acme'],
    ['an empty value', ''],
    ['null', null],
    ['a list that has our value', [OURS]],
    ['an object', { value: OURS }],
    ['a number', 7],
    ['true', true],
];
/** Every way of asking, each reduced to: accepted, or the reason for the refusal. */
const CHECKERS = [
    ...[['package', requireReceipt], ['single file', singleFile]].flatMap(([name, source]) => [
        [`${name}: verifyEmiliaReceipt`, async (doc, options) => (source.verifyEmiliaReceipt(doc, { trustedKeys, action: ACTION, ...options }))],
        [`${name}: makeReceiptGate`, async (doc, options) => {
                let ran = false;
                const result = await source.makeReceiptGate({ action: ACTION, trustedKeys, ...options })
                    .run(doc, {}, () => { ran = true; });
                assert.equal(ran, result.ok, 'the effect runs exactly when the receipt is accepted');
                return { ok: result.ok, reason: result.body?.rejected.reason };
            }],
        [`${name}: requireEmiliaReceipt`, async (doc, options) => {
                let answer = { ok: false, reason: 'no answer' };
                const response = {
                    setHeader() { },
                    status: () => ({ json(body) { answer = { ok: false, reason: body.rejected.reason }; } }),
                };
                source.requireEmiliaReceipt({ action: ACTION, trustedKeys, ...options })({ headers: {}, body: { emilia_receipt: doc } }, response, () => { answer = { ok: true }; });
                return answer;
            }],
    ]),
    // A verifier that looks at nothing but the signature, as many hand-written ones do.
    ['edge handler, signature-only verifier', async (doc, options) => {
            const authorize = edge.createReceiptRequiredEdgeHandler({
                action: ACTION,
                actionHash: `sha256:${'a'.repeat(64)}`,
                authorization: { authorization_endpoint: 'https://approve.example.test/v1/approvals', flow: 'EP-APPROVAL-v1' },
                requiredFields: ['amount'],
                verifyReceipt: () => ({ ok: true, receipt_id: doc.payload.receipt_id, action: ACTION }),
                ...options,
            });
            const result = await authorize({
                method: 'POST',
                url: 'https://pay.example.test/release',
                headers: { 'x-emilia-receipt': Buffer.from(JSON.stringify(doc)).toString('base64') },
            });
            return { ok: result.ok, reason: result.body?.rejected.reason };
        }],
    // The same handler, with the verifier of this package behind it.
    ['edge handler, verifyEmiliaReceipt', async (doc, options) => {
            const authorize = edge.createReceiptRequiredEdgeHandler({
                action: ACTION,
                actionHash: `sha256:${'a'.repeat(64)}`,
                authorization: { authorization_endpoint: 'https://approve.example.test/v1/approvals', flow: 'EP-APPROVAL-v1' },
                requiredFields: ['amount'],
                verifyReceipt: (carrier, context) => ({
                    ...requireReceipt.verifyEmiliaReceipt(requireReceipt.parseReceiptCarrier(carrier), {
                        trustedKeys, action: context.action, audience: context.audience,
                    }),
                    action: context.action,
                }),
                ...options,
            });
            const result = await authorize({
                method: 'POST',
                url: 'https://pay.example.test/release',
                headers: { 'x-emilia-receipt': Buffer.from(JSON.stringify(doc)).toString('base64') },
            });
            return { ok: result.ok, reason: result.body?.rejected.reason };
        }],
];
for (const [name, ask] of CHECKERS) {
    test(`${name}: a receipt opens only the gate of the party it names`, async () => {
        // One issuer key, two relying parties. Each is opened by its own receipt only.
        assert.equal((await ask(receipt(OURS), { audience: OURS })).ok, true);
        assert.equal((await ask(receipt(THEIRS), { audience: THEIRS })).ok, true);
        assert.deepEqual(pick(await ask(receipt(THEIRS), { audience: OURS })), { ok: false, reason: 'audience_mismatch' });
        assert.deepEqual(pick(await ask(receipt(OURS), { audience: THEIRS })), { ok: false, reason: 'audience_mismatch' });
    });
    test(`${name}: only the exact value matches`, async () => {
        for (const [what, value] of NOT_OURS) {
            assert.equal((await ask(receipt(value), { audience: OURS })).reason, 'audience_mismatch', what);
            assert.equal((await ask(receipt(value), {})).reason, 'audience_unpinned', what);
        }
    });
    test(`${name}: a receipt that names somebody is refused where no audience is set`, async () => {
        for (const options of [{}, { audience: undefined }, { audience: null }]) {
            assert.equal((await ask(receipt(OURS), options)).reason, 'audience_unpinned');
        }
    });
    test(`${name}: a receipt that names nobody is accepted until an audience is set`, async () => {
        assert.equal((await ask(receipt(), {})).ok, true);
        assert.equal((await ask(receipt(), { audience: OURS })).reason, 'audience_missing');
    });
    test(`${name}: a list accepts each of its values and no other`, async () => {
        const audience = [OURS, 'ep:org:acme:staging'];
        assert.equal((await ask(receipt(OURS), { audience })).ok, true);
        assert.equal((await ask(receipt('ep:org:acme:staging'), { audience })).ok, true);
        assert.equal((await ask(receipt('ep:org:acme:development'), { audience })).reason, 'audience_mismatch');
        assert.equal((await ask(receipt(), { audience })).reason, 'audience_missing');
    });
}
function pick({ ok, reason }) {
    return { ok, reason };
}
test('the audience is read only after the signature', () => {
    const doc = receipt(THEIRS);
    doc.payload.audience = OURS;
    for (const options of [{ audience: OURS }, {}]) {
        assert.equal(requireReceipt.verifyEmiliaReceipt(doc, { trustedKeys, action: ACTION, ...options }).reason, 'untrusted_or_invalid_signature');
    }
});
test('no other option stands in for the audience', async () => {
    const waivers = {
        allowUnrecordedApproval: true,
        allowConsumedApproval: true,
        allowedOutcomes: null,
        maxAgeSec: 0,
        verifyAssurance: () => ({ ok: true, tier: 'quorum' }),
    };
    assert.equal(requireReceipt.verifyEmiliaReceipt(receipt(THEIRS), { trustedKeys, ...waivers }).reason, 'audience_unpinned');
    assert.equal(requireReceipt.verifyEmiliaReceipt(receipt(THEIRS), { trustedKeys, audience: OURS, ...waivers }).reason, 'audience_mismatch');
    // An approval that verifies says who approved, and this gate still asks for whom.
    const gate = requireReceipt.makeReceiptGate({
        action: ACTION, trustedKeys, audience: OURS, assuranceClass: 'quorum', verifyAssurance: waivers.verifyAssurance,
    });
    const refused = await gate.run(receipt(THEIRS), {}, () => assert.fail('the effect must not run'));
    assert.equal(refused.body.rejected.reason, 'audience_mismatch');
    assert.equal((await gate.run(receipt(OURS), {}, () => 'ran')).ok, true);
});
test('a refused receipt is not spent, and the refusal does not tell a stranger our value', async () => {
    const touched = [];
    const store = {
        reserve: async (id) => { touched.push(id); return true; },
        commit: async () => true,
        release: async () => true,
    };
    const gate = requireReceipt.makeReceiptGate({ action: ACTION, trustedKeys, audience: OURS, store });
    const refused = await gate.check(receipt(THEIRS));
    assert.equal(refused.ok, false);
    assert.deepEqual(touched, []);
    assert.equal(JSON.stringify(refused).includes(OURS), false);
    const verdict = requireReceipt.verifyEmiliaReceipt(receipt(THEIRS), { trustedKeys, audience: OURS });
    assert.equal(JSON.stringify(verdict).includes(OURS), false);
});
test('an audience that names nobody stops the program when the guard is built', () => {
    for (const audience of ['', '  ', [], [''], [OURS, ''], [OURS, undefined], [OURS, null], 7, true, {}, { value: OURS }]) {
        const named = { code: 'audience_option_invalid', message: /audience_option_invalid/ };
        for (const source of [requireReceipt, singleFile]) {
            assert.throws(() => source.makeReceiptGate({ action: ACTION, trustedKeys, audience }), named);
            assert.throws(() => source.requireEmiliaReceipt({ action: ACTION, trustedKeys, audience }), named);
            // A plain check has no moment of construction, so it refuses whatever is presented.
            for (const doc of [receipt(OURS), receipt()]) {
                assert.equal(source.verifyEmiliaReceipt(doc, { trustedKeys, action: ACTION, audience }).reason, 'audience_option_invalid');
            }
        }
        assert.throws(() => edge.createReceiptRequiredEdgeHandler({
            action: ACTION,
            actionHash: `sha256:${'a'.repeat(64)}`,
            authorization: { authorization_endpoint: 'https://approve.example.test/v1/approvals', flow: 'EP-APPROVAL-v1' },
            requiredFields: ['amount'],
            verifyReceipt: () => ({ ok: true }),
            audience,
        }), named);
    }
});
test('changing the list later does not change a guard that was built with it', async () => {
    const audience = [OURS];
    const gate = requireReceipt.makeReceiptGate({ action: ACTION, trustedKeys, audience });
    audience.push(THEIRS);
    assert.equal((await gate.check(receipt(THEIRS))).body.rejected.reason, 'audience_mismatch');
    const pinned = pinnedAudience({ audience: [OURS] }, 'test');
    assert.throws(() => { pinned.push(THEIRS); });
});
test('receiptAudienceRefusal gives a custom verifier the same answers', () => {
    for (const refusal of [receiptAudienceRefusal, edge.receiptAudienceRefusal, singleFile.receiptAudienceRefusal]) {
        assert.equal(refusal({ audience: OURS }, OURS), null);
        assert.equal(refusal({ audience: OURS }, [THEIRS, OURS]), null);
        assert.equal(refusal({}), null);
        assert.equal(refusal({ audience: THEIRS }, OURS)?.reason, 'audience_mismatch');
        assert.equal(refusal({ audience: OURS })?.reason, 'audience_unpinned');
        assert.equal(refusal({}, OURS)?.reason, 'audience_missing');
        assert.equal(refusal({ audience: '' }, '')?.reason, 'audience_option_invalid');
        // What it cannot read names nobody it knows. An inherited member still counts as named.
        for (const payload of [null, undefined, 'text', []]) {
            assert.equal(refusal(payload, OURS)?.reason, 'audience_missing');
        }
        assert.equal(refusal(Object.create({ audience: THEIRS }))?.reason, 'audience_unpinned');
    }
});
