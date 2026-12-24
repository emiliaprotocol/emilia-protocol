// SPDX-License-Identifier: Apache-2.0
// Generated from approval-binding.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// A valid human signature is not an approval of whatever it is attached to.
// Every case here carries a GENUINE device signature under a pinned key.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { approvalActionHash, canonicalizeStrictJson, evaluateReceiptAssurance, makeReceiptGate, verifyApprovalBinding, } from './index.js';
const RP_ID = 'bank.example';
const ORIGIN = 'https://bank.example';
const sha256 = (value) => crypto.createHash('sha256').update(value).digest();
const spki = (key) => key.export({ type: 'spki', format: 'der' }).toString('base64url');
const issuer = crypto.generateKeyPairSync('ed25519');
const alice = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const options = {
    rpId: RP_ID,
    allowedOrigins: [ORIGIN],
    approverKeys: { k1: { public_key: spki(alice.publicKey), key_class: 'A', approver_id: 'alice' } },
};
const WIRE = { action_type: 'payment.release:acct_ok:100' };
function context(actionHash, overrides = {}) {
    return {
        approver: 'alice', action_hash: actionHash, decision: 'approved',
        issued_at: new Date(Date.now() - 1000).toISOString(),
        expires_at: new Date(Date.now() + 5 * 60_000).toISOString(),
        ...overrides,
    };
}
function sign(ctx) {
    const clientData = Buffer.from(JSON.stringify({
        type: 'webauthn.get', challenge: sha256(canonicalizeStrictJson(ctx)).toString('base64url'),
        origin: ORIGIN, crossOrigin: false,
    }));
    const authData = Buffer.concat([sha256(RP_ID), Buffer.from([5, 0, 0, 0, 1])]);
    return {
        context: ctx,
        webauthn: {
            authenticator_data: authData.toString('base64url'),
            client_data_json: clientData.toString('base64url'),
            signature: crypto.sign('sha256', Buffer.concat([authData, sha256(clientData)]), alice.privateKey).toString('base64url'),
        },
    };
}
let serial = 0;
function receipt(claim, ctx) {
    const payload = {
        receipt_id: `rcpt_${++serial}`, subject: 'agent', created_at: new Date().toISOString(),
        claim: { outcome: 'allow_with_signoff', approver: 'alice', ...claim },
        approver_key_id: 'k1', signoff: sign(ctx),
    };
    const value = crypto.sign(null, Buffer.from(canonicalizeStrictJson(payload)), issuer.privateKey).toString('base64url');
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}
async function attempt(claim, ctx) {
    let effects = 0;
    const gate = makeReceiptGate({
        action: 'payment.release', trustedKeys: [spki(issuer.publicKey)], assuranceClass: 'class_a', ...options,
    });
    const out = await gate.run(receipt(claim, ctx), { target: 'acct_ok:100' }, () => { effects += 1; });
    return { ok: out.ok, effects, reason: out.body?.rejected?.reason ?? null };
}
test('an approval of the exact action runs once', async () => {
    assert.deepEqual(await attempt(WIRE, context(approvalActionHash(WIRE))), { ok: true, effects: 1, reason: null });
});
test('REGRESSION: an approval of another action cannot be attached by naming its digest', async () => {
    const other = `sha256:${'a'.repeat(64)}`;
    assert.deepEqual(await attempt({ ...WIRE, source_receipt_action_hash: other }, context(other)), { ok: false, effects: 0, reason: 'assurance_action_mismatch' });
    assert.deepEqual(await attempt(WIRE, context(other)), { ok: false, effects: 0, reason: 'assurance_action_mismatch' });
});
test('REGRESSION: an expired approval cannot run, however fresh the receipt around it', async () => {
    const old = context(approvalActionHash(WIRE), {
        issued_at: '2024-01-01T00:00:00Z', expires_at: '2024-01-01T00:05:00Z',
    });
    assert.deepEqual(await attempt(WIRE, old), { ok: false, effects: 0, reason: 'assurance_approval_expired' });
});
test('an approval without a usable signed window is refused', async () => {
    const hash = approvalActionHash(WIRE);
    for (const overrides of [
        { expires_at: undefined }, { issued_at: undefined }, { expires_at: 'soon' }, { expires_at: 9e15 },
        { issued_at: new Date(Date.now() + 60_000).toISOString(), expires_at: new Date(Date.now() + 1000).toISOString() },
    ]) {
        const ctx = Object.fromEntries(Object.entries(context(hash, overrides)).filter(([, v]) => v !== undefined));
        assert.equal((await attempt(WIRE, ctx)).reason, 'assurance_approval_window_invalid');
    }
    const future = context(hash, {
        issued_at: new Date(Date.now() + 10 * 60_000).toISOString(), expires_at: new Date(Date.now() + 20 * 60_000).toISOString(),
    });
    assert.equal((await attempt(WIRE, future)).reason, 'assurance_approval_not_yet_valid');
});
test('material the human did not sign cannot ride along in the claim', async () => {
    const hash = approvalActionHash(WIRE);
    assert.equal((await attempt({ ...WIRE, amount: 999999 }, context(hash))).reason, 'assurance_action_mismatch');
    const exact = { ...WIRE, amount: 100 };
    const claim = { ...WIRE, canonical_action: exact, action_hash: approvalActionHash(exact) };
    assert.equal((await attempt(claim, context(approvalActionHash(exact)))).ok, true);
    assert.equal((await attempt({ ...claim, amount: 999999 }, context(approvalActionHash(exact)))).reason, 'assurance_action_mismatch', 'a claim may not restate a signed member with another value');
    assert.equal((await attempt({ ...claim, action_hash: hash }, context(approvalActionHash(exact)))).reason, 'assurance_action_mismatch');
});
test('a source action counts only when it recomputes and restates the exact payment', () => {
    const exact = {
        action_type: 'payment.release', amount_usd: 5, currency: 'USD', payment_instruction_id: 'pi_1',
        counterparty_name: 'Shop', beneficiary_account_hash: 'sha256:ok', action_caid: 'caid_1',
    };
    const build = (sourceChange = {}, claimChange = {}) => {
        const source = {
            action_type: 'large_payment_release', amount: 5, currency: 'USD', target_resource_id: 'pi_1',
            counterparty_name: 'Shop', payment_destination_hash: 'sha256:ok', action_caid: 'caid_1',
            acquisition_scope: { action_hash: approvalActionHash(exact) }, ...sourceChange,
        };
        const digest = approvalActionHash(source);
        return verifyApprovalBinding(context(digest), {
            action_type: 'payment.release', approver: 'alice', canonical_action: exact,
            action_hash: approvalActionHash(exact), source_receipt_action_hash: digest,
            source_receipt_action: source, ...claimChange,
        });
    };
    const refused = { ok: false, reason: 'assurance_action_mismatch' };
    assert.equal(build().ok, true);
    // The human saw $1; the scope digest names a $5 action.
    assert.deepEqual(build({ amount: 1 }), refused);
    assert.deepEqual(build({ payment_destination_hash: 'sha256:other' }), refused);
    assert.deepEqual(build({ action_type: 'record.delete' }), refused);
    assert.deepEqual(build({ acquisition_scope: { action_hash: `sha256:${'0'.repeat(64)}` } }), refused);
    assert.deepEqual(build({ acquisition_scope: null }), refused);
    assert.deepEqual(build({}, { source_receipt_action: undefined }), refused);
    assert.deepEqual(build({}, { approver: 'mallory' }), refused);
    assert.deepEqual(build({}, { source_receipt_action_hash: `sha256:${'0'.repeat(64)}` }), refused);
});
test('required fields must be among the members the human signed', () => {
    const claim = { ...WIRE, approver: 'alice', outcome: 'allow_with_signoff' };
    const ctx = context(approvalActionHash(WIRE));
    assert.equal(verifyApprovalBinding(ctx, claim, { requiredFields: ['action_type'] }).ok, true);
    assert.deepEqual(verifyApprovalBinding(ctx, claim, { requiredFields: ['action_type', 'amount'] }), { ok: false, reason: 'assurance_action_mismatch' });
});
test('a clock that is not a clock fails closed', () => {
    const doc = receipt(WIRE, context(approvalActionHash(WIRE)));
    assert.equal(evaluateReceiptAssurance(doc, 'class_a', options).ok, true);
    for (const now of [() => Number.NaN, 0, 'now', null]) {
        assert.equal(evaluateReceiptAssurance(doc, 'class_a', { ...options, now }).reason, 'assurance_approval_window_invalid');
    }
});
test('REGRESSION: one approval re-wrapped under a new receipt id is spent only once', async () => {
    const gate = makeReceiptGate({
        action: 'payment.release', trustedKeys: [spki(issuer.publicKey)], assuranceClass: 'class_a', ...options,
    });
    const ctx = context(approvalActionHash(WIRE));
    const at = { target: 'acct_ok:100' };
    let effects = 0;
    // Released before the effect: the same approval is still usable.
    const held = await gate.check(receipt(WIRE, ctx), at);
    assert.equal(held.ok, true);
    const blocked = await gate.check(receipt(WIRE, ctx), at);
    assert.equal(blocked.body.rejected.reason, 'replay_refused');
    await gate.release(held.receiptId);
    assert.equal((await gate.run(receipt(WIRE, ctx), at, () => { effects += 1; })).ok, true);
    const again = await gate.run(receipt(WIRE, ctx), at, () => { effects += 1; });
    assert.equal(again.ok, false);
    assert.equal(again.body.rejected.reason, 'replay_refused');
    assert.equal(effects, 1);
    // A second, separate approval of the same action is its own authority.
    assert.equal((await gate.run(receipt(WIRE, context(approvalActionHash(WIRE), { nonce: 'n2' })), at, () => { effects += 1; })).ok, true);
});
