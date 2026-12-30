// SPDX-License-Identifier: Apache-2.0
// Generated from observed-action.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// What the executor is about to do, compared with what the receipt signs.
//
// Where a signed field is read. An issuer writes the facts into the claim, or signs the
// action as one object, claim.canonical_action. Both count, by one rule.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { approvalActionHash, verifyEmiliaReceipt } from '@emilia-protocol/require-receipt';
import { canonicalize, createGate, hashCanonical, verifyExecutionBinding } from './index.js';
const issuer = crypto.generateKeyPairSync('ed25519');
const ISSUER = issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
const WIRE = { action_type: 'payment.release', amount: 40, currency: 'USD', destination: 'acct_1' };
const TYPE = { action_type: WIRE.action_type };
const TOOL = { protocol: 'mcp', tool: 'wire' };
/** A receipt that signs exactly these members of a claim, and these beside it. */
function receipt(claim, beside = {}) {
    const payload = {
        receipt_id: crypto.randomUUID(), subject: 'agent:finance', created_at: new Date().toISOString(),
        claim: { ...TYPE, outcome: 'allow', ...claim }, ...beside,
    };
    const value = crypto.sign(null, Buffer.from(canonicalize(payload)), issuer.privateKey).toString('base64url');
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}
/** A gate whose manifest lists these facts for the tool. */
const gateFor = (fields) => createGate({
    trustedKeys: [ISSUER],
    allowEphemeralStore: true,
    manifest: {
        '@version': 'EP-ACTION-RISK-MANIFEST-v0.1',
        actions: [{
                id: 'wire', ...TYPE, match: TOOL, receipt_required: true, risk: 'high', assurance_class: 'software',
                execution_binding: { required_fields: fields },
            }],
    },
});
const LISTED = Object.keys(WIRE);
/** Run one wire. Says `paid`, or what Gate says about the fields, or else its code. */
async function wire(fields, input) {
    let paid = 0;
    const out = await gateFor(fields).run({ selector: TOOL, ...input }, async () => { paid += 1; });
    assert.equal(paid, out.ok ? 1 : 0, 'the wire runs exactly when it is accepted');
    if (out.ok)
        return 'paid';
    if (out.authorization.detail)
        assert.equal(out.authorization.reason, 'execution_binding_failed');
    return out.authorization.detail ?? out.authorization.reason;
}
const digest = (action) => approvalActionHash(action);
const signedAs = (action, claim = {}) => ({ canonical_action: action, action_hash: digest(action), ...claim });
const { destination: _destination, ...WITHOUT_DESTINATION } = WIRE;
test('the facts count where the issuer signed them: in the claim, in canonical_action, or in both alike', async () => {
    for (const [label, claim] of [
        ['in the claim', WIRE],
        ['in canonical_action', signedAs(WIRE)],
        ['in canonical_action, with a digest without sha256:', signedAs(WIRE, { action_hash: digest(WIRE).slice(7) })],
        ['in canonical_action, with a digest in capitals', signedAs(WIRE, { action_hash: digest(WIRE).slice(7).toUpperCase() })],
        ['in both alike', { ...WIRE, ...signedAs(WIRE) }],
        ['some here and some there', { ...signedAs(WITHOUT_DESTINATION), destination: WIRE.destination }],
    ]) {
        for (const fields of [LISTED]) {
            assert.equal(await wire(fields, { receipt: receipt(claim), observedAction: WIRE }), 'paid', label);
            assert.equal(await wire(fields, { receipt: receipt(claim), observedAction: { ...WIRE, amount: 41 } }), 'different in observedAction and in the receipt: "amount"', label);
        }
    }
});
test('a canonical_action that is not bound to the claim supplies nothing', async () => {
    const MANY = { ...WIRE, ...Object.fromEntries(Array.from({ length: 64 }, (_, n) => [`m${n}`, n])) };
    const unread = (why, fields = '"amount", "currency", "destination"') => (`not signed by the receipt (claim.canonical_action does not count: ${why}): ${fields}`);
    for (const [label, claim, said] of [
        ['the digest of another action', signedAs(WIRE, { action_hash: digest({ ...WIRE, amount: 41 }) }), unread('claim.action_hash is not its digest')],
        ['no digest', { canonical_action: WIRE }, unread('claim.action_hash is not its digest')],
        ['a digest that is not text', signedAs(WIRE, { action_hash: [digest(WIRE)] }), unread('claim.action_hash is not its digest')],
        ['a digest with something behind it', signedAs(WIRE, { action_hash: `${digest(WIRE)} ` }), unread('claim.action_hash is not its digest')],
        ['a list', { canonical_action: [WIRE], action_hash: digest([WIRE]) }, unread('it is not an object')],
        ['nothing', { canonical_action: null, action_hash: digest(null) }, unread('it is not an object')],
        ['more members than require-receipt reads', { canonical_action: MANY, action_hash: `sha256:${hashCanonical(MANY)}` }, unread('it has no digest in the form issuers use')],
    ]) {
        for (const fields of [LISTED]) {
            assert.equal(await wire(fields, { receipt: receipt(claim), observedAction: WIRE }), said, label);
        }
    }
});
test('it is the rule by which require-receipt reads requiredFields', async () => {
    const { amount, ...rest } = WIRE;
    for (const [label, claim] of [
        ['bound', signedAs(WIRE)],
        ['bound, digest in capitals', signedAs(WIRE, { action_hash: digest(WIRE).slice(7).toUpperCase() })],
        ['prefix in capitals', signedAs(WIRE, { action_hash: digest(WIRE).toUpperCase() })],
        ['prefix twice', signedAs(WIRE, { action_hash: `sha256:${digest(WIRE)}` })],
        ['another digest', signedAs(WIRE, { action_hash: digest(rest) })],
        ['no digest', { canonical_action: WIRE }],
        ['no action', { action_hash: digest(WIRE) }],
        ['a list', { canonical_action: [WIRE], action_hash: digest([WIRE]) }],
        ['the field is missing', signedAs(rest)],
        ['the field is further inside', signedAs({ ...rest, details: { amount } })],
    ]) {
        const document = receipt(claim);
        const there = verifyEmiliaReceipt(document, { trustedKeys: [ISSUER], requiredFields: ['amount'] });
        assert.equal((await wire(['amount'], { receipt: document, observedAction: WIRE })) === 'paid', there.ok, `${label}: ${there.reason}`);
    }
});
test('the facts of another action type never stand in for this one', async () => {
    const refund = signedAs({ ...WIRE, action_type: 'payment.refund' });
    for (const fields of [LISTED]) {
        assert.equal(await wire(fields, { receipt: receipt(refund), observedAction: WIRE }), 'not signed by the receipt (claim.canonical_action does not count: claim.action_type names another action type): '
            + '"amount", "currency", "destination"; signed twice with different values, in claim and in claim.canonical_action: "action_type"');
    }
    assert.match(await wire(['amount'], { receipt: receipt(refund), observedAction: WIRE }), /names another action type\): "amount"$/);
    const { action_type: _type, ...unnamed } = WIRE;
    assert.match(await wire(['amount'], { receipt: receipt(signedAs(unnamed)), observedAction: WIRE }), /names another action type\): "amount"$/);
});
test('a field that is signed twice with different values is refused, whichever of the two happens', async () => {
    const twice = 'signed twice with different values, in claim and in claim.canonical_action: "amount"';
    for (const [label, claim] of [
        ['another amount in the claim', { ...signedAs(WIRE), amount: 41 }],
        ['the same digits as text', { ...signedAs(WIRE), amount: '40' }],
        ['no amount in the claim', { ...signedAs(WIRE), amount: null }],
        ['no amount in the action', { ...signedAs({ ...WIRE, amount: null }), amount: 40 }],
        ['also when the digest does not fit', { ...signedAs(WIRE), amount: 41, currency: 'USD', destination: 'acct_1', action_hash: 'sha256:0' }],
    ]) {
        for (const amount of [40, 41]) {
            for (const fields of [LISTED]) {
                assert.equal(await wire(fields, { receipt: receipt(claim), observedAction: { ...WIRE, amount } }), twice, `${label}, ${amount}`);
            }
        }
    }
});
test('a field further inside, or beside the claim, is not signed', async () => {
    const { amount, ...rest } = WIRE;
    for (const [label, claim, beside] of [
        ['inside canonical_action', signedAs({ ...rest, details: { amount } }), {}],
        ['inside another member of the claim', { ...signedAs(rest), context: { amount }, source_receipt_action: { amount } }, {}],
        ['inside a list', signedAs({ ...rest, items: [{ amount }] }), {}],
        ['beside the claim', signedAs(rest), { amount, canonical_action: WIRE }],
        ['under a longer name', signedAs({ ...rest, 'details.amount': amount, ' amount': amount, Amount: amount }), {}],
    ]) {
        for (const fields of [LISTED]) {
            assert.equal(await wire(fields, { receipt: receipt(claim, beside), observedAction: WIRE }), 'not signed by the receipt: "amount"', label);
        }
    }
});
test('a getter, a hidden member and a prototype supply no field on either side', () => {
    const requirement = { execution_binding: { required_fields: ['amount'] } };
    const signed = (claim) => ({ payload: { claim } });
    const hidden = (value, owner = {}) => Object.defineProperty(owner, 'amount', { value, enumerable: false });
    const getter = (owner = {}) => Object.defineProperty(owner, 'amount', { get: () => 40, enumerable: true });
    const bound = { ...TYPE, ...signedAs(WIRE) };
    const observedAction = { amount: 40 };
    const ask = (claim, observed = observedAction) => ([requirement].map((list) => verifyExecutionBinding({ requirement: list, receipt: signed(claim), observedAction: observed })));
    for (const result of ask(bound))
        assert.equal(result.ok, true, 'the premise');
    // Unreadable in the claim is not the same as absent: canonical_action does not step in.
    for (const claim of [getter({ ...bound }), hidden(40, { ...bound })]) {
        for (const result of ask(claim))
            assert.deepEqual([result.ok, result.invalid_signed_fields], [false, ['amount']]);
    }
    const { canonical_action: _action, ...withoutAction } = bound;
    const actionBehindGetter = Object.defineProperty({ ...withoutAction }, 'canonical_action', { get: () => WIRE, enumerable: true });
    for (const result of ask(actionBehindGetter))
        assert.deepEqual([result.ok, result.invalid_signed_fields], [false, ['amount']]);
    const unnamed = { ...TYPE, currency: 'USD', destination: 'acct_1' };
    for (const action of [getter({ ...unnamed }), hidden(40, { ...unnamed })]) {
        for (const result of ask({ ...TYPE, canonical_action: action, action_hash: digest(WIRE) }))
            assert.equal(result.ok, false);
    }
    for (const inherits of [Object.create({ amount: 40 }), Object.create(bound)]) {
        for (const result of ask(inherits))
            assert.equal(result.ok, false);
    }
    for (const observed of [getter(), hidden(40), Object.create({ amount: 40 }), Object.create({ amount: 40 }, { other: { value: 1, enumerable: true } })]) {
        for (const result of ask(bound, observed))
            assert.equal(result.ok, false);
    }
    Object.prototype.amount = 40;
    try {
        for (const result of ask(TYPE))
            assert.deepEqual([result.ok, result.missing_signed_fields], [false, ['amount']]);
        const [byList] = ask(bound, { currency: 'USD' });
        assert.deepEqual([byList.ok, byList.missing_observed_fields], [false, ['amount']]);
    }
    finally {
        delete Object.prototype.amount;
    }
});
test('an observation signs nothing: a canonical_action of its own is one more fact, and the list does not name it', async () => {
    const observedAction = { ...WIRE, canonical_action: { ...WIRE, amount: 41 } };
    const out = await gateFor(LISTED).run({ selector: TOOL, receipt: receipt(WIRE), observedAction }, async () => 'paid');
    assert.equal(out.packet.verdict, 'rely', 'authorized by the list, and recorded by the list');
});
