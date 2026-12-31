// SPDX-License-Identifier: Apache-2.0
// Generated from hosted-approval.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// Approvals of the EMILIA hosted service at the Gate. The service signs the facts of a
// payment as one object, claim.canonical_action, and Gate looked for them in the claim
// itself. So a genuine approval was refused for the very payment it was given for.
//
// fixtures/hosted-approvals.json holds documents that the service's own route code
// signed, with keys made for one run. tests/gate-hosted-approval.test.ts in the
// repository writes the file and checks that the service still signs such documents.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createDefaultActionControlManifest, createDefaultActionRiskManifest, createGate, createTrustedActionFirewall, MemoryConsumptionStore, } from './index.js';
import { gateMcpTool } from './mcp.js';
const HOSTED = JSON.parse(readFileSync(new URL('./fixtures/hosted-approvals.json', import.meta.url), 'utf8'));
const APPROVAL = HOSTED.acme.receipt;
const ACTION = APPROVAL.payload.claim.canonical_action;
const TOOL = { protocol: 'mcp', tool: 'release_payment' };
/** Twenty seconds after the approval was asked for: it is fresh, and the person has answered. */
const now = () => Date.parse(APPROVAL.payload.created_at) + 20_000;
/** What the customer `acme` pins, with the values the hosted service gives. */
const trust = () => ({
    trustedKeys: [HOSTED.issuer_public_key],
    audience: HOSTED.acme.audience,
    approverKeys: {
        [HOSTED.acme.approver.credential_id]: {
            approver_id: HOSTED.acme.approver.approver_id, key_class: 'A', public_key: HOSTED.acme.approver.public_key_spki,
        },
    },
    rpId: HOSTED.rp.rp_id,
    allowedOrigins: [HOSTED.rp.origin],
    allowEphemeralStore: true,
    now,
});
const LISTED = ['action_type', 'amount_usd', 'currency', 'payment_instruction_id', 'beneficiary_account_hash'];
const listed = Object.fromEntries(LISTED.map((field) => [field, ACTION[field]]));
const EXPRESS = { protocol: 'http', method: 'POST', path: '/payments' };
const expressManifest = () => createDefaultActionRiskManifest({
    extraActions: [{
            id: 'payments.http_release', action_type: 'payment.release', risk: 'critical', receipt_required: true, assurance_class: 'class_a',
            match: EXPRESS, execution_binding: { required_fields: LISTED },
        }],
});
/** Try to release a payment once. Says `paid` or the reason, and in `detail` what Gate says about the fields. */
async function attempt(options, input) {
    let paid = 0;
    const gate = createTrustedActionFirewall({ ...trust(), ...options });
    const out = await gate.run({ selector: TOOL, receipt: APPROVAL, ...input }, async () => { paid += 1; });
    assert.equal(paid, out.ok ? 1 : 0, 'the payment runs exactly when the approval is accepted');
    if (out.ok)
        return { said: 'paid', packet: out.packet };
    assert.equal(out.body.detail, out.authorization.reason, 'the code stays what programs compare');
    assert.equal(out.body.rejected?.detail, out.authorization.detail);
    return { said: out.authorization.reason, detail: out.authorization.detail };
}
const CHANGES = [
    ['another amount', { amount_usd: ACTION.amount_usd + 1 }],
    ['another currency', { currency: 'EUR' }],
    ['another payee', { beneficiary_account_hash: `sha256:${'b'.repeat(64)}` }],
    ['another instruction', { payment_instruction_id: 'pi_124' }],
];
test('the premise: the service signs the payment only as claim.canonical_action', () => {
    assert.equal(APPROVAL.payload.profile, 'EP-APPROVAL-v1');
    for (const field of LISTED.slice(1))
        assert.equal(Object.hasOwn(APPROVAL.payload.claim, field), false, field);
    assert.equal(HOSTED.mallory.receipt.payload.claim.canonical_action.amount_usd, ACTION.amount_usd);
});
for (const [name, options, selector] of [
    ['the default manifest', {}, TOOL],
    ['the README\'s Express manifest', { manifest: expressManifest() }, EXPRESS],
]) {
    test(`${name} accepts a hosted approval for exactly its payment and refuses every other`, async () => {
        const paid = await attempt(options, { selector, observedAction: listed });
        assert.equal(paid.said, 'paid');
        assert.equal(paid.packet.verdict, 'rely');
        // What the approval does not sign and the manifest does not list is not compared, as before.
        assert.equal((await attempt(options, { selector, observedAction: { ...listed, memo: 'rush' } })).said, 'paid');
        // The manifest does not list the name of the payee, but the person read it.
        assert.equal((await attempt(options, { selector, observedAction: { ...listed, counterparty_name: ACTION.counterparty_name } })).said, 'paid');
        const renamed = await attempt(options, { selector, observedAction: { ...listed, counterparty_name: 'Mallory Ltd' } });
        assert.equal(renamed.detail, 'different in observedAction and in the receipt: "counterparty_name"', 'REGRESSION: another payee by name');
        for (const [label, change] of CHANGES) {
            const refused = await attempt(options, { selector, observedAction: { ...listed, ...change } });
            assert.equal(refused.said, 'execution_binding_failed', label);
            assert.equal(refused.detail, `different in observedAction and in the receipt: "${Object.keys(change)[0]}"`);
        }
        const { currency: _currency, ...without } = listed;
        assert.equal((await attempt(options, { selector, observedAction: without })).detail, 'not given by observedAction: "currency"');
        assert.match((await attempt(options, { selector })).detail, /^not given by observedAction: "action_type", "amount_usd"/);
        assert.equal((await attempt(options, { selector, observedAction: listed, receipt: HOSTED.mallory.receipt })).said, 'receipt_rejected:audience_mismatch', 'the approval of another customer for the same payment');
    });
}
test('an action-control manifest takes the whole approved action, and names what is missing from it', async () => {
    const options = { manifest: createDefaultActionControlManifest() };
    assert.equal((await attempt(options, { observedAction: { ...ACTION } })).said, 'paid');
    const partial = await attempt(options, { observedAction: listed });
    assert.equal(partial.said, 'receipt_rejected:action_hash_mismatch');
    assert.equal(partial.detail, 'observedAction must be the whole action that was approved; not given by observedAction: "counterparty_name", "action_caid"');
    const more = await attempt(options, { observedAction: { ...ACTION, memo: 'rush' } });
    assert.equal(more.detail, 'observedAction must be the whole action that was approved; not signed by the receipt: "memo"');
    for (const [label, change] of CHANGES) {
        const refused = await attempt(options, { observedAction: { ...ACTION, ...change } });
        assert.equal(refused.said, 'receipt_rejected:action_hash_mismatch', label);
        assert.match(refused.detail, new RegExp(`different in observedAction and in the receipt: "${Object.keys(change)[0]}"$`));
    }
    const fraction = await attempt(options, { observedAction: { ...ACTION, amount_usd: 19.99 } });
    assert.equal(fraction.said, 'observed_action_invalid');
    assert.equal(fraction.detail, 'not plain JSON data in observedAction (numbers must be whole): "amount_usd"');
    assert.equal((await attempt(options, { observedAction: { ...ACTION }, receipt: HOSTED.mallory.receipt })).said, 'receipt_rejected:audience_mismatch');
});
test('an approval counts for five minutes after the person began to approve, and a refusal says that it expired', async () => {
    const { issued_at: began, expires_at: ends } = APPROVAL.payload.signoff.context;
    assert.equal(Date.parse(ends) - Date.parse(began), 300_000, 'the service signs these five minutes');
    const input = { observedAction: listed };
    assert.equal((await attempt({ now: () => Date.parse(ends) - 1 }, input)).said, 'paid');
    const late = { now: () => Date.parse(ends) };
    assert.deepEqual(await attempt(late, input), { said: 'assurance_too_low', detail: 'assurance_approval_expired' });
    // maxAgeSec does not lengthen them.
    assert.equal((await attempt({ ...late, maxAgeSec: 86_400 }, input)).detail, 'assurance_approval_expired');
    const words = 'assurance_too_low: assurance_approval_expired';
    const options = { ...trust(), ...late };
    const guarded = createTrustedActionFirewall(options).guard(async () => 'paid', { selector: TOOL, receipt: APPROVAL, observedAction: listed });
    await assert.rejects(guarded(), { message: `EMILIA Gate refused (${words})` });
    const tool = gateMcpTool(createTrustedActionFirewall(options), { tool: 'release_payment', observedAction: () => listed }, async () => ({}));
    assert.match((await tool({ _emilia_receipt: APPROVAL })).content[0].text, /assurance_too_low \(assurance_approval_expired\)/);
});
test('REGRESSION: an action-control manifest also compares the whole action again right before the payment', async () => {
    // The name is in the approved action and not on the list of fields.
    for (const manifest of [undefined, createDefaultActionControlManifest()]) {
        const live = { ...ACTION };
        class EditedMeanwhile extends MemoryConsumptionStore {
            async reserve(key) { live.counterparty_name = 'Mallory Ltd'; return super.reserve(key); }
        }
        const gate = createTrustedActionFirewall({ ...trust(), manifest, store: new EditedMeanwhile() });
        const out = await gate.run({ selector: TOOL, receipt: APPROVAL, observedAction: live }, async () => 'paid');
        assert.deepEqual([out.ok, out.authorization.reason], [false, 'observed_action_changed']);
    }
});
test('the approval runs its payment once, however it is presented', async () => {
    const gate = createTrustedActionFirewall(trust());
    assert.equal((await gate.run({ selector: TOOL, receipt: APPROVAL, observedAction: listed }, async () => 'paid')).result, 'paid');
    const again = await gate.run({ selector: TOOL, receipt: APPROVAL, observedAction: listed }, async () => 'paid');
    assert.equal(again.authorization.reason, 'replay_refused');
});
test('a gate without a manifest compares a hosted approval with every fact it is given', async () => {
    const run = async (input) => {
        let paid = 0;
        const gate = createGate(trust());
        const out = await gate.run({ selector: { action_type: 'payment.release' }, receipt: APPROVAL, ...input }, async () => { paid += 1; });
        assert.equal(paid, out.ok ? 1 : 0);
        return out.ok ? 'paid' : out.body.rejected?.detail ?? out.authorization.reason;
    };
    assert.equal(await run({ observedAction: { ...ACTION } }), 'paid');
    assert.equal(await run({ observedAction: listed }), 'paid');
    for (const [label, change] of CHANGES) {
        assert.equal(await run({ observedAction: { ...listed, ...change } }), `different in observedAction and in the receipt: "${Object.keys(change)[0]}"`, `REGRESSION: ${label}`);
    }
    assert.equal(await run({ observedAction: { ...listed, memo: 'rush' } }), 'not signed by the receipt: "memo"');
    assert.equal(await run({ observedAction: {} }), 'observedAction is empty, so nothing can be compared');
    assert.equal(await run({ observedAction: listed, receipt: HOSTED.mallory.receipt }), 'receipt_rejected:audience_mismatch');
    assert.equal(await run({}), 'paid', 'without observedAction only the action type is compared');
});
test('the other receipt of the service, a trust receipt, is read by the same rule', async () => {
    const receipt = HOSTED.trust_receipt;
    const signed = receipt.payload.claim.canonical_action;
    assert.match(receipt.payload.claim.action_hash, /^[0-9a-f]{64}$/, 'here the digest has no sha256: in front');
    const fields = ['action_type', 'amount', 'currency', 'target_resource_id', 'payment_destination_hash'];
    const selector = { protocol: 'mcp', tool: 'send_wire' };
    const manifest = createDefaultActionRiskManifest({
        extraActions: [{
                id: 'wires.send', action_type: 'large_payment_release', risk: 'high', receipt_required: true, assurance_class: 'software',
                match: selector, execution_binding: { required_fields: fields },
            }],
    });
    const observedAction = Object.fromEntries(fields.map((field) => [field, signed[field]]));
    assert.equal((await attempt({ manifest }, { selector, receipt, observedAction })).said, 'paid');
    const refused = await attempt({ manifest }, { selector, receipt, observedAction: { ...observedAction, amount: 82_001 } });
    assert.equal(refused.detail, 'different in observedAction and in the receipt: "amount"');
});
/** The approval as text, with a second member of the same name put in front of the first. */
function withDuplicate(member, value) {
    const text = JSON.stringify(APPROVAL);
    const at = text.indexOf(`"${member}":`, text.indexOf('"canonical_action":'));
    assert.notEqual(at, -1);
    return `${text.slice(0, at)}"${member}":${JSON.stringify(value)},${text.slice(at)}`;
}
test('a receipt with a duplicate name opens nothing, in a header or in a tool call', async () => {
    const carriers = [
        ['the document as signed', JSON.stringify(APPROVAL), true],
        ['a second amount', withDuplicate('amount_usd', 1), false],
        ['the same amount twice', withDuplicate('amount_usd', ACTION.amount_usd), false],
        ['a second digest', withDuplicate('action_hash', `sha256:${'0'.repeat(64)}`), false],
    ];
    for (const [label, text, opens] of carriers) {
        const carried = Buffer.from(text).toString('base64');
        let paid = 0;
        const gate = createTrustedActionFirewall({ ...trust(), manifest: expressManifest() });
        const handler = gate.route(async () => { paid += 1; }, { selector: EXPRESS, observedAction: () => listed });
        const res = { setHeader() { }, status() { return res; }, json() { return res; } };
        await handler({ headers: { 'x-emilia-receipt': carried }, body: {} }, res);
        assert.equal(paid, opens ? 1 : 0, `header: ${label}`);
        const tool = gateMcpTool(createTrustedActionFirewall(trust()), {
            tool: 'release_payment', observedAction: () => listed,
        }, async () => { paid += 1; return {}; });
        await tool({ _emilia_receipt_b64: carried });
        assert.equal(paid, opens ? 2 : 0, `tool call: ${label}`);
    }
});
test('whoever reads a refusal learns which field it is about, in every wrapper', async () => {
    const words = 'execution_binding_failed: different in observedAction and in the receipt: "amount_usd"';
    const observedAction = { ...listed, amount_usd: 1 };
    const guarded = createTrustedActionFirewall(trust()).guard(async () => 'paid', {
        selector: TOOL, receipt: () => APPROVAL, observedAction: () => observedAction,
    });
    await assert.rejects(guarded(), { code: 'EMILIA_RECEIPT_REQUIRED', message: `EMILIA Gate refused (${words})` });
    const tool = gateMcpTool(createTrustedActionFirewall(trust()), {
        tool: 'release_payment', observedAction: () => observedAction,
    }, async () => ({}));
    const answer = await tool({ _emilia_receipt: APPROVAL });
    assert.equal(answer.isError, true);
    assert.equal(answer._emilia.reason, 'execution_binding_failed');
    assert.match(answer.content[0].text, /different in observedAction and in the receipt: "amount_usd"/);
    assert.doesNotMatch(JSON.stringify(answer._emilia.challenge.rejected), /40000/, 'the values are not told');
});
