// SPDX-License-Identifier: Apache-2.0
// Generated from audience.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// One issuer key can sign for many relying parties. A receipt that says for whom it
// is (`audience`) runs an action only at the gate that was built with that value: at
// the first check, again right before the provider is called, and on every entrance.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createGate, createTrustedActionFirewall, createEg1Harness, createEvidenceLog, createKeyRegistry, createMemoryCapabilityStore, mintCapabilityReceipt, CAPABILITY_SCOPE_PROFILE, capabilityActionDigest, } from './index.js';
import { canonicalEvidenceJson } from './evidence.js';
import { gateMcpTool } from './mcp.js';
import { reperformEvidence } from './reports/reperform.js';
const OURS = 'ep:org:acme:production';
const THEIRS = 'ep:org:mallory:production';
const ACTION = 'payment.release';
const issuer = crypto.generateKeyPairSync('ed25519');
const ISSUER = issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
const selector = { action_type: ACTION };
/** Signed by the one issuer both gates trust. Without `audience` the receipt names nobody. */
function receipt({ audience, claim = {}, ...members } = {}) {
    const payload = {
        receipt_id: crypto.randomUUID(),
        subject: 'agent:example',
        created_at: new Date().toISOString(),
        claim: { action_type: ACTION, outcome: 'allow', ...claim },
        ...(audience === undefined ? {} : { audience }),
        ...members,
    };
    return {
        '@version': 'EP-RECEIPT-v1',
        payload,
        signature: {
            algorithm: 'Ed25519',
            value: crypto.sign(null, Buffer.from(canonicalEvidenceJson(payload)), issuer.privateKey).toString('base64url'),
        },
    };
}
const gateFor = (options = {}) => createGate({
    trustedKeys: [ISSUER], allowEphemeralStore: true, ...options,
});
/** Run one action and report what happened: `ran`, or the reason it did not. */
async function attempt(gate, doc) {
    let calls = 0;
    const out = await gate.run({ selector, receipt: doc }, async () => { calls += 1; return 'settled'; });
    assert.equal(calls, out.ok ? 1 : 0, 'the provider is called exactly when the receipt is accepted');
    return out.ok ? 'ran' : out.authorization.reason;
}
test('a receipt runs an action only at the gate it names', async () => {
    const acme = gateFor({ audience: OURS });
    const mallory = gateFor({ audience: THEIRS });
    assert.equal(await attempt(acme, receipt({ audience: OURS })), 'ran');
    assert.equal(await attempt(mallory, receipt({ audience: THEIRS })), 'ran');
    assert.equal(await attempt(acme, receipt({ audience: THEIRS })), 'receipt_rejected:audience_mismatch');
    assert.equal(await attempt(mallory, receipt({ audience: OURS })), 'receipt_rejected:audience_mismatch');
});
test('a receipt that names somebody is refused by a gate that names nobody', async () => {
    for (const options of [{}, { audience: undefined }, { audience: null }]) {
        assert.equal(await attempt(gateFor(options), receipt({ audience: OURS })), 'receipt_rejected:audience_unpinned');
    }
});
test('a receipt that names nobody runs as before, until the gate names somebody', async () => {
    assert.equal(await attempt(gateFor(), receipt()), 'ran');
    assert.equal(await attempt(gateFor({ audience: OURS }), receipt()), 'receipt_rejected:audience_missing');
});
test('a list accepts each of its values', async () => {
    const gate = gateFor({ audience: [OURS, 'ep:org:acme:staging'] });
    assert.equal(await attempt(gate, receipt({ audience: OURS })), 'ran');
    assert.equal(await attempt(gate, receipt({ audience: 'ep:org:acme:staging' })), 'ran');
    assert.equal(await attempt(gate, receipt({ audience: 'ep:org:acme:development' })), 'receipt_rejected:audience_mismatch');
});
test('a gate with an audience that names nobody is not built', () => {
    for (const audience of ['', [], [''], [OURS, undefined], 7, {}]) {
        assert.throws(() => gateFor({ audience }), { code: 'audience_option_invalid' });
    }
});
test('the value a gate was built with cannot be changed from outside', async () => {
    const audience = [OURS];
    const gate = gateFor({ audience });
    audience[0] = THEIRS;
    assert.equal(await attempt(gate, receipt({ audience: THEIRS })), 'receipt_rejected:audience_mismatch');
    assert.equal(await attempt(gate, receipt({ audience: OURS })), 'ran');
});
test('a key registry does not stand in for the audience', async () => {
    const keyRegistry = createKeyRegistry([{ key: ISSUER, kid: 'hosted' }]);
    assert.equal(await attempt(gateFor({ keyRegistry, audience: OURS }), receipt({ audience: OURS })), 'ran');
    assert.equal(await attempt(gateFor({ keyRegistry, audience: OURS }), receipt({ audience: THEIRS })), 'receipt_rejected:audience_mismatch');
});
test('a refused receipt is written to the evidence and is not spent', async () => {
    const log = createEvidenceLog({ strict: true });
    const gate = gateFor({ audience: OURS, log });
    const foreign = receipt({ audience: THEIRS });
    assert.equal(await attempt(gate, foreign), 'receipt_rejected:audience_mismatch');
    assert.equal(log.all()[0].rejected.reason, 'audience_mismatch');
    assert.equal(await attempt(gateFor({ audience: THEIRS, store: gate.store }), foreign), 'ran');
});
test('the default firewall, a route and an MCP tool ask the same question', async () => {
    const harness = createEg1Harness({});
    const firewall = createTrustedActionFirewall({
        trustedKeys: [harness.publicKey], approverKeys: harness.approverKeys,
        rpId: harness.rpId, allowedOrigins: harness.allowedOrigins, allowEphemeralStore: true, audience: OURS,
    });
    // A person's approval that verifies does not say for whom the receipt was issued.
    const approved = harness.mint();
    const checked = await firewall.check({
        selector: { protocol: 'mcp', tool: 'release_payment' }, receipt: approved, observedAction: harness.action,
    });
    assert.equal(checked.reason, 'receipt_rejected:audience_missing');
    let calls = 0;
    const route = gateFor({ audience: OURS }).route(async () => { calls += 1; return { released: true }; }, { selector });
    const respond = () => {
        const sent = { headers: {} };
        sent.setHeader = (name, value) => { sent.headers[name] = value; };
        sent.status = (code) => { sent.code = code; return sent; };
        sent.json = (body) => { sent.body = body; return sent; };
        return sent;
    };
    const refused = respond();
    await route({ headers: {}, body: { emilia_receipt: receipt({ audience: THEIRS }) } }, refused);
    assert.equal(refused.code, 428);
    assert.equal(calls, 0);
    await route({ headers: {}, body: { emilia_receipt: receipt({ audience: OURS }) } }, respond());
    assert.equal(calls, 1);
    const manifest = {
        '@version': 'EP-ACTION-RISK-MANIFEST-v0.1',
        actions: [{
                id: 'release', action_type: ACTION, receipt_required: true, risk: 'high', assurance_class: 'software',
                match: { protocol: 'mcp', tool: 'release_payment' }, execution_binding: { required_fields: ['amount'] },
            }],
    };
    let toolCalls = 0;
    const tool = gateMcpTool(gateFor({ audience: OURS, manifest }), {
        tool: 'release_payment',
        observedActionProvider: async () => ({ action_type: ACTION, amount: 40 }),
    }, async () => { toolCalls += 1; return { content: [] }; });
    const claim = { amount: 40, canonical_action: { action_type: ACTION, amount: 40 } };
    const outcome = async (audience) => {
        try {
            return JSON.stringify(await tool({ amount: 40, emilia_receipt: receipt({ audience, claim }) }, {}));
        }
        catch (error) {
            return String(error.message);
        }
    };
    assert.match(await outcome(THEIRS), /audience_mismatch/);
    assert.equal(toolCalls, 0);
    await outcome(OURS);
    assert.equal(toolCalls, 1);
});
test('a capability spends only where its base receipt is meant', async () => {
    for (const [gateAudience, expected] of [[OURS, true], [THEIRS, false], [undefined, false]]) {
        const operationId = `payment_${gateAudience ?? 'none'}`;
        const action = { action_type: ACTION, amount: 40, currency: 'USD', payment_instruction_id: operationId };
        const minted = mintCapabilityReceipt(receipt({ audience: OURS, claim: { capability_only: true } }), {
            issuerPrivateKey: issuer.privateKey,
            budget: { amount: 100, currency: 'USD' },
            expiry: Date.now() + 60_000,
            revocationMode: 'direct',
            secret: Buffer.alloc(32, 7),
            capabilityId: `cap_${operationId}`,
            scope: {
                profile: CAPABILITY_SCOPE_PROFILE,
                operation_id_field: 'payment_instruction_id',
                action_digests: [capabilityActionDigest(action)],
            },
        });
        const capabilityStore = createMemoryCapabilityStore();
        assert.equal(capabilityStore.registerCapability(minted.capabilityReceipt), true);
        let calls = 0;
        const out = await gateFor({
            ...(gateAudience ? { audience: gateAudience } : {}), capabilityStore, capabilityTrustedIssuerKeys: [ISSUER],
        }).run({
            selector,
            observedAction: action,
            capability: {
                capabilityReceipt: minted.capabilityReceipt, secret: minted.secret,
                action: { amount: 40, currency: 'USD' }, operationId,
            },
        }, async () => { calls += 1; return 'settled'; });
        assert.equal(out.ok, expected, JSON.stringify(out.refusal ?? null));
        assert.equal(calls, expected ? 1 : 0);
    }
});
test('an audit asks for whom the receipts were, too', async () => {
    const log = createEvidenceLog({ strict: true });
    for (const doc of [receipt({ audience: OURS }), receipt()]) {
        await log.record({ kind: 'decision', allow: true, action: ACTION, receipt_id: doc.payload.receipt_id, receipt: doc });
    }
    const reasons = async (options) => ((await reperformEvidence(log.all(), { issuerKeys: [ISSUER], ...options })).receipts.failed.map((entry) => entry.reason));
    assert.deepEqual(await reasons({}), ['receipt:audience_unpinned']);
    assert.deepEqual(await reasons({ audience: OURS }), ['receipt:audience_missing']);
    assert.deepEqual(await reasons({ audience: THEIRS }), ['receipt:audience_mismatch', 'receipt:audience_missing']);
    await assert.rejects(reperformEvidence(log.all(), { issuerKeys: [ISSUER], audience: '' }), { code: 'audience_option_invalid' });
});
