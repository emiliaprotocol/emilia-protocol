// SPDX-License-Identifier: Apache-2.0
// Generated from unlisted-actions.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// Gate denies by default. A call that no manifest entry covers used to run
// without a receipt, and its reliance packet told an auditor to rely on it. A
// misspelled tool, a forgotten route or a selector function that returned
// nothing must stop the call, whatever way it takes into the gate.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalize, createDefaultActionControlManifest, createDefaultActionRiskManifest, createDurableConsumptionStore, createGate, createMemoryBackend, createProtectedActionRegistry, createRuntimeMonitor, hashCanonical, } from './index.js';
import { gateMcpTool, gateMcpTools } from './mcp.js';
import { classifyDenialReason } from './metrics.js';
import { guardGithubMutation } from './adapters/github.js';
import { buildArt14EvidencePack } from './reports/art14.js';
const REASON = 'action_not_in_manifest';
const issuer = crypto.generateKeyPairSync('ed25519');
const ISSUER = issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
const WIRE = { action_type: 'payment.release', amount: 40, destination: 'acct_1' };
const PAY = { protocol: 'mcp', tool: 'wire' };
const READ = { protocol: 'mcp', tool: 'read_balance' };
/** One dangerous tool, the same action as a web address, and one harmless tool. */
function manifest(version = 'EP-ACTION-RISK-MANIFEST-v0.1') {
    const guarded = {
        action_type: 'payment.release', receipt_required: true, risk: 'high', assurance_class: 'software',
        execution_binding: { required_fields: ['action_type', 'amount', 'destination'] },
    };
    const actions = [
        { ...guarded, id: 'wire', match: PAY },
        { ...guarded, id: 'wire-http', match: { protocol: 'http', method: 'POST', path: '/payments' } },
        { id: 'balance', action_type: 'balance.read', receipt_required: false, match: READ },
    ];
    return version === 'EP-ACTION-RISK-MANIFEST-v0.1'
        ? { '@version': version, actions }
        : createDefaultActionControlManifest({ includePassThrough: false, extraActions: actions });
}
const VERSIONS = ['EP-ACTION-RISK-MANIFEST-v0.1', 'EP-ACTION-CONTROL-MANIFEST-v0.2'];
function gateFor(options = {}) {
    return createGate({
        manifest: manifest(), trustedKeys: [ISSUER], allowEphemeralStore: true, ...options,
    });
}
let serial = 0;
function receipt(overrides = {}) {
    const payload = {
        receipt_id: `r_${++serial}`, subject: 'agent:finance', created_at: new Date().toISOString(),
        claim: { ...WIRE, outcome: 'allow', canonical_action: WIRE, action_hash: hashCanonical(WIRE) },
        ...overrides,
    };
    const value = crypto.sign(null, Buffer.from(canonicalize(payload)), issuer.privateKey).toString('base64url');
    return { '@version': 'EP-RECEIPT-v1', payload, signature: { algorithm: 'Ed25519', value } };
}
/** Calls that no entry covers although each one has something to do with the wire. */
const UNLISTED = [
    ['a misspelled tool', { protocol: 'mcp', tool: 'wier' }],
    ['a tool in capitals', { protocol: 'mcp', tool: 'WIRE' }],
    ['a tool with a trailing blank', { protocol: 'mcp', tool: 'wire ' }],
    ['a tool without its protocol that nobody listed', { tool: 'wier' }],
    ['a web address nobody listed', { protocol: 'http', method: 'POST', path: '/transfers' }],
    ['a listed web address with a trailing slash', { protocol: 'http', method: 'POST', path: '/payments/' }],
    ['a listed web address under another method', { protocol: 'http', method: 'DELETE', path: '/payments' }],
    ['a protocol nobody listed', { protocol: 'a2a', operation: 'wire' }],
    ['an unknown action type', { action_type: 'payment.relase' }],
    ['an unknown id', { id: 'wire-2' }],
];
/** Calls that do not even say what they are. */
const UNNAMED = [
    ['an empty selector', {}],
    ['a missing selector', undefined],
    ['a null selector', null],
    ['a list instead of a selector', ['wire']],
    ['a text instead of a selector', 'wire'],
    ['a selector that is still a promise', Promise.resolve(PAY)],
    ['a tool without a value', { protocol: 'mcp', tool: undefined }],
    ['a null tool', { protocol: 'mcp', tool: null }],
    ['a blank tool', { protocol: 'mcp', tool: ' ' }],
];
for (const version of VERSIONS) {
    test(`REGRESSION: check() and run() refuse a call the manifest does not list (${version})`, async () => {
        for (const [label, selector] of [...UNLISTED, ...UNNAMED]) {
            // Even a valid receipt for the wire does not open an unlisted call.
            for (const presented of [null, receipt()]) {
                const gate = gateFor({ manifest: manifest(version) });
                const checked = await gate.check({ selector, receipt: presented, observedAction: WIRE });
                assert.equal(checked.allow, false, label);
                assert.equal(checked.reason, REASON, label);
                let effects = 0;
                const out = await gate.run({ selector, receipt: presented, observedAction: WIRE }, async () => { effects += 1; });
                assert.equal(out.ok, false, label);
                assert.equal(out.authorization.reason, REASON, label);
                assert.equal(effects, 0, label);
            }
        }
    });
    test(`a harmless action that the manifest lists still runs without a receipt (${version})`, async () => {
        const gate = gateFor({ manifest: manifest(version) });
        const out = await gate.run({ selector: READ }, async () => 'balance');
        assert.equal(out.result, 'balance');
        assert.equal(out.authorization.reason, 'not_guarded');
    });
    test(`a listed action needs its receipt and runs once with it (${version})`, async () => {
        const gate = gateFor({ manifest: manifest(version) });
        const document = receipt();
        const missing = await gate.run({ selector: PAY, observedAction: WIRE }, async () => 'paid');
        assert.equal(missing.status, 428);
        assert.equal(missing.authorization.reason, 'receipt_required');
        const paid = await gate.run({ selector: PAY, receipt: document, observedAction: WIRE }, async () => 'paid');
        assert.equal(paid.result, 'paid');
        assert.equal(paid.packet.verdict, 'rely');
        const again = await gate.run({ selector: PAY, receipt: document, observedAction: WIRE }, async () => 'paid');
        assert.equal(again.authorization.reason, 'replay_refused');
    });
}
test('the refusal says that the manifest must change and asks for no receipt', async () => {
    const gate = gateFor();
    const out = await gate.check({ selector: { protocol: 'mcp', tool: 'wier' } });
    assert.equal(out.status, 403);
    assert.equal(out.header, undefined, 'a Receipt-Required header would send the caller for a receipt in vain');
    assert.equal(out.challenge.status, 403);
    assert.equal(out.challenge.detail, REASON);
    assert.equal(out.challenge.type, 'https://emiliaprotocol.ai/errors/action_not_in_manifest');
    assert.match(out.challenge.required.how, /No receipt can open this call/);
    assert.equal(out.evidence.reason, REASON);
    assert.deepEqual(out.evidence.selector, { protocol: 'mcp', tool: 'wier' });
    assert.equal(gate.evidence.verify().ok, true);
});
test('contradictory selectors keep their own reason', async () => {
    for (const selector of [
        { action_type: 'balance.read', ...PAY },
        { action_type: 'balance.read', protocol: 'mcp', tool: 'wier' },
        { ...READ, action_type: 'payment.relase' },
    ]) {
        for (const version of VERSIONS) {
            const out = await gateFor({ manifest: manifest(version) }).check({ selector });
            assert.equal(out.reason, 'manifest_selector_conflict', `${version} ${JSON.stringify(selector)}`);
            assert.equal(out.allow, false);
        }
    }
});
test('REGRESSION: route() guards a web address only when the manifest lists it, and says so', async () => {
    const response = () => {
        const sent = { status: 200, headers: {}, body: undefined };
        return {
            sent,
            setHeader(name, value) { sent.headers[name.toLowerCase()] = value; },
            status(code) { sent.status = code; return this; },
            json(body) { sent.body = body; return this; },
        };
    };
    let paid = 0;
    const pay = async (_req, res) => { paid += 1; return res.json({ paid }); };
    for (const [selector, status, reason] of [
        [{ protocol: 'http', method: 'POST', path: '/payout' }, 403, REASON],
        [() => undefined, 403, REASON],
        [undefined, 403, REASON],
        [{ protocol: 'http', method: 'POST', path: '/payments' }, 428, 'receipt_required'],
    ]) {
        const res = response();
        await gateFor().route(pay, { selector, observedAction: () => WIRE })({ headers: {}, body: {} }, res);
        assert.equal(res.sent.status, status);
        assert.equal(res.sent.body.detail, reason);
        assert.equal(Object.hasOwn(res.sent.headers, 'receipt-required'), status === 428);
    }
    assert.equal(paid, 0);
});
test('REGRESSION: guard() throws instead of calling a function under an unlisted name', async () => {
    let calls = 0;
    for (const selector of [{ protocol: 'mcp', tool: 'wier' }, () => ({}), async () => undefined, undefined]) {
        const guarded = gateFor().guard(async () => { calls += 1; }, { selector });
        await assert.rejects(guarded(), (error) => error.code === 'EMILIA_RECEIPT_REQUIRED'
            && error.gate.reason === REASON && error.gate.status === 403);
    }
    assert.equal(calls, 0);
});
test('REGRESSION: the MCP wrappers refuse a tool that the manifest does not list', async () => {
    let calls = 0;
    const handler = async () => { calls += 1; return { done: true }; };
    const one = await gateMcpTool(gateFor(), { tool: 'wier' }, handler)({});
    assert.equal(one.isError, true);
    assert.equal(one._emilia.status, 403);
    assert.equal(one._emilia.reason, REASON);
    assert.match(one.content[0].text, /No receipt can open this call: the gate manifest has no entry for it/);
    const tools = gateMcpTools(gateFor(), { wier: handler, read_balance: handler });
    assert.equal((await tools.wier({})).isError, true);
    assert.equal(calls, 0);
    assert.equal((await tools.read_balance({})).done, true);
});
test('the MCP wrapper words a 403 of a provider-entry guard without a gap', async () => {
    const gate = gateFor({ providerEntryGuard: async () => ({ ok: false, reason: 'account_frozen', status: 403, reservation: 'release' }) });
    const out = await gateMcpTool(gate, { tool: 'wire' }, async () => assert.fail('the tool must not run'))({ ...WIRE, _emilia_receipt: receipt() });
    assert.equal(out._emilia.status, 403);
    assert.match(out.content[0].text, /account_frozen\. This is a high-risk action/);
});
test('REGRESSION: runRegistered() refuses an unlisted action by name, also when unlisted actions may pass', async () => {
    for (const unlistedActions of ['refuse', 'pass']) {
        let effects = 0;
        const registry = createProtectedActionRegistry();
        registry.register('payment.release', () => true, () => { effects += 1; });
        registry.seal();
        const gate = gateFor({ unlistedActions });
        const out = await gate.runRegistered({
            selector: { protocol: 'mcp', tool: 'wier' }, receipt: receipt(), observedAction: WIRE,
        }, registry);
        assert.equal(out.ok, false);
        assert.equal(out.reason, REASON);
        assert.equal(out.status, 403);
        assert.equal(gate.evidence.all().at(-1).reason, REASON, 'the refusal is in the evidence log');
        assert.equal(effects, 0);
    }
});
test('unlistedActions accepts refuse and pass, and anything else stops the program', () => {
    for (const value of ['Pass', 'PASS', 'allow', 'refuse ', '', true, false, null, 1, ['pass'], {}]) {
        for (const withManifest of [manifest(), null]) {
            assert.throws(() => gateFor({ manifest: withManifest, unlistedActions: value }), /unlistedActions must be 'refuse' \(the default\) or 'pass'/, JSON.stringify(value));
        }
    }
    for (const value of ['refuse', 'pass', undefined])
        assert.doesNotThrow(() => gateFor({ unlistedActions: value }));
});
test('unlistedActions pass lets other actions run and still guards the listed ones', async () => {
    for (const version of VERSIONS) {
        const gate = gateFor({ manifest: manifest(version), unlistedActions: 'pass' });
        for (const selector of [{ protocol: 'mcp', tool: 'search' }, { protocol: 'http', method: 'GET', path: '/payments' }]) {
            const out = await gate.run({ selector }, async () => 'found');
            assert.equal(out.result, 'found');
            assert.equal(out.authorization.reason, 'not_guarded');
            assert.equal(out.authorization.evidence.manifest_action_id, null);
            assert.equal(out.packet.verdict, 'do_not_rely');
        }
        const wire = await gate.run({ selector: PAY, observedAction: WIRE }, async () => 'paid');
        assert.equal(wire.authorization.reason, 'receipt_required');
    }
});
test('unlistedActions pass covers no call that is unnamed or names a listed action in part', async () => {
    const partly = [
        ['the listed tool under another protocol', { protocol: 'MCP', tool: 'wire' }],
        ['the listed web address in small letters', { protocol: 'http', method: 'post', path: '/payments' }],
    ];
    for (const version of VERSIONS) {
        const gate = gateFor({ manifest: manifest(version), unlistedActions: 'pass' });
        for (const [label, selector] of [...UNNAMED, ...partly]) {
            let effects = 0;
            const out = await gate.run({ selector }, async () => { effects += 1; });
            assert.equal(out.ok, false, `${version}: ${label}`);
            assert.equal(effects, 0);
        }
    }
    // v0.2 finds an entry only by its complete match, so these name the wire without reaching its entry.
    const gate = gateFor({ manifest: manifest(VERSIONS[1]), unlistedActions: 'pass' });
    for (const selector of [{ action_type: 'payment.release' }, { action: 'payment.release' }, { id: 'wire' }, { tool: 'wire' }, { path: '/payments' }]) {
        assert.equal((await gate.check({ selector })).reason, REASON, JSON.stringify(selector));
    }
});
test('REGRESSION: a harmless entry opens only a call that names it', async () => {
    // One harmless tool and one harmless page, so a shared protocol or method finds exactly one entry.
    const harmless = {
        '@version': VERSIONS[0],
        actions: [
            ...manifest().actions,
            { id: 'health', receipt_required: false, match: { protocol: 'http', method: 'GET', path: '/health' } },
        ].filter((entry) => entry.id !== 'wire'),
    };
    const nameless = [
        ['a dispatcher that lost the tool', { protocol: 'mcp' }],
        ['a route that forgot its path', { protocol: 'http', method: 'GET' }],
        ['a method alone', { method: 'GET' }],
        ['a path without its method, which may be DELETE', { protocol: 'http', path: '/health' }],
        ['an action type without a value beside an entry that has none', { action_type: undefined }],
    ];
    const named = [READ, { tool: 'read_balance' }, { id: 'health' }, { action_type: 'balance.read' },
        { protocol: 'http', method: 'GET', path: '/health' }, { method: 'GET', path: '/health' }];
    for (const unlistedActions of ['refuse', 'pass']) {
        const gate = gateFor({ manifest: harmless, unlistedActions });
        for (const [label, selector] of nameless) {
            let effects = 0;
            const out = await gate.run({ selector }, async () => { effects += 1; });
            assert.equal(out.ok, false, `${unlistedActions}: ${label}`);
            assert.equal(out.authorization.reason, REASON, `${unlistedActions}: ${label}`);
            assert.equal(effects, 0, `${unlistedActions}: ${label}`);
        }
        for (const selector of named) {
            const out = await gate.run({ selector }, async () => 'read');
            assert.equal(out.result, 'read', JSON.stringify(selector));
        }
    }
    // An entry may cover a whole method; then the method is its name.
    const everyGet = gateFor({ manifest: {
            '@version': VERSIONS[0],
            actions: [...manifest().actions, { id: 'reads', receipt_required: false, match: { protocol: 'http', method: 'GET' } }],
        } });
    assert.equal((await everyGet.check({ selector: { protocol: 'http', method: 'GET' } })).allow, true);
    assert.equal((await everyGet.check({ selector: { protocol: 'http' } })).allow, false);
});
test('REGRESSION: unlistedActions pass takes only text for a name, and no setting', async () => {
    const handlers = { wire: 'paid' };
    assert.equal(handlers[['wire']], 'paid', 'a dispatcher finds the listed tool under a list with its name');
    for (const version of VERSIONS) {
        const gate = gateFor({ manifest: manifest(version), unlistedActions: 'pass' });
        for (const selector of [
            { protocol: 'mcp', tool: ['wire'] }, { tool: ['wire'] }, { tool: ['wire'], note: 'search' }, { tool: 7 }, { tool: true },
            { protocol: 'http', method: ['POST'], path: '/payments' }, { action_type: ['payment.release'] },
            { protocol: 'mcp', assurance_class: 'software' }, { protocol: 'a2a', manifestUrl: 'https://example.com/m.json' },
        ]) {
            assert.equal((await gate.check({ selector })).allow, false, `${version} ${JSON.stringify(selector)}`);
        }
        // A name in a field of the operator's own, and fields left at null, are fine.
        for (const selector of [{ protocol: 'a2a', operation: 'search' }, { protocol: 'mcp', tool: 'search', id: null }]) {
            assert.equal((await gate.check({ selector })).allow, true, `${version} ${JSON.stringify(selector)}`);
        }
    }
});
test('a caller that says requireListed is refused by a gate that lets unlisted actions pass', async () => {
    const gate = gateFor({ unlistedActions: 'pass' });
    const selector = { protocol: 'mcp', tool: 'search' };
    assert.equal((await gate.check({ selector, requireListed: true })).reason, REASON);
    assert.equal((await gate.run({ selector, requireListed: true }, async () => { })).authorization.reason, REASON);
    await assert.rejects(gate.guard(async () => { }, { selector, requireListed: true })(), /action_not_in_manifest/);
    const res = { setHeader() { }, status(code) { this.code = code; return this; }, json(body) { this.body = body; return this; } };
    await gate.route(async () => assert.fail('the handler must not run'), { selector, requireListed: true })({ headers: {} }, res);
    assert.equal(res.code, 403);
    assert.equal((await gate.check({ selector: READ, requireListed: true })).allow, true, 'listed as harmless is listed');
});
test('a caller that says requireReceipt is refused where the manifest asks for none', async () => {
    const gate = gateFor({ unlistedActions: 'pass' });
    let effects = 0;
    for (const selector of [READ, { protocol: 'mcp', tool: 'search' }]) {
        const out = await gate.run({ selector, receipt: receipt(), requireReceipt: true }, async () => { effects += 1; });
        assert.equal(out.ok, false);
        assert.equal(out.status, 403);
        assert.equal(out.authorization.reason, 'action_not_guarded');
        assert.equal(out.authorization.header, undefined);
    }
    assert.equal(effects, 0);
    const paid = await gate.run({ selector: PAY, receipt: receipt(), observedAction: WIRE, requireReceipt: true }, async () => 'paid');
    assert.equal(paid.result, 'paid');
});
test('REGRESSION: a system-of-record adapter never runs on a gate that does not list its operation', async () => {
    for (const unlistedActions of ['refuse', 'pass']) {
        let deleted = 0;
        const octokit = { repos: { delete: async () => { deleted += 1; } } };
        // The default packs guard MCP tools. The GitHub manifest was forgotten.
        const gate = gateFor({ manifest: createDefaultActionRiskManifest(), unlistedActions });
        for (const presented of [null, receipt()]) {
            await assert.rejects(guardGithubMutation(gate, octokit, { op: 'repo.delete', params: { owner: 'acme', repo: 'prod' }, receipt: presented }), (error) => error.gate?.reason === REASON);
        }
        assert.equal(deleted, 0);
    }
});
test('REGRESSION: the reliance packet never vouches for a call that ran without a verified receipt', async () => {
    const cases = [
        ['listed as harmless', gateFor(), { selector: READ }],
        ['unlisted on a gate that lets it pass', gateFor({ unlistedActions: 'pass' }), { selector: { protocol: 'mcp', tool: 'search' } }],
        ['with a receipt nobody checked', gateFor(), { selector: READ, receipt: receipt() }],
        ['with a forged receipt', gateFor(), { selector: READ, receipt: { payload: { receipt_id: 'forged', subject: 'agent:evil' } } }],
    ];
    for (const [label, gate, input] of cases) {
        const { ok, packet, authorization } = await gate.run(input, async () => 'done');
        assert.equal(ok, true, label);
        assert.equal(packet.verdict, 'do_not_rely', label);
        assert.equal(packet.reason, 'not_guarded', label);
        assert.equal(packet.summary.receipt_id, null, label);
        assert.equal(packet.summary.subject, null, label);
        const checks = Object.fromEntries(packet.checks.map((entry) => [entry.id, entry]));
        for (const id of ['receipt_present_and_valid', 'assurance_sufficient', 'receipt_one_time_consumed']) {
            assert.equal(checks[id].ok, false, `${label}: ${id}`);
            assert.match(checks[id].detail, /not_guarded/, `${label}: ${id}`);
        }
        assert.match(packet.limitations[0], /ran without a verified receipt/, label);
        // The same decision, packaged later from the evidence, says the same.
        assert.equal((await gate.reliancePacket({ authorization })).verdict, 'do_not_rely', label);
    }
});
test('the reliance packet of a refused call claims nothing about a receipt', async () => {
    const gate = gateFor();
    const document = receipt();
    const paid = await gate.run({ selector: PAY, receipt: document, observedAction: WIRE }, async () => { });
    assert.equal(paid.packet.reason, null, 'a packet that says rely has no reason against it');
    for (const [input, reason, used] of [
        [{ selector: { protocol: 'mcp', tool: 'wier' } }, REASON, null],
        [{ selector: PAY }, 'receipt_required', null],
        [{ selector: PAY, receipt: document }, 'replay_refused', false],
    ]) {
        const authorization = await gate.check({ ...input, observedAction: WIRE });
        const packet = await gate.reliancePacket({ authorization });
        assert.equal(packet.verdict, 'do_not_rely');
        assert.equal(packet.reason, reason);
        const checks = Object.fromEntries(packet.checks.map((entry) => [entry.id, entry.ok]));
        assert.equal(checks.receipt_present_and_valid, false);
        assert.equal(checks.assurance_sufficient, null);
        assert.equal(checks.receipt_one_time_consumed, used);
    }
});
test('REGRESSION: a call without a receipt uses nothing up, and a durable store does not fail it afterwards', async () => {
    const store = createDurableConsumptionStore(createMemoryBackend());
    for (const [label, gate, selector] of [
        ['harmless', gateFor({ store }), READ],
        ['unlisted', gateFor({ store, unlistedActions: 'pass' }), { protocol: 'mcp', tool: 'search' }],
    ]) {
        const document = receipt();
        // This used to throw after the effect had run, because no reservation could be committed.
        assert.equal((await gate.run({ selector }, async () => 'done')).result, 'done', label);
        assert.equal((await gate.run({ selector, receipt: document }, async () => 'done')).result, 'done', label);
        // The receipt that travelled along is still good for the payment it approves.
        const paid = await gate.run({ selector: PAY, receipt: document, observedAction: WIRE }, async () => 'paid');
        assert.equal(paid.result, 'paid', label);
    }
});
test('safe mode suspends every pass-through', async () => {
    const runtimeMonitor = createRuntimeMonitor();
    const gate = gateFor({ runtimeMonitor, unlistedActions: 'pass' });
    runtimeMonitor.beginExecution('unknown-cycle', null); // a divergence closes the gate
    assert.equal(runtimeMonitor.getMode(), 'lockdown');
    const search = { protocol: 'mcp', tool: 'search' };
    assert.equal((await gate.check({ selector: READ })).reason, 'runtime_safe_mode_signoff_required');
    assert.equal((await gate.check({ selector: search })).reason, 'runtime_safe_mode_signoff_required');
    // A receipt for the wire says nothing about a search.
    assert.equal((await gate.check({ selector: search, receipt: receipt() })).reason, REASON);
});
test('the evidence tells a listed harmless action from an unlisted one', async () => {
    const gate = gateFor({ unlistedActions: 'pass' });
    assert.equal((await gate.check({ selector: READ })).evidence.manifest_action_id, 'balance');
    const search = await gate.check({ selector: { protocol: 'mcp', tool: 'search' } });
    assert.equal(search.evidence.manifest_action_id, null);
    assert.equal(search.evidence.required_tier, null);
});
test('REGRESSION: without a manifest, a call that names no action is not opened by a receipt for another one', async () => {
    const gate = gateFor({ manifest: null });
    for (const selector of [{}, undefined, null, { protocol: 'mcp', tool: 'delete_repo' }, { action_type: '' }]) {
        let effects = 0;
        const out = await gate.run({ selector, receipt: receipt() }, async () => { effects += 1; });
        assert.equal(out.ok, false);
        assert.equal(out.status, 403);
        assert.equal(out.authorization.reason, 'action_not_named');
        assert.equal(effects, 0);
    }
    const named = { action_type: 'payment.release', protocol: 'mcp', tool: 'wire' };
    assert.equal((await gate.run({ selector: named }, async () => 'paid')).authorization.reason, 'receipt_required');
    assert.equal((await gate.run({ selector: named, receipt: receipt() }, async () => 'paid')).result, 'paid');
    const wrapped = gateMcpTool(gate, { tool: 'wire', action: 'payment.release', observedAction: () => WIRE }, async () => ({ paid: true }));
    assert.equal((await wrapped({ _emilia_receipt: receipt() })).paid, true);
});
test('monitoring and the oversight report name the refusal', async () => {
    for (const reason of [REASON, 'action_not_guarded', 'action_not_named']) {
        assert.equal(classifyDenialReason(reason), 'action_unlisted');
    }
    const gate = gateFor();
    await gate.check({ selector: { protocol: 'mcp', tool: 'wier' } });
    const pack = buildArt14EvidencePack(gate.evidence.all(), {
        organization: 'Acme', system: 'finance agent', periodStart: Date.now() - 60_000, periodEnd: Date.now() + 60_000,
    });
    assert.match(JSON.stringify(pack), /action_listed_in_manifest/);
    assert.doesNotMatch(JSON.stringify(pack), /unmapped:/);
});
