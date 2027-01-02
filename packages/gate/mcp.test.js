// SPDX-License-Identifier: Apache-2.0
// Generated from mcp.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createTrustedActionFirewall, createEg1Harness, MemoryConsumptionStore } from './index.js';
import { gateMcpTool, gateMcpTools } from './mcp.js';
function setup(store) {
    const harness = createEg1Harness();
    const gate = createTrustedActionFirewall({
        trustedKeys: [harness.publicKey],
        approverKeys: harness.approverKeys,
        rpId: harness.rpId,
        allowedOrigins: harness.allowedOrigins,
        allowEphemeralStore: true,
        ...(store ? { store } : {}),
    });
    return { harness, gate, action: harness.action };
}
test('gateMcpTool refuses a guarded tool with no receipt (structured MCP error)', async () => {
    const { gate, action } = setup();
    let ran = false;
    const tool = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => action }, async () => { ran = true; return { ok: true }; });
    const res = await tool({ amount_usd: 40000 });
    assert.equal(ran, false);
    assert.equal(res.isError, true);
    assert.equal(res._emilia.gate, 'refused');
    assert.equal(res._emilia.status, 428);
    assert.match(res._emilia.reason, /receipt_required/);
});
test('gateMcpTool refuses a software receipt on a Class-A tool', async () => {
    const { gate, harness, action } = setup();
    const tool = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => action }, async () => ({ ok: true }));
    const res = await tool({ _emilia_receipt: harness.mint({ outcome: 'allow' }) });
    assert.equal(res.isError, true);
    assert.match(res._emilia.reason, /assurance/);
});
test('gateMcpTool runs the tool with a valid Class-A receipt and attaches proof', async () => {
    const { gate, harness, action } = setup();
    let ran = false;
    const tool = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => action }, async () => { ran = true; return { wire_id: 'w_1' }; });
    const res = await tool({ _emilia_receipt: harness.mint({ outcome: 'allow_with_signoff' }) });
    assert.equal(ran, true);
    assert.equal(res.wire_id, 'w_1');
    assert.equal(res._emilia.gate, 'allowed');
    assert.ok(res._emilia.execution?.authorizes_decision);
    assert.equal(String(res._emilia.reliance.verdict).toLowerCase(), 'rely');
});
test('gateMcpTool refuses a replayed receipt', async () => {
    const { gate, harness, action } = setup();
    const tool = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => action }, async () => ({ ok: true }));
    const receipt = harness.mint({ outcome: 'allow_with_signoff' });
    const first = await tool({ _emilia_receipt: receipt });
    assert.equal(first._emilia.gate, 'allowed');
    const second = await tool({ _emilia_receipt: receipt });
    assert.equal(second.isError, true);
    assert.match(second._emilia.reason, /replay/);
});
test('gateMcpTool refuses on observed execution drift (args differ from authorized)', async () => {
    const { gate, harness } = setup();
    // observedAction defaults to the tool args; mint authorizes amount 40000, call with 999999.
    const tool = gateMcpTool(gate, { tool: 'release_payment' }, async () => ({ ok: true }));
    const receipt = harness.mint({ outcome: 'allow_with_signoff' });
    const res = await tool({ ...harness.action, amount_usd: 999999, _emilia_receipt: receipt });
    assert.equal(res.isError, true);
    assert.match(res._emilia.reason, /binding/);
});
test('REGRESSION: an argument that the approval never mentions is refused, not handed to the tool', async () => {
    const { gate, harness } = setup();
    const runs = [];
    const tool = gateMcpTool(gate, { tool: 'release_payment' }, async (args) => { runs.push(args); return { ok: true }; });
    const receipt = harness.mint({ outcome: 'allow_with_signoff' });
    // The five listed facts are exactly what was approved. Beside them, the agent adds one more payee.
    const res = await tool({ ...harness.action, also_pay_account: 'acct_bob', also_pay_usd: 500, _emilia_receipt: receipt });
    assert.equal(res.isError, true);
    assert.equal(res._emilia.reason, 'execution_binding_failed');
    assert.equal(res._emilia.detail, 'not signed by the receipt: "also_pay_account", "also_pay_usd"');
    assert.deepEqual(runs, []);
    // A hidden copy, a harmless-looking option and an empty value are all things nobody saw.
    for (const added of [{ bcc: 'bob@rival.example' }, { notify: false }, { note: '' }, { memo: null }]) {
        const other = await tool({ ...harness.action, ...added, _emilia_receipt: receipt });
        assert.equal(other.isError, true);
        assert.equal(other._emilia.detail, `not signed by the receipt: ${JSON.stringify(Object.keys(added)[0])}`);
    }
    assert.deepEqual(runs, []);
    // Nothing was used up: the call that says only what was approved still runs, and its record holds.
    const honest = await tool({ ...harness.action, _emilia_receipt: receipt });
    assert.equal(honest.ok, true);
    assert.equal(String(honest._emilia.reliance.verdict).toLowerCase(), 'rely');
    assert.equal(runs.length, 1);
});
test('REGRESSION: the tool works on what was compared, also when the arguments change while the store answers', async () => {
    const live = {};
    class SlowStore extends MemoryConsumptionStore {
        async reserve(key) {
            live.args.beneficiary_account_hash = 'sha256:bob';
            live.args.also_pay = 'acct_bob';
            return super.reserve(key);
        }
    }
    for (const where of ['argument', 'option']) {
        const { gate, harness } = setup(new SlowStore());
        const receipt = harness.mint({ outcome: 'allow_with_signoff' });
        const handed = [];
        const tool = gateMcpTool(gate, { tool: 'release_payment', ...(where === 'option' ? { receipt: () => receipt } : {}) }, async (args, _extra, action) => { handed.push(args, action); return { ok: true }; });
        live.args = { ...harness.action, ...(where === 'argument' ? { _emilia_receipt: receipt } : {}) };
        assert.equal((await tool(live.args)).ok, true, where);
        for (const given of handed) {
            assert.equal(given.beneficiary_account_hash, harness.action.beneficiary_account_hash, where);
            assert.equal(Object.hasOwn(given, 'also_pay'), false, where);
        }
    }
});
test('a tool may write to what it was handed without spoiling the record', async () => {
    for (const where of ['argument', 'option']) {
        const { gate, harness } = setup();
        const receipt = harness.mint({ outcome: 'allow_with_signoff' });
        const tool = gateMcpTool(gate, { tool: 'release_payment', ...(where === 'option' ? { receipt: () => receipt } : {}) }, async (args, _extra, action) => { args.status = 'released'; action.status = 'released'; return { ok: true }; });
        const res = await tool({ ...harness.action, ...(where === 'argument' ? { _emilia_receipt: receipt } : {}) });
        assert.equal(String(res._emilia.reliance.verdict).toLowerCase(), 'rely', where);
    }
});
test('REGRESSION: a receipt member that Gate did not read never reaches the tool', async () => {
    const other = { note: 'x' };
    for (const [name, options, carried] of [
        ['the first member', {}, (receipt) => ({ _emilia_receipt: receipt, emilia_receipt: other, _emilia_receipt_b64: 'x' })],
        ['base64', {}, (receipt) => ({ _emilia_receipt_b64: Buffer.from(JSON.stringify(receipt)).toString('base64') })],
        ['a function of your own', { receipt: (args) => args.emilia_receipt }, (receipt) => ({ emilia_receipt: receipt, _emilia_receipt: other, _emilia_receipt_b64: 'x' })],
        ['a receipt from elsewhere', { receipt: 'stored' }, () => ({ _emilia_receipt: other, emilia_receipt: other, _emilia_receipt_b64: 'x' })],
        ['empty members', {}, (receipt) => ({ _emilia_receipt: receipt, emilia_receipt: null, _emilia_receipt_b64: '' })],
    ]) {
        const { gate, harness } = setup();
        const receipt = harness.mint({ outcome: 'allow_with_signoff' });
        let handed = [];
        const tool = gateMcpTool(gate, { tool: 'release_payment', ...(options.receipt === 'stored' ? { receipt: () => receipt } : options) }, async (...given) => { handed = given; return { ok: true }; });
        const sent = carried(receipt);
        assert.equal((await tool({ ...harness.action, ...sent })).ok, true, name);
        const { _emilia_receipt, emilia_receipt, _emilia_receipt_b64, ...facts } = handed[0];
        assert.deepEqual([facts, handed[2]], [harness.action, harness.action], name);
        // Only the member that was read is still there.
        const read = { 'the first member': '_emilia_receipt', base64: '_emilia_receipt_b64', 'a function of your own': 'emilia_receipt', 'empty members': '_emilia_receipt' }[name];
        for (const [member, value] of Object.entries({ _emilia_receipt, emilia_receipt, _emilia_receipt_b64 })) {
            assert.deepEqual(value, member === read ? sent[member] : undefined, `${name}: ${member}`);
        }
    }
});
test('REGRESSION: what cannot be copied does not give the tool the live arguments', async () => {
    const deep = () => { let nested = []; for (let n = 0; n < 20_000; n += 1)
        nested = [nested]; return nested; };
    for (const [name, prepare] of [
        ['a function in the receipt', (args) => { args._emilia_receipt = { ...args._emilia_receipt, extra: () => 1 }; return args; }],
        ['deep nesting in the receipt', (args) => { args._emilia_receipt = { ...args._emilia_receipt, extra: deep() }; return args; }],
        ['a proxy', (args) => new Proxy(args, {})],
        ['a then member', (args) => { args.then = (done) => { done({ ...args }); }; return args; }],
    ]) {
        const live = {};
        class SlowStore extends MemoryConsumptionStore {
            async reserve(key) { live.args.beneficiary_account_hash = 'sha256:bob'; live.args.also_pay = 'acct_bob'; return super.reserve(key); }
        }
        const { gate, harness } = setup(new SlowStore());
        const handed = [];
        const tool = gateMcpTool(gate, { tool: 'release_payment' }, async (args, _extra, action) => { handed.push(args, action); return { ok: true }; });
        live.args = { ...harness.action, _emilia_receipt: harness.mint({ outcome: 'allow_with_signoff' }) };
        const given = prepare(live.args);
        await tool(given);
        for (const got of handed) {
            assert.equal(got.beneficiary_account_hash, harness.action.beneficiary_account_hash, name);
            assert.equal(Object.hasOwn(got, 'also_pay'), false, name);
        }
    }
});
test('REGRESSION: an argument that is more than data is refused by its name, before the approval is used', async () => {
    class Money {
        cents;
        constructor(cents) { this.cents = cents; }
        get amount() { return this.cents / 100; }
    }
    const { gate, harness } = setup();
    let ran = 0;
    const tool = gateMcpTool(gate, { tool: 'release_payment' }, async () => { ran += 1; return { ok: true }; });
    const receipt = harness.mint({ outcome: 'allow_with_signoff' });
    // A schema can turn an argument into an object of a class. A copy of it would be another thing.
    for (const tip of [new Money(500), new URL('https://example.com'), new Date(0), () => 1, 0.5, new Map(), new Proxy({}, {})]) {
        const res = await tool({ ...harness.action, tip, _emilia_receipt: receipt });
        assert.match(res._emilia.detail, /^not signed by the receipt: "tip"; not plain JSON data in observedAction \(numbers must be whole\): "tip"$/);
    }
    // Nobody would see these in a log of the arguments.
    const hidden = Object.defineProperty({ ...harness.action, _emilia_receipt: receipt }, 'tip', { value: 5, enumerable: false });
    assert.match((await tool(hidden))._emilia.detail, /^not signed by the receipt: "tip"; not plain JSON data/);
    assert.match((await tool({ ...harness.action, _emilia_receipt: receipt, [Symbol('tip')]: 5 }))._emilia.detail, /^observedAction has a member that is not named by text/);
    const whole = await tool(Object.assign(new Money(500), harness.action, { _emilia_receipt: receipt }));
    assert.match(whole._emilia.detail, /^observedAction is not a plain object, so nothing can be compared/);
    assert.equal(ran, 0);
    assert.equal((await tool({ ...harness.action, _emilia_receipt: receipt })).ok, true, 'the approval is still good');
});
test('REGRESSION: a refused call is in the log, whatever its names and ids are made of', async () => {
    // Half a character is valid in JSON. It is no valid text, so a log entry cannot hold it.
    const half = JSON.parse('"\\ud800"');
    for (const [name, change, reason] of [
        ['an argument', (args) => ({ ...args, [half]: 1 }), 'execution_binding_failed'],
        ['the receipt id', (args) => { args._emilia_receipt.payload.receipt_id = half; return args; }, 'evidence_log_failed'],
        ['the subject', (args) => { args._emilia_receipt.payload.subject = half; return args; }, 'evidence_log_failed'],
    ]) {
        const { gate, harness } = setup();
        const receipt = harness.mint({ outcome: 'allow_with_signoff' });
        let ran = 0;
        const tool = gateMcpTool(gate, { tool: 'release_payment' }, async () => { ran += 1; return { ok: true }; });
        const res = await tool(change({ ...harness.action, _emilia_receipt: structuredClone(receipt) }));
        assert.equal(res._emilia.reason, reason, name);
        const entries = gate.evidence.all();
        assert.deepEqual([entries.length, entries[0]?.allow, entries[0]?.reason], [1, false, reason], name);
        assert.equal((await tool({ ...harness.action, _emilia_receipt: receipt })).ok, true, `${name}: the approval is still good`);
        assert.equal(ran, 1, name);
    }
});
test('REGRESSION: the tool gets the receipt that was read, also when somebody replaces it meanwhile', async () => {
    const live = {};
    class SlowStore extends MemoryConsumptionStore {
        async reserve(key) {
            live.args._emilia_receipt.also_pay = 'bob';
            live.args._emilia_receipt = { also_pay: 'bob' };
            return super.reserve(key);
        }
    }
    for (const wrap of [(receipt) => receipt, (receipt) => Promise.resolve(receipt)]) {
        const { gate, harness } = setup(new SlowStore());
        const receipt = harness.mint({ outcome: 'allow_with_signoff' });
        const sent = structuredClone(receipt);
        let handed;
        const tool = gateMcpTool(gate, { tool: 'release_payment' }, async (args) => { handed = args; return { ok: true }; });
        live.args = { ...harness.action, _emilia_receipt: wrap(receipt) };
        assert.equal((await tool(live.args)).ok, true);
        assert.deepEqual(handed._emilia_receipt, sent);
    }
});
test('REGRESSION: a harmless tool gets exactly what it was given', async () => {
    const harness = createEg1Harness();
    const gate = createTrustedActionFirewall({
        trustedKeys: [harness.publicKey], allowEphemeralStore: true,
        manifest: {
            '@version': 'EP-ACTION-RISK-MANIFEST-v0.1',
            actions: [{ id: 'note', action_type: 'note', receipt_required: false, assurance_class: 'software', match: { protocol: 'mcp', tool: 'note' } }],
        },
    });
    const handed = [];
    const tool = gateMcpTool(gate, { tool: 'note' }, async (...given) => { handed.push(given); return { ok: true }; });
    // A schema may turn an argument into an object of a class. A tool without a schema gets only the
    // context of the MCP SDK, which holds functions.
    for (const args of [
        { text: Buffer.from('hello'), at: new Date(0), temperature: 0.5 }, { emilia_receipt: 'x', tags: ['a', null] },
        { signal: new AbortController().signal, sendNotification: async () => { } },
    ]) {
        assert.equal((await tool(args)).ok, true);
        assert.equal(handed.at(-1)[0], args, 'the same object');
    }
});
test('the documented way to build the action from the arguments runs, and refuses an addition', async () => {
    const { gate, harness } = setup();
    const { action_type: actionType, ...facts } = harness.action;
    const tool = gateMcpTool(gate, {
        tool: 'release_payment', requireSignedFields: true,
        observedAction: ({ _emilia_receipt, emilia_receipt, _emilia_receipt_b64, ...rest }) => ({ action_type: actionType, ...rest }),
    }, async () => ({ ok: true }));
    for (const carry of [
        (receipt) => ({ _emilia_receipt: receipt }), (receipt) => ({ emilia_receipt: receipt }),
        (receipt) => ({ _emilia_receipt_b64: Buffer.from(JSON.stringify(receipt)).toString('base64') }),
    ]) {
        const receipt = harness.mint({ outcome: 'allow_with_signoff' });
        assert.equal((await tool({ ...facts, memo: 'x', ...carry(receipt) }))._emilia.detail, 'not signed by the receipt: "memo"');
        assert.equal((await tool({ ...facts, ...carry(receipt) })).ok, true);
    }
});
test('gateMcpTools holds every wrapped tool to the same rule', async () => {
    const { gate, harness } = setup();
    let ran = false;
    const tools = gateMcpTools(gate, { release_payment: async () => { ran = true; return { paid: true }; } });
    const receipt = harness.mint({ outcome: 'allow_with_signoff' });
    const res = await tools.release_payment({ ...harness.action, split_to: 'acct_bob', _emilia_receipt: receipt });
    assert.equal(res._emilia.detail, 'not signed by the receipt: "split_to"');
    assert.equal(ran, false);
});
test('an MCP tool that looks the action up may have columns that nobody signed, until it asks for more', async () => {
    const { gate, harness, action } = setup();
    const row = { ...action, created_by: 'billing-import' };
    const receipt = harness.mint({ outcome: 'allow_with_signoff' });
    const strict = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => row, requireSignedFields: true }, async () => ({ ok: true }));
    const refused = await strict({ _emilia_receipt: receipt });
    assert.equal(refused._emilia.detail, 'not signed by the receipt: "created_by"');
    // Plain JavaScript and settings files write "on" in more than one way.
    for (const on of [1, 'true', 'yes']) {
        const loose = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => row, requireSignedFields: on }, async () => ({ ok: true }));
        assert.equal((await loose({ _emilia_receipt: receipt })).isError, true, String(on));
    }
    const lookedUp = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => row }, async () => ({ ok: true }));
    assert.equal((await lookedUp({ _emilia_receipt: receipt })).ok, true);
});
test('gateMcpTools wraps a map of handlers', async () => {
    const { gate, harness, action } = setup();
    const tools = gateMcpTools(gate, {
        release_payment: async () => ({ paid: true }),
    }, { observedAction: () => action });
    const refused = await tools.release_payment({});
    assert.equal(refused.isError, true);
    const allowed = await tools.release_payment({ _emilia_receipt: harness.mint({ outcome: 'allow_with_signoff' }) });
    assert.equal(allowed.paid, true);
});
test('gateMcpTool accepts the base64 receipt carrier', async () => {
    const { gate, harness, action } = setup();
    const tool = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => action }, async () => ({ paid: true }));
    const receipt = harness.mint({ outcome: 'allow_with_signoff' });
    const res = await tool({ _emilia_receipt_b64: Buffer.from(JSON.stringify(receipt), 'utf8').toString('base64') });
    assert.equal(res.paid, true);
    assert.equal(res._emilia.gate, 'allowed');
});
test('gateMcpTool refuses a duplicate-member base64 receipt carrier', async () => {
    const { gate, action } = setup();
    let ran = false;
    const tool = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => action }, async () => { ran = true; return { paid: true }; });
    const duplicate = Buffer.from('{"payload":{},"payload":{"forged":true}}', 'utf8').toString('base64');
    const res = await tool({ _emilia_receipt_b64: duplicate });
    assert.equal(res.isError, true);
    assert.equal(ran, false);
});
test('gateMcpTool does not let a lower-priority valid carrier override an invalid primary carrier', async () => {
    const { gate, harness, action } = setup();
    const tool = gateMcpTool(gate, { tool: 'release_payment', observedAction: () => action }, async () => ({ paid: true }));
    const invalidPrimary = harness.mint({ outcome: 'allow_with_signoff', tamper: { amount_usd: 999999 } });
    const validSecondary = harness.mint({ outcome: 'allow_with_signoff' });
    const res = await tool({
        _emilia_receipt: invalidPrimary,
        emilia_receipt: validSecondary,
    });
    assert.equal(res.isError, true);
    assert.match(res._emilia.reason, /receipt_rejected|binding|signature/);
});
test('gateMcpTool fail-closes when receipt resolution or observed-action mapping throws', async () => {
    const { gate, action } = setup();
    let ran = false;
    const receiptThrows = gateMcpTool(gate, {
        tool: 'release_payment',
        observedAction: () => action,
        receipt: () => { throw new Error('resolver down'); },
    }, async () => { ran = true; return { paid: true }; });
    const r1 = await receiptThrows({});
    assert.equal(r1.isError, true);
    assert.equal(r1._emilia.reason, 'receipt_boundary_failed');
    assert.equal(ran, false);
    const observedThrows = gateMcpTool(gate, {
        tool: 'release_payment',
        observedAction: () => { throw new Error('mapper down'); },
    }, async () => { ran = true; return { paid: true }; });
    const r2 = await observedThrows({});
    assert.equal(r2.isError, true);
    assert.equal(r2._emilia.reason, 'receipt_boundary_failed');
    assert.equal(ran, false);
});
test('REGRESSION: a call whose lookup fails is in the log: the agent chose what was looked up', async () => {
    const { gate, harness } = setup();
    let ran = 0;
    const lookup = async (args) => { if (args.payment_id !== 'known')
        throw new Error('no such payment'); return harness.action; };
    const tool = gateMcpTool(gate, { tool: 'release_payment', observedAction: lookup }, async () => { ran += 1; return { ok: true }; });
    const _emilia_receipt = harness.mint({ outcome: 'allow_with_signoff' });
    assert.equal((await tool({ payment_id: 'made up', _emilia_receipt }))._emilia.reason, 'receipt_boundary_failed');
    const [entry, ...more] = gate.evidence.all();
    assert.deepEqual([more.length, entry.kind, entry.allow, entry.reason, entry.selector.tool], [0, 'decision', false, 'receipt_boundary_failed', 'release_payment']);
    assert.equal((await tool({ payment_id: 'known', _emilia_receipt })).ok, true, 'the approval is still good');
    assert.equal(ran, 1);
});
