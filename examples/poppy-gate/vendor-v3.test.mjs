// SPDX-License-Identifier: Apache-2.0
// Generated from vendor-v3.test.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
import test from 'node:test';
import assert from 'node:assert/strict';
import { key, vendorDemo } from './vendor-v3.mjs';
function toolReply(reply) {
    assert.ok('structuredContent' in reply);
    return reply;
}
function pendingReply(reply) {
    assert.ok('status' in reply);
    return reply;
}
const active = () => true;
test('MCP asks for approval, accepts opaque revision and ignores optional extensions', async () => {
    const d = await vendorDemo({ staff: active });
    const first = toolReply(await d.call(d.params));
    assert.equal(first.isError, true);
    assert.equal(first.structuredContent.operation.revision, d.approved._meta[key].revision);
    assert.equal(d.count(), 0);
    Object.assign(d.approved._meta[key], { input_type: 'future', other: 1 });
    const result = toolReply(await d.call(d.approved));
    assert.equal(result.isError, false);
    assert.deepEqual(await d.call(d.approved), result);
    assert.equal(d.count(), 1);
});
for (const [name, staff] of Object.entries({ unknown: () => undefined, revoked: () => false,
    unavailable: () => { throw Error('directory offline'); } })) {
    test(name + ' authority prevents payment', async () => {
        const d = await vendorDemo({ staff });
        assert.equal(toolReply(await d.call(d.approved)).structuredContent.error, 'approval_declined');
        assert.equal(d.count(), 0);
    });
}
test('recheck at dispatch and preserve the outcome after removal', async () => {
    let permitted = true;
    const d = await vendorDemo({ staff: (id, t) => permitted && id === 'approver:123' && t.amount === '25000.00' });
    const pending = d.call(d.approved);
    permitted = false;
    assert.equal(toolReply(await pending).isError, true);
    assert.equal(d.count(), 0);
    permitted = true;
    const ok = toolReply(await d.call(d.approved));
    assert.equal(ok.isError, false);
    permitted = false;
    assert.deepEqual(await d.call(d.approved), ok);
    assert.equal(d.count(), 1);
});
test('provider response loss and concurrent retries remain unresolved', async () => {
    const d = await vendorDemo({ staff: active, loseReply: true });
    const out = await Promise.all([d.call(d.approved), d.call(d.approved)]);
    for (const r of [...out, await d.call(d.approved)])
        assert.equal(pendingReply(r).status, 503);
    assert.equal(d.count(), 1);
});
test('expired operation', async () => {
    const d = await vendorDemo({ staff: active, clock: () => Date.parse('2026-10-12T18:05:00Z') });
    assert.equal(toolReply(await d.call(d.approved)).isError, true);
    assert.equal(d.count(), 0);
});
test('agent statement alone cannot replace company approval evidence', async () => {
    const d = await vendorDemo({ staff: active });
    assert.equal(toolReply(await d.call(d.approved, {})).isError, true);
    assert.equal(d.count(), 0);
});
for (const change of [{ approver: 'agent' }, { revision: 'old' }, { operation_id: 'other' }]) {
    test('reject ' + JSON.stringify(change), async () => {
        const d = await vendorDemo({ staff: active });
        Object.assign(d.approved._meta[key], change);
        assert.equal(toolReply(await d.call(d.approved)).isError, true);
        assert.equal(d.count(), 0);
    });
}
test('payee change requires a new order', async () => {
    const d = await vendorDemo({ staff: active });
    d.approved.arguments.destination = 'other';
    assert.equal(toolReply(await d.call(d.approved)).isError, true);
    assert.equal(d.count(), 0);
});
test('removing the signer after a lost provider reply cannot turn an unknown outcome into a refusal', async () => {
    let allowed = true;
    let checks = 0;
    const d = await vendorDemo({ staff: () => { checks++; return allowed; }, loseReply: true });
    assert.equal(pendingReply(await d.call(d.approved)).status, 503);
    allowed = false;
    const after = pendingReply(await d.call(d.approved));
    assert.equal(after.status, 503);
    assert.equal(after.headers['Retry-After'], '5');
    assert.equal(checks, 1);
    assert.equal(d.count(), 1);
});
