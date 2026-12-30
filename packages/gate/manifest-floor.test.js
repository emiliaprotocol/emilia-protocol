// SPDX-License-Identifier: Apache-2.0
// Generated from manifest-floor.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// Regression: the gate's action-control manifest validator enforces the key-class
// floor. A critical (typically irreversible) action must be bound to a human key,
// so it MUST NOT be satisfiable by the weakest 'software' tier. This matters twice
// over here because normalizeAssurance() defaults a missing or unrecognized tier to
// 'software' — without the floor, a critical action that simply omitted its tier
// would be silently downgraded to a bare machine key. Parity with the author-time
// guard in packages/require-receipt.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createDefaultActionControlManifest, validateActionControlManifest } from './action-control-manifest.js';
const critical = (assurance_class) => createDefaultActionControlManifest({
    includePassThrough: false,
    extraActions: [{
            id: 'wire',
            action_type: 'payment.release',
            match: { protocol: 'mcp', tool: 'release_payment' },
            receipt_required: true,
            risk: 'critical',
            max_age_sec: 900,
            execution_binding: { required_fields: ['amount', 'account'] },
            ...(assurance_class ? { assurance_class } : {}),
        }],
});
test('KEY-CLASS FLOOR: a critical action on the software tier is rejected', () => {
    const r = validateActionControlManifest(critical('software'));
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => e.includes('must be class_a or quorum when risk is critical')), `expected the critical key-class floor to fire, got: ${JSON.stringify(r.errors)}`);
});
test('KEY-CLASS FLOOR: a critical action with an omitted tier fails closed (normalize -> software)', () => {
    const r = validateActionControlManifest(critical(null));
    assert.equal(r.ok, false, 'an omitted tier on a critical action must not silently pass as software');
    assert.ok(r.errors.some((e) => e.includes('must be class_a or quorum when risk is critical')));
});
test('a critical action on class_a or quorum validates', () => {
    for (const tier of ['class_a', 'quorum']) {
        const r = validateActionControlManifest(critical(tier));
        assert.equal(r.ok, true, `tier ${tier} should validate at critical risk, got: ${JSON.stringify(r.errors)}`);
    }
});
// The manifest builder once turned a level it did not know into `software`, and a
// risk it did not know into `high`. `Class-A` then asked for no person at all, and
// `Critical` lost the floor above.
const custom = (settings) => createDefaultActionControlManifest({
    includePassThrough: false,
    extraActions: [{
            id: 'wire',
            action_type: 'payment.release',
            match: { protocol: 'mcp', tool: 'release_payment' },
            receipt_required: true,
            execution_binding: { required_fields: ['amount', 'account'] },
            ...settings,
        }],
});
test('REGRESSION: a misspelled level or risk cannot become a weaker one in a built manifest', () => {
    for (const assurance_class of ['Class-A', 'class-a', 'CLASS_A', 'Quorum', '', null]) {
        assert.throws(() => custom({ risk: 'high', assurance_class }), /"wire": assurance_class_unknown/);
    }
    for (const risk of ['Critical', 'CRITICAL', 'severe', '', null]) {
        assert.throws(() => custom({ risk, assurance_class: 'software' }), /"wire": risk_unknown/);
    }
});
test('REGRESSION: an entry that does not say whether it needs a receipt is not built as harmless', () => {
    const critical = { risk: 'critical', assurance_class: 'class_a' };
    for (const settings of [
        { receipt_required: undefined }, { receipt_required: undefined, receiptRequired: true },
        { receipt_required: null }, { receipt_required: 0 }, { receipt_required: 'true' }, { receipt_required: 'false' },
    ]) {
        assert.throws(() => custom({ ...critical, ...settings }), /"wire": receipt_required_unknown/, JSON.stringify(settings));
    }
    const [harmless] = custom({ receipt_required: false }).actions.filter((action) => action.id === 'wire');
    assert.equal(harmless.receipt_required, false);
});
test('REGRESSION: a level under its other spelling is read, not dropped', () => {
    const [entry] = custom({ risk: 'high', assuranceClass: 'class_a' }).actions.filter((action) => action.id === 'wire');
    assert.equal(entry.assurance_class, 'class_a');
    assert.throws(() => custom({ risk: 'high', assuranceClass: 'Class-A' }), /"wire": assurance_class_unknown/);
    for (const [assuranceClass, assurance_class] of [['class_a', 'software'], ['software', 'class_a'], ['Class-A', 'class_a']]) {
        assert.throws(() => custom({ risk: 'high', assuranceClass, assurance_class }), /"wire": assurance_class_conflict/);
    }
});
test('settings that are left out keep their defaults, and exact ones are kept', () => {
    const [byDefault] = custom({}).actions.filter((action) => action.id === 'wire');
    assert.equal(byDefault.risk, 'high');
    assert.equal(byDefault.assurance_class, 'software');
    const [exact] = custom({ risk: 'critical', assurance_class: 'quorum' }).actions.filter((action) => action.id === 'wire');
    assert.equal(exact.risk, 'critical');
    assert.equal(exact.assurance_class, 'quorum');
});
