// SPDX-License-Identifier: Apache-2.0
// Generated from observed-action.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
// What the executor is about to do, compared with what the receipt signs. Two rules:
//
// 1. Where a signed field is read. An issuer writes the facts into the claim, or signs the
//    action as one object, claim.canonical_action. Both count, by one rule.
// 2. When it is compared. Always, once observedAction is passed: by the manifest's list of
//    fields, and where no list applies, field by field.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { approvalActionHash, verifyEmiliaReceipt } from '@emilia-protocol/require-receipt';
import { canonicalize, capabilityActionDigest, CAPABILITY_CAID_SCOPE_PROFILE, CAPABILITY_SCOPE_PROFILE, createAtomicEvidenceLog, createEg1Harness, createEvidenceLog, createGate, createMemoryAtomicEvidenceBackend, createMemoryCapabilityStore, createProtectedActionRegistry, createRuntimeMonitor, hashCanonical, MemoryConsumptionStore, mintCapabilityReceipt, verifyExecutionBinding, } from './index.js';
import { gateMcpTool } from './mcp.js';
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
/** A gate whose manifest lists these facts for the tool, or a gate without a manifest. */
const gateFor = (fields, options = {}) => createGate({
    trustedKeys: [ISSUER],
    allowEphemeralStore: true,
    ...(fields && {
        manifest: {
            '@version': 'EP-ACTION-RISK-MANIFEST-v0.1',
            actions: [{
                    id: 'wire', ...TYPE, match: TOOL, receipt_required: true, risk: 'high', assurance_class: 'software',
                    execution_binding: { required_fields: fields },
                }],
        },
    }),
    ...options,
});
const LISTED = Object.keys(WIRE);
const selectorOf = (fields) => (fields ? TOOL : TYPE);
/** Run one wire. Says `paid`, or what Gate says about the fields, or else its code. */
async function wire(fields, input) {
    let paid = 0;
    const out = await gateFor(fields).run({ selector: selectorOf(fields), ...input }, async () => { paid += 1; });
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
// ── 1. Where a signed field is read ──────────────────────────────────────────
test('the facts count where the issuer signed them: in the claim, in canonical_action, or in both alike', async () => {
    for (const [label, claim] of [
        ['in the claim', WIRE],
        ['in canonical_action', signedAs(WIRE)],
        ['in canonical_action, with a digest without sha256:', signedAs(WIRE, { action_hash: digest(WIRE).slice(7) })],
        ['in canonical_action, with a digest in capitals', signedAs(WIRE, { action_hash: digest(WIRE).slice(7).toUpperCase() })],
        ['in both alike', { ...WIRE, ...signedAs(WIRE) }],
        ['some here and some there', { ...signedAs(WITHOUT_DESTINATION), destination: WIRE.destination }],
    ]) {
        for (const fields of [LISTED, null]) {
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
        for (const fields of [LISTED, null]) {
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
    for (const fields of [LISTED, null]) {
        assert.equal(await wire(fields, { receipt: receipt(refund), observedAction: WIRE }), 'not signed by the receipt (claim.canonical_action does not count: claim.action_type names another action type): '
            + '"amount", "currency", "destination"; signed twice with different values, in claim and in claim.canonical_action: "action_type"');
    }
    assert.match(await wire(['amount'], { receipt: receipt(refund), observedAction: WIRE }), /names another action type\): "amount"; signed twice with different values, in claim and in claim\.canonical_action: "action_type"$/);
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
            for (const fields of [LISTED, null]) {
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
        for (const fields of [LISTED, null]) {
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
    const ask = (claim, observed = observedAction) => ([requirement, null].map((list) => verifyExecutionBinding({ requirement: list, receipt: signed(claim), observedAction: observed })));
    for (const result of ask(bound))
        assert.equal(result.ok, true, 'the premise');
    // Unreadable in the claim is not the same as absent: canonical_action does not step in.
    for (const claim of [getter({ ...bound }), hidden(40, { ...bound })]) {
        for (const result of ask(claim))
            assert.deepEqual([result.ok, result.invalid_signed_fields], [false, ['amount']]);
    }
    const [beside] = [{ execution_binding: { required_fields: ['currency'] } }].map((list) => verifyExecutionBinding({
        requirement: list, receipt: signed(getter({ ...bound })), observedAction: { currency: 'USD', amount: 40 }
    }));
    assert.deepEqual([beside.ok, beside.invalid_signed_fields], [false, ['amount']], 'also where the list does not name it');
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
// ── 2. When it is compared ───────────────────────────────────────────────────
test('REGRESSION: a gate without a manifest runs exactly the action that was approved', async () => {
    const approved = receipt(signedAs(WIRE));
    assert.equal(await wire(null, { receipt: approved, observedAction: WIRE }), 'paid');
    assert.equal(await wire(null, { receipt: approved, observedAction: { ...WIRE, amount: 999_999, destination: 'acct_2' } }), 'different in observedAction and in the receipt: "amount", "destination"');
    assert.equal(await wire(null, { receipt: approved, observedAction: { ...WIRE, memo: 'rush' } }), 'not signed by the receipt: "memo"');
    assert.equal(await wire(null, { receipt: receipt(TYPE), observedAction: WIRE }), 'not signed by the receipt: "amount", "currency", "destination"');
    // What the receipt signs and observedAction leaves out is not compared. The README says so.
    assert.equal(await wire(null, { receipt: approved, observedAction: TYPE }), 'paid');
});
test('without a list, null is a value: it must be signed as null', async () => {
    const action = { ...WIRE, memo: null };
    assert.equal(await wire(null, { receipt: receipt(signedAs(action)), observedAction: action }), 'paid');
    assert.equal(await wire(null, { receipt: receipt(signedAs(WIRE)), observedAction: action }), 'not signed by the receipt: "memo"');
    assert.equal(await wire(null, { receipt: receipt(signedAs(action)), observedAction: { ...WIRE, memo: 'rush' } }), 'different in observedAction and in the receipt: "memo"');
    // On a manifest's list a field has to say something, as before.
    assert.equal(await wire(['memo'], { receipt: receipt(signedAs(action)), observedAction: action }), 'not signed by the receipt: "memo"; not given by observedAction: "memo"');
});
test('REGRESSION: a field outside the list may be missing, but it must not contradict the receipt', async () => {
    const shop = 'Bicycle Shop';
    const different = 'different in observedAction and in the receipt: "payee"';
    const digestOfAnother = { action_hash: digest(WIRE) };
    for (const [label, claim] of [
        ['in the claim', { ...WIRE, payee: shop }],
        ['in canonical_action', signedAs({ ...WIRE, payee: shop })],
        ['the listed fields in the claim, the name in canonical_action', { ...WIRE, ...signedAs({ ...WIRE, payee: shop }) }],
        ['in a canonical_action that is not bound to the claim', { ...WIRE, canonical_action: { payee: shop }, ...digestOfAnother }],
    ]) {
        const attempt = (payee) => wire(LISTED, { receipt: receipt(claim), observedAction: { ...WIRE, payee } });
        assert.equal(await attempt(shop), 'paid', label);
        assert.equal(await attempt('Mallory Ltd'), different, label);
        assert.equal(await attempt(null), different, `${label}: no name in the records`);
        assert.equal(await attempt(undefined), 'not plain JSON data in observedAction (numbers must be whole): "payee"', label);
        assert.equal(await wire(LISTED, { receipt: receipt(claim), observedAction: WIRE }), 'paid', `${label}: only the receipt has it`);
    }
    const twice = { ...signedAs({ ...WIRE, payee: shop }), payee: 'Mallory Ltd' };
    for (const payee of [shop, 'Mallory Ltd']) {
        assert.equal(await wire(LISTED, { receipt: receipt(twice), observedAction: { ...WIRE, payee } }), 'signed twice with different values, in claim and in claim.canonical_action: "payee"');
    }
    // What only the observation has is the operator's own and is not compared, whatever it holds.
    assert.equal(await wire(LISTED, { receipt: receipt(WIRE), observedAction: { ...WIRE, payee: 'x', id: 7n, seen: new Date(0), fee: 1.25 } }), 'paid');
});
test('REGRESSION: an outcome or approver column of a record is not held against what the claim says about the approval', async () => {
    const about = { approver: 'ep:approver:jane' };
    const claim = receipt({ ...WIRE, ...about });
    for (const extra of [{ outcome: 'pending' }, { approver: null }, { outcome: 'paid', approver: 'bob', signoff: false, quorum: 2 }]) {
        assert.equal(await wire(LISTED, { receipt: receipt({ ...WIRE, ...about }), observedAction: { ...WIRE, ...extra } }), 'paid', JSON.stringify(extra));
    }
    // Listed by a manifest, or signed as part of the action itself, such a member is a fact.
    assert.equal(await wire([...LISTED, 'approver'], { receipt: claim, observedAction: { ...WIRE, approver: 'bob' } }), 'different in observedAction and in the receipt: "approver"');
    for (const [name, value] of [['outcome', 'allow'], ['approver', 'ep:approver:jane']]) {
        const signed = receipt(signedAs({ ...WIRE, [name]: value }));
        assert.equal(await wire(LISTED, { receipt: signed, observedAction: { ...WIRE, [name]: 'other' } }), `different in observedAction and in the receipt: "${name}"`);
    }
});
test('REGRESSION: a record column is not held against what the hosted claim says about the evaluation', async () => {
    const members = [
        'observed_decision', 'enforcement_mode', 'policy_id', 'policy_hash', 'action_hash', 'before_state_hash', 'after_state_hash',
    ];
    const signed = signedAs(WIRE);
    const hosted = {
        ...signed, observed_decision: 'allow', enforcement_mode: 'enforce', policy_id: 'policy-1', policy_hash: 'p1',
        before_state_hash: 'b1', after_state_hash: 'a1',
    };
    for (const name of members) {
        const attempt = (fields, claim) => wire(fields, { receipt: receipt(claim), observedAction: { ...WIRE, [name]: 'own' } });
        assert.equal(await attempt(LISTED, hosted), 'paid', name);
        // Listed by a manifest, such a member is a fact.
        assert.equal(await attempt([...LISTED, name], hosted), `different in observedAction and in the receipt: "${name}"`, name);
        // So it is when the signed action has it.
        const action = signedAs({ ...WIRE, [name]: 'signed' });
        assert.equal(await attempt(LISTED, { ...hosted, ...action, ...(name === 'action_hash' ? {} : { [name]: 'signed' }) }), name === 'action_hash' ? 'signed twice with different values, in claim and in claim.canonical_action: "action_hash"'
            : `different in observedAction and in the receipt: "${name}"`, name);
    }
});
test('REGRESSION: the caller does not decide how long the comparison takes', async () => {
    // The members of an observation can come from whoever calls. This counts how often one of
    // them is looked at.
    const members = Object.fromEntries(Array.from({ length: 10_000 }, (_, n) => [`k${n}`, n]));
    let looks = 0;
    const observedAction = new Proxy({ ...WIRE, ...members }, {
        getOwnPropertyDescriptor(target, field) { looks += 1; return Reflect.getOwnPropertyDescriptor(target, field); },
    });
    const requirement = { execution_binding: { required_fields: LISTED } };
    const document = receipt(signedAs({ ...WIRE, payee: 'Bicycle Shop' }));
    assert.equal(verifyExecutionBinding({ requirement, receipt: document, observedAction }).ok, true);
    assert.ok(looks < 30, `with a list, ${looks} looks: as many as the list and the receipt have fields`);
    looks = 0;
    const all = verifyExecutionBinding({ receipt: document, observedAction });
    assert.deepEqual([all.ok, all.detail, looks], [false, 'observedAction has more than 256 members, so nothing can be compared', 0]);
    const facts = (count) => ({ ...WIRE, ...Object.fromEntries(Object.entries(members).slice(0, count - LISTED.length)) });
    for (const [count, said] of [[256, 'paid'], [257, all.detail]]) {
        assert.equal(await wire(null, { receipt: receipt(facts(count)), observedAction: facts(count) }), said, `${count} members`);
    }
});
test('an observation with nothing in it is refused, and none at all is as before', async () => {
    class Payment {
        amount = 40;
    }
    const approved = receipt(signedAs(WIRE));
    for (const [observedAction, said] of [
        [{}, 'is empty'], [undefined, 'has no value'], [null, 'has no value'], ['', 'is not a plain object'], [0, 'is not a plain object'],
        [false, 'is not a plain object'], [[], 'is not a plain object'], [[WIRE], 'is not a plain object'], [new Map(Object.entries(WIRE)), 'is not a plain object'],
        [new Payment(), 'is not a plain object'], [Promise.resolve(WIRE), 'is not a plain object'], [{ [Symbol('amount')]: 40 }, 'has a member that is not named by text'],
    ]) {
        assert.equal(await wire(null, { receipt: approved, observedAction }), `observedAction ${said}, so nothing can be compared`, String(said));
    }
    assert.equal(await wire(null, { receipt: approved, observedAction: { ...WIRE, amount: 19.99 } }), 'not plain JSON data in observedAction (numbers must be whole): "amount"');
    assert.equal(await wire(null, { receipt: approved }), 'paid');
    // With a list, no observation was refused already.
    assert.match(await wire(LISTED, { receipt: approved }), /^not given by observedAction: "action_type"/);
    assert.match(await wire(LISTED, { receipt: approved, observedAction: new Payment() }), /^not given, because observedAction is not a plain object/);
});
test('a refusal names a dozen fields and counts the rest', async () => {
    const many = Object.fromEntries(Array.from({ length: 20 }, (_, n) => [`f${n}`, n]));
    assert.equal(await wire(null, { receipt: receipt(signedAs(WIRE)), observedAction: many }), `not signed by the receipt: ${Array.from({ length: 12 }, (_, n) => `"f${n}"`).join(', ')} and 8 more`);
    assert.equal(await wire(null, { receipt: receipt(signedAs(WIRE)), observedAction: { 'a"\nb': 1 } }), 'not signed by the receipt: "a\\"\\nb"');
});
test('a lookup that finds nothing does not switch the comparison off, in any wrapper', async () => {
    const approved = receipt(signedAs(WIRE));
    const nothing = 'observedAction has no value, so nothing can be compared';
    const respond = () => {
        const res = { setHeader() { }, status: (code) => { res.code = code; return res; }, json: (body) => { res.body = body; return res; } };
        return res;
    };
    for (const [label, options, extra, said] of [
        ['found', { observedAction: async () => WIRE }, {}, 'paid'],
        ['a function that finds nothing', { observedAction: async () => undefined }, {}, nothing],
        ['a value left empty', { observedAction: undefined }, {}, nothing],
        ['set by an earlier step', {}, { emiliaObservedAction: WIRE }, 'paid'],
        ['left empty by an earlier step', {}, { emiliaObservedAction: null }, nothing],
        ['no observation at all', {}, {}, 'paid'],
    ]) {
        let paid = 0;
        const res = respond();
        await gateFor(null).route(async () => { paid += 1; }, { selector: TYPE, ...options })({ headers: {}, body: { emilia_receipt: approved }, ...extra }, res);
        assert.equal(paid ? 'paid' : res.body.rejected.detail, said, `route: ${label}`);
        if (Object.keys(extra).length > 0)
            continue;
        const guarded = gateFor(null).guard(async () => 'paid', { selector: TYPE, receipt: () => approved, ...options });
        assert.equal(await guarded().catch((error) => error.gate.detail), said, `guard: ${label}`);
    }
});
test('an observation that an input has from its class is compared like any other, and read once', async () => {
    const approved = receipt(signedAs(WIRE));
    for (const [amount, said] of [[40, 'paid'], [41, 'different in observedAction and in the receipt: "amount"']]) {
        let reads = 0;
        const input = (own) => Object.assign(Object.create({ get observedAction() { reads += 1; return { ...WIRE, amount }; } }), own);
        const out = await gateFor(null).run(input({ selector: TYPE, receipt: approved }), async () => 'paid');
        assert.equal(out.result ?? out.authorization.detail, said, 'run');
        const checked = await gateFor(null).check(input({ selector: TYPE, receipt: approved }));
        assert.equal(checked.detail ?? 'paid', said, 'check');
        assert.equal(reads, 2, 'a second look could find something else');
        const guarded = gateFor(null).guard(async () => 'paid', input({ selector: TYPE, receipt: () => approved }));
        assert.equal(await guarded().catch((error) => error.gate.detail), said, 'guard');
        assert.equal(verifyExecutionBinding(input({ receipt: approved })).detail ?? 'paid', said, 'verifyExecutionBinding');
    }
});
test('requireSignedFields: everything the observation says has to be signed, in every wrapper, also beside a list', async () => {
    const approved = receipt(signedAs(WIRE));
    const added = { ...WIRE, also_pay: 'acct_bob' };
    const said = 'not signed by the receipt: "also_pay"';
    for (const fields of [LISTED, ['action_type', 'amount'], null]) {
        const ask = { selector: selectorOf(fields), receipt: approved, requireSignedFields: true };
        assert.equal(await wire(fields, { ...ask, observedAction: added }), said, 'run');
        assert.equal(await wire(fields, { ...ask, observedAction: WIRE }), 'paid', 'run');
        const checked = await gateFor(fields).check({ ...ask, observedAction: added });
        assert.deepEqual([checked.allow, checked.detail], [false, said], 'check');
        const guarded = gateFor(fields).guard(async () => 'paid', {
            selector: selectorOf(fields), receipt: () => approved, observedAction: (payment) => payment, requireSignedFields: true,
        });
        assert.equal(await guarded(added).catch((error) => error.gate.detail), said, 'guard');
        assert.equal(await guarded(WIRE), 'paid', 'guard');
        const answers = [];
        const routed = gateFor(fields).route(async () => { answers.push('paid'); }, {
            selector: selectorOf(fields), receipt: () => approved, observedAction: (req) => req.body, requireSignedFields: true,
        });
        const res = { setHeader() { }, status() { return res; }, json(body) { answers.push(body.rejected.detail); } };
        await routed({ headers: {}, body: added }, res);
        await routed({ headers: {}, body: WIRE }, res);
        assert.deepEqual(answers, [said, 'paid'], 'route');
    }
});
test('requireSignedFields: the list still has to be there, a listed null is still missing, and another value is still named', async () => {
    const approved = receipt(signedAs({ ...WIRE, memo: null }));
    const ask = { receipt: approved, requireSignedFields: true };
    assert.equal(await wire(LISTED, { ...ask, observedAction: { ...WIRE, memo: null } }), 'paid', 'null is a value outside the list');
    assert.equal(await wire(LISTED, { ...ask, observedAction: WITHOUT_DESTINATION }), 'not given by observedAction: "destination"');
    assert.equal(await wire(LISTED, { ...ask, observedAction: { ...WIRE, destination: null } }), 'not given by observedAction: "destination"');
    assert.equal(await wire(LISTED, { ...ask, observedAction: { ...WIRE, memo: 'x' } }), 'different in observedAction and in the receipt: "memo"');
    for (const nothing of [undefined, null]) {
        assert.match(await wire(LISTED, { ...ask, observedAction: nothing }), /^observedAction has no value, so nothing can be compared; /);
    }
    // Whoever names the members of a call does not decide how long the comparison takes.
    const many = { ...WIRE, ...Object.fromEntries(Array.from({ length: 300 }, (_, n) => [`k${n}`, n])) };
    assert.match(await wire(LISTED, { ...ask, observedAction: many }), /^observedAction has more than 256 members, so nothing can be compared/);
});
test('REGRESSION: requireSignedFields without an observation is refused, in every wrapper, also without a manifest', async () => {
    const nothing = 'observedAction has no value, so nothing can be compared';
    const approved = receipt(signedAs(WIRE));
    const ask = { selector: selectorOf(null), receipt: approved, requireSignedFields: true };
    assert.equal(await wire(null, ask), nothing, 'run');
    const checked = await gateFor(null).check(ask);
    assert.deepEqual([checked.allow, checked.detail], [false, nothing], 'check');
    const refused = await gateFor(null).guard(async () => 'paid', { ...ask, receipt: () => approved })(WIRE).catch((error) => error.gate?.detail);
    assert.equal(refused, nothing, 'guard');
    const answers = [];
    const res = { setHeader() { }, status() { return res; }, json(body) { answers.push(body.rejected?.detail); } };
    await gateFor(null).route(async () => { answers.push('paid'); }, { ...ask, receipt: () => approved })({ headers: {}, body: WIRE }, res);
    assert.deepEqual(answers, [nothing], 'route');
    assert.equal(await wire(null, { selector: selectorOf(null), receipt: approved }), 'paid', 'nothing was asked for, so nothing is compared');
    for (const on of [1, 'true'])
        assert.equal(verifyExecutionBinding({ receipt: approved, requireSignedFields: on }).ok, false, String(on));
});
test('requireSignedFields: a member added while Gate waits is not run, and the execution record has to name them all', async () => {
    const approved = receipt(signedAs({ ...WIRE, payee: 'Bicycle Shop' }));
    const full = { ...WIRE, payee: 'Bicycle Shop' };
    const live = { ...full };
    const gate = gateFor(['action_type', 'amount'], { store: new SlowStore(() => { live.also_pay = 'acct_bob'; }) });
    const late = await gate.run({ selector: TOOL, receipt: approved, observedAction: live, requireSignedFields: true }, async () => 'paid');
    assert.equal(late.authorization.reason, 'observed_action_changed');
    const calm = gateFor(['action_type', 'amount']);
    const out = await calm.run({ selector: TOOL, receipt: approved, observedAction: full, requireSignedFields: true }, async () => 'paid', { recordExecution: false });
    assert.equal(out.result, 'paid');
    const binding = out.authorization.evidence.execution_binding;
    assert.equal(binding.field_source, 'list_and_observed_action');
    assert.deepEqual([...binding.required_fields].sort(), Object.keys(full).sort());
    const { payee: _payee, ...without } = full;
    for (const [observedAction, holds] of [[full, true], [without, false], [{ ...full, payee: 'Mallory' }, false], [{ ...full, also_pay: 'acct_bob' }, false]]) {
        const execution = await calm.recordExecution({ authorization: out.authorization, observedAction });
        assert.equal(execution.execution_binding.execution_binding_match, holds, JSON.stringify(observedAction));
    }
    const lacking = await calm.recordExecution({ authorization: out.authorization, observedAction: without });
    assert.deepEqual(lacking.execution_binding.execution_missing_observed_fields, ['payee']);
});
test('requireSignedFields: at Class A the people signed it, not only the issuer', async () => {
    const action = { ...WIRE, note: 'urgent' };
    const harness = createEg1Harness({ action, idPrefix: 'signed-fields' });
    const gate = createGate({
        manifest: {
            '@version': 'EP-ACTION-RISK-MANIFEST-v0.1',
            actions: [{ id: 'wire', ...TYPE, match: TOOL, receipt_required: true, risk: 'high', assurance_class: 'class_a', execution_binding: { required_fields: LISTED } }],
        },
        trustedKeys: [harness.publicKey], approverKeys: harness.approverKeys, rpId: harness.rpId, allowedOrigins: harness.allowedOrigins,
        quorumPolicy: harness.quorumPolicy, allowEphemeralStore: true,
    });
    const out = await gate.run({
        selector: TOOL, receipt: harness.mint({ outcome: 'allow_with_signoff' }), observedAction: action, requireSignedFields: true,
    }, async () => 'paid');
    assert.equal(out.result, 'paid');
    const added = await gate.run({
        selector: TOOL, receipt: harness.mint({ outcome: 'allow_with_signoff' }), observedAction: { ...action, also_pay: 'acct_bob' }, requireSignedFields: true,
    }, async () => 'paid');
    assert.equal(added.authorization.detail, 'not signed by the receipt: "also_pay"');
});
test('an MCP tool without observedAction compares its arguments, without the receipt that travels in them', async () => {
    const approved = receipt(signedAs(WIRE));
    const call = async (args, options = {}) => {
        const tool = gateMcpTool(gateFor(null), { tool: 'wire', action: WIRE.action_type, ...options }, async (given) => ({ paid: given.amount ?? true }));
        const answer = await tool(args);
        return answer.isError ? answer._emilia.detail ?? answer._emilia.reason : 'paid';
    };
    assert.equal(await call({ ...WIRE, _emilia_receipt: approved }), 'paid');
    assert.equal(await call({ ...WIRE, emilia_receipt: approved }), 'paid');
    assert.equal(await call(Object.freeze({ ...WIRE, _emilia_receipt: approved })), 'paid', 'arguments that nobody may change');
    assert.equal(await call({ ...WIRE, _emilia_receipt_b64: Buffer.from(JSON.stringify(approved)).toString('base64') }), 'paid');
    assert.equal(await call({ ...WIRE, amount: 999_999, _emilia_receipt: approved }), 'different in observedAction and in the receipt: "amount"');
    assert.equal(await call({ ...WIRE, _emilia_receipt: approved, note: 'x' }), 'not signed by the receipt: "note"');
    assert.equal(await call({ _emilia_receipt: approved }), 'observedAction is empty, so nothing can be compared');
    // A lookup in the operator's own system, also one that takes time, decides instead.
    assert.equal(await call({ _emilia_receipt: approved }, { observedAction: async () => WIRE }), 'paid');
    assert.equal(await call({ ...WIRE, _emilia_receipt: approved }, { observedAction: async () => ({ ...WIRE, amount: 41 }) }), 'different in observedAction and in the receipt: "amount"');
    assert.equal(await call({ ...WIRE, _emilia_receipt: approved }, { observedAction: async () => null }), 'observedAction has no value, so nothing can be compared');
    // An option that is there and empty is a lookup that found nothing. The agent's words do not step in.
    for (const observedAction of [undefined, null]) {
        assert.equal(await call({ ...WIRE, _emilia_receipt: approved }, { observedAction }), 'observedAction has no value, so nothing can be compared');
    }
    const down = () => { throw new Error('down'); };
    assert.equal(await call({ _emilia_receipt: approved }, { observedAction: async () => down() }), 'receipt_boundary_failed');
    assert.equal(await call(WIRE, { receipt: async () => down(), observedAction: down }), 'receipt_boundary_failed', 'and no rejection is left over');
});
/** A store that takes its time, like a database, and lets a test do something meanwhile. */
class SlowStore extends MemoryConsumptionStore {
    meanwhile;
    constructor(meanwhile) { super(); this.meanwhile = meanwhile; }
    async reserve(key) { await null; this.meanwhile(); return super.reserve(key); }
}
test('REGRESSION: an MCP tool is handed what was compared, so it need not look the action up again', async () => {
    const records = { action: WIRE };
    const seen = [];
    // Whoever may edit the records does so while Gate is at work. A second look would find this.
    const store = new SlowStore(() => { records.action = { ...WIRE, amount: 999_999 }; });
    const lookedUp = gateMcpTool(gateFor(null, { store }), {
        tool: 'wire', action: WIRE.action_type, observedAction: async () => records.action,
    }, async (args, extra, compared) => { seen.push(args.id, extra, compared); return {}; });
    assert.equal((await lookedUp({ id: 'pi_1', _emilia_receipt: receipt(WIRE) }, 'extra'))._emilia.gate, 'allowed');
    assert.deepEqual(seen, ['pi_1', 'extra', WIRE]);
    assert.equal(records.action.amount, 999_999, 'the records have changed meanwhile');
    // Without a lookup, these are the arguments without the receipt.
    const said = gateMcpTool(gateFor(null), { tool: 'wire', action: WIRE.action_type }, async (_args, _extra, compared) => ({ compared }));
    assert.deepEqual((await said({ ...WIRE, _emilia_receipt: receipt(WIRE) })).compared, WIRE);
});
test('REGRESSION: a record that is edited in place while Gate waits is not run, and the approval stays good', async () => {
    for (const fields of [LISTED, null]) {
        for (const [change, runs] of [[{ amount: 999_999 }, false], [{ amount: 40 }, true]]) {
            const live = { ...WIRE };
            const approved = receipt(signedAs(WIRE));
            const gate = gateFor(fields, { store: new SlowStore(() => { Object.assign(live, change); }) });
            const paid = [];
            const out = await gate.run({ selector: selectorOf(fields), receipt: approved, observedAction: live }, async () => { paid.push(live.amount); });
            assert.deepEqual(paid, runs ? [40] : []);
            if (runs)
                continue;
            assert.deepEqual([out.status, out.authorization.reason, out.body.rejected.reason], [428, 'observed_action_changed', 'observed_action_changed']);
            const honest = await gate.run({ selector: selectorOf(fields), receipt: approved, observedAction: WIRE }, async () => 'paid');
            assert.equal(honest.result, 'paid', 'nothing was used up');
        }
    }
});
test('REGRESSION: a compared member that is removed or added while Gate waits is not run', async () => {
    const approved = () => receipt(signedAs({ ...WIRE, payee: 'Bicycle Shop' }));
    const full = { ...WIRE, payee: 'Bicycle Shop' };
    const { payee: _payee, ...unnamed } = full;
    for (const [fields, start, edit] of [
        [LISTED, full, (live) => { delete live.payee; }],
        [LISTED, unnamed, (live) => { live.payee = 'Bicycle Shop'; }],
        [null, full, (live) => { delete live.payee; }],
        [null, full, (live) => { delete live.amount; }],
    ]) {
        const live = { ...start };
        const gate = gateFor(fields, { store: new SlowStore(() => edit(live)) });
        const document = approved();
        let paid = 0;
        const out = await gate.run({ selector: selectorOf(fields), receipt: document, observedAction: live }, async () => { paid += 1; });
        assert.deepEqual([out.ok, out.authorization.reason, paid], [false, 'observed_action_changed', 0], `${fields} ${edit}`);
        assert.equal((await gate.run({ selector: selectorOf(fields), receipt: document, observedAction: full }, async () => 'paid')).result, 'paid');
    }
});
test('REGRESSION: a record that is more than data is refused before the approval is reserved', async () => {
    const release = () => 'paid';
    for (const [extra, said] of [
        [{ release }, 'not data in observedAction, so it cannot be copied: "release"'],
        [{ release, id: 7, later: Promise.resolve(1) }, 'not data in observedAction, so it cannot be copied: "release", "later"'],
    ]) {
        const gate = gateFor(LISTED);
        const approved = receipt(WIRE);
        const refused = await gate.run({ selector: TOOL, receipt: approved, observedAction: { ...WIRE, ...extra } }, release);
        assert.deepEqual([refused.authorization.reason, refused.authorization.detail], ['observed_action_invalid', said]);
        assert.equal((await gate.run({ selector: TOOL, receipt: approved, observedAction: WIRE }, release)).result, 'paid', 'the approval was not used up');
        // Only run() hands a copy on. check() alone compares the listed fields, as before.
        assert.equal((await gate.check({ selector: TOOL, receipt: receipt(WIRE), observedAction: { ...WIRE, ...extra } })).allow, true);
    }
    const hidden = new Proxy({ ...WIRE }, {});
    const whole = await gateFor(LISTED).run({ selector: TOOL, receipt: receipt(WIRE), observedAction: hidden }, release);
    assert.equal(whole.authorization.detail, 'observedAction as a whole cannot be copied');
});
test('REGRESSION: a record with a binary column, a back-reference or deep nesting runs on its approval', async () => {
    let nested = {};
    for (let depth = 0; depth < 20_000; depth += 1)
        nested = { nested };
    const row = (extra) => ({ ...WIRE, ...extra });
    const cyclic = row({ items: [] });
    cyclic.items.push({ parent: cyclic });
    for (const [label, observedAction] of [
        ['a Buffer', row({ fingerprint: Buffer.from('ab') })],
        ['a Uint8Array', row({ bytes: new Uint8Array([1, 2]) })],
        ['a back-reference', cyclic],
        ['deep nesting', row({ nested })],
    ]) {
        let handed = null;
        const gate = gateFor(LISTED, { providerEntryGuard: (context) => { handed = context.observed_action; return { ok: true }; } });
        const out = await gate.run({ selector: TOOL, receipt: receipt(WIRE), observedAction }, async () => 'paid');
        // Deep nesting can be beyond what can be copied. Then nothing is used up.
        if (label === 'deep nesting' && !out.ok) {
            assert.equal(out.authorization.reason, 'observed_action_invalid');
            continue;
        }
        assert.equal(out.result, 'paid', label);
        assert.ok(Object.isFrozen(handed), `${label}: the guard cannot rewrite what it is handed`);
    }
});
test('the execution record has to name the same action, or the packet does not say rely', async () => {
    const gate = gateFor(null);
    const authorize = () => gate.check({ selector: TYPE, receipt: receipt(signedAs(WIRE)), observedAction: WIRE });
    for (const [record, verdict] of [
        [{ observedAction: WIRE }, 'rely'], [{ observedAction: { ...WIRE, amount: 41 } }, 'do_not_rely'],
        [{ observedAction: { action_type: WIRE.action_type } }, 'do_not_rely'], [{}, 'do_not_rely'],
        [{ observedAction: { ...WIRE, memo: 'rush' } }, 'do_not_rely'],
    ]) {
        const authorization = await authorize();
        const execution = await gate.recordExecution({ authorization, ...record });
        assert.equal((await gate.reliancePacket({ authorization, execution })).verdict, verdict, JSON.stringify(record));
    }
    const nullable = { ...WIRE, memo: null };
    const out = await gate.run({ selector: TYPE, receipt: receipt(signedAs(nullable)), observedAction: nullable }, async () => 'paid');
    assert.equal(out.packet.verdict, 'rely');
});
test('REGRESSION: the execution record also names what was compared beside the list', async () => {
    const gate = gateFor(LISTED);
    const full = { ...WIRE, payee: 'Bicycle Shop', memo: null };
    const authorize = () => gate.check({ selector: TOOL, receipt: receipt(signedAs(full)), observedAction: full });
    for (const [label, observedAction, verdict] of [
        ['the same record', full, 'rely'],
        ['with a column of its own', { ...full, row_id: 7 }, 'rely'],
        ['another payee name', { ...full, payee: 'Mallory Ltd' }, 'do_not_rely'],
        ['no payee name', { ...WIRE, memo: null }, 'do_not_rely'],
        ['another listed value', { ...full, amount: 41 }, 'do_not_rely'],
        ['no record', null, 'do_not_rely'],
    ]) {
        const authorization = await authorize();
        const execution = await gate.recordExecution({ authorization, observedAction });
        assert.equal((await gate.reliancePacket({ authorization, execution })).verdict, verdict, label);
    }
    const out = await gate.run({ selector: TOOL, receipt: receipt(signedAs(full)), observedAction: full }, async () => 'paid');
    assert.equal(out.packet.verdict, 'rely');
});
test('safe mode compares what a harmless action observes, too', async () => {
    const harness = createEg1Harness({ action: { action_type: 'balance.read', account: 'acct_1' } });
    const runtimeMonitor = createRuntimeMonitor();
    const selector = { protocol: 'mcp', tool: 'read_balance' };
    const gate = createGate({
        trustedKeys: [harness.publicKey], approverKeys: harness.approverKeys, rpId: harness.rpId, allowedOrigins: harness.allowedOrigins,
        allowEphemeralStore: true, runtimeMonitor,
        manifest: {
            '@version': 'EP-ACTION-RISK-MANIFEST-v0.1',
            actions: [{ id: 'balance', action_type: 'balance.read', receipt_required: false, assurance_class: 'software', match: selector }],
        },
    });
    assert.equal((await gate.check({ selector, observedAction: { account: 'acct_2' } })).reason, 'not_guarded', 'no receipt, nothing to compare with');
    runtimeMonitor.beginExecution('unknown-cycle', null); // a divergence closes the gate
    assert.equal((await gate.check({ selector, receipt: harness.mint(), observedAction: harness.action })).reason, 'allow');
    const other = await gate.check({ selector, receipt: harness.mint(), observedAction: { ...harness.action, account: 'acct_2' } });
    assert.equal(other.detail, 'different in observedAction and in the receipt: "account"');
});
/** A budget of 100 USD for exactly this spend, at a gate with these listed fields or without a manifest. */
function budget(spend, claim = {}, fields = null, prepare = () => { }, scope = { profile: CAPABILITY_SCOPE_PROFILE, action_digests: [capabilityActionDigest(spend)] }, options = {}) {
    const base = receipt({ capability_only: true, ...claim });
    const minted = mintCapabilityReceipt(base, {
        issuerPrivateKey: issuer.privateKey, budget: { amount: 100, currency: 'USD' }, expiry: Date.now() + 60_000, revocationMode: 'direct',
        secret: Buffer.alloc(32, 7), capabilityId: 'cap_1',
        scope: { operation_id_field: 'payment_instruction_id', ...scope },
    });
    const capabilityStore = createMemoryCapabilityStore();
    assert.equal(capabilityStore.registerCapability(minted.capabilityReceipt), true);
    prepare(capabilityStore);
    const gate = gateFor(fields, { capabilityStore, capabilityTrustedIssuerKeys: [ISSUER], ...options });
    const capability = { capabilityReceipt: minted.capabilityReceipt, secret: minted.secret, action: { amount: 40, currency: 'USD' }, operationId: 'spend_1' };
    return { base, gate, capability };
}
const SPEND = { ...WIRE, payment_instruction_id: 'spend_1' };
test('REGRESSION: with a capability, too, a lookup that finds nothing is refused', async () => {
    const nothing = 'observedAction has no value, so nothing can be compared';
    for (const fields of [null, ['action_type', 'currency']]) {
        const { gate, capability } = budget(SPEND, { currency: 'USD' }, fields);
        // The whole spend, in the words of the caller. It is what the scope allows.
        const presented = { ...capability, action: SPEND };
        const selector = selectorOf(fields);
        let paid = 0;
        const pay = async () => { paid += 1; return 'paid'; };
        for (const found of [undefined, null]) {
            const out = await gate.run({ selector, observedAction: found, capability: presented }, pay);
            assert.deepEqual([out.ok, out.status, out.refusal.reason, out.refusal.detail], [false, 428, 'execution_binding_failed', nothing]);
            await assert.rejects(gate.guard(pay, { selector, observedAction: async () => found, capability: () => presented })(), { code: 'EMILIA_RECEIPT_REQUIRED', message: `EMILIA Gate refused (execution_binding_failed: ${nothing})` });
            const res = { setHeader() { }, status: (code) => { res.code = code; return res; }, json: (body) => { res.body = body; return res; } };
            await gate.route(pay, { selector, observedAction: async () => found })({ headers: {}, body: { emilia_capability: presented } }, res);
            assert.deepEqual([res.code, res.body.rejected.reason, res.body.rejected.detail], [428, 'execution_binding_failed', nothing]);
        }
        assert.equal(paid, 0);
        assert.equal((await gate.run({ selector, observedAction: SPEND, capability }, pay)).ok, true, 'and no budget was spent');
    }
});
test('REGRESSION: a capability does not stand in for an observation that is missing', async () => {
    const nothing = 'observedAction has no value, so nothing can be compared';
    // The agent writes the action in a capability. Where the manifest lists fields, or the caller asks
    // for signed ones, only the executor can say what is about to happen.
    for (const [fields, option] of [[['action_type', 'currency'], {}], [['action_type', 'currency'], { requireSignedFields: true }], [null, { requireSignedFields: true }]]) {
        const { gate, capability } = budget(SPEND, SPEND, fields);
        const presented = { ...capability, action: SPEND };
        const selector = selectorOf(fields);
        let paid = 0;
        const pay = async () => { paid += 1; return 'paid'; };
        const out = await gate.run({ selector, capability: presented, ...option }, pay);
        assert.deepEqual([out.ok, out.refusal?.reason, out.refusal?.detail], [false, 'execution_binding_failed', nothing], 'run');
        await assert.rejects(gate.guard(pay, { selector, capability: () => presented, ...option })({ destination: 'acct_bob' }), { code: 'EMILIA_RECEIPT_REQUIRED' }, 'guard');
        const res = { setHeader() { }, status: (code) => { res.code = code; return res; }, json: (body) => { res.body = body; return res; } };
        await gate.route(pay, { selector, ...option })({ headers: {}, body: { destination: 'acct_bob', emilia_capability: presented } }, res);
        assert.deepEqual([res.code, res.body?.rejected?.detail], [428, nothing], 'route');
        assert.equal(paid, 0);
        assert.equal((await gate.run({ selector, observedAction: SPEND, capability, ...option }, pay)).ok, true, 'and no budget was spent');
    }
    // Without a list and without the option there is nothing to compare with, as for a receipt.
    const { gate, capability } = budget(SPEND);
    assert.equal((await gate.run({ selector: TYPE, capability: { ...capability, action: SPEND } }, async () => 'paid')).result, 'paid');
});
test('REGRESSION: with a capability, too, a record that is edited in place while the store answers is not run', async () => {
    for (const [change, runs] of [[{ amount: 999_999 }, false], [{ later: () => 'not data any more' }, false], [{ amount: 40 }, true]]) {
        // The action comes from the lookup, or from the capability when there is none.
        for (const lookedUp of [true, false]) {
            const live = { ...SPEND };
            const { gate, capability } = budget(SPEND, {}, null, (store) => {
                const enter = store.beginProviderEntry.bind(store);
                store.beginProviderEntry = async (entry) => { const entered = await enter(entry); Object.assign(live, change); return entered; };
            });
            const paid = [];
            const out = await gate.run(lookedUp ? { selector: TYPE, observedAction: live, capability } : { selector: TYPE, capability: { ...capability, action: live } }, async () => { paid.push(live.amount); return 'paid'; });
            assert.deepEqual([out.ok, paid], [runs, runs ? [40] : []]);
            if (runs)
                continue;
            // The store has recorded that the spend was entered, so it stays used.
            assert.equal(out.refusal.reason, 'effect_indeterminate');
            assert.equal(out.evidence.detail.receipt_revalidation_reason, 'observed_action_changed');
            assert.equal(out.evidence.detail.code, 'provider_entry_committed_effect_not_invoked');
        }
    }
    // An object of a class is compared by its data, as the scope compares it.
    class Row {
        constructor(data) { Object.assign(this, data); }
    }
    const { gate, capability } = budget(SPEND);
    assert.equal((await gate.run({ selector: TYPE, observedAction: new Row(SPEND), capability }, async () => 'paid')).result, 'paid');
});
test('the receipt behind a capability says what the budget is for, and need not name the single spend', async () => {
    // It signs an amount of 100. The spend is one of 40, and the scope that the issuer signed names it.
    const { gate, capability } = budget(SPEND, { currency: 'USD', amount: 100 }, ['action_type', 'currency']);
    assert.equal((await gate.run({ selector: TOOL, observedAction: SPEND, capability }, async () => 'paid')).result, 'paid');
    // A listed field has to agree with it all the same.
    const listed = budget(SPEND, { currency: 'USD', amount: 100 }, ['amount']);
    const refused = await listed.gate.run({ selector: TOOL, observedAction: SPEND, capability: listed.capability }, async () => 'paid');
    assert.equal(refused.authorization.detail, 'different in observedAction and in the receipt: "amount"');
});
test('REGRESSION: requireSignedFields also counts with a capability whose scope does not cover the whole action', async () => {
    // A resolver for a typed action names the members it knows, and so it overlooks any other.
    const caidOf = ({ amount, destination }) => `canactid:1:payment.release.1:jcs-sha256:${crypto.createHash('sha256').update(canonicalize({ amount, destination })).digest('base64url')}`;
    const byCaid = (claim) => budget(SPEND, claim, LISTED, undefined, { profile: CAPABILITY_CAID_SCOPE_PROFILE, caids: [caidOf(SPEND)] }, { capabilityCaidResolver: caidOf });
    const added = { ...SPEND, also_pay: 'acct_bob' };
    const registry = createProtectedActionRegistry();
    registry.register(TYPE.action_type, () => true, async () => 'paid');
    registry.seal();
    for (const how of ['run', 'runRegistered']) {
        const spend = async (claim, input) => {
            const { gate, capability } = byCaid(claim);
            const out = how === 'run' ? await gate.run({ selector: TOOL, capability, ...input }, async () => 'paid')
                : await gate.runRegistered({ selector: TOOL, capability, ...input }, registry);
            return out.ok ? out.result : out.authorization.detail;
        };
        assert.equal(await spend(SPEND, { observedAction: added, requireSignedFields: true }), 'not signed by the receipt: "also_pay"', how);
        assert.equal(await spend(SPEND, { observedAction: SPEND, requireSignedFields: true }), 'paid', how);
        // Without the option the signed scope decides, and the receipt need not name the single spend.
        assert.equal(await spend(WIRE, { observedAction: SPEND }), 'paid', how);
    }
    // What kind of scope matched is settled when it matches. The object that holds it is still the caller's.
    for (let ticks = 0; ticks < 8; ticks += 1) {
        const { gate, capability } = byCaid(SPEND);
        const live = { ...capability, capabilityReceipt: structuredClone(capability.capabilityReceipt) };
        const running = gate.run({ selector: TOOL, capability: live, observedAction: added, requireSignedFields: true }, async () => 'paid');
        for (let n = 0; n < ticks; n += 1)
            await Promise.resolve();
        const { scope } = live.capabilityReceipt.capability;
        const { profile } = scope;
        scope.profile = CAPABILITY_SCOPE_PROFILE;
        await Promise.resolve();
        scope.profile = profile;
        assert.equal((await running).ok, false, `after ${ticks} ticks`);
    }
    // An exact digest covers every member, so the receipt need not sign them one by one.
    const { gate, capability } = budget(SPEND, { currency: 'USD' }, ['action_type', 'currency']);
    assert.equal((await gate.run({ selector: TOOL, observedAction: SPEND, capability, requireSignedFields: true }, async () => 'paid')).result, 'paid');
});
test('a capability is compared with the scope its issuer signed, and a mere mention of one changes nothing', async () => {
    const spend = SPEND;
    const { base, gate, capability } = budget(spend);
    const attempt = async (observedAction) => {
        const out = await gate.run({ selector: TYPE, observedAction, capability }, async () => 'paid');
        return out.ok ? 'paid' : out.capability.reason;
    };
    assert.equal(await attempt({ ...spend, destination: 'acct_2' }), 'capability_action_out_of_scope');
    assert.equal(await attempt(spend), 'paid');
    // check() alone has not matched any scope. The receipt must then sign the facts itself.
    const checked = await gate.check({ selector: TYPE, receipt: base, observedAction: spend, capability });
    assert.equal(checked.detail, 'not signed by the receipt: "amount", "currency", "destination", "payment_instruction_id"');
});
test('REGRESSION: a refused attempt is in the log, whatever the caller wrote', async () => {
    const nested = (levels) => { let value = 1; for (let i = 0; i < levels; i += 1)
        value = [value]; return value; };
    // Nothing in this list can stand in a record as it is, and JSON can carry all of it.
    const awkward = {
        'half a character': JSON.parse('"\\ud800"'),
        'an endless number': JSON.parse('1e400'),
        'a fraction': 1.5,
        'minus zero': -0,
        'a megabyte': 'a'.repeat(1_100_000),
        'a deep nesting': nested(70),
        'a very deep nesting': nested(20_000),
        'a long list': Array(60_000).fill(0),
        'many names': Object.fromEntries(Array.from({ length: 60_000 }, (_, i) => [`name ${i}`, i])),
        'the name of a prototype': JSON.parse('{"__proto__":{"a":1e400},"b":1.5}'),
    };
    const logs = {
        plain: () => createEvidenceLog(),
        'strict sink': () => createEvidenceLog({ sink: async () => { }, strict: true }),
        atomic: () => createAtomicEvidenceLog(createMemoryAtomicEvidenceBackend(), { streamId: 'log' }),
    };
    const forged = (change) => {
        const made = receipt(WIRE);
        change(made.payload);
        return made;
    };
    const spend = (change) => ({ ...budget(SPEND, SPEND, LISTED).capability, action: SPEND, ...change });
    const places = {
        'the id of a receipt': (value) => ({ receipt: forged((payload) => { payload.receipt_id = value; }), observedAction: WIRE }),
        'the subject of a receipt': (value) => ({ receipt: forged((payload) => { payload.subject = value; }), observedAction: WIRE }),
        'the name of a tool': (value) => ({ selector: { protocol: 'mcp', tool: value }, receipt: receipt(WIRE), observedAction: WIRE }),
        'another name in the selector': (value) => ({ selector: { ...TOOL, note: value }, observedAction: WIRE }),
        'a fact of the action': (value) => ({ receipt: receipt(WIRE), observedAction: { ...WIRE, destination: value } }),
        'the operation of a capability': (value) => ({ capability: spend({ operationId: value }), observedAction: SPEND }),
        'the secret of a capability': (value) => ({ capability: spend({ secret: value }), observedAction: SPEND }),
        'the whole capability': (value) => ({ capability: spend({ capabilityReceipt: value }), observedAction: SPEND }),
        'the parameters of a registered handler': (value) => ({ registered: true, receipt: receipt(WIRE), observedAction: value }),
        'the selector of a registered handler': (value) => ({ registered: true, selector: value, receipt: receipt(WIRE), observedAction: WIRE }),
    };
    for (const [place, build] of Object.entries(places)) {
        for (const [name, value] of Object.entries(awkward)) {
            for (const [kind, log] of Object.entries(logs)) {
                const { registered, ...input } = build(value);
                const gate = gateFor(LISTED, { log: log(), capabilityStore: createMemoryCapabilityStore(), capabilityTrustedIssuerKeys: [ISSUER] });
                const registry = createProtectedActionRegistry();
                let ran = 0;
                registry.register(WIRE.action_type, (parameters) => typeof parameters?.destination === 'string', async () => { ran += 1; });
                registry.seal();
                const out = registered
                    ? await gate.runRegistered({ selector: TOOL, ...input }, registry)
                    : await gate.run({ selector: TOOL, ...input }, async () => { ran += 1; });
                const where = `${place}, ${name}, ${kind} log`;
                assert.deepEqual([out.ok, ran], [false, 0], where);
                const entries = await (gate.evidence.all?.() ?? gate.evidence.readAll());
                assert.equal(entries.length, 1, where);
                assert.deepEqual([entries[0].kind, entries[0].allow], ['decision', false], where);
                assert.ok(JSON.stringify(entries[0]).length < 30_000, `${where}: the record stays short`);
            }
        }
    }
});
test('REGRESSION: an agent that goes beyond its budget is in the log', async () => {
    const { gate, capability } = budget(SPEND, SPEND, LISTED);
    const out = await gate.run({ selector: TOOL, observedAction: { ...SPEND, destination: 'acct_bob' }, capability }, async () => 'paid');
    assert.deepEqual([out.ok, out.capability.reason], [false, 'capability_action_out_of_scope']);
    const { at, seq, prev_hash, hash, ...entry } = gate.evidence.all()[0];
    assert.deepEqual(entry, {
        kind: 'decision', action: WIRE.action_type, allow: false, status: 428, reason: 'capability_action_out_of_scope', selector: TOOL,
        receipt_id: capability.capabilityReceipt.receipt.payload.receipt_id, subject: 'agent:finance',
        capability: { capability_id: 'cap_1', operation_id: 'spend_1', amount: 40, currency: 'USD' },
    });
    assert.equal(out.evidence.hash, hash, 'and the refusal carries its record');
    assert.equal((await gate.run({ selector: TOOL, observedAction: SPEND, capability }, async () => 'paid')).result, 'paid', 'no budget was spent');
});
test('REGRESSION: a record that had to be cut says what it was and why the attempt was refused', async () => {
    const gate = gateFor(LISTED);
    const made = receipt(WIRE);
    made.payload.subject = JSON.parse('1e400');
    made.payload.receipt_id = 'x'.repeat(600);
    const out = await gate.run({ selector: TOOL, receipt: made, observedAction: WIRE }, async () => 'paid');
    assert.equal(out.authorization.reason, 'evidence_log_failed');
    const [entry] = gate.evidence.all();
    assert.deepEqual([entry.allow, entry.reason, entry.subject, entry.receipt_id], [false, 'evidence_log_failed', 'Infinity', `${'x'.repeat(500)}[cut, 600 characters]`]);
    assert.match(entry.reason_before_log, /^receipt_rejected:/);
    // A name that is an object cannot even be compared. The attempt is in the log all the same.
    for (const selector of [{ ...TOOL, tool: 'unknown', action_type: { toString: 1 } }, { action: { toString: 1 } }]) {
        const odd = gateFor(LISTED);
        await assert.rejects(odd.run({ selector, observedAction: WIRE }, async () => 'paid'), TypeError);
        assert.deepEqual(odd.evidence.all().map((e) => [e.allow, e.reason]), [[false, 'check_failed']]);
    }
    // A log that is simply down leaves no record, and the refusal stands.
    const down = gateFor(LISTED, { log: { record: async () => { throw new Error('down'); } } });
    assert.equal((await down.run({ selector: TOOL, observedAction: SPEND, capability: 'none' }, async () => 'paid')).ok, false);
});
