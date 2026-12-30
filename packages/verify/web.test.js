// Generated from web.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * Equivalence + correctness tests for web.js (Web Crypto port).
 *
 * The browser verifier is only trustworthy if it agrees with the audited Node
 * verifier byte-for-byte. Every test below runs BOTH index.js (Node crypto)
 * and web.js (Web Crypto, available as globalThis.crypto in Node 18+) against
 * the SAME fixtures and asserts identical { valid, checks }. If the two ever
 * diverge, that's a bug in the port — caught here, before a buyer trusts a
 * green checkmark in their browser.
 *
 * Run: node --test packages/verify/web.test.js
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as nodeV from './index.js';
import * as webV from './web.js';
test('browser and Node canonicalizers refuse the same hostile in-memory values', () => {
    const symbolMember = { visible: true };
    Object.defineProperty(symbolMember, Symbol.for('hidden_action'), {
        value: { override: true },
        enumerable: true,
    });
    const sparse = new Array(2);
    sparse[1] = 'value';
    const values = [symbolMember, sparse, new Map([['key', 'value']]), { omitted: undefined }];
    for (const value of values) {
        assert.throws(() => nodeV.canonicalize(value));
        assert.throws(() => webV.canonicalize(value));
    }
});
// Same recursive canonicalization the verifiers use, for building signed fixtures.
function canon(v) {
    if (v === null || v === undefined)
        return JSON.stringify(v);
    if (Array.isArray(v))
        return `[${v.map(canon).join(',')}]`;
    if (typeof v === 'object') {
        return `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',')}}`;
    }
    return JSON.stringify(v);
}
function makeReceipt(payload) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const sig = crypto.sign(null, Buffer.from(canon(payload), 'utf8'), privateKey);
    return {
        doc: {
            '@version': 'EP-RECEIPT-v1',
            payload,
            signature: { algorithm: 'Ed25519', value: sig.toString('base64url') },
        },
        spki: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    };
}
// The signature covers the whole proof without its `signature` member.
function makeCommitmentProof(members = {}) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const body = {
        '@version': 'EP-PROOF-v1',
        claim: { domain: 'demo' },
        commitment: { domain: 'demo', subject: 'vendor:VEND-9821', claim_hash: 'a'.repeat(64) },
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        ...members,
    };
    const sign = (value) => crypto.sign(null, Buffer.from(canon(value), 'utf8'), privateKey).toString('base64url');
    return {
        proof: { ...body, signature: { algorithm: 'Ed25519', value: sign(body) } },
        commitmentOnly: { ...body, signature: { algorithm: 'Ed25519', value: sign(body.commitment) } },
        spki: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    };
}
// Mirrors test.js makeSignoff — a real P-256 assertion over an EP context.
function makeSignoff({ tamperContext = null, flags = 0x05, signCount = 9, type = 'webauthn.get', rpId = 'emiliaprotocol.ai', origin = 'https://www.emiliaprotocol.ai', crossOrigin, duplicateChallenge = false, } = {}) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const context = {
        ep_version: '1.0', context_type: 'ep.signoff.v1',
        action_hash: 'a'.repeat(64), nonce: 'sig_' + 'c'.repeat(32),
        approver: 'ep:approver:jchen', initiator: 'ent_agent_7',
        issued_at: '2026-06-09T17:21:05.000Z', expires_at: '2026-06-09T17:26:05.000Z',
    };
    const challenge = crypto.createHash('sha256').update(canon(context), 'utf8').digest().toString('base64url');
    const clientDataText = duplicateChallenge
        ? `{"type":${JSON.stringify(type)},"challenge":${JSON.stringify(challenge)},"challenge":${JSON.stringify(challenge)},"origin":${JSON.stringify(origin)}}`
        : JSON.stringify({ type, challenge, origin, ...(crossOrigin === undefined ? {} : { crossOrigin }) });
    const clientData = Buffer.from(clientDataText, 'utf8');
    const authData = Buffer.concat([
        crypto.createHash('sha256').update(rpId, 'utf8').digest(),
        Buffer.from([flags]),
        Buffer.from([
            (signCount >>> 24) & 0xff,
            (signCount >>> 16) & 0xff,
            (signCount >>> 8) & 0xff,
            signCount & 0xff,
        ]),
    ]);
    const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientData).digest()]);
    const signature = crypto.sign('sha256', signed, privateKey);
    return {
        signoff: {
            context: tamperContext ? { ...context, ...tamperContext } : context,
            webauthn: {
                authenticator_data: authData.toString('base64url'),
                client_data_json: clientData.toString('base64url'),
                signature: signature.toString('base64url'),
            },
        },
        spki: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    };
}
// Assert the two implementations agree, and (optionally) on a specific validity.
async function assertEquivalentReceipt(doc, spki, expectValid) {
    const a = nodeV.verifyReceipt(doc, spki);
    const b = await webV.verifyReceipt(doc, spki);
    assert.deepEqual(b.checks, a.checks, 'receipt checks must match Node');
    assert.equal(b.valid, a.valid, 'receipt validity must match Node');
    if (expectValid !== undefined)
        assert.equal(b.valid, expectValid);
}
async function assertEquivalentSignoff(signoff, spki, opts, expectValid) {
    const a = nodeV.verifyWebAuthnSignoff(signoff, spki, opts);
    const b = await webV.verifyWebAuthnSignoff(signoff, spki, opts);
    assert.deepEqual(b.checks, a.checks, 'signoff checks must match Node');
    assert.deepEqual(b.authenticator, a.authenticator, 'authenticator metadata must match Node');
    assert.equal(b.valid, a.valid, 'signoff validity must match Node');
    if (expectValid !== undefined)
        assert.equal(b.valid, expectValid);
}
async function assertEquivalentProof(proof, spki, opts, expectValid) {
    const a = nodeV.verifyCommitmentProof(proof, spki, opts);
    const b = await webV.verifyCommitmentProof(proof, spki, opts);
    assert.deepEqual(b, a, 'proof result must match Node');
    if (expectValid !== undefined)
        assert.equal(b.valid, expectValid);
}
// ─── runtime guard ───────────────────────────────────────────────────────────
test('web port reports Web Crypto support in this runtime', () => {
    assert.equal(webV.isSupported(), true);
});
// ─── receipts (Ed25519) ────────────────────────────────────────────────────
test('receipt: valid — both verifiers accept, identically', async () => {
    const { doc, spki } = makeReceipt({ receipt_id: 'tr_web', issuer: 'demo', created_at: '2026-06-10T00:00:00Z' });
    await assertEquivalentReceipt(doc, spki, true);
});
test('receipt: nested payload — both accept (recursive canonicalization parity)', async () => {
    const { doc, spki } = makeReceipt({
        receipt_id: 'tr_nested',
        context: { amount: 82000, change: { after_bank_hash: 'x'.repeat(64) }, risk_signals: ['new_destination', 'after_hours'] },
        issuer: 'demo',
    });
    await assertEquivalentReceipt(doc, spki, true);
});
test('receipt: key-order-independent — reordered payload still verifies in both', async () => {
    const { doc, spki } = makeReceipt({ a: 1, z: 2, m: { y: 9, b: 8 } });
    // Re-serialize the payload object with shuffled key order; canonical bytes are identical.
    const shuffled = { z: doc.payload.z, m: { b: doc.payload.m.b, y: doc.payload.m.y }, a: doc.payload.a };
    await assertEquivalentReceipt({ ...doc, payload: shuffled }, spki, true);
});
test('receipt: tampered payload — both reject, identically', async () => {
    const { doc, spki } = makeReceipt({ receipt_id: 'tr_t', issuer: 'demo' });
    const tampered = { ...doc, payload: { ...doc.payload, receipt_id: 'tr_HACKED' } };
    await assertEquivalentReceipt(tampered, spki, false);
});
test('receipt: wrong key — both reject', async () => {
    const { doc } = makeReceipt({ receipt_id: 'tr_k', issuer: 'demo' });
    const { spki: otherKey } = makeReceipt({ receipt_id: 'other', issuer: 'demo' });
    await assertEquivalentReceipt(doc, otherKey, false);
});
test('receipt: bad version — both reject with same error path', async () => {
    const a = nodeV.verifyReceipt({ '@version': 'NOPE', payload: {}, signature: { value: 'x', algorithm: 'Ed25519' } }, 'AA');
    const b = await webV.verifyReceipt({ '@version': 'NOPE', payload: {}, signature: { value: 'x', algorithm: 'Ed25519' } }, 'AA');
    assert.equal(a.valid, false);
    assert.equal(b.valid, false);
    assert.deepEqual(b.checks, a.checks);
});
// ─── receipt anchor shape ───────────────────────────────────────────────────
// The Python and Go suites run the same table: test_receipt_shapes.py and
// verify_test.go.
function makeAnchoredReceipt() {
    const { doc, spki } = makeReceipt({ receipt_id: 'tr_anchor_shape', issuer: 'demo' });
    const sha = (...parts) => {
        const hash = crypto.createHash('sha256');
        for (const part of parts)
            hash.update(part);
        return hash.digest('hex');
    };
    const leaf_hash = sha(Buffer.from([0x00]), canon(doc.payload));
    const sibling = sha('sibling');
    const anchor = {
        alg: 'EP-MERKLE-v2',
        leaf_hash,
        merkle_proof: [{ hash: sibling, position: 'right' }],
        merkle_root: sha(Buffer.from([0x01]), leaf_hash, sibling),
    };
    return { doc, spki, anchor };
}
function without(anchor, member) {
    const copy = { ...anchor };
    delete copy[member];
    return copy;
}
// Both verifiers return exactly this result, by default with and without the
// legacy opt-in.
async function assertAnchorResult(doc, spki, anchor, error, modes = [{}, { allowLegacyMerkle: true }]) {
    const expected = {
        valid: anchor !== false,
        checks: { version: true, signature: true, anchor },
        ...(error === undefined ? {} : { error }),
    };
    const label = `anchor: ${JSON.stringify(doc.anchor)}`;
    for (const opts of modes) {
        assert.deepEqual(nodeV.verifyReceipt(doc, spki, opts), expected, `node, ${label}`);
        assert.deepEqual(await webV.verifyReceipt(doc, spki, opts), expected, `web, ${label}`);
    }
}
test('receipt anchor: a missing or null member is no anchor', async () => {
    const { doc, spki } = makeAnchoredReceipt();
    await assertAnchorResult(doc, spki, null);
    await assertAnchorResult({ ...doc, anchor: null }, spki, null);
});
test('receipt anchor: a complete anchor is checked, including an empty proof', async () => {
    const { doc, spki, anchor } = makeAnchoredReceipt();
    await assertAnchorResult({ ...doc, anchor }, spki, true);
    const oneLeaf = { ...anchor, merkle_proof: [], merkle_root: anchor.leaf_hash };
    await assertAnchorResult({ ...doc, anchor: oneLeaf }, spki, true);
    for (const member of ['leaf_hash', 'merkle_root']) {
        await assertAnchorResult({ ...doc, anchor: { ...anchor, [member]: '' } }, spki, false);
    }
});
test('receipt anchor: a complete legacy anchor verifies only under the opt-in', async () => {
    const { doc, spki, anchor } = makeAnchoredReceipt();
    const pair = [anchor.leaf_hash, anchor.merkle_proof[0].hash].sort();
    const legacy = {
        ...without(anchor, 'alg'),
        merkle_root: crypto.createHash('sha256').update(pair.join('')).digest('hex'),
    };
    await assertAnchorResult({ ...doc, anchor: legacy }, spki, false, undefined, [{}]);
    await assertAnchorResult({ ...doc, anchor: legacy }, spki, true, undefined, [{ allowLegacyMerkle: true }]);
});
test('receipt anchor: any other value is refused with a reason', async () => {
    const { doc, spki, anchor } = makeAnchoredReceipt();
    const refused = [
        'x', '', [1], [], 1, 0, true, false,
        {}, { alg: 'EP-MERKLE-v2' },
        ...['leaf_hash', 'merkle_proof', 'merkle_root'].map((member) => without(anchor, member)),
        ...[null, 5, 0, false, [], {}].map((leaf_hash) => ({ ...anchor, leaf_hash })),
        ...[null, 'x', '', 5, 0, false, {}].map((merkle_proof) => ({ ...anchor, merkle_proof })),
        ...[null, 5, 0, false, [], {}].map((merkle_root) => ({ ...anchor, merkle_root })),
    ];
    for (const value of refused) {
        await assertAnchorResult({ ...doc, anchor: value }, spki, false, 'Anchor must be an object with a string leaf_hash, an array merkle_proof, and a string merkle_root');
    }
});
// ─── Merkle anchor ────────────────────────────────────────────────────────────
test('merkle anchor: valid inclusion proof — both reconstruct the root', async () => {
    const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
    const hashPair = (x, y) => { const s = [x, y].sort(); return sha(s[0] + s[1]); };
    const leaf = sha('leaf-receipt');
    const sib1 = sha('sibling-1');
    const lvl1 = hashPair(leaf, sib1);
    const sib2 = sha('sibling-2');
    const root = hashPair(lvl1, sib2);
    const proof = [{ hash: sib1, position: 'right' }, { hash: sib2, position: 'right' }];
    assert.equal(nodeV.verifyMerkleAnchor(leaf, proof, root), true);
    assert.equal(await webV.verifyMerkleAnchor(leaf, proof, root), true);
    // tampered sibling → both false
    const badProof = [{ hash: sha('evil'), position: 'right' }, { hash: sib2, position: 'right' }];
    assert.equal(nodeV.verifyMerkleAnchor(leaf, badProof, root), false);
    assert.equal(await webV.verifyMerkleAnchor(leaf, badProof, root), false);
});
test('receipt anchor: present but incomplete — both reject; absent, null or complete — both accept', async () => {
    const { doc, spki } = makeReceipt({ receipt_id: 'tr_web_anchor', issuer: 'demo' });
    const leaf = crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(canon(doc.payload), 'utf8')])).digest('hex');
    const anchor = { alg: 'EP-MERKLE-v2', leaf_hash: leaf, merkle_proof: [], merkle_root: leaf };
    await assertEquivalentReceipt({ ...doc, anchor }, spki, true);
    await assertEquivalentReceipt({ ...doc, anchor: null }, spki, true);
    for (const incomplete of [
        {}, { ...anchor, leaf_hash: '' }, { ...anchor, merkle_root: '' }, { ...anchor, merkle_proof: null },
        { ...anchor, merkle_proof: {} }, { alg: anchor.alg, merkle_root: leaf }, 'pending', [], 1, false, '',
    ]) {
        await assertEquivalentReceipt({ ...doc, anchor: incomplete }, spki, false);
        const web = await webV.verifyReceipt({ ...doc, anchor: incomplete }, spki);
        assert.deepEqual(web, nodeV.verifyReceipt({ ...doc, anchor: incomplete }, spki));
        assert.equal(web.checks.anchor, false);
        assert.match(web.error, /^anchor_incomplete: /);
    }
});
// ─── commitment proofs (Ed25519) ───────────────────────────────────────────────
test('commitment proof: signed proof — both accept', async () => {
    const { proof, spki } = makeCommitmentProof();
    await assertEquivalentProof(proof, spki, undefined, true);
    const { proof: openEnded, spki: key } = makeCommitmentProof({ expires_at: null });
    await assertEquivalentProof(openEnded, key, undefined, true);
});
test('commitment proof: anything changed after signing, or signed too narrowly — both reject', async () => {
    const { proof, commitmentOnly, spki } = makeCommitmentProof();
    for (const changed of [
        { ...proof, claim: { domain: 'other' } },
        { ...proof, expires_at: '2099-01-01T00:00:00Z' },
        { ...proof, commitment: { ...proof.commitment, subject: 'vendor:OTHER' } },
        { ...proof, signature: { ...proof.signature, algorithm: 'none' } },
        commitmentOnly,
        { ...commitmentOnly, claim: { domain: 'other' }, expires_at: '2099-01-01T00:00:00Z' },
    ])
        await assertEquivalentProof(changed, spki, undefined, false);
});
test('commitment proof: signed end dates — both read them the same way', async () => {
    const at = (ms) => new Date(Date.now() + ms).toISOString();
    for (const [expiresAt, valid] of [
        [at(60_000), true], [at(-60_000), false], ['2099-01-01T00:00:00+02:00', true], ['2099-01-01T00:00:00+24:00', false],
        ['2099-01-01T00:00:00', false], ['2099-01-01', false], ['2099-02-30T00:00:00Z', false], ['never', false], [0, false], ['', false],
    ]) {
        const { proof, spki } = makeCommitmentProof({ expires_at: expiresAt });
        await assertEquivalentProof(proof, spki, undefined, valid);
    }
});
test('commitment proof: unsigned proof — both reject by default', async () => {
    const proof = {
        '@version': 'EP-PROOF-v1',
        claim: { domain: 'demo' },
        expires_at: new Date(Date.now() + 60_000).toISOString(),
    };
    await assertEquivalentProof(proof, undefined, undefined, false);
});
test('commitment proof: unsigned proof — explicit structure-only mode matches', async () => {
    const proof = {
        '@version': 'EP-PROOF-v1',
        claim: { domain: 'demo' },
        expires_at: new Date(Date.now() + 60_000).toISOString(),
    };
    await assertEquivalentProof(proof, undefined, { allowUnsigned: true }, true);
});
// ─── Class A WebAuthn signoff (ECDSA P-256, DER→raw conversion) ──────────────
test('signoff: valid device assertion — both verifiers accept, identically', async () => {
    const { signoff, spki } = makeSignoff();
    await assertEquivalentSignoff(signoff, spki, {
        rpId: 'emiliaprotocol.ai',
        allowedOrigins: ['https://www.emiliaprotocol.ai'],
    }, true);
});
test('signoff: relying-party mode with correct pins — both verifiers accept', async () => {
    const { signoff, spki } = makeSignoff();
    await assertEquivalentSignoff(signoff, spki, {
        mode: 'relying-party',
        rpId: 'emiliaprotocol.ai',
        allowedOrigins: ['https://www.emiliaprotocol.ai'],
    }, true);
});
test('signoff: relying-party mode with pins omitted fails closed, never open', async () => {
    const { signoff, spki } = makeSignoff();
    // No pins at all, rpId only, and origins only: each MUST refuse. A caller
    // that intends an authoritative check can no longer silently skip origin
    // scoping by forgetting a pin.
    const optsVariants = [
        { mode: 'relying-party' },
        { mode: 'relying-party', rpId: 'emiliaprotocol.ai' },
        { mode: 'relying-party', allowedOrigins: ['https://www.emiliaprotocol.ai'] },
        { mode: 'relying-party', rpId: 'emiliaprotocol.ai', allowedOrigins: [] },
    ];
    for (const opts of optsVariants) {
        const node = nodeV.verifyWebAuthnSignoff(signoff, spki, opts);
        const web = await webV.verifyWebAuthnSignoff(signoff, spki, opts);
        for (const r of [node, web]) {
            assert.equal(r.valid, false);
            assert.equal(r.error, 'rp_pins_required');
            assert.equal(r.checks.rp_id_hash, false, 'requested-but-unperformable origin check must be false, not null');
        }
        assert.deepEqual(web.checks, node.checks);
    }
});
test('signoff: relying-party mode refuses an origin outside the pin set', async () => {
    const { signoff, spki } = makeSignoff();
    await assertEquivalentSignoff(signoff, spki, {
        mode: 'relying-party',
        rpId: 'emiliaprotocol.ai',
        allowedOrigins: ['https://attacker.example'],
    }, false);
});
test('signoff: offline-integrity mode without pins keeps the documented integrity verdict', async () => {
    const { signoff, spki } = makeSignoff();
    const node = nodeV.verifyWebAuthnSignoff(signoff, spki, { mode: 'offline-integrity' });
    const web = await webV.verifyWebAuthnSignoff(signoff, spki, { mode: 'offline-integrity' });
    const legacy = nodeV.verifyWebAuthnSignoff(signoff, spki, {});
    assert.equal(node.valid, true);
    assert.equal(node.checks.rp_id_hash, null, 'unpinned offline-integrity asserts nothing about origin');
    assert.deepEqual(web.checks, node.checks);
    assert.deepEqual(node.checks, legacy.checks, 'explicit offline-integrity must equal the pre-mode default');
});
test('signoff: an unknown mode value is refused, not ignored', async () => {
    const { signoff, spki } = makeSignoff();
    const node = nodeV.verifyWebAuthnSignoff(signoff, spki, { mode: 'authoritative' });
    const web = await webV.verifyWebAuthnSignoff(signoff, spki, { mode: 'authoritative' });
    assert.equal(node.valid, false);
    assert.equal(web.valid, false);
    assert.match(String(node.error), /mode must be/);
    assert.match(String(web.error), /mode must be/);
});
test('signoff: surfaces signCount and backup flags without putting numbers in checks', async () => {
    const { signoff, spki } = makeSignoff({ flags: 0x1d, signCount: 17 });
    const node = nodeV.verifyWebAuthnSignoff(signoff, spki, {
        previousSignCount: 16,
        counterPolicy: 'enforce',
    });
    const web = await webV.verifyWebAuthnSignoff(signoff, spki, {
        previousSignCount: 16,
        counterPolicy: 'enforce',
    });
    assert.equal(node.valid, true);
    assert.deepEqual(node.authenticator, {
        sign_count: 17,
        backup_eligible: true,
        backup_state: true,
        counter_status: 'advanced',
    });
    assert.deepEqual(web.authenticator, node.authenticator);
    assert.ok(Object.values(node.checks).every((value) => typeof value === 'boolean' || value === null));
});
test('signoff: optional stateful policy refuses a non-increasing nonzero counter', async () => {
    const { signoff, spki } = makeSignoff({ signCount: 17 });
    const observed = nodeV.verifyWebAuthnSignoff(signoff, spki, {
        previousSignCount: 17,
        counterPolicy: 'observe',
    });
    assert.equal(observed.valid, true);
    assert.equal(observed.authenticator.counter_status, 'not_advanced');
    const enforced = nodeV.verifyWebAuthnSignoff(signoff, spki, {
        previousSignCount: 17,
        counterPolicy: 'enforce',
    });
    const webEnforced = await webV.verifyWebAuthnSignoff(signoff, spki, {
        previousSignCount: 17,
        counterPolicy: 'enforce',
    });
    assert.equal(enforced.valid, false);
    assert.match(enforced.error, /did not advance/i);
    assert.deepEqual(webEnforced.authenticator, enforced.authenticator);
    assert.equal(webEnforced.valid, false);
});
test('signoff: zero counter is surfaced as unsupported, not treated as cloning proof', async () => {
    const { signoff, spki } = makeSignoff({ signCount: 0 });
    const node = nodeV.verifyWebAuthnSignoff(signoff, spki, {
        previousSignCount: 22,
        counterPolicy: 'enforce',
    });
    const web = await webV.verifyWebAuthnSignoff(signoff, spki, {
        previousSignCount: 22,
        counterPolicy: 'enforce',
    });
    assert.equal(node.valid, true);
    assert.equal(node.authenticator.counter_status, 'unsupported');
    assert.deepEqual(web.authenticator, node.authenticator);
});
test('signoff: tampered action — both reject (challenge no longer binds)', async () => {
    const { signoff, spki } = makeSignoff({ tamperContext: { action_hash: 'f'.repeat(64) } });
    await assertEquivalentSignoff(signoff, spki, {}, false);
});
test('signoff: no user verification — both reject', async () => {
    const { signoff, spki } = makeSignoff({ flags: 0x01 });
    await assertEquivalentSignoff(signoff, spki, {}, false);
});
test('signoff: wrong relying party — both reject', async () => {
    const { signoff, spki } = makeSignoff({ rpId: 'evil.example' });
    await assertEquivalentSignoff(signoff, spki, { rpId: 'emiliaprotocol.ai' }, false);
});
test('signoff: wrong or cross-origin ceremony — both reject', async () => {
    const wrong = makeSignoff();
    await assertEquivalentSignoff(wrong.signoff, wrong.spki, {
        rpId: 'emiliaprotocol.ai',
        allowedOrigins: ['https://admin.emiliaprotocol.ai'],
    }, false);
    const crossed = makeSignoff({ crossOrigin: true });
    await assertEquivalentSignoff(crossed.signoff, crossed.spki, {
        rpId: 'emiliaprotocol.ai',
        allowedOrigins: ['https://www.emiliaprotocol.ai'],
    }, false);
});
test('signoff: duplicate clientDataJSON member — both reject before interpretation', async () => {
    const { signoff, spki } = makeSignoff({ duplicateChallenge: true });
    await assertEquivalentSignoff(signoff, spki, {
        rpId: 'emiliaprotocol.ai',
        allowedOrigins: ['https://www.emiliaprotocol.ai'],
    }, false);
});
test('signoff: DER signature with ignored trailing bytes — both reject', async () => {
    const { signoff, spki } = makeSignoff();
    const signature = Buffer.from(signoff.webauthn.signature, 'base64url');
    signoff.webauthn.signature = Buffer.concat([signature, Buffer.from([0])]).toString('base64url');
    await assertEquivalentSignoff(signoff, spki, { rpId: 'emiliaprotocol.ai' }, false);
});
test('signoff: run 12 random key pairs — DER→raw conversion never diverges', async () => {
    // The DER→raw P-256 conversion is the only place the browser path differs from
    // Node. Exercise it across many signatures (variable r/s lengths, leading
    // zero bytes) to be confident the conversion is exact.
    for (let i = 0; i < 12; i++) {
        const { signoff, spki } = makeSignoff();
        await assertEquivalentSignoff(signoff, spki, { rpId: 'emiliaprotocol.ai' }, true);
    }
});
test('receipt: both builds give the published answer to every official EP-RECEIPT-v1 vector', async () => {
    const { vectors } = JSON.parse(readFileSync(new URL('../../conformance/vectors/receipts.v1.json', import.meta.url), 'utf8'));
    for (const { id, document, public_key: publicKey, expect } of vectors) {
        assert.equal(nodeV.verifyReceipt(document, publicKey).valid, expect.valid, `Node: ${id}`);
        assert.equal((await webV.verifyReceipt(document, publicKey)).valid, expect.valid, `browser: ${id}`);
    }
});
