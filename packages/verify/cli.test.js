// SPDX-License-Identifier: Apache-2.0
// Generated from cli.test.ts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
//
// CLI regression test for EP-QUORUM-v1 dispatch. The library's verifyQuorum is
// covered by quorum.test.js; this proves the CLI wiring is fail-closed end to
// end: it auto-detects an `ep.quorum` document, runs the quorum predicate, and
// reflects the verdict in its exit code (0 = verified, 1 = not verified) for
// every adversarial vector. Spawns the real CLI as a subprocess. Pure Node test.
import { test } from 'node:test';
import assert from 'node:assert';
import crypto from 'node:crypto';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
const cli = fileURLToPath(new URL('./cli.js', import.meta.url));
const vectors = JSON.parse(readFileSync(new URL('../../conformance/vectors/quorum.v1.json', import.meta.url)));
const dir = mkdtempSync(join(tmpdir(), 'ep-verify-cli-'));
const QUORUM_TRUST = [
    '--rp-id', 'emiliaprotocol.ai',
    '--allowed-origin', 'https://www.emiliaprotocol.ai',
    '--allowed-origin', 'https://emiliaprotocol.ai',
];
function runCli(doc, extraArgs = []) {
    const f = join(dir, 'doc.json');
    writeFileSync(f, JSON.stringify(doc));
    try {
        return { code: 0, out: execFileSync('node', [cli, f, ...extraArgs], { encoding: 'utf8' }) };
    }
    catch (e) {
        return { code: e.status ?? 1, out: `${e.stdout || ''}${e.stderr || ''}` };
    }
}
function runCliRaw(raw, extraArgs = []) {
    const f = join(dir, 'raw-doc.json');
    writeFileSync(f, raw);
    try {
        return { code: 0, out: execFileSync('node', [cli, f, ...extraArgs], { encoding: 'utf8' }) };
    }
    catch (e) {
        return { code: e.status ?? 1, out: `${e.stdout || ''}${e.stderr || ''}` };
    }
}
function runCommand(commandArgs) {
    try {
        return {
            code: 0,
            out: execFileSync('node', [cli, ...commandArgs], { encoding: 'utf8' }),
        };
    }
    catch (e) {
        return { code: e.status ?? 1, out: `${e.stdout || ''}${e.stderr || ''}` };
    }
}
function canonicalize(value) {
    if (value === null || value === undefined)
        return JSON.stringify(value);
    if (Array.isArray(value))
        return `[${value.map(canonicalize).join(',')}]`;
    if (typeof value === 'object') {
        return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`;
    }
    return JSON.stringify(value);
}
test('CLI verifies a valid quorum (exit 0, VERIFIED, per-signer lines)', () => {
    const ok = vectors.vectors.find((v) => v.id === 'accept_ordered_3of3');
    const r = runCli(ok.quorum, QUORUM_TRUST);
    assert.strictEqual(r.code, 0);
    assert.match(r.out, /VERIFIED/);
    assert.match(r.out, /multi-party quorum \(EP-QUORUM-v1\)/);
    assert.match(r.out, /signer \[program_officer\]/);
});
test('CLI rejects an invalid quorum (exit 1, NOT VERIFIED)', () => {
    const bad = vectors.vectors.find((v) => v.id === 'reject_duplicate_human');
    const r = runCli(bad.quorum, QUORUM_TRUST);
    assert.strictEqual(r.code, 1);
    assert.match(r.out, /NOT VERIFIED/);
});
test('CLI is fail-closed across every EP-QUORUM-v1 vector', () => {
    for (const v of vectors.vectors) {
        const r = runCli(v.quorum, QUORUM_TRUST);
        const expected = v.expect.valid ? 0 : 1;
        assert.strictEqual(r.code, expected, `${v.id}: expected exit ${expected}, got ${r.code}`);
    }
});
test('CLI names the reason when a quorum member did not approve', () => {
    const quorum = structuredClone(vectors.vectors.find((v) => v.expect.valid === true).quorum);
    quorum.members[0].signoff.context.decision = 'denied';
    const r = runCli(quorum, QUORUM_TRUST);
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /decisions_approved/);
    assert.match(r.out, /reason: quorum_decision_not_approved/);
});
test('CLI refuses a WebAuthn quorum when relying-party pins are omitted', () => {
    const ok = vectors.vectors.find((v) => v.id === 'accept_ordered_3of3');
    const r = runCli(ok.quorum);
    assert.strictEqual(r.code, 1);
    assert.match(r.out, /needs relying-party pins/);
});
test('CLI explicit --key cannot be overridden by an artifact-embedded key', () => {
    const attacker = crypto.generateKeyPairSync('ed25519');
    const trusted = crypto.generateKeyPairSync('ed25519');
    const payload = { receipt_id: 'cli-pin-inversion', claim: { action_type: 'payment.release' } };
    const doc = {
        '@version': 'EP-RECEIPT-v1',
        payload,
        issuer_public_key: attacker.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
        signature: {
            algorithm: 'Ed25519',
            value: crypto.sign(null, Buffer.from(canonicalize(payload)), attacker.privateKey).toString('base64url'),
        },
    };
    const trustedKey = trusted.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
    const r = runCli(doc, ['--key', trustedKey]);
    assert.strictEqual(r.code, 1);
    assert.match(r.out, /NOT VERIFIED/);
});
test('CLI reports the end date of a commitment proof only as far as it is signed', () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const key = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
    const sign = (value) => crypto.sign(null, Buffer.from(canonicalize(value)), privateKey).toString('base64url');
    const body = { '@version': 'EP-PROOF-v1', claim: { domain: 'demo' }, commitment: { digest: 'sha256:5f3a' }, expires_at: '2099-01-01T00:00:00Z' };
    const proof = (members, signed = members) => ({ ...members, signature: { algorithm: 'Ed25519', value: sign(signed) } });
    const dated = runCli(proof(body), ['--key', key]);
    assert.strictEqual(dated.code, 0);
    assert.match(dated.out, /signed end date is 2099-01-01T00:00:00Z/);
    const { expires_at: _end, ...openEnded } = body;
    assert.match(runCli(proof(openEnded), ['--key', key]).out, /carries no end date/);
    // Moved end date, and a signature that never covered it.
    for (const bad of [{ ...proof(body), expires_at: '2199-01-01T00:00:00Z' }, proof(body, body.commitment)]) {
        const r = runCli(bad, ['--key', key]);
        assert.strictEqual(r.code, 1);
        assert.match(r.out, /NOT VERIFIED/);
        assert.doesNotMatch(r.out, /end date is/);
    }
});
test('CLI rejects duplicate-member JSON before document dispatch', () => {
    const r = runCliRaw('{"@version":"EP-RECEIPT-v1","payload":{},"payload":{"forged":true}}');
    assert.strictEqual(r.code, 1);
    assert.match(r.out, /strict JSON required.*duplicate object member/i);
});
test('CLI refuses JSON that is not strict UTF-8 instead of substituting U+FFFD', () => {
    const invalid = runCliRaw(Buffer.from([...Buffer.from('{"@version":"EP-RECEIPT-v1","payload":"'), 0xff, ...Buffer.from('"}')]));
    assert.strictEqual(invalid.code, 1);
    assert.match(invalid.out, /strict JSON required.*invalid UTF-8/i);
    const bom = runCliRaw(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"@version":"EP-RECEIPT-v1","payload":{}}')]));
    assert.strictEqual(bom.code, 1);
    assert.match(bom.out, /strict JSON required.*invalid JSON syntax/i);
});
test('CLI refuses a noncharacter only in inputs that carry CAID action objects', () => {
    // A receipt is verified as it was signed: a noncharacter inside it is not
    // a strict-JSON refusal (5.0.0 did not refuse one either).
    const receipt = runCliRaw(Buffer.from('{"@version":"EP-RECEIPT-v1","payload":{"memo":"\uffff"}}'));
    assert.doesNotMatch(receipt.out, /noncharacter/i);
    // An AEB-1 submission carries action objects, so CAID -04 Section 2.4
    // (I-JSON) refuses it.
    const submission = join(dir, 'noncharacter-submission.json');
    writeFileSync(submission, '{"@version":"AEB-1","note":"\uffff"}');
    const refused = runCommand(['aeb-conformance', '--submission', submission]);
    assert.strictEqual(refused.code, 1);
    assert.match(refused.out, /strict JSON required.*noncharacter/i);
});
test('CLI emits the complete governed AEB-1 reference result', () => {
    const result = runCommand(['aeb-conformance', '--reference']);
    assert.strictEqual(result.code, 0, result.out);
    const report = JSON.parse(result.out);
    assert.strictEqual(report.summary.total, 22);
    assert.strictEqual(report.summary.passed, 22);
    assert.strictEqual(report.summary.failed, 0);
    assert.strictEqual(report.claim_scope.profile, 'local_atomic');
    assert.strictEqual(report.assurance.self_attested, true);
    assert.strictEqual(report.assurance.certification, false);
});
test('CLI validates an exact AEB-1 report and rejects report tampering', () => {
    const reference = runCommand(['aeb-conformance', '--reference']);
    assert.strictEqual(reference.code, 0, reference.out);
    const report = JSON.parse(reference.out);
    const reportPath = join(dir, 'aeb-report.json');
    writeFileSync(reportPath, JSON.stringify(report));
    const valid = runCommand(['aeb-conformance', '--submission', reportPath]);
    assert.strictEqual(valid.code, 0, valid.out);
    report.rows[0].actual.decision = 'REFUSE';
    writeFileSync(reportPath, JSON.stringify(report));
    const tampered = runCommand(['aeb-conformance', '--submission', reportPath]);
    assert.strictEqual(tampered.code, 2, tampered.out);
});
