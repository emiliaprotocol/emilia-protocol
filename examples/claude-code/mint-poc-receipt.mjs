#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Generated from mint-poc-receipt.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * POC approver — mint a named-human authorization receipt bound to ONE exact
 * Claude Code command in ONE directory, for trying the zero-friction wedge end
 * to end. This stands in for a real signing surface: it signs with a local key,
 * and no passkey or other device ceremony takes place.
 *
 *   node examples/claude-code/mint-poc-receipt.mjs "rm -rf ./build"
 *   node examples/claude-code/mint-poc-receipt.mjs --cwd packages/app "rm -rf ./build"
 *
 * The approval is for the current directory, or for the one --cwd names. The
 * receipt goes to .emilia/receipt.json in that directory, where the PreToolUse
 * hook looks for it and consumes it exactly once. The POC approver key stays in
 * .emilia/poc-key.json in the current directory: the first run creates it, and
 * every run prints the EMILIA_TRUSTED_KEYS line to export.
 *
 * The whole loop, in three commands:
 *   1) node examples/claude-code/mint-poc-receipt.mjs "rm -rf ./build"
 *   2) export EMILIA_TRUSTED_KEYS=<printed value>
 *   3) run Claude Code; `rm -rf ./build` now passes once in this directory, and
 *      any other command on the dangerous list blocks.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
const target = args[0] === '--cwd' ? args.splice(0, 2)[1] : '.';
const command = args.join(' ').trim();
if (!command || !target) {
    process.stderr.write('usage: mint-poc-receipt.mjs [--cwd <directory it will run in>] "<the exact command to authorize>"\n');
    process.exit(1);
}
// The same resolved form the hook derives from the directory Claude Code reports.
const cwd = fs.realpathSync.native(target);
// Match the gate's canonicalization (I-JSON, sorted keys) byte for byte.
function canonicalize(v) {
    if (v === null || v === undefined)
        return JSON.stringify(v);
    if (Array.isArray(v))
        return `[${v.map(canonicalize).join(',')}]`;
    if (typeof v === 'object')
        return `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonicalize(v[k])).join(',')}}`;
    return JSON.stringify(v);
}
const dir = path.join(process.cwd(), '.emilia');
fs.mkdirSync(dir, { recursive: true });
// Persist a POC approver key so EMILIA_TRUSTED_KEYS stays stable across mints.
const keyPath = path.join(dir, 'poc-key.json');
let priv, spkiB64;
if (fs.existsSync(keyPath)) {
    const saved = JSON.parse(fs.readFileSync(keyPath, 'utf8'));
    priv = crypto.createPrivateKey({ key: Buffer.from(saved.pkcs8, 'base64'), format: 'der', type: 'pkcs8' });
    spkiB64 = saved.spki;
}
else {
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    priv = privateKey;
    spkiB64 = crypto.createPublicKey(/** @type {any} */ (priv)).export({ type: 'spki', format: 'der' }).toString('base64url');
    fs.writeFileSync(keyPath, JSON.stringify({
        pkcs8: priv.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
        spki: spkiB64,
    }, null, 2));
}
// Bind the receipt to THIS exact command — the same action id the hook derives:
// the whole SHA-256 of the command, never a prefix of it.
const cmdDigest = crypto.createHash('sha256').update(command, 'utf8').digest('hex');
const actionType = `claude-code.bash:${cmdDigest}`;
const payload = {
    receipt_id: crypto.randomUUID(),
    subject: 'poc-approver@localhost',
    created_at: new Date().toISOString(),
    claim: {
        action_type: actionType,
        outcome: 'allow',
        // The full command travels in the receipt so an auditor sees WHAT was
        // approved, not only its digest. The hook refuses a receipt whose signed
        // command is not the command about to run.
        command,
        // The directory it was approved for. A relative command means something else
        // anywhere else, so the hook refuses the receipt in any other directory.
        cwd,
    },
};
const receipt = {
    '@version': 'EP-RECEIPT-v1',
    payload,
    signature: { algorithm: 'Ed25519', value: crypto.sign(null, Buffer.from(canonicalize(payload), 'utf8'), priv).toString('base64url') },
};
const receiptPath = path.join(cwd, '.emilia', 'receipt.json');
fs.mkdirSync(path.dirname(receiptPath), { recursive: true });
fs.writeFileSync(receiptPath, JSON.stringify(receipt, null, 2));
process.stdout.write(`Minted receipt for: ${command}\n` +
    `  to run in: ${cwd}\n` +
    `  action: ${actionType}\n` +
    `  written: ${receiptPath} (single-use)\n\n` +
    `Export the approver key the hook must trust:\n` +
    `  export EMILIA_TRUSTED_KEYS=${spkiB64}\n`);
