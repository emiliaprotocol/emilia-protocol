#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Generated from receipt-hook.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * EMILIA receipt hook for Claude Code — the zero-friction wedge.
 *
 * PreToolUse hook: dangerous commands require an offline-verifiable,
 * named-human authorization receipt bound to the EXACT command. Safe
 * commands pass through untouched — the existing UX doesn't change; the
 * dangerous path starts emitting evidence.
 *
 * Wire into .claude/settings.json (see settings.snippet.json), then:
 *   EMILIA_TRUSTED_KEYS=<b64url spki[,more]>   pinned approver keys (REQUIRED)
 *   EMILIA_RECEIPT=<path>                      receipt for the next action
 *                                              (default .emilia/receipt.json)
 *   EMILIA_CONSUMED_LEDGER=<path>              record of spent receipt ids
 *                                              (default .emilia/consumed.json)
 *   EMILIA_HOOK_PATTERNS=<regex||regex>        extend the dangerous list
 *
 * Exit 0 = allow. Exit 2 = block (stderr becomes Claude's feedback, and it
 * contains the machine-readable challenge naming exactly what to bring).
 * FAIL-CLOSED: no trusted keys, no receipt, wrong command, stale, reused,
 * or tampered all block. One-time use holds only while the ledger is intact:
 * see the README for what that does and does not cover.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { verifyEmiliaReceipt } from '../../packages/require-receipt/dist/emilia-gate.mjs';
const DANGEROUS = [
    /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)[a-z]*\b/i, // rm -rf and friends
    /\bgit\s+push\s+.*--force/i,
    /\b(DROP|TRUNCATE)\s+(TABLE|DATABASE|SCHEMA)\b/i,
    /\bterraform\s+(apply|destroy)\b/i,
    /\bkubectl\s+delete\b/i,
    /\baws\s+\S+\s+(delete|terminate|remove)-/i,
    /\b(stripe|wire|payout|transfer)\b.*\b(create|send|post)\b/i,
    /\bcurl\b.*-X\s*(POST|PUT|DELETE)\b.*\bprod/i,
];
const extra = (process.env.EMILIA_HOOK_PATTERNS ?? '').split('||').filter(Boolean).map((p) => new RegExp(p, 'i'));
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const command = input?.tool_input?.command ?? '';
if (input?.tool_name !== 'Bash' || !command)
    process.exit(0);
if (![...DANGEROUS, ...extra].some((re) => re.test(command)))
    process.exit(0); // safe: untouched
// ── dangerous: a named human must have approved THIS exact command ──────────
const block = (msg) => { process.stderr.write(msg + '\n'); process.exit(2); };
const cmdDigest = crypto.createHash('sha256').update(command, 'utf8').digest('hex');
// The action id carries the whole SHA-256 of the command. A shortened digest
// would let two different commands share one approval.
const ACTION = `claude-code.bash:${cmdDigest}`;
const challenge = JSON.stringify({
    '@version': 'AE-CHALLENGE-v1',
    required_evidence: [{ type: 'authorization_receipt', action_type: ACTION, max_age_sec: 900 }],
    note: 'mint with: node examples/claude-code/mint-poc-receipt.mjs <command>',
});
const trustedKeys = (process.env.EMILIA_TRUSTED_KEYS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
if (trustedKeys.length === 0) {
    block(`EMILIA: blocked — no trusted approver keys configured (set EMILIA_TRUSTED_KEYS). This command is classified dangerous and requires a named-human authorization receipt.\n${challenge}`);
}
const receiptPath = process.env.EMILIA_RECEIPT ?? path.join(process.cwd(), '.emilia', 'receipt.json');
let doc = null;
try {
    doc = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
}
catch { /* absent */ }
if (!doc)
    block(`EMILIA: blocked — dangerous command, no authorization receipt at ${receiptPath}.\n${challenge}`);
const rejected = (reason, detail) => block(`EMILIA: blocked — receipt rejected (${reason}${detail ? `: ${detail}` : ''}). The receipt must bind THIS exact command.\n${challenge}`);
// Only `payload` is signed. The rest of the file is whatever its last writer
// put there. EP-RECEIPT-v1 carries the signature as a base64url string, so any
// other shape is refused before it is decoded.
if (typeof doc?.signature?.value !== 'string')
    rejected('malformed_receipt');
let res;
try {
    res = verifyEmiliaReceipt(doc, { trustedKeys, action: ACTION, maxAgeSec: 900 });
}
catch {
    res = { ok: false, reason: 'verifier_error' }; // a verifier fault is a refusal, never a pass
}
if (!res.ok)
    rejected(res.reason, res.detail);
// The signed claim restates the approved command. It must be this command,
// character for character, so the record an auditor reads is the command that
// ran and the binding does not rest on the digest in the action id alone.
if (doc.payload.claim?.command !== command)
    rejected('command_mismatch', 'the signed claim.command is not this command');
// one-time consumption: a receipt authorizes ONE execution. Its identity is
// the SIGNED receipt_id and nothing else. An identity that takes in unsigned
// bytes (the algorithm label, extra members, key order, how the signature is
// encoded) changes when they do, and a spent approval would pass as a new one.
// No receipt_id means no consumption identity.
const receiptId = typeof res.receipt_id === 'string' ? res.receipt_id.trim() : '';
if (receiptId === '')
    rejected('missing_receipt_id');
const ledgerPath = process.env.EMILIA_CONSUMED_LEDGER ?? path.join(process.cwd(), '.emilia', 'consumed.json');
let ledger = [];
try {
    ledger = JSON.parse(fs.readFileSync(ledgerPath, 'utf8'));
}
catch (e) {
    // No ledger yet is a first use. A ledger that exists but cannot be read is
    // not: treating it as empty would forget every receipt already spent.
    if (e?.code !== 'ENOENT') {
        block(`EMILIA: blocked — the consumption ledger at ${ledgerPath} could not be read (${e.message}); refusing to treat spent receipts as unspent.\n${challenge}`);
    }
}
if (!Array.isArray(ledger)) {
    block(`EMILIA: blocked — the consumption ledger at ${ledgerPath} is not a list of receipt ids; refusing to treat spent receipts as unspent.\n${challenge}`);
}
const consumed = ledger;
if (consumed.includes(receiptId)) {
    block(`EMILIA: blocked — this receipt was already consumed (replay refused). Mint a fresh approval for this command.\n${challenge}`);
}
// Commit consumption BEFORE allowing execution: if writing the ledger fails,
// fail closed rather than allow an unrecorded (replayable) execution. The new
// ledger replaces the old one in a single rename, so a write that is cut short
// leaves the previous ledger in place rather than a truncated one.
try {
    consumed.push(receiptId);
    fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
    const pendingPath = `${ledgerPath}.${process.pid}.tmp`;
    fs.writeFileSync(pendingPath, JSON.stringify(consumed, null, 2));
    fs.renameSync(pendingPath, ledgerPath);
}
catch (e) {
    block(`EMILIA: blocked — could not record one-time consumption (${e.message}); refusing to allow an unrecorded execution.\n${challenge}`);
}
// Verified, bound to THIS command, fresh, and now consumed. Allow.
process.stderr.write(`EMILIA: allowed — receipt ${receiptId} authorizes this command (approver-signed, one-time).\n`);
process.exit(0);
