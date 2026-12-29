#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Generated from receipt-hook.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * EMILIA receipt hook for Claude Code — the zero-friction wedge.
 *
 * PreToolUse hook: a Bash command that matches the dangerous list needs an
 * offline-verifiable, named-human authorization receipt bound to the EXACT
 * command and to the directory it will run in. Every other command passes
 * through untouched. The list is a heuristic over the command text.
 *
 * Wire into .claude/settings.json (see settings.snippet.json), then:
 *   EMILIA_TRUSTED_KEYS=<b64url spki[,more]>   pinned approver keys (REQUIRED)
 *   EMILIA_RECEIPT=<file>                      receipt for the next action
 *                                              (default .emilia/receipt.json)
 *   EMILIA_CONSUMED_LEDGER=<directory>         one marker file per spent receipt
 *                                              (default .emilia/consumed)
 *   EMILIA_HOOK_PATTERNS=<regex||regex>        extend the dangerous list
 * Relative paths, the defaults included, start at the directory the command
 * will run in, which is also the directory the approval names.
 *
 * Exit 0 = allow. Exit 2 = block (stderr becomes Claude's feedback, and it
 * contains the machine-readable challenge naming exactly what to bring).
 * FAIL-CLOSED: no trusted keys, no receipt, wrong command, wrong directory,
 * stale, reused, or tampered all block, and so does an error in this script.
 * One-time use holds only while the ledger is intact: see the README for what
 * that does and does not cover.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
const DANGEROUS = [
    /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)[a-z]*\b/i, // rm -rf and friends
    /\bgit\s+push\s+.*--force/i,
    /\b(DROP|TRUNCATE)\s+(TABLE|DATABASE|SCHEMA)\b/i,
    /\bterraform\s+(apply|destroy)\b/i,
    /\bkubectl\s+delete\b/i,
    /\baws\s+\S+\s+(delete|terminate|remove)-/i,
    /\b(stripe|wire|payout|transfer)\b.*\b(create|send|post)\b/i,
    // curl … -X POST|PUT|DELETE … prod, on one line. Each gap stops at the next
    // "curl" or "-X <method>", which keeps the cost linear. With plain `.*` gaps
    // a long command could hold the hook past its timeout.
    /\bcurl\b(?:(?!\bcurl\b).)*?-X\s*(?:POST|PUT|DELETE)\b(?:(?!-X\s*(?:POST|PUT|DELETE)\b).)*?\bprod/i,
];
const MAX_AGE_SEC = 900;
const sha256Hex = (text) => crypto.createHash('sha256').update(text, 'utf8').digest('hex');
function block(message) {
    process.stderr.write(`EMILIA: blocked — ${message}\n`);
    process.exit(2);
}
/** Parse a JSON file. Never waits on a FIFO, and refuses a file over the limit. */
function readJsonFile(file, maxBytes) {
    const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
    try {
        const stat = fs.fstatSync(fd);
        if (!stat.isFile())
            throw new Error('not a regular file');
        if (stat.size > maxBytes)
            throw new Error(`larger than ${maxBytes} bytes`);
        return JSON.parse(fs.readFileSync(fd, 'utf8'));
    }
    finally {
        fs.closeSync(fd);
    }
}
async function decide() {
    const event = JSON.parse(fs.readFileSync(0, 'utf8'));
    const tool = event?.tool_name;
    const command = event?.tool_input?.command;
    if (typeof tool === 'string' && tool !== 'Bash')
        process.exit(0); // not a call this hook gates
    if (tool !== 'Bash' || typeof command !== 'string')
        block('the hook input does not describe a Bash command.');
    let extra = [];
    try {
        extra = (process.env.EMILIA_HOOK_PATTERNS ?? '').split('||').filter(Boolean).map((p) => new RegExp(p, 'i'));
    }
    catch (e) {
        block(`EMILIA_HOOK_PATTERNS cannot be used (${e.message}). Without it this hook cannot tell which commands need a receipt, so no Bash command runs until it is fixed or unset.`);
    }
    if (![...DANGEROUS, ...extra].some((re) => re.test(command)))
        process.exit(0); // no match: untouched
    // ── dangerous: a named human must have approved THIS command, HERE ────────
    // Resolved, so that two spellings of one directory compare equal. A directory
    // that cannot be resolved throws, and that blocks.
    const cwd = fs.realpathSync.native(event.cwd);
    // The action id carries the whole SHA-256 of the command. A shortened digest
    // would let two different commands share one approval.
    const ACTION = `claude-code.bash:${sha256Hex(command)}`;
    const challenge = JSON.stringify({
        '@version': 'AE-CHALLENGE-v1',
        required_evidence: [{ type: 'authorization_receipt', action_type: ACTION, max_age_sec: MAX_AGE_SEC }],
        cwd,
        note: 'mint with: node examples/claude-code/mint-poc-receipt.mjs --cwd <cwd> <command>',
    });
    const trustedKeys = (process.env.EMILIA_TRUSTED_KEYS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    if (trustedKeys.length === 0) {
        block(`no trusted approver keys configured (set EMILIA_TRUSTED_KEYS). This command is classified dangerous and requires a named-human authorization receipt.\n${challenge}`);
    }
    // Imported here rather than at the top so that a missing or broken verifier
    // is an error this script can turn into a refusal.
    const { verifyEmiliaReceipt, MAX_RECEIPT_CARRIER_BYTES } = await import('../../packages/require-receipt/dist/emilia-gate.mjs');
    const receiptPath = path.resolve(cwd, process.env.EMILIA_RECEIPT || path.join('.emilia', 'receipt.json'));
    let doc = null;
    try {
        doc = readJsonFile(receiptPath, MAX_RECEIPT_CARRIER_BYTES);
    }
    catch (e) {
        if (e?.code === 'ENOENT')
            block(`dangerous command, no authorization receipt at ${receiptPath}.\n${challenge}`);
        block(`the authorization receipt at ${receiptPath} could not be read (${e.message}).\n${challenge}`);
    }
    const rejected = (reason, detail) => block(`receipt rejected (${reason}${detail ? `: ${detail}` : ''}). The receipt must bind THIS exact command and directory.\n${challenge}`);
    // Only `payload` is signed. The rest of the file is whatever its last writer
    // put there. EP-RECEIPT-v1 carries the signature as a base64url string, so any
    // other shape is refused before it is decoded.
    if (typeof doc?.signature?.value !== 'string')
        rejected('malformed_receipt');
    // Only a plain `allow` will do. `allow_with_signoff` means a separate human
    // signoff still has to be verified, and nothing here verifies one.
    const res = verifyEmiliaReceipt(doc, { trustedKeys, action: ACTION, maxAgeSec: MAX_AGE_SEC, allowedOutcomes: ['allow'] });
    if (!res.ok)
        rejected(res.reason ?? 'receipt_invalid', res.detail);
    // The signed claim restates the approved command. It must be this command,
    // character for character, so the record an auditor reads is the command that
    // ran and the binding does not rest on the digest in the action id alone.
    const claim = doc.payload.claim;
    if (claim.command !== command)
        rejected('command_mismatch', 'the signed claim.command is not this command');
    // `rm -rf ./build` is a different action in another directory, so the approval
    // names the directory too. A copy of the receipt is refused everywhere else.
    if (claim.cwd !== cwd)
        rejected('directory_mismatch', `the signed claim.cwd is ${JSON.stringify(claim.cwd)}, this command would run in ${JSON.stringify(cwd)}`);
    // one-time consumption: a receipt authorizes ONE execution. Its identity is
    // the SIGNED receipt_id and nothing else. An identity that takes in unsigned
    // bytes (the algorithm label, extra members, key order, how the signature is
    // encoded) changes when they do, and a spent approval would pass as a new one.
    // No receipt_id means no consumption identity.
    const receiptId = typeof res.receipt_id === 'string' ? res.receipt_id.trim() : '';
    if (receiptId === '')
        rejected('missing_receipt_id');
    // The ledger is a directory with one marker file per spent receipt. The `wx`
    // flag creates the marker or fails because it exists, in a single step, so of
    // any number of simultaneous runs exactly one gets past this point. The marker
    // is there BEFORE the command is allowed; if it cannot be written, fail closed
    // rather than allow an unrecorded (replayable) execution.
    const ledgerPath = path.resolve(cwd, process.env.EMILIA_CONSUMED_LEDGER || path.join('.emilia', 'consumed'));
    const markerPath = path.join(ledgerPath, `${sha256Hex(receiptId)}.json`);
    try {
        fs.mkdirSync(ledgerPath, { recursive: true });
        fs.writeFileSync(markerPath, `${JSON.stringify({ receipt_id: receiptId, consumed_at: new Date().toISOString() })}\n`, { flag: 'wx' });
    }
    catch (e) {
        if (e?.code === 'EEXIST' && e.path === markerPath) {
            block(`this receipt was already consumed (replay refused). Mint a fresh approval for this command.\n${challenge}`);
        }
        block(`could not record one-time consumption in the ledger directory ${ledgerPath} (${e.message}); refusing to allow an unrecorded execution.\n${challenge}`);
    }
    // Verified, bound to THIS command and directory, fresh, and now consumed. Allow.
    process.stderr.write(`EMILIA: allowed — receipt ${receiptId} authorizes this command (approver-signed, one-time).\n`);
    process.exit(0);
}
// Claude Code blocks a call when its hook exits 2. After any other failure the
// call goes ahead, unless the settings say otherwise (onFailure, see
// settings.snippet.json), so an error in this script must also come out as 2.
decide().catch((e) => block(`the receipt hook failed before it could decide (${e?.message ?? e}).`));
