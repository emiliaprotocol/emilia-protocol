#!/usr/bin/env node
// Generated from guard.mts by scripts/build-standalone-runtimes.mjs. Do not edit.
/* eslint-disable */
/**
 * EMILIA Guard — Claude Code PreToolUse hook.
 *
 * Heuristically catches common irreversible or high-risk tool calls before
 * they execute and requires a human confirmation. This hook is a safety net,
 * not an exact-action authorization boundary. Encoded, split, or novel command
 * shapes can evade classification. Exact command mapping and receipt
 * enforcement belong in the credential-owning shell or provider integration.
 * Two modes, both fail closed for anything this hook classifies:
 *
 *   • Local mode (no account): a high-risk call returns `ask`, forcing a human
 *     permission prompt. Zero config, works offline. A free safety net.
 *   • EMILIA mode (EP_API_KEY + EP_ORG_ID + EP_APPROVER_ID set): the call is
 *     minted against EMILIA's formally-verified policy engine; if policy
 *     requires signoff, the human named in EP_APPROVER_ID can give it, on their
 *     own device (Face ID / passkey).
 *
 * This heuristic layer never emits `allow`. On a matched call, error, timeout,
 * or ambiguity it emits `ask` or `deny`. Unmatched calls return to Claude
 * Code's normal permission flow and are not evidence that the call is safe.
 *
 * Reads a PreToolUse event on stdin; writes a permissionDecision on stdout.
 * https://code.claude.com/docs/en/hooks
 */
import process from 'node:process';
const BASE_URL = process.env.EP_BASE_URL || 'https://www.emiliaprotocol.ai';
const API_KEY = process.env.EP_API_KEY || '';
const ORG_ID = process.env.EP_ORG_ID || '';
const APPROVER_ID = process.env.EP_APPROVER_ID || '';
// How long to wait for the approver before asking the user. Claude Code shows a hook's
// message only when the hook has ended, so a wait holds back the approver's link.
const requestedTimeout = Number(process.env.EP_SIGNOFF_TIMEOUT_S);
const TIMEOUT_S = Math.min(Number.isFinite(requestedTimeout) && requestedTimeout > 0 ? requestedTimeout : 0, 60);
const POLL_MS = 3000;
// ── decision emitters ───────────────────────────────────────────────────────
function emit(decision, reason) {
    process.stdout.write(JSON.stringify({
        hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: decision, // 'allow' | 'deny' | 'ask'
            permissionDecisionReason: reason,
        },
    }));
    process.exit(0);
}
const passThrough = () => process.exit(0); // emit nothing → normal permission flow
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// ── HTTP (no deps; Node 18+ global fetch) ────────────────────────────────────
/**
 * @param {string} path
 * @param {{method?: string, body?: unknown}} [options]
 */
async function ep(path, { method = 'GET', body } = {}) {
    const res = await fetch(`${BASE_URL}${path}`, {
        method,
        headers: {
            'Content-Type': 'application/json',
            ...(API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok)
        throw new Error(data.detail || data.title || `HTTP ${res.status}`);
    return data;
}
// ── read the hook event ──────────────────────────────────────────────────────
let raw = '';
for await (const chunk of process.stdin)
    raw += chunk;
let evt;
try {
    evt = JSON.parse(raw || '{}');
}
catch {
    passThrough();
}
const tool = evt.tool_name || '';
const ti = evt.tool_input || {};
// ── risk classifier (conservative; extend via EP_GUARD_PATTERNS, one regex/line)
// Each entry covers the usual ways to write one kind of command: flags together
// or apart, short or long, before or after the other arguments. Its cost has to
// stay linear in the length of the command: Claude Code does not hold a call whose
// hook runs out of time. guard_hook.py in ../../claude-agent-sdk has the same
// entries, and also rm -f and git rm -r. One table of commands
// (tests/fixtures/guard-commands.json) tests both guards.
const re = String.raw;
// One shell word, and the options a tool takes before its subcommand, each with
// at most one value: git -C dir push, kubectl --context prod -n web delete. Their
// number is limited so that a long run of them is not read again from every start.
const WORD = re `(?:"[^"]*"|'[^']*'|\\\s|\\(?=\S)|[^\s"'\\;&|])+`;
const BLANK = re `[^\S\n]+`; // a line break would end the command
const OPTIONS = re `(?:${BLANK}-${WORD}(?:${BLANK}(?!-)${WORD})?){0,6}`;
// One character of what may stand between a command and its flags: anything that
// does not end the simple command. shellTexts deals with $( ) and ` `.
const GAP = re `[^;&|()\`\n]`;
/**
 * `command` with every one of `needs` after it, in any order. `gap` is one
 * character of what may stand in between: by default the search ends with the
 * simple command.
 *
 * It also ends at the next `command`. No part of the text is searched from two
 * places then, which keeps the cost linear.
 */
function commandWith(command, needs, gap = GAP) {
    const later = `(?:(?!${command})${gap})*?`;
    return new RegExp(command + needs.map((need) => `(?=${later}${need})`).join(''), 'i');
}
// A flag of rm: spelled out, alone or in a group. A group must hold nothing but
// rm's own flags, or `rm -f {} + -print` in a find command would have an -r.
const rmFlag = (letter, word) => re `\s-(?:(?=\w*${letter})[dfiprvwx]+(?![\w-])|-${word}\b)`;
const RECURSIVE = rmFlag('r', 'recursive');
const FORCE = rmFlag('f', 'force');
const RM_GAP = re `(?!\s--\s)${GAP}`; // no flags after --
const DESTRUCTIVE_SHELL = [
    /\brm\s+-(?=[a-z]*r)(?=[a-z]*f)/i, // rm -rf and friends
    // rm -r, with or without -f: rm -r -f, rm --force --recursive, rm ./build -r.
    // Without -f, rm asks before it deletes a write-protected file, but only on a
    // terminal, and Claude Code gives a command none. Not docker run --rm.
    commandWith(re `\brm(?<!--rm|\b(?:git${OPTIONS}|p?npm)${BLANK}rm)(?=\s)`, [RECURSIVE], RM_GAP),
    // git rm and pnpm rm only with both flags: git refuses to lose uncommitted
    // changes unless forced, and pnpm removes a dependency.
    commandWith(re `\brm(?<!--rm)(?=\s)`, [RECURSIVE, FORCE], RM_GAP),
    // git push --force, --force-with-lease, -f, +main. --mirror forces every ref.
    commandWith(re `\bgit${OPTIONS}\s+push(?=\s)`, [re `(?:--force|\s(?:-[dnquv46]*f|--mirror\b|["']?\+\S))`]),
    commandWith(re `\bgit${OPTIONS}\s+reset(?=\s)`, ['--hard']),
    /\b(drop|truncate)\s+(table|database)\b/i, /\bdelete\s+from\b/i,
    /\bdd\s+if=/i, /\bmkfs\b/i, /\b(shutdown|reboot|halt)\b/i, /:\s*\(\s*\)\s*\{/,
    // curl … | sh, at the first pipe after the download, but not curl … | sha256sum
    commandWith(re `\b(?:curl|wget)\b`, [re `\|\s*(?:sudo\s+)?(?:ba)?sh\b`], '[^|]'),
    /\bchmod\s+-R\s+777/i, /\bnpm\s+publish\b/i,
    new RegExp(re `\bterraform(?:\s+--?chdir=${WORD})?\s+(?:apply|destroy)`, 'i'),
    new RegExp(re `\bkubectl${OPTIONS}\s+delete`, 'i'),
    // aws s3 rm and aws s3 rb are short for delete-object and delete-bucket.
    new RegExp(re `\baws${OPTIONS}\s+[^\s;&|]+${OPTIONS}\s+(?:(?:batch-)?(?:delete|terminate|remove)|rm|rb)\b`, 'i'),
    /\bsudo\b/i,
    commandWith(re `\b(?:cat|base64|curl)\b`, [re `\.env\b`], re `[^\n]`),
];
/**
 * The texts to match: the command as written, with the lines joined that a
 * backslash joins, and then without what is in $( ) or ` `. For the command around
 * it that is part of an argument, so a | in there does not end the command and an
 * -r in there is not its flag. Five levels of ( ) are enough, and a fixed number
 * keeps the cost linear.
 */
function shellTexts(command) {
    const joined = command.replace(/\\\n/g, '');
    let outer = joined;
    for (let level = 0; level < 5; level += 1)
        outer = outer.replace(/\([^()]*\)|`[^`]*`/g, '');
    return [...new Set([command, joined, outer])];
}
const SENSITIVE_PATH = /(^|\/)(\.env|id_rsa|.*\.pem|credentials|secrets?)|\.aws\/|\.ssh\/|\/etc\/|\.github\/workflows\//i;
const RISKY_MCP_VERB = /(pay|transfer|wire|withdraw|payout|charge|refund|send|email|message|post|publish|deploy|delete|terminate|disable|revoke|grant|trade|order|invoice|provision)/i;
// EP_GUARD_PATTERNS lets an operator add their own high-risk triggers, one per
// line — matched as plain case-insensitive substrings (not regex), so there is
// no ReDoS surface and operators don't need to know regex. e.g. "wire",
// "production", a vendor name, an internal hostname.
const customTerms = (process.env.EP_GUARD_PATTERNS || '')
    .split('\n').map((t) => t.trim().toLowerCase()).filter(Boolean)
    .slice(0, 50);
const hasCustom = (s) => { const h = String(s).toLowerCase(); return customTerms.some((t) => h.includes(t)); };
function classify() {
    const flags = [];
    if (tool === 'Bash') {
        const cmd = String(ti.command || '');
        const texts = shellTexts(cmd);
        if (DESTRUCTIVE_SHELL.some((pattern) => texts.some((text) => pattern.test(text))))
            flags.push('destructive_shell');
        if (hasCustom(cmd))
            flags.push('custom_pattern');
    }
    else if (tool === 'Write' || tool === 'Edit' || tool === 'MultiEdit') {
        if (SENSITIVE_PATH.test(ti.file_path || ''))
            flags.push('sensitive_path');
        if (hasCustom(ti.file_path || ''))
            flags.push('custom_pattern');
    }
    else if (tool.startsWith('mcp__')) {
        if (RISKY_MCP_VERB.test(tool))
            flags.push('external_or_money_action');
        if (hasCustom(`${tool} ${JSON.stringify(ti)}`))
            flags.push('custom_pattern');
    }
    return [...new Set(flags)];
}
const flags = classify();
if (flags.length === 0)
    passThrough(); // not high-risk → zero overhead, normal flow
const label = tool === 'Bash' ? `\`${(ti.command || '').slice(0, 120)}\``
    : tool.startsWith('mcp__') ? tool
        : `${tool} ${ti.file_path || ''}`.trim();
// ── local mode: no account → force a human prompt (fail-closed) ──────────────
if (!API_KEY || !ORG_ID) {
    emit('ask', `EMILIA — high-risk action (${flags.join(', ')}): ${label}. `
        + `Confirm a human intends this. Connect EMILIA (EP_API_KEY, EP_ORG_ID and `
        + `EP_APPROVER_ID) for device signoff + an offline-verifiable receipt.`);
}
// ── EMILIA mode: mint → require device signoff → receipt ─────────────────────
// Only money/external MCP actions go to the policy engine — its action_type
// vocabulary is financial. Purely local risk (shell, secret files) stays a
// local human prompt rather than polluting the financial audit trail.
if (!flags.includes('external_or_money_action')) {
    emit('ask', `EMILIA — locally high-risk (${flags.join(', ')}): ${label}. Confirm a human intends this.`);
}
if (!/^[A-Za-z0-9:_.@-]{3,128}$/.test(APPROVER_ID)) { // what the service accepts
    emit('ask', `EMILIA was not asked about ${label}, because nobody is named to approve it. Set `
        + `EP_APPROVER_ID to the ID your approver enrolled with (3-128 letters, digits or `
        + `: _ . @ -). Confirm a human intends this.`);
}
function mapActionType() {
    const t = tool.toLowerCase();
    if (/bank|account|payee/.test(t))
        return 'vendor_bank_account_change';
    return 'ai_agent_payment_action';
}
function parseAmount() {
    for (const v of [ti.amount, ti.value, ti.total]) {
        const n = Number(v);
        if (Number.isFinite(n) && n > 0)
            return n;
    }
    return undefined;
}
try {
    const mint = await ep('/api/v1/trust-receipts', {
        method: 'POST',
        body: {
            organization_id: ORG_ID,
            action_type: mapActionType(),
            target_resource_id: (tool === 'Bash' ? ti.command : ti.file_path || tool || '').slice(0, 200),
            amount: parseAmount(),
            currency: 'USD',
            risk_flags: flags,
        },
    });
    if (mint.decision === 'deny') {
        emit('deny', `EMILIA — BLOCKED by policy: ${(mint.reasons || []).join('; ') || 'denied'}. receipt ${mint.receipt_id}. Do not proceed.`);
    }
    if (!mint.signoff_required) {
        emit('ask', `EMILIA recorded the heuristic projection but this hook cannot authorize the exact provider action. receipt ${mint.receipt_id}. Confirm the actual command and arguments at the credential-owning boundary.`);
    }
    const sign = await ep('/api/v1/signoffs/request', {
        method: 'POST',
        body: { receipt_id: mint.receipt_id, approver_id: APPROVER_ID, comment: label },
    });
    const url = `${BASE_URL}/signoff/${sign.signoff_id}`;
    const deadline = Date.now() + TIMEOUT_S * 1000;
    while (Date.now() < deadline) {
        await sleep(POLL_MS);
        const r = await ep(`/api/v1/trust-receipts/${encodeURIComponent(mint.receipt_id)}`);
        const st = r.receipt_status || r.status || 'pending';
        if (['approved_pending_consume', 'approved', 'consumed', 'fulfilled'].includes(st)) {
            emit('ask', `EMILIA received a named-human approval for the heuristic projection. receipt ${mint.receipt_id}. Review the exact command and arguments before proceeding; exact authorization must be enforced at the credential-owning boundary.`);
        }
        if (['denied', 'rejected', 'revoked'].includes(st)) {
            emit('deny', `EMILIA — a named human REJECTED this action. receipt ${mint.receipt_id}. Do not proceed.`);
        }
    }
    emit('ask', `EMILIA — ${APPROVER_ID} has to approve ${label}. receipt ${mint.receipt_id}. `
        + `Send them this link, and confirm only once that page says the signoff has been approved: ${url}`);
}
catch (err) {
    // Network down, API error, anything: fail closed to a human prompt.
    emit('ask', `EMILIA unreachable (${err.message}) — failing closed. Confirm a human intends: ${label}.`);
}
