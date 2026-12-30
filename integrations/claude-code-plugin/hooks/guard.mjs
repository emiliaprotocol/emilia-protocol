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
 *     minted against EMILIA's policy engine; if policy
 *     requires signoff, the human named in EP_APPROVER_ID can give it, on their
 *     own device (Face ID / passkey).
 *
 * This heuristic layer never emits `allow`. On a matched call, error, timeout,
 * or ambiguity it emits `ask` or `deny`. Unmatched calls return to Claude
 * Code's normal permission flow and are not evidence that the call is safe.
 * If this script cannot run at all, `"onFailure": "block"` in hooks.json stops
 * the call.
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
        redirect: 'manual', // refused below; 'error' would say only "fetch failed"
        headers: {
            'Content-Type': 'application/json',
            ...(API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if ([301, 302, 303, 307, 308].includes(res.status)) {
        throw new Error(`redirected to ${redirectTarget(res)}; set EP_BASE_URL to the address that serves the API`);
    }
    if (!res.ok)
        throw new Error(data.detail || data.title || `HTTP ${res.status}`);
    return data;
}
// The origin only: the rest of a redirect's target can hold secrets.
function redirectTarget(res) {
    const location = res.headers.get('location');
    if (location) {
        try {
            const { origin } = new URL(location, res.url);
            if (origin !== 'null')
                return origin;
        }
        catch { /* not a URL */ }
    }
    return 'another address';
}
// ── read the hook event ──────────────────────────────────────────────────────
let raw = '';
for await (const chunk of process.stdin)
    raw += chunk;
let evt = null;
try {
    evt = JSON.parse(raw);
}
catch { /* held below */ }
if (typeof evt?.tool_name !== 'string' || evt.tool_name === ''
    || (evt.tool_name === 'Bash' && typeof evt.tool_input?.command !== 'string')) {
    emit('ask', 'EMILIA — the guard could not read this tool call, so nothing was checked. Confirm a human intends it.');
}
const tool = evt.tool_name;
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
const SPACE = re `[^\S\n]`; // white space, but not a line break, which ends a command
const OPTIONS = re `(?:${SPACE}+-${WORD}(?:${SPACE}+(?!-)${WORD})?){0,6}`;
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
const rmFlag = (letter, word) => re `${SPACE}-(?:(?=\w*${letter})[dfiprvwx]+(?![\w-])|-${word}\b)`;
const RECURSIVE = rmFlag('r', 'recursive');
const FORCE = rmFlag('f', 'force');
const RM_GAP = re `(?!\s--\s)${GAP}`; // no flags after --
const DESTRUCTIVE_SHELL = [
    /\brm\s+-(?=[a-z]*r)(?=[a-z]*f)/i, // rm -rf and friends
    // rm -r, with or without -f: rm -r -f, rm --force --recursive, rm ./build -r.
    // Without -f, rm asks before it deletes a write-protected file, but only on a
    // terminal, and Claude Code gives a command none. Not docker run --rm.
    commandWith(re `\brm(?<!--rm|\b(?:git${OPTIONS}|p?npm)${SPACE}+rm)(?=\s)`, [RECURSIVE], RM_GAP),
    // git rm and pnpm rm only with both flags: git refuses to lose uncommitted
    // changes unless forced, and pnpm removes a dependency.
    commandWith(re `\brm(?<!--rm)(?=\s)`, [RECURSIVE, FORCE], RM_GAP),
    // git push --force, --force-with-lease, -f, +main. --mirror forces every ref.
    commandWith(re `\bgit${OPTIONS}${SPACE}+push(?=\s)`, [re `(?:--force|${SPACE}(?:-[dnquv46]*f|--mirror\b|["']?\+\S))`]),
    commandWith(re `\bgit${OPTIONS}${SPACE}+reset(?=\s)`, ['--hard']),
    /\b(drop|truncate)\s+(table|database)\b/i, /\bdelete\s+from\b/i,
    /\bdd\s+if=/i, /\bmkfs\b/i, /\b(shutdown|reboot|halt)\b/i, /:\s*\(\s*\)\s*\{/,
    // curl … | sh, at the first pipe after the download, but not curl … | sha256sum
    commandWith(re `\b(?:curl|wget)\b`, [re `\|\s*(?:sudo\s+)?(?:ba)?sh\b`], '[^|]'),
    /\bchmod\s+-R\s+777/i, /\bnpm\s+publish\b/i,
    // The value of -chdir=`pwd` is gone in the texts without ` `.
    new RegExp(re `\bterraform(?:${SPACE}+--?chdir=(?:${WORD})?)?${SPACE}+(?:apply|destroy)`, 'i'),
    new RegExp(re `\bkubectl${OPTIONS}${SPACE}+delete`, 'i'),
    // aws s3 rm and aws s3 rb are short for delete-object and delete-bucket.
    new RegExp(re `\baws${OPTIONS}${SPACE}+[^\s;&|]+${OPTIONS}${SPACE}+(?:(?:batch-)?(?:delete|terminate|remove)|rm|rb)\b`, 'i'),
    /\bsudo\b/i,
    commandWith(re `\b(?:cat|base64|curl)\b`, [re `\.env\b`], re `[^\n]`),
];
/**
 * The texts to match: the command as written, then with the lines joined that a
 * backslash joins, then without the innermost ( ), again and again. For the command
 * around it a $( ) is part of an argument, so a | in there does not end the command
 * and an -r in there is not its flag. Every step counts, because a command can
 * stand in one $( ) and hold another. Five are enough, and a fixed number keeps the
 * cost linear.
 */
function shellTexts(command) {
    // `…` is the older way to write $(…).
    const texts = [command, command.replace(/\\\n/g, '').replace(/`([^`]*)`/g, '($1)')];
    for (let level = 0; level < 5; level += 1)
        texts.push(texts[texts.length - 1].replace(/\([^()]*\)/g, ''));
    return [...new Set(texts)];
}
const SENSITIVE_PATH = /(^|\/)(\.env|id_rsa|.*\.pem|credentials|secrets?)|\.aws\/|\.ssh\/|\/etc\/|\.github\/workflows\//i;
const RISKY_MCP_VERB = /(pay|transfer|wire|withdraw|payout|charge|refund|send|email|message|post|publish|deploy|delete|terminate|disable|revoke|grant|trade|order|invoice|provision)/i;
// A tool that changes where money goes or comes from: a bank account, a wallet, a card,
// a funding source, or the record of somebody who gets paid. It is held unless its name
// says that it only reads, so a verb that nobody listed is held too. The Agent SDK
// guard and langchain-emilia use the same words, here and below, and
// tests/agent-guard-destinations.test.ts puts one table of names to all of them. Each
// pattern takes time in proportion to the name.
const DESTINATION = /bank(?!rupt)|iban|payee|beneficiar|counterpart(?:y|ies)|remit|vendor|supplier|_(?:ach|bic|swift_code|sort_code|direct_deposit|external_accounts?|recipient_accounts?|account_numbers?|routing_(?:numbers?|codes?|details?|info)|wallets?|deposit_address(?:es)?|(?:allow|white)_?list(?:ed)?_address(?:es)?|spenders?|allowances?|clabe|ifsc|bsb|pix_keys?|upi_ids?|(?:brokerage|checking|custody|deposit|disbursement|escrow|funding|merchant|savings|settlement)_(?:accounts?|details?|instructions?|methods?|sources?)|link_account(?=_$)|add_(?:credit_|debit_)?card(?=_$)|default_card)_/;
// A memory bank holds no money, and a flashcard pays for nothing.
const SOUND_ALIKES = /(?:memory|knowledge|question)_?banks?|_(?:anki|flash_?cards?|trello)_(?:[a-z0-9]+_){0,3}add_card_$/g;
const READS = /_(?:balances?|browse|count|describe|download|export|fetch|find|get|history|inspect|list|look_?up|preview|query|read|reports?|retrieve|search|show|statements?|status|summary|transactions?|view)_/;
const CHANGES = /_(?:activate|add|adjust|amend|apply|approve|assign|attach|bulk|change|clone|convert|correct|create|edit|enable|execute|fix|import|insert|load|merge|migrate|modify|onboard|overwrite|patch|provision|push|put|reassign|redirect|register|replace|reroute|reset|restore|revise|rotate|save|set|submit|swap|switch|sync|toggle|update|upload|upsert|write)_/;
/** The name in lower case, with _ around every word. */
const spelled = (name) => `_${name.replace(/2(?:FA|fa)(?![a-z])/g, '_2fa')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z])([A-Z][a-z])/g, '$1_$2').toLowerCase().replace(/[^a-z0-9]+/g, '_')}_`;
function changesDestination(name) {
    const words = spelled(name).replace(SOUND_ALIKES, '');
    // Whether it reads is up to the tool's own name, not the name of its server.
    return DESTINATION.test(words) && (CHANGES.test(words) || !READS.test(spelled(name.replace(/^mcp__.*?__/, ''))));
}
// A tool that changes who may do what, up to which amount, with which key, where
// something is sent, what somebody earns, or what its owner is bound to. Its name has
// one of these words and a verb that changes something, and the first verb decides:
// list_update_policies only reads. EMILIA's policy has no action type for such a
// change, so the question is put here and not to the service. add_user, update_contact
// and share_file are routine and pass.
const CONTROL = /_(?:signers?|signator(?:y|ies)|approvers?|approval_(?:chains?|levels?|matri(?:x|ces)|rules?|workflows?)|admins?|administrators?|superusers?|authori[sz]ed_users?|delegates?|service_accounts?|permissions?|privileges?|entitlements?|roles?|acls?|polic(?:y|ies)|ownership|beneficial_owners?|protected_branch(?:es)?|branch_protections?|access_(?:controls?|keys?|levels?|lists?|requests?|rights?|rules?|tokens?)|ship_to|(?:shipping|delivery|mailing|pickup)_(?:address(?:es)?|destinations?|locations?|points?)|(?:account|approval|card|credit|daily|monthly|purchase|rate|risk|spend|spending|trading|transaction|usage|weekly)_(?:caps?|limits?|thresholds?)|budgets?|compensation|salar(?:y|ies)|wages?|(?:tax|vat)_(?:ids?|numbers?)|(?<!notification_)subscriptions?|quotas?|(?:api|encryption|gpg|kms|master|private|root|signing|ssh)_keys?|(?:api|auth|bearer|bot|oauth|refresh|security|service|session)_tokens?|secrets?|passwords?|passphrases?|passcodes?|passkeys?|credentials?|[mt]fa|2_?fa|t?otp|(?:two|multi|second)_factor|recovery_(?:codes?|keys?|phones?)|sso|saml|dns|name_?servers?|mx_records?|forwarding|forwarders?|auto_?forwards?|(?:inbox|mail|mailbox)_rules?|notification_address(?:es)?|webhooks?|(?:callback|redirect)_ur[il]s?|firewalls?|security_groups?|(?:allow|white)_?lists?)_|_access_$/;
// Some words count only after certain verbs: who owns a deal is routine, and so are the
// tracking number of a shipment and the limits of a chart.
const CONTROL_PAIRS = /_(?:(?:add|invite|make|promote)_(?:[a-z0-9]+_)?(?:co_?)?owners?|(?:divert|redirect|reroute)_(?:[a-z0-9]+_)?(?:deliver(?:y|ies)|packages?|parcels?|shipments?)|(?:bypass|increase|lift|override|raise|remove)_(?:[a-z0-9]+_)?limits?|authori[sz]e_(?:[a-z0-9]+_)?(?:apps?|applications?|clients?|devices?)|unlock_(?:[a-z0-9]+_)?domains?|unprotect_(?:[a-z0-9]+_)?branch(?:es)?|(?:lift|release|remove)_(?:[a-z0-9]+_)?holds?|reset_(?:[a-z0-9]+_)?factors?|rotate_(?:[a-z0-9]+_)?keys?|(?:add|create|generate)_(?:key|token)(?=_$))_/;
// Signing, accepting or renewing binds somebody, and so does another plan.
const COMMITS = /_(?:(?:accept|agree_to|approve)_(?:[a-z0-9]+_)?(?:agreements?|bids?|contracts?|offers?|proposals?|quotes?|terms)|(?:counter_?)?sign_(?:[a-z0-9]+_)?(?:agreements?|contracts?|documents?|envelopes?|transactions?)|(?:amend|extend|renew)_(?:[a-z0-9]+_)?(?:agreements?|contracts?|leases?|subscriptions?)|(?:change|downgrade|switch|upgrade)_(?:[a-z0-9]+_)?(?:plans?|subscriptions?)|(?:eth|evm|personal|solana)_sign)_/;
const MORE_CHANGES = /_(?:allow|(?:allow|white)_?list|assume|authori[sz]e|bypass|configure|deactivate|decrease|demote|detach|elevate|expire|extend|generate|increase|invite|issue|lower|make|manage|override|promote|raise|regenerate|remove|setup|take|turn_o(?:n|ff)|unassign|(?:un)?enroll)_/;
const LOOKS = /_(?:check|count|describe|fetch|find|get|list|read|search|show|validate|verify|view)_/;
// create_budget_report changes no limit.
const WRITES_ABOUT = /_(?:reports?|summar(?:y|ies))_$/;
const ALTERS = new RegExp(`${CHANGES.source}|${MORE_CHANGES.source}`);
function changesControl(name) {
    const own = spelled(name.replace(/^mcp__.*?__/, ''));
    let change = Math.max(own.search(CONTROL_PAIRS), own.search(COMMITS));
    if (change < 0 && CONTROL.test(own) && !WRITES_ABOUT.test(own))
        change = own.search(ALTERS);
    const look = own.search(LOOKS);
    // get_or_create_api_key says that it does both.
    return change >= 0 && (look < 0 || change < look || /_(?:and|or)_/.test(own));
}
// Money also moves under names that have none of the words in RISKY_MCP_VERB. These say
// so wherever they stand, as in buy_token or earn_savings_purchase.
const SPENDS = /_(?:borrow(?!_(?:[a-z0-9]+_)?books?_)|buy|disburse|donate|(?<!faucet_)funds|invest|liquidate|perps|redeem|reimburse|(?:re|un)?stake|sell|settle|stop_(?:limit|loss)|top_?ups?|trailing_stop|with_x402|(?:deposits?|disbursements?|donations?|investments?|purchases?|reimbursements?)(?!_(?:details?|history|limits?|status|summary)_$))_/;
// The next three say so only together with what they are about. Booking and renting,
// but not a meeting and not a part of a book:
const BOOKS = /^_book_(?!(?:an?_)?(?:appointments?|authors?|calls?|chapters?|covers?|demos?|details?|info|interviews?|lists?|meetings?|notes?|pages?|reviews?|search|slots?|summary|titles?)_)|_(?:(?:book|rent|reserve)_(?:[a-z0-9]+_)?(?:cars?|compute|flights?|hotels?|rides?|rooms?|seats?|tables?|tickets?)|request_(?:[a-z0-9]+_)?rides?|(?:complete|confirm|create|make|place)_(?:[a-z0-9]+_)?(?:bookings?|reservations?)|(?:car|flight|hotel|room)_booking(?=_$))_/;
// Tokens, swaps, positions and bids:
const TRADES = /^_(?:bridge|lend|mint|supply|swap)_$|_(?:(?:bridge|burn|lend|mint|supply|swap)_(?:[a-z0-9]+_){0,4}(?:coins?|nfts?|tokens?)|(?:execute|make|perform|submit)_(?:[a-z0-9]+_)?swaps?|(?:close|manage|open)_(?:[a-z0-9]+_){0,3}positions?|(?:make|place|submit)_(?:[a-z0-9]+_)?(?:bets?|bids?|offers?))_/;
// Loans, expenses, accounts, plans and tips:
const PAYS = /^_tip_(?!of_)|_(?:(?:approve|extend|fund|issue|originate)_(?:[a-z0-9]+_)?(?:advances?|claims?|credits?(?!_limits?_)|expenses?|loans?|mortgages?)|(?:claim|credit|expense|loan)_(?:approve|open|request)|fund_(?:[a-z0-9]+_)?(?:accounts?|campaigns?|escrow)|(?:credit|debit)_(?:[a-z0-9]+_)?(?:accounts?|balances?|customers?)|subscribe_(?:[a-z0-9]+_){0,3}(?:memberships?|plans?|premium|tiers?)|(?:add|give|leave)_(?:[a-z0-9]+_)?tip(?=_$))_/;
const SPENDING = [SPENDS, BOOKS, TRADES, PAYS];
// A checkout pays, except one of a branch, a file or a library's book.
const NO_SHOP = /_(?:books?|branch|commits?|documents?|files?|git[a-z]*|library|merge_requests?|prs?|pull_requests?|repos?|repository|revision|svn|tags?)_/;
/** The tool's own name, without its server's, which some tools repeat: mcp__slack__slack_get_messages. */
function ownName(name) {
    const [, server = '', tool = name] = /^mcp__(.*?)__(.*)$/.exec(name) ?? [];
    const own = spelled(tool);
    const words = spelled(server).replace(/(?:_(?:mcp|server)){1,3}_$/, '_'); // slack-mcp-server is slack
    const last = words.slice(words.lastIndexOf('_', words.length - 2));
    return own.startsWith(last) ? own.slice(last.length - 1) : own;
}
// A preview or a review looks, unless a third word acts: review_checkout, book_preview.
const LOOKS_AHEAD = /^_(?:p?review_[a-z0-9]+|[a-z0-9]+_p?review)_$/;
function spends(name) {
    const own = ownName(name);
    if (LOOKS_AHEAD.test(own))
        return false;
    const words = spelled(name);
    return SPENDS.test(words) || SPENDING.some((pattern) => pattern.test(own))
        || (/_check_?outs?_/.test(own) && !NO_SHOP.test(words));
}
// RISKY_MCP_VERB is looked for in the whole name, so it finds "post" in postgres and
// "pay" in paypal. A tool that only reads is not held for that: its own name starts
// with one of these verbs, as in get_invoice, or has one after a plural, as in
// orders_list. preview, validate and verify are left out, because some systems post an
// invoice by validating it.
const READS_FIRST = /^_(?:[a-z0-9]*[^s_]s_)?(?:analy[sz]e|browse|check(?!_(?:in|out)_)|count|describe|download|fetch|find|get|inspect|list|look_?up|read|retrieve|search|show|view)_/;
// A part of the product may stand before "get", as in grid_get_orders, but nothing that
// acts.
const READS_LATER = /^_(?:[a-z0-9]+_){1,3}(?:describe|fetch|get|retrieve)_/;
// After that verb nothing may act: list_delete deletes a list, and check_void voids a
// check.
const ACTS_TOO = /_(?:and|cancel|clear|delete|destroy|disable|drop|or|print|(?:re|un)?publish|purge|(?:re)?send|stop|then|void)_/;
const ACTS_AFTER = new RegExp(`^(?:${ALTERS.source})|(?:${ALTERS.source})$|${ACTS_TOO.source}`);
const ACTS_BEFORE = [new RegExp(`${ALTERS.source}|${ACTS_TOO.source}|_${RISKY_MCP_VERB.source}_`), ...SPENDING];
// In these, "order" is a sequence.
const SORTS = /^_(?:set_)?order_by_(?:$|(?:created|date|name|price|priority|title)_)|_(?:display|sort)_order_|_reorder_(?:[a-z0-9]+_)?(?:cards?|columns?|issues?|lists?|pages?|rows?|sections?|slides?|steps?|tasks?|tracks?)_$/;
/** Whether a tool spends money, or has RISKY_MCP_VERB in its name, and does more than read. */
function acts(name) {
    const own = ownName(name);
    if (!RISKY_MCP_VERB.test(SORTS.test(own) ? name.replace(/order/gi, '') : name) && !spends(name))
        return false;
    const later = READS_LATER.exec(own)?.[0] ?? '';
    const read = READS_FIRST.exec(own)?.[0] ?? (ACTS_BEFORE.some((pattern) => pattern.test(later)) ? '' : later);
    return read === '' || ACTS_AFTER.test(own.slice(read.length - 1));
}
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
        if (acts(tool) || changesDestination(tool))
            flags.push('external_or_money_action');
        else if (changesControl(tool))
            flags.push('control_change');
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
    if (changesDestination(tool) || (/bank|account|payee/.test(t) && !spends(tool)))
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
    const actionType = mapActionType();
    const mint = await ep('/api/v1/trust-receipts', {
        method: 'POST',
        body: {
            organization_id: ORG_ID,
            action_type: actionType,
            // Named, as the MCP server does, so that a server on an earlier policy asks a person as well.
            ...(actionType === 'vendor_bank_account_change' ? { target_changed_fields: ['bank_account'] } : {}),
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
        if (st === 'consumed' || st === 'fulfilled') {
            emit('deny', `EMILIA — the approval was already used for another run. receipt ${mint.receipt_id}. Do not proceed; ask for a new approval.`);
        }
        if (['approved_pending_consume', 'approved'].includes(st)) {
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
