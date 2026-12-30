# SPDX-License-Identifier: Apache-2.0
"""EMILIA Guard for the Claude Agent SDK (Python) — a PreToolUse hook.

The Claude Code plugin's counterpart for claude-agent-sdk applications (the
README lists what differs): money/external MCP tool calls are HELD until a named
human approves on their own device (Face ID / passkey), with an offline-verifiable
Trust Receipt. For such a call the hook answers

    allow   only once a named human has approved it
    deny    when that human rejects it, policy denies it, or the approval was
            already used for another run
    ask     in every other case (FAIL-CLOSED): policy requires no signoff, nobody
            decides in time, an error, no API key, no approver named

Destructive local commands always get "ask". The application answers it, in its
can_use_tool callback. If it has no way to answer, the SDK refuses the call.

Usage:

    pip install claude-agent-sdk
    export EP_API_KEY=ep_live_...   EP_ORG_ID=your-org
    export EP_APPROVER_ID=ep:approver:jchen-controller   # who has to approve

    from claude_agent_sdk import ClaudeSDKClient, ClaudeAgentOptions, HookMatcher
    from guard_hook import emilia_pretooluse

    options = ClaudeAgentOptions(
        hooks={"PreToolUse": [HookMatcher(
            matcher=None, hooks=[emilia_pretooluse], timeout=600, on_failure="block",
        )]},
    )
    async with ClaudeSDKClient(options=options) as client:
        await client.query("…")

Hook contract per https://code.claude.com/docs/en/agent-sdk/hooks
"""
from __future__ import annotations

import asyncio
import http.client
import json
import logging
import os
import re
import time

def _safe_base_url() -> str:
    """EP_BASE_URL must be https (or http://localhost for dev) — never file://
    or any other scheme, even if the environment is tampered with."""
    url = os.environ.get("EP_BASE_URL", "https://www.emiliaprotocol.ai").rstrip("/")
    if url.startswith("https://") or url.startswith("http://localhost") or url.startswith("http://127.0.0.1"):
        return url
    return "https://www.emiliaprotocol.ai"


BASE_URL = _safe_base_url()
API_KEY = os.environ.get("EP_API_KEY", "")
ORG_ID = os.environ.get("EP_ORG_ID", "")
APPROVER_ID = os.environ.get("EP_APPROVER_ID", "")
TIMEOUT_S = min(int(os.environ.get("EP_SIGNOFF_TIMEOUT_S", "280")), 590)
_log = logging.getLogger("emilia")

# ── destructive shell commands ───────────────────────────────────────────────
# Each entry covers the usual ways to write one kind of command: flags together or
# apart, short or long, before or after the other arguments. Its cost has to stay
# linear in the length of the command, because the hook runs on the application's
# event loop. guard.mts in ../claude-code-plugin/hooks has the same entries, except
# that this list also has rm -f and git rm -r. One table of commands
# (tests/fixtures/guard-commands.json) tests both guards.

# One shell word, and the options a tool takes before its subcommand, each with at
# most one value: git -C dir push, kubectl --context prod -n web delete. Their
# number is limited so that a long run of them is not read again from every start.
_WORD = r"""(?:"[^"]*"|'[^']*'|\\\s|\\(?=\S)|[^\s"'\\;&|])+"""
_SPACE = r"[^\S\n]"  # white space, but not a line break, which ends a command
_OPTIONS = rf"(?:{_SPACE}+-{_WORD}(?:{_SPACE}+(?!-){_WORD})?){{0,6}}"

# One character of what may stand between a command and its flags: anything that
# does not end the simple command. _shell_texts deals with $( ) and ` `.
_GAP = r"[^;&|()`\n]"


def _command_with(command: str, *needs: str, gap: str = _GAP) -> str:
    """`command` with every one of `needs` after it, in any order. `gap` is one
    character of what may stand in between: by default the search ends with the
    simple command.

    It also ends at the next `command`. No part of the text is searched from two
    places then, which keeps the cost linear.
    """
    later = rf"(?:(?!{command}){gap})*?"
    return command + "".join(rf"(?={later}{need})" for need in needs)


def _rm_flag(letter: str, word: str) -> str:
    """A flag of rm: spelled out, alone or in a group. A group must hold nothing but
    rm's own flags, or `rm {} + -print` in a find command would have an -r."""
    return rf"{_SPACE}-(?:(?=\w*{letter})[dfiprvwx]+(?![\w-])|-{word}\b)"


_RM = r"\brm(?<!--rm)(?=\s)"  # not docker run --rm
_RECURSIVE = _rm_flag("r", "recursive")
_FORCE = _rm_flag("f", "force")
_RM_GAP = rf"(?!\s--\s){_GAP}"  # no flags after --

_DESTRUCTIVE = re.compile("|".join((
    r"\brm\s+-[a-z]*[rf]",  # rm -rf, and either flag alone if it comes first
    # Both flags, in any place: git rm src -r --force. _RM_RECURSIVE has rm -r.
    _command_with(_RM, _RECURSIVE, _FORCE, gap=_RM_GAP),
    # git push --force, --force-with-lease, -f, +main. --mirror forces every ref.
    _command_with(rf"\bgit{_OPTIONS}{_SPACE}+push(?=\s)", rf"""(?:--force|{_SPACE}(?:-[dnquv46]*f|--mirror\b|["']?\+\S))"""),
    _command_with(rf"\bgit{_OPTIONS}{_SPACE}+reset(?=\s)", "--hard"),
    r"\b(?:drop|truncate)\s+(?:table|database)\b", r"\bdelete\s+from\b",
    r"\bdd\s+if=", r"\bmkfs\b", r"\b(?:shutdown|reboot|halt)\b", r":\s*\(\s*\)\s*\{",
    # curl … | sh, at the first pipe after the download, but not curl … | sha256sum
    _command_with(r"\b(?:curl|wget)\b", r"\|\s*(?:sudo\s+)?(?:ba)?sh\b", gap=r"[^|]"),
    r"\bchmod\s+-R\s+777", r"\bnpm\s+publish\b",
    # The value of -chdir=`pwd` is gone in the texts without ` `.
    rf"\bterraform(?:{_SPACE}+--?chdir=(?:{_WORD})?)?{_SPACE}+(?:apply|destroy)",
    rf"\bkubectl{_OPTIONS}{_SPACE}+delete",
    # aws s3 rm and aws s3 rb are short for delete-object and delete-bucket.
    rf"\baws{_OPTIONS}{_SPACE}+[^\s;&|]+{_OPTIONS}{_SPACE}+(?:(?:batch-)?(?:delete|terminate|remove)|rm|rb)\b",
    r"\bsudo\b",
    _command_with(r"\b(?:cat|base64|curl)\b", r"\.env\b", gap=r"[^\n]"),
)), re.I)
# rm -r in any place, with or without -f. Without -f, rm asks before it deletes a
# write-protected file, but only on a terminal, and the Bash tool gives it none.
# git rm and pnpm rm are taken out first: git refuses to lose uncommitted changes
# unless forced, and pnpm removes a dependency.
_RM_RECURSIVE = re.compile(_command_with(_RM, _RECURSIVE, gap=_RM_GAP), re.I)
_OTHER_RM = re.compile(rf"\b(?:git{_OPTIONS}|p?npm){_SPACE}+rm(?=\s)", re.I)


def _shell_texts(command: str) -> set[str]:
    """The texts to match: the command as written, then with the lines joined that a
    backslash joins, then without the innermost ( ), again and again. For the command
    around it a $( ) is part of an argument, so a | in there does not end the command
    and an -r in there is not its flag. Every step counts, because a command can stand
    in one $( ) and hold another. Five are enough, and a fixed number keeps the cost
    linear.
    """
    # `…` is the older way to write $(…).
    texts = [command, re.sub(r"`([^`]*)`", r"(\1)", command.replace("\\\n", ""))]
    for _ in range(5):
        texts.append(re.sub(r"\([^()]*\)", "", texts[-1]))
    return set(texts)


def _is_destructive(command: str) -> bool:
    return any(_DESTRUCTIVE.search(text) or _RM_RECURSIVE.search(_OTHER_RM.sub(" ", text))
               for text in _shell_texts(command))


_MONEY_TOOL = re.compile(
    r"(pay|transfer|wire|withdraw|payout|charge|refund|send|email|message|post"
    r"|publish|deploy|delete|terminate|disable|revoke|grant|trade|order|invoice)", re.I)
# A tool that changes where money goes or comes from: a bank account, a wallet, a card,
# a funding source, or the record of somebody who gets paid. It is held unless its name
# says that it only reads, so a verb that nobody listed is held too. The Claude Code
# plugin and langchain-emilia use the same words, here and below, and
# tests/agent-guard-destinations.test.ts puts one table of names to all of them.
_DESTINATION = re.compile(
    r"bank(?!rupt)|iban|payee|beneficiar|counterpart(?:y|ies)|remit|vendor|supplier"
    r"|_(?:ach|bic|swift_code|sort_code|direct_deposit|external_accounts?|recipient_accounts?"
    r"|account_numbers?|routing_(?:numbers?|codes?|details?|info)|wallets?|deposit_address(?:es)?"
    r"|(?:allow|white)_?list(?:ed)?_address(?:es)?|spenders?|allowances?|clabe|ifsc|bsb|pix_keys?"
    r"|upi_ids?|(?:brokerage|checking|custody|deposit|disbursement|escrow|funding|merchant|savings"
    r"|settlement)_(?:accounts?|details?|instructions?|methods?|sources?)|link_account(?=_$)"
    r"|add_(?:credit_|debit_)?card(?=_$)|default_card)_")
# A memory bank holds no money, and a flashcard pays for nothing.
_SOUND_ALIKES = re.compile(
    r"(?:memory|knowledge|question)_?banks?"
    r"|_(?:anki|flash_?cards?|trello)_(?:[a-z0-9]+_){0,3}add_card_$")
_READS = re.compile(
    r"_(?:balances?|browse|count|describe|download|export|fetch|find|get|history|inspect|list"
    r"|look_?up|preview|query|read|reports?|retrieve|search|show|statements?|status|summary"
    r"|transactions?|view)_")
_CHANGES = re.compile(
    r"_(?:activate|add|adjust|amend|apply|approve|assign|attach|bulk|change|clone|convert"
    r"|correct|create|edit|enable|execute|fix|import|insert|load|merge|migrate|modify"
    r"|onboard|overwrite|patch|provision|push|put|reassign|redirect|register|replace|reroute"
    r"|reset|restore|revise|rotate|save|set|submit|swap|switch|sync|toggle|update|upload"
    r"|upsert|write)_")


def _spelled(name: str) -> str:
    """The name in lower case, with _ around every word."""
    name = re.sub(r"2(?:FA|fa)(?![a-z])", "_2fa", name)
    name = re.sub(r"([A-Z])([A-Z][a-z])", r"\1_\2", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name))
    return "_" + re.sub(r"[^a-z0-9]+", "_", name.lower()) + "_"


def _changes_destination(name: str) -> bool:
    words = _SOUND_ALIKES.sub("", _spelled(name))
    if not _DESTINATION.search(words):
        return False
    # Whether it reads is up to the tool's own name, not the name of its server.
    return bool(_CHANGES.search(words)) or not _READS.search(_spelled(re.sub(r"^mcp__.*?__", "", name)))


# A tool that changes who may do what, up to which amount, with which key, where
# something is sent, what somebody earns, or what its owner is bound to. Its name has
# one of these words and a verb that changes something, and the first verb decides:
# list_update_policies only reads. EMILIA's policy has no action type for such a change,
# so the service is not asked. add_user, update_contact and share_file are routine and
# pass.
_CONTROL = re.compile(
    r"_(?:signers?|signator(?:y|ies)|approvers?|approval_(?:chains?|levels?|matri(?:x|ces)|rules?"
    r"|workflows?)|admins?|administrators?|superusers?|authori[sz]ed_users?|delegates?"
    r"|service_accounts?|permissions?|privileges?|entitlements?|roles?|acls?|polic(?:y|ies)"
    r"|ownership|beneficial_owners?|protected_branch(?:es)?|branch_protections?"
    r"|access_(?:controls?|keys?|levels?|lists?|requests?|rights?|rules?|tokens?)|ship_to"
    r"|(?:shipping|delivery|mailing|pickup)_(?:address(?:es)?|destinations?|locations?|points?)"
    r"|(?:account|approval|card|credit|daily|monthly|purchase|rate|risk|spend|spending|trading"
    r"|transaction|usage|weekly)_(?:caps?|limits?|thresholds?)|budgets?|compensation|salar(?:y"
    r"|ies)|wages?|(?:tax|vat)_(?:ids?|numbers?)|(?<!notification_)subscriptions?|quotas?|(?:api"
    r"|encryption|gpg|kms|master|private|root|signing|ssh)_keys?|(?:api|auth|bearer|bot|oauth"
    r"|refresh|security|service|session)_tokens?|secrets?|passwords?|passphrases?|passcodes?"
    r"|passkeys?|credentials?|[mt]fa|2_?fa|t?otp|(?:two|multi|second)_factor|recovery_(?:codes?"
    r"|keys?|phones?)|sso|saml|dns|name_?servers?|mx_records?|forwarding|forwarders?"
    r"|auto_?forwards?|(?:inbox|mail|mailbox)_rules?|notification_address(?:es)?|webhooks?"
    r"|(?:callback|redirect)_ur[il]s?|firewalls?|security_groups?|(?:allow|white)_?lists?)_"
    r"|_access_$")
# Some words count only after certain verbs: who owns a deal is routine, and so are the
# tracking number of a shipment and the limits of a chart.
_CONTROL_PAIRS = re.compile(
    r"_(?:(?:add|invite|make|promote)_(?:[a-z0-9]+_)?(?:co_?)?owners?|(?:divert|redirect"
    r"|reroute)_(?:[a-z0-9]+_)?(?:deliver(?:y|ies)|packages?|parcels?|shipments?)|(?:bypass"
    r"|increase|lift|override|raise|remove)_(?:[a-z0-9]+_)?limits?"
    r"|authori[sz]e_(?:[a-z0-9]+_)?(?:apps?|applications?|clients?|devices?)"
    r"|unlock_(?:[a-z0-9]+_)?domains?|unprotect_(?:[a-z0-9]+_)?branch(?:es)?|(?:lift|release"
    r"|remove)_(?:[a-z0-9]+_)?holds?|reset_(?:[a-z0-9]+_)?factors?|rotate_(?:[a-z0-9]+_)?keys?"
    r"|(?:add|create|generate)_(?:key|token)(?=_$))_")
# Signing, accepting or renewing binds somebody, and so does another plan.
_COMMITS = re.compile(
    r"_(?:(?:accept|agree_to|approve)_(?:[a-z0-9]+_)?(?:agreements?|bids?|contracts?|offers?"
    r"|proposals?|quotes?|terms)|(?:counter_?)?sign_(?:[a-z0-9]+_)?(?:agreements?|contracts?"
    r"|documents?|envelopes?|transactions?)|(?:amend|extend|renew)_(?:[a-z0-9]+_)?(?:agreements?"
    r"|contracts?|leases?|subscriptions?)|(?:change|downgrade|switch"
    r"|upgrade)_(?:[a-z0-9]+_)?(?:plans?|subscriptions?)|(?:eth|evm|personal|solana)_sign)_")
_MORE_CHANGES = re.compile(
    r"_(?:allow|(?:allow|white)_?list|assume|authori[sz]e|bypass|configure|deactivate|decrease"
    r"|demote|detach|elevate|expire|extend|generate|increase|invite|issue|lower|make|manage"
    r"|override|promote|raise|regenerate|remove|setup|take|turn_o(?:n|ff)|unassign|(?:un)?enroll)_")
_LOOKS = re.compile(
    r"_(?:check|count|describe|fetch|find|get|list|read|search|show|validate|verify|view)_")
# create_budget_report changes no limit.
_WRITES_ABOUT = re.compile(
    r"_(?:reports?|summar(?:y|ies))_$")
_ALTERS = re.compile(f"{_CHANGES.pattern}|{_MORE_CHANGES.pattern}")


def _changes_control(name: str) -> bool:
    own = _spelled(re.sub(r"^mcp__.*?__", "", name))
    change = _CONTROL_PAIRS.search(own) or _COMMITS.search(own)
    if not change and _CONTROL.search(own) and not _WRITES_ABOUT.search(own):
        change = _ALTERS.search(own)
    look = _LOOKS.search(own)
    # get_or_create_api_key says that it does both.
    return bool(change and (not look or change.start() < look.start() or re.search(r"_(?:and|or)_", own)))


# Money also moves under names that have none of the words in _MONEY_TOOL. These say so
# wherever they stand, as in buy_token or earn_savings_purchase.
_SPENDS = re.compile(
    r"_(?:borrow(?!_(?:[a-z0-9]+_)?books?_)|buy|disburse|donate|(?<!faucet_)funds|invest"
    r"|liquidate|perps|redeem|reimburse|(?:re|un)?stake|sell|settle|stop_(?:limit|loss)|top_?ups?"
    r"|trailing_stop|with_x402|(?:deposits?|disbursements?|donations?|investments?|purchases?"
    r"|reimbursements?)(?!_(?:details?|history|limits?|status|summary)_$))_")
# The next three say so only together with what they are about. Booking and renting, but
# not a meeting and not a part of a book:
_BOOKS = re.compile(
    r"^_book_(?!(?:an?_)?(?:appointments?|authors?|calls?|chapters?|covers?|demos?|details?|info"
    r"|interviews?|lists?|meetings?|notes?|pages?|reviews?|search|slots?|summary|titles?)_)"
    r"|_(?:(?:book|rent|reserve)_(?:[a-z0-9]+_)?(?:cars?|compute|flights?|hotels?|rides?|rooms?"
    r"|seats?|tables?|tickets?)|request_(?:[a-z0-9]+_)?rides?|(?:complete|confirm|create|make"
    r"|place)_(?:[a-z0-9]+_)?(?:bookings?|reservations?)|(?:car|flight|hotel|room)_booking(?=_$))_")
# Tokens, swaps, positions and bids:
_TRADES = re.compile(
    r"^_(?:bridge|lend|mint|supply|swap)_$|_(?:(?:bridge|burn|lend|mint|supply"
    r"|swap)_(?:[a-z0-9]+_){0,4}(?:coins?|nfts?|tokens?)|(?:execute|make|perform"
    r"|submit)_(?:[a-z0-9]+_)?swaps?|(?:close|manage|open)_(?:[a-z0-9]+_){0,3}positions?|(?:make"
    r"|place|submit)_(?:[a-z0-9]+_)?(?:bets?|bids?|offers?))_")
# Loans, expenses, accounts, plans and tips:
_PAYS = re.compile(
    r"^_tip_(?!of_)|_(?:(?:approve|extend|fund|issue|originate)_(?:[a-z0-9]+_)?(?:advances?"
    r"|claims?|credits?(?!_limits?_)|expenses?|loans?|mortgages?)|(?:claim|credit|expense"
    r"|loan)_(?:approve|open|request)|fund_(?:[a-z0-9]+_)?(?:accounts?|campaigns?|escrow)"
    r"|(?:credit|debit)_(?:[a-z0-9]+_)?(?:accounts?|balances?|customers?)"
    r"|subscribe_(?:[a-z0-9]+_){0,3}(?:memberships?|plans?|premium|tiers?)|(?:add|give"
    r"|leave)_(?:[a-z0-9]+_)?tip(?=_$))_")
_SPENDING = (_SPENDS, _BOOKS, _TRADES, _PAYS)
# A checkout pays, except one of a branch, a file or a library's book.
_NO_SHOP = re.compile(
    r"_(?:books?|branch|commits?|documents?|files?|git[a-z]*|library|merge_requests?|prs?"
    r"|pull_requests?|repos?|repository|revision|svn|tags?)_")


def _own_name(name: str) -> str:
    """The tool's own name, without its server's, which some tools repeat: mcp__slack__slack_get_messages."""
    found = re.fullmatch(r"mcp__(.*?)__(.*)", name)
    server, own = (_spelled(part) for part in (found.groups() if found else ("", name)))
    server = re.sub(r"(?:_(?:mcp|server)){1,3}_$", "_", server)  # slack-mcp-server is slack
    last = server[server.rfind("_", 0, -1):]
    return own[len(last) - 1:] if own.startswith(last) else own


# A preview or a review looks, unless a third word acts: review_checkout, book_preview.
_LOOKS_AHEAD = re.compile(
    r"^_(?:p?review_[a-z0-9]+|[a-z0-9]+_p?review)_$")


def _spends(name: str) -> bool:
    own, words = _own_name(name), _spelled(name)
    if _LOOKS_AHEAD.search(own):
        return False
    return bool(_SPENDS.search(words) or any(pattern.search(own) for pattern in _SPENDING)
                or (re.search(r"_check_?outs?_", own) and not _NO_SHOP.search(words)))


# _MONEY_TOOL is looked for in the whole name, so it finds "post" in postgres and "pay"
# in paypal. A tool that only reads is not held for that: its own name starts with one
# of these verbs, as in get_invoice, or has one after a plural, as in orders_list.
# preview, validate and verify are left out, because some systems post an invoice by
# validating it.
_READS_FIRST = re.compile(
    r"^_(?:[a-z0-9]*[^s_]s_)?(?:analy[sz]e|browse|check(?!_(?:in|out)_)|count|describe|download"
    r"|fetch|find|get|inspect|list|look_?up|read|retrieve|search|show|view)_")
# A part of the product may stand before "get", as in grid_get_orders, but nothing that
# acts.
_READS_LATER = re.compile(
    r"^_(?:[a-z0-9]+_){1,3}(?:describe|fetch|get|retrieve)_")
# After that verb nothing may act: list_delete deletes a list, and check_void voids a
# check.
_ACTS_TOO = re.compile(
    r"_(?:and|cancel|clear|delete|destroy|disable|drop|or|print|(?:re|un)?publish|purge"
    r"|(?:re)?send|stop|then|void)_")
_ACTS_AFTER = re.compile(f"^(?:{_ALTERS.pattern})|(?:{_ALTERS.pattern})$|{_ACTS_TOO.pattern}")
_ACTS_BEFORE = (re.compile(f"{_ALTERS.pattern}|{_ACTS_TOO.pattern}|_{_MONEY_TOOL.pattern}_"), *_SPENDING)
# In these, "order" is a sequence.
_SORTS = re.compile(
    r"^_(?:set_)?order_by_(?:$|(?:created|date|name|price|priority|title)_)|_(?:display"
    r"|sort)_order_|_reorder_(?:[a-z0-9]+_)?(?:cards?|columns?|issues?|lists?|pages?|rows?"
    r"|sections?|slides?|steps?|tasks?|tracks?)_$")


def _acts(name: str) -> bool:
    """Whether a tool spends money, or has _MONEY_TOOL in its name, and does more than read."""
    own = _own_name(name)
    searched = re.sub("order", "", name, flags=re.I) if _SORTS.search(own) else name
    if not _MONEY_TOOL.search(searched) and not _spends(name):
        return False
    read, later = _READS_FIRST.match(own), _READS_LATER.match(own)
    if not read and later and not any(pattern.search(later.group()) for pattern in _ACTS_BEFORE):
        read = later
    return not read or bool(_ACTS_AFTER.search(own[read.end() - 1:]))


def _decision(decision: str, reason: str) -> dict:
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
    }}


_SAFE_ID = re.compile(r"^[A-Za-z0-9_:.-]{1,128}$")  # receipt/signoff ids only
_APPROVER_ID = re.compile(r"[A-Za-z0-9:_.@-]{3,128}")  # what the service accepts


def _ep(path: str, body: dict | None = None) -> dict:
    # http.client with an explicit HTTPS connection: structurally incapable of
    # file:// or other schemes, unlike urllib's scheme-dispatching openers.
    scheme, _, rest = BASE_URL.partition("://")
    hostport = rest.split("/", 1)[0]
    host, _, port = hostport.partition(":")
    conn = (http.client.HTTPConnection if scheme == "http" else http.client.HTTPSConnection)(
        host, int(port) if port else None, timeout=15)
    try:
        conn.request(
            "POST" if body is not None else "GET",
            path,
            body=json.dumps(body) if body is not None else None,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {API_KEY}"},
        )
        resp = conn.getresponse()
        data = json.loads(resp.read() or b"{}")
        if resp.status >= 400:
            raise RuntimeError(data.get("detail") or data.get("title") or f"HTTP {resp.status}")
        return data
    finally:
        conn.close()


def _guard_money_action(tool_name: str, tool_input: dict) -> dict:
    """Mint → signoff → poll. Runs in a thread (urllib is blocking).

    Answers "allow" only once a named human has approved.
    """
    amount = next((float(v) for v in (tool_input.get("amount"), tool_input.get("value"))
                   if isinstance(v, (int, float)) and v > 0), None)
    action_type = ("vendor_bank_account_change"
                   if _changes_destination(tool_name)
                   or (re.search(r"bank|account|payee", tool_name, re.I) and not _spends(tool_name))
                   else "ai_agent_payment_action")
    mint = _ep("/api/v1/trust-receipts", {
        "organization_id": ORG_ID,
        "action_type": action_type,
        # Named, as the MCP server does, so that a server on an earlier policy asks a person as well.
        **({"target_changed_fields": ["bank_account"]} if action_type == "vendor_bank_account_change" else {}),
        "target_resource_id": tool_name[:200],
        **({"amount": amount} if amount is not None else {}), "currency": "USD",
        "risk_flags": ["external_or_money_action"],
    })
    if mint.get("decision") == "deny":
        return _decision("deny", f"EMILIA — BLOCKED by policy: {'; '.join(mint.get('reasons', []) or ['denied'])}")
    if not mint.get("signoff_required"):
        # Policy has no objection, but nobody has approved the call either. Policy was
        # told only the tool's name and an amount.
        return _decision("ask", f"EMILIA — policy requires no signoff, so nobody has approved {tool_name}. "
                                f"Confirm a human intends it. receipt {mint['receipt_id']}")

    sig = _ep("/api/v1/signoffs/request", {
        "receipt_id": mint["receipt_id"], "approver_id": APPROVER_ID, "comment": tool_name})
    url = f"{BASE_URL}/signoff/{sig['signoff_id']}"
    if not _SAFE_ID.match(str(mint["receipt_id"])):
        return _decision("ask", "EMILIA — malformed receipt id from server; failing closed.")
    # Now, and not after the wait: EMILIA does not send the approver this link.
    _log.warning("EMILIA — %s has to approve %s: %s", APPROVER_ID, tool_name, url)
    deadline = time.time() + TIMEOUT_S
    while time.time() < deadline:
        time.sleep(3)
        rec = _ep(f"/api/v1/trust-receipts/{mint['receipt_id']}")
        st = rec.get("receipt_status") or rec.get("status", "pending")
        if st in ("consumed", "fulfilled"):
            return _decision("deny", f"EMILIA — the approval was already used for another run. receipt {mint['receipt_id']}. Ask for a new one.")
        if st in ("approved_pending_consume", "approved"):
            return _decision("allow", f"EMILIA — APPROVED by a named human on their device. receipt {mint['receipt_id']}")
        if st in ("denied", "rejected", "revoked"):
            return _decision("deny", f"EMILIA — a named human REJECTED this action. receipt {mint['receipt_id']}")
    return _decision("ask", f"EMILIA — signoff timed out. Approve at {url}. Failing closed.")


async def emilia_pretooluse(input_data, tool_use_id, context) -> dict:
    """PreToolUse hook: hold irreversible tool calls for a human signoff."""
    if input_data.get("hook_event_name") != "PreToolUse":
        return {}
    tool, ti = input_data.get("tool_name", ""), input_data.get("tool_input", {}) or {}

    if tool == "Bash" and _is_destructive(ti.get("command", "")):
        return _decision("ask", f"EMILIA — destructive command: confirm a human intends `{ti.get('command', '')[:120]}`")

    if tool.startswith("mcp__") and (_acts(tool) or _changes_destination(tool)):
        if not (API_KEY and ORG_ID):
            return _decision("ask", f"EMILIA — money/external action {tool}: confirm a human intends this. "
                                    "(Set EP_API_KEY, EP_ORG_ID and EP_APPROVER_ID for device signoff + receipts.)")
        if not _APPROVER_ID.fullmatch(APPROVER_ID):
            return _decision("ask", f"EMILIA was not asked about {tool}, because nobody is named to approve it. Set "
                                    "EP_APPROVER_ID to the ID your approver enrolled with (3-128 letters, digits or "
                                    ": _ . @ -). Confirm a human intends this.")
        try:
            return await asyncio.to_thread(_guard_money_action, tool, ti)
        except Exception as err:  # noqa: BLE001 — fail closed on anything
            return _decision("ask", f"EMILIA unreachable ({err}) — failing closed. Confirm a human intends {tool}.")

    if tool.startswith("mcp__") and _changes_control(tool):
        return _decision("ask", f"EMILIA — {tool} makes a commitment, or changes rights, a limit, a key, pay "
                                "or where something is sent. Confirm a human intends this.")

    return {}
