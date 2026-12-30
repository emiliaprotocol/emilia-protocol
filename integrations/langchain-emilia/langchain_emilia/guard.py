# SPDX-License-Identifier: Apache-2.0
"""EMILIA guard for LangChain tools — an executor-side precondition.

Design rule (learned the hard way in the cookbook review): approval is NOT a
tool the model calls. It is a precondition the executor enforces. The wrapper
computes the action digest from the ACTUAL arguments at execution time and
gates on those — so "model forgets to ask", "approve A, execute B", and
"continue past a denial" are structurally impossible, not just discouraged.

    from langchain_emilia import EmiliaGuard, guard_tools

    guard = EmiliaGuard()                  # enforce mode, creds from env
    tools = guard_tools([transfer, send_email, calculator], guard)
    # ... hand `tools` to your agent exactly as before.

Modes:
    enforce — matched tools are held for the EP gate (policy allow / deny /
              named-human Face ID signoff). Fail-closed: transport failure,
              timeout, or denial never executes the tool.
    observe — zero-setup local dry run ("Eye"): nothing is blocked, no
              network, no account; every would-be-gated call is recorded with
              its action digest so you can see what enforcement would cover.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any, Callable, Iterable, Optional

from langchain_core.tools import BaseTool, ToolException

from .client import EmiliaGateClient, EmiliaConfigError, EmiliaUnreachable, GateResult
from .digest import action_digest, canonicalize

# Same irreversible-action heuristic as the Claude Agent SDK hook. A tool that only reads
# is not held for one of these words: see _acts below. Tools about bank accounts and
# payees are decided by _changes_destination: changing one waits for a person, reading
# one does not.
DEFAULT_MATCH = re.compile(
    r"(pay|transfer|wire|withdraw|payout|charge|refund|send|email|message|post"
    r"|publish|deploy|delete|terminate|disable|revoke|grant|trade|order|invoice)", re.I)

_log = logging.getLogger("langchain_emilia")
_BANKISH = re.compile(r"bank|account|payee|beneficiary|remittance", re.I)
_AMOUNT_KEYS = ("amount", "value", "total", "amount_usd")

# A tool that changes where money goes or comes from: a bank account, a wallet, a card,
# a funding source, or the record of somebody who gets paid. It is held unless its name
# says that it only reads, so a verb that nobody listed is held too. The two Claude
# guards use the same words, here and below, and one table of names in
# tests/destination_tools.json tests all three.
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


# Money also moves under names that have none of the words in DEFAULT_MATCH. These say
# so wherever they stand, as in buy_token or earn_savings_purchase.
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


# DEFAULT_MATCH is looked for in the whole name, so it finds "post" in postgres and
# "pay" in paypal. A tool that only reads is not held for that: its own name starts with
# one of these verbs, as in get_invoice, or has one after a plural, as in orders_list.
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
_ACTS_BEFORE = (re.compile(f"{_ALTERS.pattern}|{_ACTS_TOO.pattern}|_{DEFAULT_MATCH.pattern}_"), *_SPENDING)
# In these, "order" is a sequence.
_SORTS = re.compile(
    r"^_(?:set_)?order_by_(?:$|(?:created|date|name|price|priority|title)_)|_(?:display"
    r"|sort)_order_|_reorder_(?:[a-z0-9]+_)?(?:cards?|columns?|issues?|lists?|pages?|rows?"
    r"|sections?|slides?|steps?|tasks?|tracks?)_$")


def _acts(name: str) -> bool:
    """Whether a tool spends money, or has DEFAULT_MATCH in its name, and does more than read."""
    own = _own_name(name)
    searched = re.sub("order", "", name, flags=re.I) if _SORTS.search(own) else name
    if not DEFAULT_MATCH.search(searched) and not _spends(name):
        return False
    read, later = _READS_FIRST.match(own), _READS_LATER.match(own)
    if not read and later and not any(pattern.search(later.group()) for pattern in _ACTS_BEFORE):
        read = later
    return not read or bool(_ACTS_AFTER.search(own[read.end() - 1:]))


class EmiliaDenied(ToolException):
    """The action was blocked — by policy or by the named human approver."""

    def __init__(self, message: str, result: Optional[GateResult] = None) -> None:
        super().__init__(message)
        self.result = result


class EmiliaApprovalPending(ToolException):
    """A human signoff is required and was not granted in time. Fail closed."""

    def __init__(self, message: str, result: Optional[GateResult] = None) -> None:
        super().__init__(message)
        self.result = result
        self.signoff_url = result.signoff_url if result else None


class EmiliaExecutionIndeterminate(ToolException):
    """The tool may have run, but post-execution evidence was not confirmed."""

    def __init__(self, message: str, result: Optional[GateResult] = None) -> None:
        super().__init__(message)
        self.result = result


class EmiliaGuard:
    """Configuration + decision engine shared by all wrapped tools."""

    def __init__(
        self,
        client: Optional[EmiliaGateClient] = None,
        mode: str = "enforce",
        match: Optional[Callable[[str], bool]] = None,
        action_types: Optional[dict[str, str]] = None,
        wait_for_approval: bool = True,
        return_errors: bool = True,
        on_event: Optional[Callable[[dict], None]] = None,
    ) -> None:
        if mode not in ("enforce", "observe"):
            raise ValueError("mode must be 'enforce' or 'observe'")
        self.mode = mode
        self.client = client or (EmiliaGateClient() if mode == "enforce" else None)
        self.action_types = dict(action_types or {})
        # A tool that you name in action_types goes to the gate, even if it only reads.
        self.match = match or (lambda name: name in self.action_types or _acts(name)
                               or _changes_destination(name) or _changes_control(name))
        self._own_match = match is not None
        self.wait_for_approval = wait_for_approval
        # When True (default), denials/holds are returned to the model as the
        # tool's output (LangChain handle_tool_error) so the agent loop can
        # explain itself instead of crashing. The action still never runs.
        self.return_errors = return_errors
        self.on_event = on_event
        self.records: list[dict] = []
        if mode == "enforce" and self.client is not None:
            self.client.require_creds()

    # -- helpers ---------------------------------------------------------------

    def _emit(self, event: dict) -> None:
        self.records.append(event)
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:  # noqa: BLE001 — observer must never break the gate
                pass

    def _action_type_for(self, tool_name: str) -> str:
        if tool_name in self.action_types:
            return self.action_types[tool_name]
        if _changes_destination(tool_name) or (_BANKISH.search(tool_name) and not _spends(tool_name)):
            return "vendor_bank_account_change"
        return "ai_agent_payment_action"

    def _held_here(self, tool_name: str) -> Optional[GateResult]:
        """Hold a change that EMILIA's policy has no action type for, without asking the service.

        Your own `match` or an entry in `action_types` decides instead.
        """
        if (self._own_match or tool_name in self.action_types or _acts(tool_name)
                or _changes_destination(tool_name) or not _changes_control(tool_name)):
            return None
        return GateResult("pending", reasons=[
            "it makes a commitment, or changes rights, a limit, a key, pay or where something is sent, and "
            "EMILIA's policy has no action type for that, so nobody can approve it there. Have a person do it, "
            "or name an action type for this tool in action_types"])

    @staticmethod
    def _amount_from(args: Any) -> Optional[float]:
        if isinstance(args, dict):
            for key in _AMOUNT_KEYS:
                v = args.get(key)
                if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
                    return float(v)
        return None

    def _signoff_opened(self, tool_name: str, digest: str, opened: GateResult) -> None:
        """Give the approver's link while the guard waits, not only after it."""
        self._emit({"event": "signoff_opened", "tool": tool_name, "digest": digest,
                    "receipt_id": opened.receipt_id, "signoff_url": opened.signoff_url})
        _log.warning("EMILIA — %s has to approve %s: %s", self.client.approver_id, tool_name, opened.signoff_url)

    # -- the precondition --------------------------------------------------------

    def check(self, tool_name: str, args: Any) -> Optional[GateResult]:
        """Enforce the precondition for one concrete invocation.

        Returns a GateResult on allow (or None when the tool is unmatched /
        observe mode). Raises EmiliaDenied / EmiliaApprovalPending otherwise —
        the tool body must not run.
        """
        if not self.match(tool_name):
            return None
        digest = action_digest(tool_name, args)

        if self.mode == "observe":
            self._emit({"event": "observed", "tool": tool_name, "digest": digest, "ts": time.time(),
                        "note": "would be gated in enforce mode"})
            return None

        try:
            result = self._held_here(tool_name) or self.client.gate(
                action_type=self._action_type_for(tool_name),
                target=f"{tool_name}#sha256:{digest}",
                amount=self._amount_from(args),
                comment=f"LangChain tool {tool_name}",
                wait_for_approval=self.wait_for_approval,
                on_signoff=lambda opened: self._signoff_opened(tool_name, digest, opened),
            )
        except EmiliaConfigError:
            raise
        except EmiliaUnreachable as err:
            self._emit({"event": "unreachable", "tool": tool_name, "digest": digest, "error": str(err)})
            raise EmiliaApprovalPending(
                f"EMILIA — gate unreachable ({err}); failing closed. {tool_name} was NOT executed."
            ) from err

        if result.decision == "allow":
            who = "a named human on their own device" if result.approved_by_human else "policy"
            self._emit({"event": "allowed", "tool": tool_name, "digest": digest,
                        "receipt_id": result.receipt_id, "approved_by_human": result.approved_by_human})
            # The receipt is the evidence: offline-verifiable, forever.
            result.reasons = [f"approved by {who}; receipt {result.receipt_id}"]
            return result
        if result.decision == "deny":
            self._emit({"event": "denied", "tool": tool_name, "digest": digest,
                        "receipt_id": result.receipt_id, "reasons": result.reasons})
            raise EmiliaDenied(
                f"EMILIA — BLOCKED: {'; '.join(result.reasons) or 'denied'}. {tool_name} was NOT executed.",
                result,
            )
        self._emit({"event": "pending", "tool": tool_name, "digest": digest,
                    "receipt_id": result.receipt_id, "signoff_url": result.signoff_url})
        where = (f" The approver decides at {result.signoff_url}. A repeated call asks for a new approval."
                 if result.signoff_url else "")
        raise EmiliaApprovalPending(
            f"EMILIA — held for human approval; {'; '.join(result.reasons) or 'signoff pending'}."
            f" {tool_name} was NOT executed.{where}",
            result,
        )

    def attest(self, tool_name: str, digest: str, payload: Any, result: Optional[GateResult]) -> None:
        if result is None or self.mode != "enforce":
            return
        # Preserve server-bound authorization context, but overwrite the
        # executor-observable action fields from the exact detached payload
        # that was actually handed to the tool. This is not a read-after-write
        # proof of real-world effects; it is an attributable executor report of
        # the invocation and must not be synthesized solely from the plan.
        observed_action = dict(result.canonical_action or {})
        observed_action["action_type"] = self._action_type_for(tool_name)
        observed_action["target_resource_id"] = f"{tool_name}#sha256:{digest}"
        amount = self._amount_from(payload)
        if amount is not None:
            observed_action["amount"] = amount
        try:
            attestation = self.client.attest_execution(result, observed_action)
        except EmiliaUnreachable as err:
            self._emit({
                "event": "indeterminate",
                "tool": tool_name,
                "digest": digest,
                "receipt_id": result.receipt_id,
                "reason": "execution_attestation_unconfirmed",
                "error": str(err),
            })
            raise EmiliaExecutionIndeterminate(
                "EMILIA — INDETERMINATE: the tool returned after authority was consumed, "
                "but exact execution evidence was not confirmed. The action MAY have "
                f"executed. DO NOT RETRY {tool_name}; reconcile receipt {result.receipt_id}.",
                result,
            ) from err
        self._emit({
            "event": "executed",
            "tool": tool_name,
            "digest": digest,
            "receipt_id": result.receipt_id,
            "binding_status": attestation.get("binding_status"),
        })

    def execution_failed(self, tool_name: str, digest: str, result: Optional[GateResult]) -> None:
        if result is None or self.mode != "enforce":
            return
        self._emit({
            "event": "indeterminate",
            "tool": tool_name,
            "digest": digest,
            "receipt_id": result.receipt_id,
            "reason": "tool_raised_after_consume",
        })


class GuardedTool(BaseTool):
    """A LangChain tool wrapped in the EMILIA precondition.

    Preserves the inner tool's name, description, and argument schema, so the
    model-facing surface is unchanged — only the executor gains the gate.
    """

    inner: Any = None
    guard: Any = None

    def _payload(self, args: tuple, kwargs: dict) -> Any:
        if kwargs:
            return kwargs
        if args:
            return args[0]
        return {}

    def _forward(self, payload: Any, run_manager: Any = None) -> Any:
        callbacks = run_manager.get_child() if run_manager is not None else None
        return self.inner.run(payload if payload != {} else "", callbacks=callbacks)

    async def _aforward(self, payload: Any, run_manager: Any = None) -> Any:
        callbacks = run_manager.get_child() if run_manager is not None else None
        return await self.inner.arun(payload if payload != {} else "", callbacks=callbacks)

    @staticmethod
    def _snapshot(payload: Any) -> Any:
        try:
            return json.loads(canonicalize(payload))
        except Exception as err:  # noqa: BLE001 — ambiguous executor input fails closed
            raise EmiliaDenied(
                "EMILIA — BLOCKED: tool arguments are not canonical JSON; tool was NOT executed."
            ) from err

    def _run(self, *args: Any, run_manager: Any = None, **kwargs: Any) -> Any:
        payload = self._snapshot(self._payload(args, kwargs))
        digest = action_digest(self.name, payload)
        gate_result = self.guard.check(self.name, payload)  # raises on deny/pending — fail closed
        try:
            output = self._forward(payload, run_manager)
        except BaseException:
            self.guard.execution_failed(self.name, digest, gate_result)
            raise
        self.guard.attest(self.name, digest, payload, gate_result)
        return output

    async def _arun(self, *args: Any, run_manager: Any = None, **kwargs: Any) -> Any:
        payload = self._snapshot(self._payload(args, kwargs))
        digest = action_digest(self.name, payload)
        # The gate blocks (it may wait on a human); never stall the event loop.
        gate_result = await asyncio.to_thread(self.guard.check, self.name, payload)
        try:
            output = await self._aforward(payload, run_manager)
        except BaseException:
            self.guard.execution_failed(self.name, digest, gate_result)
            raise
        await asyncio.to_thread(self.guard.attest, self.name, digest, payload, gate_result)
        return output


def wrap_tool(tool: BaseTool, guard: EmiliaGuard) -> BaseTool:
    """Wrap one LangChain tool in the EMILIA precondition."""
    return GuardedTool(
        name=tool.name,
        description=tool.description,
        args_schema=tool.args_schema,
        return_direct=getattr(tool, "return_direct", False),
        handle_tool_error=guard.return_errors,
        inner=tool,
        guard=guard,
    )


def guard_tools(tools: Iterable[BaseTool], guard: Optional[EmiliaGuard] = None) -> list[BaseTool]:
    """Wrap a list of tools. Unmatched tools pass through ungated at call time."""
    g = guard or EmiliaGuard()
    return [wrap_tool(t, g) for t in tools]
