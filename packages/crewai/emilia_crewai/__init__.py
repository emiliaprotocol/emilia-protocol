"""emilia-crewai — guard CrewAI tools with EMILIA Protocol.

Require an offline-verifiable EMILIA authorization receipt (EP-RECEIPT-v1) before
an irreversible CrewAI tool runs. Four normative behaviors (RR-1):

    missing  -> refused (raises ReceiptRequired)
    valid    -> runs
    replay   -> refused (one-time consumption)
    forged   -> refused

Verification is offline Ed25519 over canonical JSON via ``emilia_verify`` — zero
network, no vendor in the loop. The approval becomes portable evidence an auditor
can check without trusting the operator. Necessary-not-sufficient: this composes
with — never replaces — the tool owner's own checks.

This mirrors, in Python, the canonical @emilia-protocol/require-receipt
``makeReceiptGate`` + ``verifyEmiliaReceipt`` semantics:
  * TARGET BINDING   — a receipt binds the exact action ("action" or "action:target").
  * AGE / OUTCOME    — reject stale receipts and non-allow outcomes.
  * APPROVAL STATE   — ``allow_with_signoff`` needs an approval that the signed
                       payload records as given. An approval recorded as open,
                       refused or still required is always rejected. The record
                       is the issuer's; use assurance_class to require proof.
  * REPLAY SAFETY    — reserve before execution; commit after any execution attempt.
  * SANITIZED REASON — refusals expose only a reason code, never signer detail.

CrewAI is an OPTIONAL peer: the gate and decorator are pure Python and work with
synchronous, non-generator callables; ``guard_crewai_tool`` duck-types a BaseTool's ``_run``.

License: Apache-2.0
See: draft-schrock-ep-authorization-receipts, draft-schrock-ep-enforcement-point
"""
from __future__ import annotations

import contextlib
import contextvars
import functools
import hashlib
import inspect
import json
import re
import threading
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional

from emilia_verify import canonicalize, verify_receipt

__all__ = [
    "ReceiptGate",
    "ReceiptRequired",
    "require_receipt",
    "guard_crewai_tool",
    "set_current_receipt",
    "using_receipt",
    "current_receipt",
    "bind_call_action",
]

DEFAULT_MAX_AGE_SEC = 900
DEFAULT_ALLOWED_OUTCOMES = ("allow", "allow_with_signoff")
RECEIPT_VERSION = "EP-RECEIPT-v1"
# How an issuer records the state of the human approval in the signed
# ``payload.authorization`` block. Mirrors recordedApprovalRefusal in
# packages/require-receipt. ``signoff_required`` stays true after the approval is
# given, and one granted state is spelled ``approved_pending_consume``, so neither
# the flag nor the word "pending" means anything on its own.
_APPROVAL_GRANTED_STATES = frozenset({"approved", "approved_pending_consume", "consumed"})
_APPROVAL_NOT_GRANTED_STATES = frozenset({
    "pending", "pending_signoff", "challenge_issued", "challenge_viewed",
    "denied", "rejected", "declined", "amended", "expired", "revoked", "cancelled",
    "indeterminate", "observed",
})
_RFC3339_INSTANT = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$"
)

# The receipt is out-of-band call metadata (the LLM controls the tool args, not
# the authorization). Carry it on a context variable the caller sets around the
# agent step, or pass an explicit get_receipt resolver.
_current_receipt: "contextvars.ContextVar[Optional[dict]]" = contextvars.ContextVar(
    "emilia_receipt", default=None
)


def set_current_receipt(receipt: Optional[dict]):
    """Set the receipt for the current context. Returns the token (for reset)."""
    return _current_receipt.set(receipt)


def current_receipt() -> Optional[dict]:
    return _current_receipt.get()


@contextlib.contextmanager
def using_receipt(receipt: Optional[dict]):
    """Context manager: bind a receipt for tool calls made inside the block."""
    token = _current_receipt.set(receipt)
    try:
        yield
    finally:
        _current_receipt.reset(token)


class ReceiptRequired(Exception):
    """Raised when an action is refused: missing, invalid, replayed, or unbound."""

    def __init__(self, reason: str, action: Optional[str] = None):
        super().__init__(f"EMILIA receipt required/refused for {action!r}: {reason}")
        self.reason = reason
        self.action = action


class _InMemoryStore:
    """Process-local atomic receipt store. Production fleets pass a shared,
    ownership-fenced ``{reserve, commit, release}`` implementation."""

    def __init__(self):
        self._states: dict = {}
        self._lock = threading.Lock()

    def reserve(self, receipt_id: str) -> bool:
        with self._lock:
            if receipt_id in self._states:
                return False
            self._states[receipt_id] = "reserved"
            return True

    def commit(self, receipt_id: str) -> bool:
        with self._lock:
            if self._states.get(receipt_id) != "reserved":
                raise RuntimeError("consumption reservation not owned")
            self._states[receipt_id] = "committed"
            return True

    def release(self, receipt_id: str) -> bool:
        with self._lock:
            if self._states.get(receipt_id) != "reserved":
                raise RuntimeError("consumption reservation not owned")
            del self._states[receipt_id]
            return True


def _normalize_target(target: Any) -> Optional[str]:
    if target is None:
        return None
    if isinstance(target, (list, tuple)):
        return ",".join(sorted(map(str, target)))
    return str(target)


def _parse_iso_epoch(s: Any) -> Optional[float]:
    if not isinstance(s, str) or not _RFC3339_INSTANT.fullmatch(s):
        return None
    try:
        v = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(v)
        if dt.tzinfo is None or dt.utcoffset() is None:
            return None
        return dt.timestamp()
    except Exception:
        return None


def _now() -> float:
    return datetime.now(timezone.utc).timestamp()


def _recorded_approval_refusal(payload: dict, allow_unrecorded: bool = False) -> Optional[str]:
    """Why this signed payload does not record a given approval, or None.

    None means the issuer signed that the approval was given, or that none was
    needed. That is the issuer's statement, not proof of the person's answer.
    The payload is application-defined, so an ``authorization`` block in another
    vocabulary records nothing here. ``allow_unrecorded`` accepts
    ``allow_with_signoff`` without a record. It never waives a recorded refusal.
    """
    claim = payload.get("claim")
    claim = claim if isinstance(claim, dict) else {}
    record = payload.get("authorization")
    granted = False
    if isinstance(record, dict):
        state = record.get("status")
        status = state.lower() if isinstance(state, str) else ""
        granted = status in _APPROVAL_GRANTED_STATES or (state is None and all(
            isinstance(record.get(member), str) and record[member]
            for member in ("approver_id", "approved_at")
        ))
        required = record.get("signoff_required")
        required = required is not None and required is not False
        if status in _APPROVAL_NOT_GRANTED_STATES or (required and not granted):
            return "approval_not_granted"
    # An embedded human signoff states its own decision. One that states none
    # predates the member and records nothing.
    for holder in (payload, claim):
        signoff = holder.get("signoff")
        context = signoff.get("context") if isinstance(signoff, dict) else None
        if not isinstance(context, dict) or "decision" not in context:
            continue
        if context["decision"] != "approved":
            return "assurance_decision_not_approved"
        granted = True
    if claim.get("outcome") == "allow_with_signoff" and not granted and not allow_unrecorded:
        return "approval_not_recorded"
    return None


def bind_call_action(
    base_action: str,
    tool_name: str,
    arguments: dict,
    selector: Any = None,
) -> str:
    """Bind a semantic base action to one complete executor-side call.

    The canonical material is ``{"tool": <name>, "args": <arguments>}`` and MUST stay
    byte-identical to the TypeScript binder in ``packages/require-receipt``. Two shipped
    adapters previously disagreed here: this module hashed the member under the name
    ``arguments`` while every TypeScript adapter hashed it under ``args``, so the same
    logical call produced two different action digests and a receipt minted through one
    adapter could never verify against the other. Nothing in CAID, AEB or the receipts
    draft fixed the member name, so neither side was wrong; the specification was silent.
    Cross-implementation agreement is now pinned by
    ``conformance/vectors/tool-call-binding.v1.json``.

    ``selector`` is deliberately NOT part of the material. It is a semantic routing hint
    derived from the arguments already inside the digest, so hashing it adds nothing and
    diverges from the TypeScript binder, which treats selectors as a verification-time
    concern rather than binding material.
    """
    if not isinstance(base_action, str) or not base_action or len(base_action) > 512:
        raise ValueError("action_binding_invalid")
    if not isinstance(tool_name, str) or not tool_name or len(tool_name) > 512:
        raise ValueError("action_binding_invalid")
    if not isinstance(arguments, dict):
        raise ValueError("action_binding_invalid")
    material = {"tool": tool_name, "args": arguments}
    try:
        encoded = canonicalize(material).encode("utf-8")
    except Exception as error:
        raise ValueError("action_binding_invalid") from error
    return f"{base_action}:sha256:{hashlib.sha256(encoded).hexdigest()}"


def _snapshot_invocation(
    fn: Callable[..., Any],
    args: tuple,
    kwargs: dict,
) -> tuple[dict, tuple, dict]:
    try:
        bound = inspect.signature(fn).bind(*args, **kwargs)
        bound.apply_defaults()
        arguments = json.loads(canonicalize(dict(bound.arguments)))
        for key in list(bound.arguments):
            bound.arguments[key] = arguments[key]
    except Exception as error:
        raise ReceiptRequired("action_binding_invalid") from error
    return arguments, bound.args, bound.kwargs


def _require_synchronous(fn):
    candidates = (fn, getattr(fn, "__call__", None))
    if not callable(fn) or any(
        inspect.iscoroutinefunction(candidate)
        or inspect.isasyncgenfunction(candidate)
        or inspect.isgeneratorfunction(candidate)
        for candidate in candidates
    ):
        raise TypeError("ReceiptGate supports only synchronous, non-generator callables")


class ReceiptGate:
    """Offline Receipt-Required gate for one action type.

    Prefer ``run(receipt, fn, target=...)`` — it orchestrates verify -> reserve ->
    run -> commit after any invocation attempt so a caller cannot get the
    ordering wrong. Use the lower-level ``check``/``commit``/``release`` only
    when the caller can prove whether execution began.

    A receipt that says ``allow_with_signoff`` must record the approval it asks
    for. ``allow_unrecorded_approval=True`` takes the issuer's word instead.
    """

    def __init__(
        self,
        action: "str | Callable[[Any], str]",
        trusted_keys: Iterable[str] = (),
        allow_inline_key: bool = False,
        max_age_sec: int = DEFAULT_MAX_AGE_SEC,
        allowed_outcomes: Iterable[str] = DEFAULT_ALLOWED_OUTCOMES,
        store: Any = None,
        assurance_class: str = "software",
        verify_assurance: Optional[Callable[[Any, str], Any]] = None,
        max_future_skew_sec: int = 60,
        allow_unrecorded_approval: bool = False,
    ):
        if not action:
            raise ValueError("ReceiptGate: `action` is required")
        self._action = action
        self._trusted = list(trusted_keys)
        self._allow_inline = allow_inline_key
        if max_age_sec is not None and (
            isinstance(max_age_sec, bool) or not isinstance(max_age_sec, (int, float)) or max_age_sec <= 0
        ):
            raise ValueError("ReceiptGate: max_age_sec must be positive or None")
        if isinstance(max_future_skew_sec, bool) or not isinstance(max_future_skew_sec, (int, float)) or max_future_skew_sec < 0:
            raise ValueError("ReceiptGate: max_future_skew_sec must be non-negative")
        if assurance_class not in ("software", "class_a", "quorum"):
            raise ValueError("ReceiptGate: assurance_class must be software, class_a, or quorum")
        self._max_age = max_age_sec
        self._max_future_skew = max_future_skew_sec
        self._outcomes = tuple(allowed_outcomes) if allowed_outcomes else None
        self._store = store if store is not None else _InMemoryStore()
        for method in ("reserve", "commit", "release"):
            if not callable(getattr(self._store, method, None)):
                raise ValueError(
                    f"ReceiptGate: store must implement atomic {method}(); legacy {{has, add}} stores are not fleet-safe"
                )
        self._assurance_class = assurance_class
        self._verify_assurance = verify_assurance
        # Above the software tier the approval itself is verified, so no record
        # is needed. Below it, only an explicit True takes the issuer's word.
        self._allow_unrecorded = assurance_class != "software" or allow_unrecorded_approval is True

    def bound_action_for(self, target: Any = None) -> str:
        if callable(self._action):
            return self._action(target)
        t = _normalize_target(target)
        return self._action if t is None else f"{self._action}:{t}"

    def _verify(self, receipt: Any, bound_action: str):
        if (
            not isinstance(receipt, dict)
            or receipt.get("@version") != RECEIPT_VERSION
            or not isinstance(receipt.get("payload"), dict)
            or not isinstance(receipt.get("signature"), dict)
            or not receipt["signature"].get("value")
            or not isinstance(receipt["payload"].get("claim"), dict)
        ):
            return (False, "malformed_receipt", None)

        candidates = list(self._trusted)
        if self._allow_inline and receipt.get("public_key"):
            candidates.append(receipt["public_key"])
        if not candidates:
            return (False, "no_trusted_keys_configured", None)

        signer_ok = False
        for key in candidates:
            try:
                if verify_receipt(receipt, key).valid:
                    signer_ok = True
                    break
            except Exception:
                continue
        if not signer_ok:
            return (False, "untrusted_or_invalid_signature", None)

        payload = receipt["payload"]
        claim = payload.get("claim") or {}

        receipt_id = payload.get("receipt_id")
        if not isinstance(receipt_id, str) or not receipt_id:
            return (False, "receipt_id_required", None)

        freshness_reason = self._freshness_reason(payload)
        if freshness_reason is not None:
            return (False, freshness_reason, None)

        if claim.get("action_type") != bound_action:
            return (False, "action_mismatch", None)

        if self._outcomes and claim.get("outcome") not in self._outcomes:
            return (False, "outcome_not_accepted", None)

        # ``deny`` and ``observe`` never authorize: a caller that accepts one is
        # reading a record, not relying on an approval.
        if claim.get("outcome") not in ("deny", "observe"):
            refusal = _recorded_approval_refusal(payload, self._allow_unrecorded)
            if refusal is not None:
                return (False, refusal, None)

        if self._assurance_class != "software":
            if not callable(self._verify_assurance):
                return (False, "assurance_verifier_required", None)
            try:
                result = self._verify_assurance(json.loads(canonicalize(receipt)), self._assurance_class)
            except Exception:
                return (False, "assurance_verification_failed", None)
            if isinstance(result, dict):
                have = result.get("tier") or result.get("have") or result.get("assurance_class")
                assurance_ok = result.get("ok") is True
                if not isinstance(have, str):
                    have = None
            elif result is True:
                have, assurance_ok = self._assurance_class, True
            else:
                have, assurance_ok = None, False
            rank = {"software": 0, "class_a": 1, "quorum": 2}
            if not assurance_ok or have not in rank or rank[have] < rank[self._assurance_class]:
                return (False, "assurance_too_low", None)

        return (True, None, receipt_id)

    def _freshness_reason(self, payload: dict) -> Optional[str]:
        """Check the signed validity interval using a fresh trusted clock read."""
        if self._max_age is not None:
            created = _parse_iso_epoch(payload.get("created_at"))
            if created is None:
                return "receipt_timestamp_invalid"
            age = _now() - created
            if age < -self._max_future_skew:
                return "receipt_from_future"
            if age > self._max_age:
                return "receipt_expired"

        # A signed terminal expiry is an ABSOLUTE validity boundary, independent
        # of the relative-age policy. Turning max_age_sec off must never revive a
        # receipt past its own signed expires_at. Present-but-unparseable counts
        # as expired (fail-closed), matching verifyEmiliaReceipt in
        # packages/require-receipt.
        if "expires_at" in payload:
            expires = _parse_iso_epoch(payload.get("expires_at"))
            if expires is None or _now() >= expires:
                return "receipt_expired"
        return None

    def check(self, receipt: Any, target: Any = None) -> dict:
        """Verify and reserve. Commit after any provider attempt; release only
        when the caller proves execution never began. Prefer ``run``.
        """
        bound = self.bound_action_for(target)
        if receipt is None:
            return {"ok": False, "reason": "receipt_required", "action": bound}
        try:
            receipt = json.loads(canonicalize(receipt))
        except Exception:
            return {"ok": False, "reason": "malformed_receipt", "action": bound}
        ok, reason, receipt_id = self._verify(receipt, bound)
        if not ok:
            return {"ok": False, "reason": reason, "action": bound}
        try:
            reserved = self._store.reserve(receipt_id)
        except Exception:
            return {"ok": False, "reason": "consumption_store_unavailable", "action": bound}
        if reserved is not True:
            return {"ok": False, "reason": "replay_refused", "action": bound}
        # Assurance verification and reservation may block. Their latency does
        # not extend the signed validity window. No provider has been entered.
        freshness_reason = self._freshness_reason(receipt["payload"])
        if freshness_reason is not None:
            try:
                self.release(receipt_id)
            except Exception:
                return {"ok": False, "reason": "consumption_store_unavailable", "action": bound}
            return {"ok": False, "reason": freshness_reason, "action": bound}
        return {"ok": True, "receipt_id": receipt_id, "action": bound}

    def commit(self, receipt_id: str) -> None:
        """Finalize one-time consumption after an execution attempt begins."""
        try:
            committed = self._store.commit(receipt_id)
        except Exception as error:
            raise RuntimeError("consumption commit failed closed") from error
        if committed is not True:
            raise RuntimeError("consumption commit failed closed")

    def release(self, receipt_id: str) -> None:
        """Release only when the caller can prove execution never began."""
        try:
            released = self._store.release(receipt_id)
        except Exception as error:
            raise RuntimeError("consumption release failed closed") from error
        if released is not True:
            raise RuntimeError("consumption release failed closed")

    def run(self, receipt: Any, fn: Callable[[], Any], target: Any = None) -> Any:
        """Verify, reserve, invoke ``fn``, then commit after any attempt.

        An exception cannot prove the external effect did not happen before its
        response was lost, so the receipt is burned rather than retried. Raises
        ReceiptRequired on a refused or missing receipt.
        """
        _require_synchronous(fn)
        c = self.check(receipt, target)
        if not c["ok"]:
            raise ReceiptRequired(c["reason"], c["action"])
        try:
            result = fn()
            if inspect.isawaitable(result) or isinstance(result, (Iterator, AsyncIterator)):
                # Native unopened coroutines/generators can be closed without
                # advancing them. The admitted attempt remains consumed.
                if inspect.iscoroutine(result) or inspect.isgenerator(result):
                    result.close()
                raise TypeError("ReceiptGate does not support lazy or asynchronous results")
        except BaseException as effect_error:
            try:
                self.commit(c["receipt_id"])
            except Exception as commit_error:
                if hasattr(effect_error, "add_note"):
                    effect_error.add_note(f"EMILIA consumption remains closed: {commit_error}")
            raise
        self.commit(c["receipt_id"])
        return result


def require_receipt(
    action: str,
    *,
    target_for: Optional[Callable[..., str]] = None,
    trusted_keys: Iterable[str] = (),
    allow_inline_key: bool = False,
    max_age_sec: int = DEFAULT_MAX_AGE_SEC,
    get_receipt: Optional[Callable[..., Optional[dict]]] = None,
    store: Any = None,
    assurance_class: str = "software",
    verify_assurance: Optional[Callable[[Any, str], Any]] = None,
    max_future_skew_sec: int = 60,
    allow_unrecorded_approval: bool = False,
):
    """Decorator: gate a tool function behind an offline EMILIA receipt.

    The receipt is taken from ``get_receipt(*args, **kwargs)`` if provided, else
    from the current-receipt context variable (see ``using_receipt``). Complete
    bound arguments are always hashed into the receipt action. ``target_for``
    may add a semantic selector, but cannot disable exact argument binding.
    """
    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        _require_synchronous(fn)
        gate = ReceiptGate(
            lambda target: target,
            trusted_keys=trusted_keys,
            allow_inline_key=allow_inline_key,
            max_age_sec=max_age_sec,
            store=store,
            assurance_class=assurance_class,
            verify_assurance=verify_assurance,
            max_future_skew_sec=max_future_skew_sec,
            allow_unrecorded_approval=allow_unrecorded_approval,
        )

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            arguments, call_args, call_kwargs = _snapshot_invocation(fn, args, kwargs)
            _, resolver_args, resolver_kwargs = _snapshot_invocation(fn, call_args, call_kwargs)
            receipt = get_receipt(*resolver_args, **resolver_kwargs) if get_receipt else _current_receipt.get()
            selector = None
            if target_for:
                _, selector_args, selector_kwargs = _snapshot_invocation(fn, call_args, call_kwargs)
                selector = target_for(*selector_args, **selector_kwargs)
            bound_action = bind_call_action(action, fn.__name__, arguments, selector)
            return gate.run(receipt, lambda: fn(*call_args, **call_kwargs), target=bound_action)

        wrapper.emilia_gate = gate  # type: ignore[attr-defined]
        return wrapper

    return deco


def guard_crewai_tool(
    tool: Any,
    action: str,
    *,
    target_for: Optional[Callable[..., str]] = None,
    trusted_keys: Iterable[str] = (),
    allow_inline_key: bool = False,
    max_age_sec: int = DEFAULT_MAX_AGE_SEC,
    get_receipt: Optional[Callable[..., Optional[dict]]] = None,
    store: Any = None,
    assurance_class: str = "software",
    verify_assurance: Optional[Callable[[Any, str], Any]] = None,
    max_future_skew_sec: int = 60,
    allow_unrecorded_approval: bool = False,
):
    """Wrap a CrewAI BaseTool *instance* so its ``_run`` requires a receipt.

    Duck-typed: works with any object exposing a callable ``_run``. Returns the
    same tool (its ``_run`` is replaced with a gated version). The receipt is
    resolved exactly as in ``require_receipt``.
    """
    original = getattr(tool, "_run", None)
    if not callable(original):
        raise TypeError("guard_crewai_tool: tool must expose a callable `_run`")
    _require_synchronous(original)
    gate = ReceiptGate(
        lambda target: target,
        trusted_keys=trusted_keys,
        allow_inline_key=allow_inline_key,
        max_age_sec=max_age_sec,
        store=store,
        assurance_class=assurance_class,
        verify_assurance=verify_assurance,
        max_future_skew_sec=max_future_skew_sec,
        allow_unrecorded_approval=allow_unrecorded_approval,
    )

    @functools.wraps(original)
    def guarded(*args, **kwargs):
        arguments, call_args, call_kwargs = _snapshot_invocation(original, args, kwargs)
        _, resolver_args, resolver_kwargs = _snapshot_invocation(original, call_args, call_kwargs)
        receipt = get_receipt(*resolver_args, **resolver_kwargs) if get_receipt else _current_receipt.get()
        selector = None
        if target_for:
            _, selector_args, selector_kwargs = _snapshot_invocation(original, call_args, call_kwargs)
            selector = target_for(*selector_args, **selector_kwargs)
        tool_name = getattr(tool, "name", None) or original.__name__
        bound_action = bind_call_action(action, str(tool_name), arguments, selector)
        return gate.run(receipt, lambda: original(*call_args, **call_kwargs), target=bound_action)

    guarded.emilia_gate = gate  # type: ignore[attr-defined]
    tool._run = guarded  # instance attribute shadows the class method
    return tool
