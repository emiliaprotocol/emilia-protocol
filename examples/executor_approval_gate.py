# SPDX-License-Identifier: Apache-2.0
"""executor_approval_gate — vendor-neutral irreversible-action gate for EMILIA.

This is honest glue around the endpoints EMILIA actually ships. There is NO
single /approve call that hands the agent a passkey challenge: WebAuthn
(Touch ID / Face ID / security key) happens on the *human's* device, in a
*browser*, out of band. The agent's job is to mint a pre-action Trust Receipt,
open a signoff, and wait for the named human.

THE POINT — the guard does not trust EMILIA's word for "approved":
-----------------------------------------------------------------
When a signoff resolves, the guard FETCHES the signed evidence and VERIFIES THE
Ed25519 SIGNATURE OFFLINE, in this process, using the repo's own pure-Python
verifier (`emilia_verify`). `verified=True` is returned only when EVERY one of
the following independent checks passes — any failure fails CLOSED:

  1. SIGNATURE — the Ed25519 signature over the canonical EP-RECEIPT-v1 payload
     verifies. A forged `receipt_status: "approved_pending_consume"` injected on
     the wire is worthless: the guard re-derives trust from the signature over
     the exact action, not from a status string.
  2. SIGNER PINNING — the signing key is a member of a SERVER-INDEPENDENT
     trusted set (constructor `trusted_signer_keys` and/or env
     `EP_TRUSTED_SIGNER_KEYS`). The guard does NOT trust the `public_key` that
     the same /evidence response served. A fully compromised server that signs a
     forged document with its OWN key and serves its OWN pubkey is rejected
     (`untrusted_signer`) because that key is not pinned. If NO pinned set is
     available the guard fails CLOSED — it never falls back to trusting the
     inline key.
  3. AUDIENCE — the operator signs the receipts of all its customers with one
     key and names the customer in every one (`audience`). Set yours with
     `EP_RECEIPT_AUDIENCE` or `audience=`: `ep:org:<organization id>:<environment>`.
     A receipt for somebody else is refused (`audience_mismatch`), and so is every
     receipt that names an audience while none is set here (`audience_unpinned`).
  4. REQUEST BINDING — the signed receipt_id / amount / currency / destination /
     approver equal what THIS agent actually requested. A genuinely-signed $1
     receipt can no longer approve an $82k wire, and a real receipt for a
     different action cannot be substituted (`claim_mismatch`).
  5. DECISION — the signed outcome is `allow` or `allow_with_signoff`
     (`outcome_not_accepted`), a signoff embedded in the receipt says `approved`
     (`assurance_decision_not_approved`), and the payload records that the approval
     was given (`approval_not_recorded`, `approval_not_granted`).
  6. REPLAY — a receipt_id is single-use within the injected `replay_store`;
     re-presenting it is rejected (`replay`). The receipt_status `consumed`
     (already spent) is treated as a non-approval (`already_consumed`).
  7. ANCHOR (optional, `require_anchor=True`) — the Merkle inclusion proof must
     be present and valid; a stripped/partial anchor is rejected
     (`anchor_required`).

The receipt does NOT prove the approver is wise or that the action is good. The
headline evidence document proves that a *pinned operator key* attested that its
log recorded the exact action, named approver, and approval state. It is not the
human's device signature; a relying party that requires that stronger property
must also verify the separately carried Class-A signoff evidence. The guard is
request-bound and single-use, but its assurance remains operator-custodied.

RESIDUAL / THREAT MODEL — be precise about what each defense covers:
  - With `EP_TRUSTED_SIGNER_KEYS` (or `trusted_signer_keys=`) configured, a
    FULLY compromised EMILIA server cannot make the agent proceed: it cannot
    produce a signature under a pinned key, and the agent ignores any pubkey the
    server serves.
  - The optional `/.well-known/ep-keys.json` bootstrap (off by default; fetch it
    with `fetch_well_known_signer_keys(base_url)` and pass the result to
    `trusted_signer_keys=`) resists wire-tampering and receipt substitution, but
    a server that controls BOTH `/.well-known` and `/evidence` is OUT OF SCOPE
    for it — only the explicitly configured pinned set defends against that.

The real flow:

  1. mint     POST /api/v1/trust-receipts          (Bearer EP_API_KEY)
                -> 201 { receipt_id, decision, signoff_required, receipt_status }
                   decision ∈ { allow, allow_with_signoff, deny, observe }
  2. request  POST /api/v1/signoffs/request         (Bearer EP_API_KEY)
                -> 201 { signoff_id, status: "pending" }
                   approval URL = {base}/signoff/{signoff_id}   (opaque id only)
  3. HUMAN    opens the approval URL, reviews the exact action, Face ID
  4. poll     GET  /api/v1/trust-receipts/{id}      (Bearer EP_API_KEY)
                -> receipt_status: approved_pending_consume | consumed
                                 | rejected | expired | pending_signoff
  5. VERIFY   GET  /api/v1/trust-receipts/{id}/evidence   (Bearer EP_API_KEY)
                -> evidence packet; if it carries a signed { document, public_key }
                   the guard verifies the Ed25519 signature OFFLINE, pins the
                   signer, compares the audience, binds the claim to the request,
                   enforces single-use (and optionally the anchor) before ever
                   returning verified=True.

Offline verification needs the verifier on the path:

    pip install emilia-verify
    # or, from this repo, without installing:
    PYTHONPATH=packages/python-verify python examples/executor_approval_gate.py

Without it, the guard still works but marks the receipt
"unverified — install emilia-verify to verify offline" and refuses to claim a
cryptographic guarantee it did not check.

Stdlib only for HTTP (no `requests`/`httpx` dependency) on the sync path. Swap
the `_http` helper for your client of choice; the request/response shapes are
identical.

ASYNC: `AsyncEmiliaGuard` mirrors `EmiliaGuard` exactly — same offline
verification, same signer pinning, same request binding, same replay/anchor
gates, same https-only enforcement, same Idempotency-Key, same
approver-in-body-not-URL — over `httpx`. The two paths share the SAME pure
function (`_verify_evidence_offline`) so they cannot drift. httpx is the only
part of this file that needs a third-party dependency; `import httpx` is guarded
so the sync path keeps importing with stdlib only, and `AsyncEmiliaGuard` raises
a clear ImportError if constructed without httpx installed.

For a PRODUCTION-GRADE verifier that fails closed on a missing inclusion proof
(stricter than this example's opt-in `require_anchor`), see the repo's
`@emilia-protocol/verify` `verifyTrustReceipt()` and the EP Internet-Draft
§6.3 — the EP-Verified Execution conformance class re-verifies at the executor.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Optional, Protocol

# Silent by default (library convention); your app configures handlers/level.
# Treasury/ops want the trail: "minted tr_… -> signoff requested -> approved
# -> signature VERIFIED offline".
logger = logging.getLogger("emilia.executor_approval_gate")

# ── Offline verifier (the headline feature) ──────────────────────────────────
# emilia_verify is the repo's pure-Python port of @emilia-protocol/verify. It is
# byte-compatible with the JS verifier: Ed25519 over recursive-canonical JSON +
# EP-MERKLE-v2 anchor. No EP account, no API key — just math.
#   from-repo:  PYTHONPATH=packages/python-verify
#   installed:  pip install emilia-verify
# If it is not importable we degrade HONESTLY (see _verify_evidence_offline);
# we never silently treat the server's "approved" as proof.
try:
    from emilia_verify import verify_receipt as _verify_receipt  # type: ignore

    _HAVE_VERIFIER = True
except Exception:  # noqa: BLE001 - any import failure means "verify offline" is unavailable
    _verify_receipt = None  # type: ignore
    _HAVE_VERIFIER = False

# ── Optional async HTTP client ───────────────────────────────────────────────
# httpx is the ONLY third-party dependency in this file, and only AsyncEmiliaGuard
# uses it. Guard the import so the whole module — and the stdlib-only sync
# EmiliaGuard that claude_guard.py depends on — still imports when httpx is
# absent. AsyncEmiliaGuard raises a clear ImportError at construction in that case.
try:
    import httpx  # type: ignore

    _HAVE_HTTPX = True
except Exception:  # noqa: BLE001 - httpx missing means only the async path is unavailable
    httpx = None  # type: ignore
    _HAVE_HTTPX = False


class EmiliaAPIError(Exception):
    """A transport-level failure reaching the EMILIA API (DNS/TLS/connection).

    HTTP *status codes* are deliberately returned as data, not raised: a policy
    `deny` or a 4xx is a normal outcome the caller turns into a structured tool
    result, not an exception. Only when there is no response at all do we raise.
    """


# Receipt statuses that mean the operator reports approval and the evidence path
# may proceed to independent verification. The status itself is never proof.
# Read from app/api/v1/trust-receipts/[receiptId]/route.js: the GET endpoint
# replays the audit log and reports 'approved_pending_consume' once a signoff is
# approved, and 'consumed' once the action has ALREADY been spent.
#
# FIX 3 (replay): 'consumed' is NOT an approval to act on — it means this
# receipt was already redeemed. Treating it as success would let a replayed,
# already-spent receipt authorize a SECOND execution. We therefore approve ONLY
# 'approved_pending_consume' and route 'consumed' to a non-approval terminal
# (status 'already_consumed', verified=False) below.
APPROVED_STATUSES = frozenset({"approved_pending_consume"})
# Already-spent: a terminal state that must BLOCK, not approve (single-use).
CONSUMED_STATUSES = frozenset({"consumed"})
# Statuses that end the poll without success.
REJECTED_STATUSES = frozenset({"rejected", "denied", "expired"})
TERMINAL_STATUSES = APPROVED_STATUSES | CONSUMED_STATUSES | REJECTED_STATUSES
# The same states as the operator SIGNS them in payload.authorization.status. An
# EP-APPROVAL-v1 receipt spells the granted state "approved".
SIGNED_APPROVED_STATUSES = APPROVED_STATUSES | {"approved"}
# What the operator's policy decided, as signed in payload.claim.outcome. A signed record
# of an action it denied or only observed is a record, never a permission.
ACCEPTED_OUTCOMES = frozenset({"allow", "allow_with_signoff"})


# ── Replay store (single-use enforcement) ────────────────────────────────────
# FIX 3 (replay): a verified receipt must be redeemable at most ONCE. Before the
# guard returns verified=True it records the receipt_id; a second presentation of
# the same id is rejected (status "replay").
#
# ⚠ PRODUCTION WARNING — READ THIS. The default InMemoryReplayStore lives in this
# Python PROCESS ONLY. It does NOT survive a restart, and it is NOT shared across
# workers/replicas/hosts. It is adequate for a single long-lived worker and for
# tests, and it is INADEQUATE as the real single-use guarantee for money
# movement. Production MUST inject a PERSISTENT, ATOMIC store backed by the same
# database that executes the action — ideally the consume step itself
# (INSERT ... ON CONFLICT / a unique constraint on receipt_id, or the EP
# `consume` endpoint's atomic state transition), so that "mark consumed" and
# "execute" commit together. Anything less has a check-then-act race.
class ReplayStore(Protocol):
    """Single-use ledger keyed by receipt_id.

    `seen(receipt_id)` MUST be atomic test-and-set: it returns True iff the id
    was ALREADY recorded (i.e. this is a replay), and otherwise records it and
    returns False. A correct production implementation performs the check and
    the insert in one atomic DB operation.
    """

    def seen(self, receipt_id: str) -> bool: ...  # noqa: D401,E704


class InMemoryReplayStore:
    """Per-process, NON-persistent ReplayStore. See the loud warning above —
    NOT suitable as the production single-use guarantee; inject a DB-backed
    atomic store there."""

    def __init__(self) -> None:
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def seen(self, receipt_id: str) -> bool:
        with self._lock:
            if receipt_id in self._seen:
                return True
            self._seen.add(receipt_id)
            return False


# A module-level default so the sync and async guards share one ledger when the
# caller does not inject their own. (Still per-process — see the warning above.)
_DEFAULT_REPLAY_STORE = InMemoryReplayStore()


# ── Signer key pinning (trust root) ──────────────────────────────────────────
# FIX 2: the trust root must be SERVER-INDEPENDENT. We never accept the
# `public_key` from the same /evidence response as proof of who signed — a
# compromised server would just sign with its own key and serve its own pubkey.
# Instead the signer must match a configured pinned set: exact base64url SPKI
# key material and/or its SHA-256 fingerprint (hex). Env EP_TRUSTED_SIGNER_KEYS
# is a comma-separated list of either form.
#
# NOTE: EMILIA serves `/.well-known/ep-keys.json` (rewritten to
# /api/discovery/keys); it advertises the operator commit signing key under
# `operator_signing_keys` (ep-signing-key-1, key_class C) plus any federation
# `keys`. `fetch_well_known_signer_keys(base_url)` below bootstraps the pinned
# set from it. That bootstrap is a CONVENIENCE, not a full trust root: it is
# fetched over https from the SAME operator, so a server controlling BOTH
# `/.well-known` and `/evidence` could pair a forged key with a forged receipt.
# For defense against a fully-compromised server, supply EP_TRUSTED_SIGNER_KEYS
# from a channel the operator does not control. With no pinned set at all the
# guard fails closed (untrusted_signer).
def _normalize_b64url(s: str) -> str:
    """Strip '=' padding and whitespace so equal keys compare equal regardless
    of how they were padded/encoded."""
    return s.strip().rstrip("=")


def _spki_fingerprint(public_key_b64url: str) -> Optional[str]:
    """SHA-256 (hex) of the raw SPKI DER bytes of a base64url public key. None if
    the key cannot be decoded."""
    try:
        raw = base64.urlsafe_b64decode(
            public_key_b64url + "=" * (-len(public_key_b64url) % 4)
        )
    except Exception:  # noqa: BLE001 - undecodable key is simply unpinnable
        return None
    return hashlib.sha256(raw).hexdigest()


def _is_pinned(public_key_b64url: str, pinned: "frozenset[str]") -> bool:
    """True iff this key is in the pinned set, by exact base64url value OR by its
    SHA-256 SPKI fingerprint (case-insensitive hex)."""
    if not public_key_b64url or not pinned:
        return False
    if _normalize_b64url(public_key_b64url) in pinned:
        return True
    fp = _spki_fingerprint(public_key_b64url)
    return bool(fp and fp.lower() in pinned)


def load_trusted_signer_keys(
    explicit: Optional["list[str]"] = None,
    env_var: str = "EP_TRUSTED_SIGNER_KEYS",
) -> "frozenset[str]":
    """Build the pinned signer set from an explicit list and/or an env var.

    Each entry is either a base64url SPKI key (padding-insensitive) or a
    SHA-256 fingerprint (hex). Returns a normalized frozenset; empty means "no
    pinned set configured" and the guard then fails CLOSED (untrusted_signer).
    """
    items: list[str] = []
    if explicit:
        items.extend(explicit)
    env_val = os.environ.get(env_var, "")
    if env_val:
        items.extend(part for part in env_val.split(",") if part.strip())
    normalized: set[str] = set()
    for it in items:
        it = it.strip()
        if not it:
            continue
        # Fingerprints are 64 hex chars; store them lowercased. Keys store
        # padding-stripped. (A 64-hex string is also a valid b64url token, so we
        # add both forms — harmless, and lets a fingerprint match either way.)
        normalized.add(_normalize_b64url(it))
        if len(it) == 64 and all(c in "0123456789abcdefABCDEF" for c in it):
            normalized.add(it.lower())
    return frozenset(normalized)


# ── Audience (for whom the receipt is) ───────────────────────────────────────
# One operator key signs for every customer, so a pinned key alone also lets the
# receipts of the others through. The operator names the customer in the signed
# member `audience`. These are the rules of @emilia-protocol/require-receipt.
def load_audience(
    explicit: "Optional[str | list[str]]" = None,
    env_var: str = "EP_RECEIPT_AUDIENCE",
) -> "Optional[frozenset[str]]":
    """The value, or values, that name you in receipts. None when none is set.

    Take yours from your own account: the answer that issues an API key has it
    as `receipt_audience`, the answer to every receipt you create as `audience`. Do not
    copy it from a receipt somebody presents. An explicit value wins over the env var,
    which may list several, separated by commas. A setting that names nobody raises
    ValueError.
    """
    if explicit is None:
        raw = os.environ.get(env_var, "").strip()
        if not raw:
            return None
        explicit = [part.strip() for part in raw.split(",") if part.strip()]
    values = list(explicit) if isinstance(explicit, (list, tuple, set, frozenset)) else [explicit]
    if not values or any(not isinstance(v, str) or not v.strip() for v in values):
        raise ValueError("audience must be a non-empty string or a non-empty list of them")
    return frozenset(values)


def _audience_refusal(payload: dict, accepted: "Optional[frozenset[str]]") -> Optional[str]:
    """Why the signed payload is not for us, or None. Values are compared whole."""
    if "audience" not in payload:
        return "audience_missing" if accepted is not None else None
    if accepted is None:
        return "audience_unpinned"
    named = payload["audience"]
    return None if isinstance(named, str) and named in accepted else "audience_mismatch"


_USABLE_KEY_STATUS = {"active", "current", "valid"}


def _unusable_key(entry: dict) -> bool:
    """True when the key document says anything against using this key now: it is
    compromised, revoked or retired. A marker counts whatever its date, and one
    that cannot be understood counts too (docs/FEDERATION-REGISTRY.md section 1.2)."""
    status = entry.get("status")
    return (
        any(entry.get(name) is not None for name in ("compromised_at", "revoked_at", "retired_at"))
        or any(entry.get(name) not in (None, False) for name in ("compromised", "revoked"))
        or (status is not None and str(status).strip().lower() not in _USABLE_KEY_STATUS)
    )


def fetch_well_known_signer_keys(base_url: str, timeout: int = 10) -> "list[str]":
    """Bootstrap a pinned signer set from `{base_url}/.well-known/ep-keys.json`.

    Returns the base64url SPKI public keys the operator advertises — the operator
    commit signing key(s) under `operator_signing_keys` (ep-signing-key-1) plus
    any federation `keys`. A key the document marks as compromised, revoked or
    retired is left out. Seed the pinned set with it:

        keys = fetch_well_known_signer_keys("https://www.emiliaprotocol.ai")
        guard = EmiliaGuard(trusted_signer_keys=keys)

    CONVENIENCE, NOT a full trust root: it is fetched over https from the SAME
    operator, so a server that controls BOTH `/.well-known` and `/evidence` can
    pair a forged key with a forged receipt. For defense against a fully
    compromised server, provide EP_TRUSTED_SIGNER_KEYS from a channel the
    operator does not control (config management, a pinned SPKI fingerprint).
    https-only; raises EmiliaAPIError on a transport failure.
    """
    url = f"{base_url.rstrip('/')}/.well-known/ep-keys.json"
    # SECURITY: https only — never fetch a trust document over cleartext.
    if not url.lower().startswith("https://"):
        raise ValueError(f"refusing non-https URL: {url!r}")
    req = urllib.request.Request(url, method="GET")
    try:
        with _opener.open(req, timeout=timeout) as resp:
            doc = json.loads(resp.read() or b"{}")
    except urllib.error.URLError as e:
        raise EmiliaAPIError(f"cannot fetch {url}: {e.reason}") from e

    def entries(section: str) -> "list[dict]":
        values = (doc.get(section) or {}).values()
        flat = [e for v in values for e in (v if isinstance(v, list) else [v])]
        return [e for e in flat if isinstance(e, dict) and isinstance(e.get("public_key"), str) and e["public_key"]]

    # `operator_signing_keys` sign /evidence receipts; `keys` are the federation
    # entity keys. What is said about one copy of a key holds for all its copies.
    advertised = entries("operator_signing_keys") + entries("keys")
    unusable = {
        _normalize_b64url(e["public_key"])
        for e in advertised + entries("historical_keys") if _unusable_key(e)
    }
    return [e["public_key"] for e in advertised if _normalize_b64url(e["public_key"]) not in unusable]


# ── Minimal HTTP (stdlib). Replace with requests/httpx in your backend. ──────
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """SECURITY: only the configured host may get the token or give an answer.
    Leaves a redirect to the caller, as an HTTPError."""

    def http_error_302(self, *_args: Any) -> None:
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_opener = urllib.request.build_opener(_NoRedirect)
_REDIRECTS = (301, 302, 303, 307, 308)


def _http(
    method: str,
    url: str,
    api_key: str,
    body: Optional[dict] = None,
    timeout: int = 15,
    idempotency_key: Optional[str] = None,
) -> tuple[int, dict]:
    # SECURITY: pin to https. urllib honors file://, ftp://, etc.; a plain http
    # base_url would also send the Bearer token in cleartext. In a security
    # context anything but https is rejected outright (CWE-319 / CWE-939).
    if not url.lower().startswith("https://"):
        raise ValueError(f"refusing non-https URL (token would be exposed): {url!r}")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {api_key}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    # SECURITY: an Idempotency-Key makes a retried mint return the SAME receipt
    # instead of creating a duplicate (and a duplicate audit trail / signoff).
    if idempotency_key is not None:
        req.add_header("Idempotency-Key", idempotency_key)
    # The scheme is pinned to https above (file://, ftp://, etc. are rejected
    # before we get here), and `url` is operator config (EMILIA_BASE_URL) +
    # server-issued ids, never end-user input — so the CWE-939 custom-scheme
    # vector the linter warns about is closed.
    try:
        with _opener.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        if e.code in _REDIRECTS:
            # Set EMILIA_BASE_URL to the address that serves the API.
            e.close()
            return e.code, {"error": "redirect_refused"}
        # A 4xx/5xx is a normal outcome callers interpret (e.g. a policy deny).
        # Return it as data, never raise — the agent gets a structured
        # "blocked", not a crash.
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:  # noqa: BLE001
            return e.code, {"error": "http_error"}
    except urllib.error.URLError as e:
        # No response at all (network/DNS/TLS) — surface a typed error instead
        # of a bare urllib exception so backends can catch one thing.
        raise EmiliaAPIError(f"cannot reach EMILIA at {url}: {e.reason}") from e


@dataclass
class VerifiedReceipt:
    """Result of the OFFLINE cryptographic check of a resolved receipt."""

    verified: bool                 # True ONLY if signature + signer-pinning + request-binding
    #                                (+ replay + optional anchor) all passed, here, in-process.
    status: str                    # "verified" | "unsigned_evidence" | "verifier_unavailable"
    #                                | "signature_invalid" | "untrusted_signer" | "claim_mismatch"
    #                                | "audience_mismatch" | "audience_unpinned" | "audience_missing"
    #                                | "outcome_not_accepted" | "assurance_decision_not_approved"
    #                                | "approval_not_recorded" | "approval_not_granted"
    #                                | "anchor_required" | "expired" | "not_yet_valid"
    #                                | "replay" | "already_consumed"
    #                                | "verifier_error" | "no_evidence" | "rejected" | "timeout"
    detail: Optional[str] = None
    checks: dict = field(default_factory=dict)   # the verifier's per-check map
    raw: dict = field(default_factory=dict)       # the evidence packet as fetched


@dataclass
class GuardResult:
    allowed: bool                 # True only when no human signoff is needed (allow)
    decision: str                 # allow | allow_with_signoff | deny | observe
    receipt_id: Optional[str] = None
    signoff_id: Optional[str] = None
    approval_url: Optional[str] = None   # opaque — send this to the human
    reason: Optional[str] = None
    raw: dict = field(default_factory=dict)


class EmiliaGuard:
    """Vendor-neutral guard for an agent executor.

    Sync and stdlib-only for the HTTP; the only optional dependency is
    `emilia_verify`, used solely for the offline signature check.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        trusted_signer_keys: Optional["list[str]"] = None,
        require_anchor: bool = False,
        replay_store: Optional[ReplayStore] = None,
        max_receipt_age_s: Optional[int] = 900,
        audience: "Optional[str | list[str]]" = None,
    ):
        # Use the www host: the apex redirects to it, and redirects are refused.
        self.base_url = (
            base_url or os.environ.get("EMILIA_BASE_URL", "https://www.emiliaprotocol.ai")
        ).rstrip("/")
        # SECURITY: the key is NEVER hardcoded — env (EP_API_KEY) or constructor.
        self.api_key = api_key or os.environ.get("EP_API_KEY", "")
        if not self.api_key:
            raise ValueError("EmiliaGuard: set EP_API_KEY (env) or pass api_key=...")
        # SECURITY: https only. Fail loudly at construction, not mid-flight.
        if not self.base_url.lower().startswith("https://"):
            raise ValueError(f"EmiliaGuard: base_url must be https (got {self.base_url!r})")
        # FIX 2: server-independent pinned signer set (explicit list +
        # EP_TRUSTED_SIGNER_KEYS env). Empty => the offline check fails closed.
        self.trusted_signer_keys = load_trusted_signer_keys(trusted_signer_keys)
        self.audience = load_audience(audience)
        # FIX 3: opt-in anchor enforcement (see verify_receipt_offline note on
        # why this defaults off) and the single-use ledger.
        self.require_anchor = require_anchor
        self.replay_store = replay_store if replay_store is not None else _DEFAULT_REPLAY_STORE
        self.max_receipt_age_s = max_receipt_age_s

    # 1+2: mint a pre-action receipt and, if the policy demands it, open a signoff.
    def guard(
        self,
        action_type: str,                 # e.g. "large_payment_release", "vendor_bank_account_change"
        target_resource_id: str,          # the thing being acted on, e.g. "wire/8841"
        organization_id: str,
        amount: Optional[float] = None,
        currency: str = "USD",
        risk_flags: Optional[list[str]] = None,
        target_changed_fields: Optional[list[str]] = None,
        enforcement_mode: Optional[str] = None,   # observe | warn | enforce (server default: enforce)
        actor_role: Optional[str] = None,
        approver_id: Optional[str] = None,        # named human to route the signoff to
    ) -> GuardResult:
        # One idempotency key per logical guard call: a network retry of the
        # mint POST returns the same receipt instead of minting a duplicate.
        idem = f"executor-approval-{uuid.uuid4()}"

        mint_body: dict[str, Any] = {
            "organization_id": organization_id,
            "action_type": action_type,
            "target_resource_id": target_resource_id,
            "currency": currency,
            "risk_flags": risk_flags or [],
            "target_changed_fields": target_changed_fields or [],
        }
        if amount is not None:
            mint_body["amount"] = amount
        if enforcement_mode is not None:
            mint_body["enforcement_mode"] = enforcement_mode
        if actor_role is not None:
            mint_body["actor_role"] = actor_role

        status, mint = _http(
            "POST",
            f"{self.base_url}/api/v1/trust-receipts",
            self.api_key,
            mint_body,
            idempotency_key=idem,
        )
        # Branch on the real success signal: a receipt_id on a 2xx. The MINT
        # endpoint returns 201, but we don't hardcode 201 == success — presence
        # of receipt_id is what actually tells us a receipt was created.
        receipt_id = mint.get("receipt_id")
        if status not in (200, 201) or not receipt_id:
            return GuardResult(
                False,
                "deny",
                reason=f"mint failed ({status}): {mint.get('detail') or mint.get('error')}",
                raw=mint,
            )

        # Decision enum (lib/guard-policies.js GUARD_DECISIONS) is lowercase:
        # allow | observe | allow_with_signoff | deny. Compare exact-cased.
        decision = mint.get("decision", "deny")
        signoff_required = bool(mint.get("signoff_required"))
        logger.info(
            "emilia: minted %s decision=%s signoff_required=%s status=%s",
            receipt_id, decision, signoff_required, mint.get("receipt_status"),
        )

        if not signoff_required:
            # No human needed. allow -> proceed; deny/observe -> do not.
            return GuardResult(
                decision == "allow",
                decision,
                receipt_id=receipt_id,
                reason=("denied by policy" if decision == "deny" else None),
                raw=mint,
            )

        # Signoff required: open the request.
        status, sreq = _http(
            "POST",
            f"{self.base_url}/api/v1/signoffs/request",
            self.api_key,
            {
                "receipt_id": receipt_id,
                # SECURITY: bind the approver in the POST BODY, never in a URL
                # query string. The approval URL must stay free of PII (email /
                # operator id) so it can be logged, forwarded, and pasted safely.
                **({"approver_id": approver_id} if approver_id else {}),
            },
        )
        signoff_id = sreq.get("signoff_id")
        if status not in (200, 201) or not signoff_id:
            return GuardResult(
                False,
                decision,
                receipt_id=receipt_id,
                reason=f"signoff request failed ({status}): {sreq.get('detail') or sreq.get('error')}",
                raw=sreq,
            )

        # SECURITY: the approval URL carries the OPAQUE signoff_id only — no
        # approver email, no query-string PII. The server already knows which
        # human this signoff is bound to (from the POST body above).
        url = f"{self.base_url}/signoff/{signoff_id}"
        logger.info("emilia: signoff %s opened for %s", signoff_id, receipt_id)
        return GuardResult(
            False,
            decision,
            receipt_id=receipt_id,
            signoff_id=signoff_id,
            approval_url=url,
            reason="human signoff required",
            raw={"mint": mint, "request": sreq},
        )

    # 4: poll until a named human decides (or the window closes).
    #
    # ⚠ BLOCKS. Use this only in a worker / batch job, NEVER inside a live tool
    # call — a tool call must return promptly. For the tool-calling pattern,
    # return approval_url and let the orchestrator come back later (see
    # dispatch_emilia_tool, default mode).
    def wait_for_approval(
        self,
        receipt_id: str,
        timeout_s: int = 600,
        interval_s: int = 3,
        expected: Optional[dict] = None,
    ) -> VerifiedReceipt:
        """Poll the receipt to a terminal state, then — on approval — FETCH and
        VERIFY the signed evidence OFFLINE (signature + signer pinning + audience +
        request binding + single-use + optional anchor). Returns a VerifiedReceipt whose
        `.verified` is True only when ALL of those checks passed in this process.
        A timeout, a rejection, an already-consumed receipt, or any failed check
        all yield verified=False.

        `expected` (FIX 1) is the original mint request:
        {receipt_id, action_type, amount, currency, target_resource_id,
        approver_id}. The tool/release paths always pass it so the signed claim
        is bound to what the agent actually asked for.
        """
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            status, rec = _http(
                "GET", f"{self.base_url}/api/v1/trust-receipts/{receipt_id}", self.api_key
            )
            st = rec.get("receipt_status")
            if status == 200 and st in TERMINAL_STATUSES:
                if st in APPROVED_STATUSES:
                    logger.info(
                        "emilia: %s approved (status=%s key_class=%s) — verifying offline",
                        receipt_id, st, rec.get("signoff_key_class"),
                    )
                    # DO NOT trust the "approved" string. Verify the signature.
                    return self.verify_receipt_offline(receipt_id, expected=expected)
                if st in CONSUMED_STATUSES:
                    # FIX 3: already spent — must BLOCK, never re-authorize.
                    logger.info("emilia: %s already consumed (status=%s) — blocking", receipt_id, st)
                    return VerifiedReceipt(
                        verified=False, status="already_consumed",
                        detail="receipt already consumed (single-use spent)", raw=rec,
                    )
                logger.info("emilia: %s resolved without approval (status=%s)", receipt_id, st)
                return VerifiedReceipt(
                    verified=False, status="rejected", detail=f"signoff {st}", raw=rec
                )
            time.sleep(interval_s)
        logger.info("emilia: signoff for %s timed out after %ss", receipt_id, timeout_s)
        return VerifiedReceipt(verified=False, status="timeout", detail=f"no decision in {timeout_s}s")

    # 5: the headline feature — fetch signed evidence and verify it OFFLINE.
    def verify_receipt_offline(
        self, receipt_id: str, expected: Optional[dict] = None
    ) -> VerifiedReceipt:
        """Fetch the evidence packet and verify it locally: Ed25519 signature,
        server-independent signer pinning, audience, request binding to `expected`,
        single-use, and (if self.require_anchor) the Merkle anchor.

        The /evidence endpoint returns the evidence packet. When that packet
        carries a signed EP-RECEIPT-v1 `document` plus the signer's `public_key`
        (base64url SPKI), we run emilia_verify.verify_receipt over it — the SAME
        check anyone can run offline with `pip install emilia-verify`. `verified`
        is True only if the signature is valid, the signer is pinned, the receipt
        is for us, the claim matches the request, the receipt is unspent, and (when
        required) the anchor verifies.
        """
        status, ev = _http(
            "GET",
            f"{self.base_url}/api/v1/trust-receipts/{receipt_id}/evidence",
            self.api_key,
        )
        if status != 200 or not ev:
            return VerifiedReceipt(
                verified=False, status="no_evidence",
                detail=f"evidence fetch failed ({status})", raw=ev or {},
            )
        return _verify_evidence_offline(
            ev,
            expected=expected,
            trusted_signer_keys=self.trusted_signer_keys,
            require_anchor=self.require_anchor,
            replay_store=self.replay_store,
            max_receipt_age_s=self.max_receipt_age_s,
            audience=self.audience,
        )


# ── Request binding (FIX 1) ──────────────────────────────────────────────────
# After the signature verifies we require the SIGNED claim to equal what THIS
# agent requested. The binders read the members the operator signs
# (lib/guard-evidence-receipt.ts signEvidenceReceipt):
#
#     payload.receipt_id
#     payload.created_at                 <- the signed issuance time
#     payload.claim.action_type          <- the action enum
#     payload.claim.canonical_action     <- the WYSIWYS action object
#                                            (amount/destination/currency live here)
#     payload.authorization.approver_id
#     payload.authorization.status       <- the recorded state of the approval
#
# receipt_id + amount + destination are the unambiguous bindings and MUST match.
# One explicit equivalence table maps the tool's action name to the protocol's.
# Missing or unknown action names fail closed.


def _signed_payload(document: Any) -> dict:
    p = document.get("payload") if isinstance(document, dict) else None
    return p if isinstance(p, dict) else {}


def _signed_action_context(payload: dict) -> dict:
    """The money-bearing sub-object: the canonical action that was hashed at creation."""
    claim = payload.get("claim") if isinstance(payload.get("claim"), dict) else {}
    canon = claim.get("canonical_action")
    return canon if isinstance(canon, dict) else {}


def _signed_receipt_id(payload: dict) -> Any:
    return payload.get("receipt_id")


def _parse_rfc3339_utc(value: Any) -> Optional[datetime]:
    """Parse an RFC 3339 instant and require an explicit UTC offset."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _signed_amount(payload: dict) -> Any:
    return _signed_action_context(payload).get("amount")


def _signed_currency(payload: dict) -> Any:
    return _signed_action_context(payload).get("currency")


def _signed_destination(payload: dict) -> Any:
    ctx = _signed_action_context(payload)
    # Accept the common destination aliases used across canonical-action shapes.
    for k in ("destination", "target_resource_id", "destination_account", "to"):
        if k in ctx and ctx[k] is not None:
            return ctx[k]
    return None


def _signed_approver(payload: dict) -> Any:
    authz = payload.get("authorization")
    if isinstance(authz, dict):
        return authz.get("approver_id")
    return None


def _signed_signoff_decisions(payload: dict) -> list:
    """The decision of each signoff that the payload or its claim embeds. A signoff that
    states none, or that cannot be read, counts as the decision None."""
    claim = payload.get("claim") if isinstance(payload.get("claim"), dict) else {}
    decisions = []
    for signoff in (payload.get("signoff"), claim.get("signoff")):
        if signoff is not None:
            context = signoff.get("context") if isinstance(signoff, dict) else None
            decisions.append(context.get("decision") if isinstance(context, dict) else None)
    return decisions


def _signed_action_type(payload: dict) -> Any:
    claim = payload.get("claim") if isinstance(payload.get("claim"), dict) else {}
    return claim.get("action_type")


# Explicit adapter mapping between the example tool name and the protocol-native
# action name. Unknown names are never treated as equivalent merely because the
# other material fields happen to match.
_ACTION_TYPE_EQUIVALENTS = {
    "large_payment_release": frozenset({"large_payment_release", "payment.release"}),
    "payment.release": frozenset({"large_payment_release", "payment.release"}),
}


def _action_types_equal(signed: Any, requested: Any) -> bool:
    if not isinstance(signed, str) or not signed or not isinstance(requested, str) or not requested:
        return False
    return signed in _ACTION_TYPE_EQUIVALENTS.get(requested, frozenset({requested}))


def _amounts_equal(signed: Any, requested: Any) -> bool:
    """Exact decimal equality without binary-float rounding or NaN tricks."""
    if isinstance(signed, bool) or isinstance(requested, bool):
        return False
    try:
        left = Decimal(str(signed))
        right = Decimal(str(requested))
        return left.is_finite() and right.is_finite() and left == right
    except (InvalidOperation, TypeError, ValueError):
        return False


def _bind_claim(payload: dict, expected: dict) -> Optional[str]:
    """Return None if the signed claim matches the expected request, else a
    human-readable mismatch detail. Fails CLOSED: any provided expected field
    that does not match the signed value is a mismatch.

    Hard bindings (always enforced when provided): receipt_id, action type,
    amount, currency, destination, and approver. A missing signed field is a
    mismatch, never a wildcard.
    """
    # PRIMARY binding — receipt_id. A different receipt has a different id; this
    # alone defeats substitution / replay-of-another-receipt.
    exp_rid = expected.get("receipt_id")
    if exp_rid is not None:
        if _signed_receipt_id(payload) != exp_rid:
            return (
                f"receipt_id mismatch: signed={_signed_receipt_id(payload)!r} "
                f"requested={exp_rid!r}"
            )

    exp_action = expected.get("action_type")
    if exp_action is not None and not _action_types_equal(_signed_action_type(payload), exp_action):
        return (
            f"action_type mismatch: signed={_signed_action_type(payload)!r} "
            f"requested={exp_action!r}"
        )

    exp_amount = expected.get("amount")
    if exp_amount is not None:
        if not _amounts_equal(_signed_amount(payload), exp_amount):
            return (
                f"amount mismatch: signed={_signed_amount(payload)!r} "
                f"requested={exp_amount!r}"
            )

    exp_currency = expected.get("currency")
    if exp_currency is not None:
        sc = _signed_currency(payload)
        if sc is None or str(sc).upper() != str(exp_currency).upper():
            return f"currency mismatch: signed={sc!r} requested={exp_currency!r}"

    exp_dest = expected.get("target_resource_id")
    if exp_dest is not None:
        sd = _signed_destination(payload)
        if sd is None or sd != exp_dest:
            return f"destination mismatch: signed={sd!r} requested={exp_dest!r}"

    exp_approver = expected.get("approver_id")
    if exp_approver is not None:
        sa = _signed_approver(payload)
        if sa is None or sa != exp_approver:
            return f"approver mismatch: signed={sa!r} requested={exp_approver!r}"

    return None


def _verify_evidence_offline(
    evidence: dict,
    expected: Optional[dict] = None,
    trusted_signer_keys: Optional["frozenset[str]"] = None,
    require_anchor: bool = False,
    replay_store: Optional[ReplayStore] = None,
    evaluated_at: Optional[str] = None,
    max_receipt_age_s: Optional[int] = None,
    audience: "Optional[frozenset[str]]" = None,
) -> VerifiedReceipt:
    """Pure function: given an evidence packet, verify the signed receipt inside
    it offline AND enforce signer pinning, audience, request binding, single-use, and
    (optionally) the Merkle anchor. Extracted so the sync and async guards share
    one implementation and tests can exercise it without any network.

    Order (every step fails CLOSED):
      - packet carries no signed doc / malformed types -> "unsigned_evidence"
      - verifier not importable                        -> "verifier_unavailable"
      - verifier raises                                -> "verifier_error"
      - Ed25519 signature invalid                      -> "signature_invalid"
      - require_anchor and anchor not True             -> "anchor_required"
      - signer not in pinned set (or no set configured)-> "untrusted_signer"
      - signed for somebody else, or audience not set  -> "audience_mismatch" /
                                          "audience_unpinned" / "audience_missing"
      - signed claim != requested claim                -> "claim_mismatch"
      - signed outcome allows nothing                  -> "outcome_not_accepted"
      - an embedded signoff does not say approved      -> "assurance_decision_not_approved"
      - signed payload records no given approval       -> "approval_not_recorded" /
                                          "approval_not_granted" / "already_consumed"
      - signed created_at outside freshness policy     -> "expired" / "not_yet_valid"
      - receipt_id already redeemed                    -> "replay"
      - all pass                                        -> verified=True "verified"

    We NEVER return verified=True off a server status string alone, and we NEVER
    trust the inline public_key as the trust root.
    """
    # The signed receipt lives under `document` with the signer's `public_key`
    # (base64url SPKI Ed25519). Type-check both: a hostile body might send a str,
    # int, list, or junk — none of which is a signed document.
    document = evidence.get("document") if isinstance(evidence, dict) else None
    public_key = evidence.get("public_key") if isinstance(evidence, dict) else None

    if not isinstance(document, dict) or not isinstance(public_key, str) or not public_key:
        # Current production /evidence returns a plaintext, DB-tamper-evident
        # packet (schema ep-guard-evidence-v1) with no embedded signature. That
        # is server-attested, NOT offline-verifiable — say so plainly rather
        # than implying a cryptographic guarantee we didn't check. A malformed /
        # hostile body lands here too: fail closed, never raise.
        return VerifiedReceipt(
            verified=False,
            status="unsigned_evidence",
            detail=(
                "evidence packet carries no signed EP-RECEIPT-v1 document — "
                "server-attested only, not verified offline"
            ),
            raw=evidence if isinstance(evidence, dict) else {},
        )

    if not _HAVE_VERIFIER:
        return VerifiedReceipt(
            verified=False,
            status="verifier_unavailable",
            detail="unverified — install emilia-verify to verify offline (pip install emilia-verify)",
            raw=evidence,
        )

    # FIX 4 (defense-in-depth): the verifier promises not to raise, but a future
    # version or a pathological document must NEVER crash the gate. Any raise is
    # a failed verification, not an exception that propagates to the agent.
    try:
        result = _verify_receipt(document, public_key)  # type: ignore[misc]
    except Exception as e:  # noqa: BLE001 - any verifier raise fails closed
        logger.warning("emilia: OFFLINE verifier RAISED — treating as unverified: %s", e)
        return VerifiedReceipt(
            verified=False,
            status="verifier_error",
            detail=f"verifier raised: {e}",
            raw=evidence,
        )

    checks = dict(getattr(result, "checks", {}) or {})

    # FIX 4: strict identity — only an exact `True` counts. A truthy non-bool
    # (e.g. a stray object) must NEVER be read as a passing signature.
    if getattr(result, "valid", None) is not True:
        logger.warning(
            "emilia: OFFLINE signature FAILED — checks=%s error=%s",
            checks, getattr(result, "error", None),
        )
        return VerifiedReceipt(
            verified=False,
            status="signature_invalid",
            detail=getattr(result, "error", None) or "signature did not verify",
            checks=checks,
            raw=evidence,
        )

    # ── Signature verified. Now the request-level gates, all fail-closed. ──

    # FIX 3 (anchor): when required, a complete, valid Merkle anchor is
    # mandatory. emilia_verify reports checks["anchor"] as True (valid),
    # False (present but invalid), or None (absent). Only exact True passes.
    if require_anchor and checks.get("anchor") is not True:
        logger.warning("emilia: anchor required but checks[anchor]=%r", checks.get("anchor"))
        return VerifiedReceipt(
            verified=False,
            status="anchor_required",
            detail=(
                "require_anchor=True but the receipt carries no complete, valid "
                f"Merkle inclusion proof (anchor={checks.get('anchor')!r})"
            ),
            checks=checks,
            raw=evidence,
        )

    # FIX 2 (signer pinning): the trust root is server-INDEPENDENT. The inline
    # public_key is only believed if it is a member of the pinned set. No pinned
    # set => fail closed; we do NOT fall back to trusting whatever key the server
    # served alongside the document.
    pinned = trusted_signer_keys if trusted_signer_keys is not None else frozenset()
    if not pinned:
        logger.warning("emilia: NO trusted signer keys configured — failing closed")
        return VerifiedReceipt(
            verified=False,
            status="untrusted_signer",
            detail=(
                "no trusted signer keys configured — set EP_TRUSTED_SIGNER_KEYS "
                "(or pass trusted_signer_keys=) so the signer is pinned to a "
                "server-independent trust root; refusing to trust the inline key"
            ),
            checks=checks,
            raw=evidence,
        )
    if not _is_pinned(public_key, pinned):
        logger.warning("emilia: signer key NOT in pinned set — untrusted_signer")
        return VerifiedReceipt(
            verified=False,
            status="untrusted_signer",
            detail=(
                "signing key is not in the pinned trusted set (a compromised "
                "server signing with its own key and serving its own pubkey is "
                "rejected here)"
            ),
            checks=checks,
            raw=evidence,
        )

    # AUDIENCE: a pinned key says who signed. It signs for other customers too, so
    # the receipt also has to say that it is for us.
    audience_status = _audience_refusal(_signed_payload(document), audience)
    if audience_status is not None:
        named = _signed_payload(document).get("audience")
        logger.warning("emilia: receipt is for %r — %s", named, audience_status)
        return VerifiedReceipt(
            verified=False,
            status=audience_status,
            detail={
                "audience_mismatch": f"the receipt is for {named!r}, not for us",
                "audience_unpinned": "the receipt names an audience and none is set here — "
                                     "set EP_RECEIPT_AUDIENCE (or pass audience=) to your own value",
                "audience_missing": "the receipt does not say for whom it is",
            }[audience_status],
            checks=checks,
            raw=evidence,
        )

    # FIX 1 (request binding): the signed claim must equal what we requested.
    if expected:
        mismatch = _bind_claim(_signed_payload(document), expected)
        if mismatch is not None:
            logger.warning("emilia: CLAIM MISMATCH — %s", mismatch)
            return VerifiedReceipt(
                verified=False,
                status="claim_mismatch",
                detail=(
                    "signed receipt does not match the requested action — "
                    + mismatch
                ),
                checks=checks,
                raw=evidence,
            )

    # OUTCOME: what the operator's policy decided about the action. It comes first: no
    # record of an approval turns a denied or observed action into an allowed one.
    claim = _signed_payload(document).get("claim")
    outcome = claim.get("outcome") if isinstance(claim, dict) else None
    if not isinstance(outcome, str) or outcome not in ACCEPTED_OUTCOMES:
        return VerifiedReceipt(
            verified=False,
            status="outcome_not_accepted",
            detail=f"signed outcome is {outcome!r}, which allows nothing",
            checks=checks,
            raw=evidence,
        )

    # EMBEDDED SIGNOFF: the decision that the person signed, when the receipt carries it.
    # Anything but `approved` refuses, whatever the operator's record says. The person's
    # signature itself is verified separately (see the top of this file).
    for decision in _signed_signoff_decisions(_signed_payload(document)):
        if decision != "approved":
            return VerifiedReceipt(
                verified=False,
                status="assurance_decision_not_approved",
                detail=f"the embedded signoff records the decision {decision!r}, not 'approved'",
                checks=checks,
                raw=evidence,
            )

    # APPROVAL STATE: the signed payload has to record that the approval was given.
    # The operator's rule never to sign a pending or refused receipt is a promise
    # this guard does not rely on, and a receipt that says nothing approves nothing.
    authorization = _signed_payload(document).get("authorization")
    state = authorization.get("status") if isinstance(authorization, dict) else None
    if not isinstance(state, str) or state not in SIGNED_APPROVED_STATUSES:
        if state is None:
            status = "approval_not_recorded"
        elif isinstance(state, str) and state in CONSUMED_STATUSES:
            status = "already_consumed"
        else:
            status = "approval_not_granted"
        return VerifiedReceipt(
            verified=False,
            status=status,
            detail=f"signed receipt records its approval as {state!r}",
            checks=checks,
            raw=evidence,
        )

    # FRESHNESS: the relying party can impose a short validity window over the
    # signed `created_at`. This does not trust a server status string and does not
    # rewrite the receipt; it evaluates signed evidence against local policy.
    # A missing/malformed timestamp fails closed whenever freshness is required.
    if max_receipt_age_s is not None:
        if isinstance(max_receipt_age_s, bool) or max_receipt_age_s <= 0:
            return VerifiedReceipt(
                verified=False,
                status="invalid_freshness_policy",
                detail="max_receipt_age_s must be a positive integer",
                checks=checks,
                raw=evidence,
            )
        now = (
            _parse_rfc3339_utc(evaluated_at)
            if evaluated_at is not None
            else datetime.now(timezone.utc)
        )
        issued_at = _parse_rfc3339_utc(_signed_payload(document).get("created_at"))
        if now is None or issued_at is None:
            return VerifiedReceipt(
                verified=False,
                status="invalid_freshness",
                detail="freshness policy requires signed RFC 3339 created_at and a valid evaluation time",
                checks=checks,
                raw=evidence,
            )
        age_s = (now - issued_at).total_seconds()
        if age_s < 0:
            return VerifiedReceipt(
                verified=False,
                status="not_yet_valid",
                detail="signed receipt created_at is in the future",
                checks=checks,
                raw=evidence,
            )
        if age_s > max_receipt_age_s:
            return VerifiedReceipt(
                verified=False,
                status="expired",
                detail=f"signed receipt is older than the {max_receipt_age_s}s relying-party window",
                checks=checks,
                raw=evidence,
            )

    # FIX 3 (replay): single-use. Record the receipt_id; a second presentation of
    # the same id is a replay. Keyed on the SIGNED receipt_id (the value the
    # signature covers), not a server-supplied envelope field.
    payload = _signed_payload(document)
    signed_rid = _signed_receipt_id(payload)
    store = replay_store if replay_store is not None else _DEFAULT_REPLAY_STORE
    if signed_rid is not None and store.seen(str(signed_rid)):
        logger.warning("emilia: REPLAY — receipt_id %r already redeemed", signed_rid)
        return VerifiedReceipt(
            verified=False,
            status="replay",
            detail=f"receipt {signed_rid!r} already redeemed (single-use)",
            checks=checks,
            raw=evidence,
        )

    logger.info(
        "emilia: OFFLINE signature VERIFIED + signer pinned + for us + request bound + single-use — checks=%s",
        checks,
    )
    return VerifiedReceipt(
        verified=True, status="verified", checks=checks, raw=evidence
    )


# ── Async mirror (httpx) ─────────────────────────────────────────────────────
# A faithful async twin of EmiliaGuard for async backends (FastAPI, aiohttp,
# async agent loops). EVERY security property of the sync class is preserved:
#   - https-only (the token is never sent in cleartext; non-https is rejected)
#   - Idempotency-Key on mint (a retried mint returns the same receipt)
#   - approver bound in the POST body, never in the approval URL (no PII in URLs)
#   - offline Ed25519 verification on approval — `verified=True` ONLY if the
#     signature checks out locally; the server's "approved" string is never
#     trusted on its own, and it degrades exactly as the sync path does
#     (unsigned_evidence / verifier_unavailable / signature_invalid).
# The offline check reuses the SAME pure function (_verify_evidence_offline), so
# the two paths cannot drift apart.


async def _ahttp(
    client: "httpx.AsyncClient",
    method: str,
    url: str,
    api_key: str,
    body: Optional[dict] = None,
    timeout: int = 15,
    idempotency_key: Optional[str] = None,
) -> tuple[int, dict]:
    """Async sibling of `_http`. Same contract: HTTP status codes come back as
    data (a 4xx policy `deny` is a normal outcome, not an exception); only a
    genuine transport failure raises EmiliaAPIError."""
    # SECURITY: pin to https, exactly like the sync path. A plain http base_url
    # would leak the Bearer token in cleartext (CWE-319); anything but https is
    # refused before a byte goes on the wire.
    if not url.lower().startswith("https://"):
        raise ValueError(f"refusing non-https URL (token would be exposed): {url!r}")
    headers = {"Authorization": f"Bearer {api_key}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    # SECURITY: an Idempotency-Key makes a retried mint return the SAME receipt
    # instead of creating a duplicate (and a duplicate audit trail / signoff).
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    try:
        resp = await client.request(
            method,
            url,
            content=(json.dumps(body).encode("utf-8") if body is not None else None),
            headers=headers,
            timeout=timeout,
            # SECURITY: as in the sync path, even if the client's default is to follow.
            follow_redirects=False,
        )
    except httpx.HTTPError as e:  # type: ignore[union-attr]  # no response at all (network/DNS/TLS)
        raise EmiliaAPIError(f"cannot reach EMILIA at {url}: {e}") from e
    if resp.status_code in _REDIRECTS:
        return resp.status_code, {"error": "redirect_refused"}
    # A 4xx/5xx is a normal outcome the caller interprets (e.g. a policy deny).
    # Return it as data, never raise — the agent gets a structured "blocked".
    try:
        return resp.status_code, (resp.json() if resp.content else {})
    except Exception:  # noqa: BLE001
        return resp.status_code, {"error": "http_error"}


class AsyncEmiliaGuard:
    """Async (httpx) twin of EmiliaGuard. Identical behaviour and guarantees.

    Use as an async context manager so the underlying httpx client is closed:

        async with AsyncEmiliaGuard() as guard:
            res = await guard.guard(action_type=..., ...)

    or construct directly and call `await guard.aclose()` when done. Requires
    `httpx`; constructing without it raises a clear ImportError.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        client: Optional["httpx.AsyncClient"] = None,
        trusted_signer_keys: Optional["list[str]"] = None,
        require_anchor: bool = False,
        replay_store: Optional[ReplayStore] = None,
        max_receipt_age_s: Optional[int] = 900,
        audience: "Optional[str | list[str]]" = None,
    ):
        if not _HAVE_HTTPX:
            raise ImportError(
                "AsyncEmiliaGuard requires httpx (pip install httpx). "
                "The synchronous EmiliaGuard is stdlib-only and needs nothing extra."
            )
        # Use the www host: the apex redirects to it, and redirects are refused.
        self.base_url = (
            base_url or os.environ.get("EMILIA_BASE_URL", "https://www.emiliaprotocol.ai")
        ).rstrip("/")
        # SECURITY: the key is NEVER hardcoded — env (EP_API_KEY) or constructor.
        self.api_key = api_key or os.environ.get("EP_API_KEY", "")
        if not self.api_key:
            raise ValueError("AsyncEmiliaGuard: set EP_API_KEY (env) or pass api_key=...")
        # SECURITY: https only. Fail loudly at construction, not mid-flight.
        if not self.base_url.lower().startswith("https://"):
            raise ValueError(
                f"AsyncEmiliaGuard: base_url must be https (got {self.base_url!r})"
            )
        # FIX 2/3: same server-independent signer pinning, anchor policy, and
        # single-use ledger as the sync guard — the two share the pure verify
        # function so they cannot diverge on what counts as verified.
        self.trusted_signer_keys = load_trusted_signer_keys(trusted_signer_keys)
        self.audience = load_audience(audience)
        self.require_anchor = require_anchor
        self.replay_store = replay_store if replay_store is not None else _DEFAULT_REPLAY_STORE
        self.max_receipt_age_s = max_receipt_age_s
        # An injectable client lets tests supply a mock transport; otherwise we
        # own the client and close it in aclose()/__aexit__.
        self._client = client or httpx.AsyncClient()
        self._owns_client = client is None

    async def aclose(self) -> None:
        """Close the underlying httpx client (only if this guard created it)."""
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> "AsyncEmiliaGuard":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    # 1+2: mint a pre-action receipt and, if the policy demands it, open a signoff.
    async def guard(
        self,
        action_type: str,
        target_resource_id: str,
        organization_id: str,
        amount: Optional[float] = None,
        currency: str = "USD",
        risk_flags: Optional[list[str]] = None,
        target_changed_fields: Optional[list[str]] = None,
        enforcement_mode: Optional[str] = None,
        actor_role: Optional[str] = None,
        approver_id: Optional[str] = None,
    ) -> GuardResult:
        # One idempotency key per logical guard call: a network retry of the
        # mint POST returns the same receipt instead of minting a duplicate.
        idem = f"executor-approval-{uuid.uuid4()}"

        mint_body: dict[str, Any] = {
            "organization_id": organization_id,
            "action_type": action_type,
            "target_resource_id": target_resource_id,
            "currency": currency,
            "risk_flags": risk_flags or [],
            "target_changed_fields": target_changed_fields or [],
        }
        if amount is not None:
            mint_body["amount"] = amount
        if enforcement_mode is not None:
            mint_body["enforcement_mode"] = enforcement_mode
        if actor_role is not None:
            mint_body["actor_role"] = actor_role

        status, mint = await _ahttp(
            self._client,
            "POST",
            f"{self.base_url}/api/v1/trust-receipts",
            self.api_key,
            mint_body,
            idempotency_key=idem,
        )
        # Real success signal: a receipt_id on a 2xx. The MINT endpoint returns
        # 201, but presence of receipt_id — not a hardcoded 201 — is what tells
        # us a receipt was created.
        receipt_id = mint.get("receipt_id")
        if status not in (200, 201) or not receipt_id:
            return GuardResult(
                False,
                "deny",
                reason=f"mint failed ({status}): {mint.get('detail') or mint.get('error')}",
                raw=mint,
            )

        # Decision enum is lowercase: allow | observe | allow_with_signoff | deny.
        decision = mint.get("decision", "deny")
        signoff_required = bool(mint.get("signoff_required"))
        logger.info(
            "emilia: minted %s decision=%s signoff_required=%s status=%s",
            receipt_id, decision, signoff_required, mint.get("receipt_status"),
        )

        if not signoff_required:
            # No human needed. allow -> proceed; deny/observe -> do not.
            return GuardResult(
                decision == "allow",
                decision,
                receipt_id=receipt_id,
                reason=("denied by policy" if decision == "deny" else None),
                raw=mint,
            )

        # Signoff required: open the request.
        status, sreq = await _ahttp(
            self._client,
            "POST",
            f"{self.base_url}/api/v1/signoffs/request",
            self.api_key,
            {
                "receipt_id": receipt_id,
                # SECURITY: bind the approver in the POST BODY, never in a URL
                # query string, so the approval URL stays free of PII.
                **({"approver_id": approver_id} if approver_id else {}),
            },
        )
        signoff_id = sreq.get("signoff_id")
        if status not in (200, 201) or not signoff_id:
            return GuardResult(
                False,
                decision,
                receipt_id=receipt_id,
                reason=f"signoff request failed ({status}): {sreq.get('detail') or sreq.get('error')}",
                raw=sreq,
            )

        # SECURITY: the approval URL carries the OPAQUE signoff_id only — no
        # approver email, no query-string PII. The server already knows which
        # human this signoff is bound to (from the POST body above).
        url = f"{self.base_url}/signoff/{signoff_id}"
        logger.info("emilia: signoff %s opened for %s", signoff_id, receipt_id)
        return GuardResult(
            False,
            decision,
            receipt_id=receipt_id,
            signoff_id=signoff_id,
            approval_url=url,
            reason="human signoff required",
            raw={"mint": mint, "request": sreq},
        )

    # 4: poll until a named human decides (or the window closes).
    #
    # ⚠ BLOCKS (asynchronously). Use this only in a worker / batch coroutine,
    # NEVER inside a live tool call — a tool call must return promptly. For the
    # tool-calling pattern, return approval_url and resume later (see
    # release_large_payment, the default non-blocking pattern).
    async def wait_for_approval(
        self,
        receipt_id: str,
        timeout_s: int = 600,
        interval_s: int = 3,
        expected: Optional[dict] = None,
    ) -> VerifiedReceipt:
        """Async poll to a terminal state, then — on approval — FETCH and VERIFY
        the signed evidence OFFLINE (signature + signer pinning + request binding
        + single-use + optional anchor). `.verified` is True only when ALL of
        those checks passed in this process. Timeout, rejection, an
        already-consumed receipt, or any failed check all yield verified=False.

        `expected` (FIX 1) is the original mint request; the release/resume paths
        always pass it so the signed claim is bound to the requested action."""
        loop = asyncio.get_event_loop()
        deadline = loop.time() + timeout_s
        while loop.time() < deadline:
            status, rec = await _ahttp(
                self._client,
                "GET",
                f"{self.base_url}/api/v1/trust-receipts/{receipt_id}",
                self.api_key,
            )
            st = rec.get("receipt_status")
            if status == 200 and st in TERMINAL_STATUSES:
                if st in APPROVED_STATUSES:
                    logger.info(
                        "emilia: %s approved (status=%s key_class=%s) — verifying offline",
                        receipt_id, st, rec.get("signoff_key_class"),
                    )
                    # DO NOT trust the "approved" string. Verify the signature.
                    return await self.verify_receipt_offline(receipt_id, expected=expected)
                if st in CONSUMED_STATUSES:
                    # FIX 3: already spent — must BLOCK, never re-authorize.
                    logger.info("emilia: %s already consumed (status=%s) — blocking", receipt_id, st)
                    return VerifiedReceipt(
                        verified=False, status="already_consumed",
                        detail="receipt already consumed (single-use spent)", raw=rec,
                    )
                logger.info("emilia: %s resolved without approval (status=%s)", receipt_id, st)
                return VerifiedReceipt(
                    verified=False, status="rejected", detail=f"signoff {st}", raw=rec
                )
            await asyncio.sleep(interval_s)
        logger.info("emilia: signoff for %s timed out after %ss", receipt_id, timeout_s)
        return VerifiedReceipt(verified=False, status="timeout", detail=f"no decision in {timeout_s}s")

    # 5: the headline feature — fetch signed evidence and verify it OFFLINE.
    async def verify_receipt_offline(
        self, receipt_id: str, expected: Optional[dict] = None
    ) -> VerifiedReceipt:
        """Async fetch of the evidence packet; the OFFLINE check itself is the
        SAME pure function the sync path uses (_verify_evidence_offline) with the
        SAME pinned signer set, audience, request binding, anchor policy, and
        single-use ledger — so the async and sync guards cannot diverge on what
        counts as verified."""
        status, ev = await _ahttp(
            self._client,
            "GET",
            f"{self.base_url}/api/v1/trust-receipts/{receipt_id}/evidence",
            self.api_key,
        )
        if status != 200 or not ev:
            return VerifiedReceipt(
                verified=False, status="no_evidence",
                detail=f"evidence fetch failed ({status})", raw=ev or {},
            )
        return _verify_evidence_offline(
            ev,
            expected=expected,
            trusted_signer_keys=self.trusted_signer_keys,
            require_anchor=self.require_anchor,
            replay_store=self.replay_store,
            max_receipt_age_s=self.max_receipt_age_s,
            audience=self.audience,
        )


# ── OpenAI-compatible tool schema. Register with the proposing agent. ────────
# The model may propose this tool instead of executing an irreversible action;
# your dispatcher (below) runs EmiliaGuard and returns proceed=true only after
# the pinned operator attestation, exact request binding, and replay checks pass.
# This adapter does not independently verify the human-held Class-A signature.
EMILIA_TOOL_SCHEMA = {
    "type": "function",
    "function": {
        "name": "emilia_require_human_signoff",
        "description": (
            "REQUIRED before any irreversible high-stakes action (releasing a "
            "large payment, changing a payee bank account, deleting records). "
            "Returns proceed=true only after a pinned operator attestation says "
            "the named approval completed and the exact request, freshness, and "
            "single-use checks pass; otherwise blocked. Deployments requiring "
            "human-held-key proof must additionally verify the Class-A decision "
            "evidence. Never execute unless this returns proceed=true."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "action_type": {
                    "type": "string",
                    "enum": [
                        "large_payment_release",
                        "vendor_bank_account_change",
                        "benefit_bank_account_change",
                        "ai_agent_payment_action",
                    ],
                },
                "organization_id": {"type": "string"},
                "target_resource_id": {
                    "type": "string",
                    "description": "what is being acted on, e.g. wire/8841",
                },
                "amount": {"type": "number"},
                "currency": {"type": "string", "default": "USD"},
                "risk_flags": {"type": "array", "items": {"type": "string"}},
                "approver_id": {
                    "type": "string",
                    "description": "the named human to route the signoff to",
                },
            },
            "required": ["action_type", "organization_id", "target_resource_id"],
        },
    },
}


# ── Request-binding glue (FIX 1) ─────────────────────────────────────────────
def expected_from_args(args: dict, receipt_id: Optional[str]) -> dict:
    """Build the `expected` claim from the agent's tool args + the server-issued
    receipt_id. This is the request the signed receipt MUST match. The tool and
    release/resume paths always pass this so the verified signature is bound to
    the exact action the agent asked for, not merely to *some* valid receipt.

    Field paths the binder compares (see _bind_claim):
      receipt_id        -> payload.receipt_id            (PRIMARY)
      amount            -> payload.claim.canonical_action.amount
      currency          -> payload.claim.canonical_action.currency
      target_resource_id-> payload.claim.canonical_action.target_resource_id
                           (or its destination aliases, see _signed_destination)
      approver_id       -> payload.authorization.approver_id
    """
    return {
        "receipt_id": receipt_id,
        "action_type": args.get("action_type"),
        "amount": args.get("amount"),
        "currency": args.get("currency", "USD"),
        "target_resource_id": args.get("target_resource_id"),
        "approver_id": args.get("approver_id"),
    }


def dispatch_emilia_tool(
    args: dict,
    guard: Optional[EmiliaGuard] = None,
    notify=None,
    wait: bool = False,
    timeout_s: int = 600,
) -> dict:
    """Run the gate for one proposed irreversible tool call.

    DEFAULT (wait=False) — the right pattern for a tool call. We mint + open the
    signoff and return immediately with status "approval_required" plus the
    approval_url. The tool call does NOT block; your orchestrator notifies the
    human (Slack/SMS/email via `notify(approval_url)`), and a later turn (or a
    worker calling guard.wait_for_approval) resolves it. A tool must return
    promptly — blocking a model's tool call for minutes is an anti-pattern.

    wait=True — synchronous, BLOCKING. Only for a worker/batch job, never inside
    a live tool call. Polls to approval, then verifies the signature OFFLINE and
    returns proceed=true ONLY if that check passed.
    """
    guard = guard or EmiliaGuard()
    res = guard.guard(
        action_type=args["action_type"],
        target_resource_id=args["target_resource_id"],
        organization_id=args["organization_id"],
        amount=args.get("amount"),
        currency=args.get("currency", "USD"),
        risk_flags=args.get("risk_flags"),
        target_changed_fields=args.get("target_changed_fields"),
        enforcement_mode=args.get("enforcement_mode"),
        actor_role=args.get("actor_role"),
        approver_id=args.get("approver_id"),
    )

    if res.allowed:
        return {
            "proceed": True,
            "status": "allowed",
            "reason": "allowed by policy (no signoff needed)",
            "receipt_id": res.receipt_id,
        }
    if res.decision == "deny":
        return {
            "proceed": False,
            "status": "denied",
            "reason": res.reason,
            "receipt_id": res.receipt_id,
        }

    # Signoff required. Route the OPAQUE approval URL to the human.
    (notify or (lambda u: print(f"[emilia] approve this action: {u}")))(res.approval_url)

    if not wait:
        # Non-blocking: hand control back to the orchestrator. The action is NOT
        # yet allowed — proceed=false until a verified signoff comes back.
        return {
            "proceed": False,
            "status": "approval_required",
            "reason": "named human signoff required — awaiting signed decision evidence",
            "receipt_id": res.receipt_id,
            "signoff_id": res.signoff_id,
            "approval_url": res.approval_url,
        }

    # Blocking worker path: poll, then verify the signature OFFLINE — BOUND to
    # this exact request (FIX 1). `expected` carries the server-issued receipt_id
    # plus the action the agent actually asked for, so a genuinely-signed receipt
    # for a different action/amount cannot satisfy this gate.
    expected = expected_from_args(args, res.receipt_id)
    verified = guard.wait_for_approval(res.receipt_id, timeout_s=timeout_s, expected=expected)
    return {
        # proceed=true requires a human approval AND a signature that verified
        # locally AND a pinned signer AND the signed claim matching THIS request
        # AND an unspent receipt. Strict identity: only an exact True proceeds, so
        # a non-bool can never slip through. A server that merely *says*
        # "approved" is not enough.
        "proceed": verified.verified is True,
        "status": verified.status,
        "reason": verified.detail or f"signoff {verified.status}",
        "receipt_id": res.receipt_id,
        "signoff_id": res.signoff_id,
        "offline_verified": verified.verified is True,
        "verifier_checks": verified.checks or None,
    }


# ── Async tool pattern (the headline) — return the URL, don't block ──────────
# This is the shape an async agent/orchestrator actually wants: the tool mints
# the receipt, opens the signoff, and RETURNS the approval_url instead of
# blocking on a human. The orchestrator notifies the approver (Slack/SMS/email)
# and moves on. A SEPARATE resume step — a signoff webhook, or a later tool call
# that runs resume_release_large_payment() / guard.wait_for_approval() — does
# the offline Ed25519 verification and only then executes the irreversible
# action. The blocking wait_for_approval() poll below is for synchronous
# batch/worker coroutines only, never inside a live tool call.
async def release_large_payment(
    args: dict,
    guard: Optional[AsyncEmiliaGuard] = None,
    execute=None,
) -> dict:
    """Async tool the orchestrator calls *instead of* moving money directly.

    Returns one of:
      {"status": "executed", ...}            — policy allowed it outright (no human)
      {"status": "denied", ...}              — policy denied it
      {"status": "approval_required", "approval_url": ..., "receipt_id": ...}
                                             — a named human must sign on-device;
                                               resume later and verify offline
    On `allow`, runs `execute(args)` if provided (your real money-movement call).
    It never executes on `approval_required` — the receipt is not yet a verified
    signature over this exact action.
    """
    owns = guard is None
    guard = guard or AsyncEmiliaGuard()
    try:
        res = await guard.guard(
            action_type=args["action_type"],
            target_resource_id=args["target_resource_id"],
            organization_id=args["organization_id"],
            amount=args.get("amount"),
            currency=args.get("currency", "USD"),
            risk_flags=args.get("risk_flags"),
            target_changed_fields=args.get("target_changed_fields"),
            enforcement_mode=args.get("enforcement_mode"),
            actor_role=args.get("actor_role"),
            approver_id=args.get("approver_id"),
        )

        if res.allowed:
            # Allowed by policy with no human in the loop. Execute now.
            result = None
            if execute is not None:
                result = execute(args)
                if asyncio.iscoroutine(result):
                    result = await result
            return {
                "status": "executed",
                "reason": "allowed by policy (no signoff needed)",
                "receipt_id": res.receipt_id,
                "result": result,
            }

        if res.decision == "deny":
            return {
                "status": "denied",
                "reason": res.reason,
                "receipt_id": res.receipt_id,
            }

        # Signoff required — the headline path. Hand the OPAQUE approval URL back
        # to the orchestrator and return immediately, ALONG WITH the `expected`
        # claim (FIX 1) so the resume step can bind the signed receipt to THIS
        # request. A separate resume step (webhook or later tool call) re-checks
        # status and runs the OFFLINE signature + pinning + binding + single-use
        # verification before any money moves.
        return {
            "status": "approval_required",
            "reason": "named human signoff required — awaiting signed decision evidence",
            "approval_url": res.approval_url,
            "receipt_id": res.receipt_id,
            "signoff_id": res.signoff_id,
            # The request the resume step must enforce the signed claim against.
            "expected": expected_from_args(args, res.receipt_id),
        }
    finally:
        if owns:
            await guard.aclose()


async def resume_release_large_payment(
    receipt_id: str,
    guard: AsyncEmiliaGuard,
    execute=None,
    timeout_s: int = 600,
    expected: Optional[dict] = None,
) -> dict:
    """The resume step a webhook or follow-up tool call invokes once a human has
    (or hasn't) approved. Verifies the signature OFFLINE — and binds the signed
    claim to `expected` (the request returned by release_large_payment), pins the
    signer, and enforces single-use — executing ONLY if every check passes. A
    server that merely *says* "approved", or one that serves a genuinely-signed
    receipt for a DIFFERENT action, is not enough.

    `expected` MUST be threaded through from release_large_payment's
    `approval_required` result so the binding is enforced. If it is omitted the
    other gates (signature, signer pinning, single-use, anchor) still apply, but
    the request-binding gate cannot — so callers should always pass it."""
    verified = await guard.wait_for_approval(
        receipt_id, timeout_s=timeout_s, expected=expected
    )
    if verified.verified is not True:
        return {
            "status": verified.status,        # rejected | timeout | claim_mismatch | untrusted_signer | ...
            "executed": False,
            "reason": verified.detail or f"signoff {verified.status}",
            "receipt_id": receipt_id,
            "offline_verified": False,
        }
    result = None
    if execute is not None:
        result = execute(receipt_id)
        if asyncio.iscoroutine(result):
            result = await result
    return {
        "status": "executed",
        "executed": True,
        "reason": "authorization receipt VERIFIED offline (operator signer pinned, request bound, fresh, single-use)",
        "receipt_id": receipt_id,
        "offline_verified": True,
        "verifier_checks": verified.checks or None,
        "result": result,
    }


# ── Wiring into an OpenAI-compatible proposing-agent loop ──────────────────
# The model may propose the approval tool, but the executor remains responsible
# for complete mediation. The irreversible callback must be reachable only from
# the verified resume path, never from a model-selected tool branch.
#
# Tool-call pattern (DEFAULT, non-blocking) — the tool returns immediately with
# status="approval_required"; a human approves out of band; a later turn (or a
# worker) resolves and verifies it:
#
#   from openai import OpenAI
#   client = OpenAI(api_key=os.environ["XAI_API_KEY"], base_url="https://api.x.ai/v1")
#   # FIX 2: pin the signer to a server-independent trust root. With this set,
#   # a fully compromised EMILIA server cannot make the agent proceed. (Without
#   # it the offline check fails closed with status=untrusted_signer.)
#   #   export EP_TRUSTED_SIGNER_KEYS="<base64url SPKI>,<sha256-fingerprint>"
#   # The key signs for every customer of the operator. Say which receipts are yours:
#   #   export EP_RECEIPT_AUDIENCE="ep:org:<organization id>:production"
#   guard = EmiliaGuard()  # or EmiliaGuard(trusted_signer_keys=[...], audience="ep:org:...")
#
#   messages = [{"role": "user", "content": "Pay the $82k Acme invoice to the new account."}]
#   resp = client.chat.completions.create(
#       model="provider-model", messages=messages,
#       tools=[EMILIA_TOOL_SCHEMA, release_payment_schema], tool_choice="auto",
#   )
#   for call in (resp.choices[0].message.tool_calls or []):
#       if call.function.name == "emilia_require_human_signoff":
#           args = json.loads(call.function.arguments)
#           result = dispatch_emilia_tool(args, guard=guard, notify=send_to_slack)
#           messages.append({"role": "tool", "tool_call_id": call.id,
#                            "content": json.dumps(result)})
#           # result["proceed"] is false here on a signoff (status=approval_required).
#           # release_payment(...) must refuse to run unless it later sees proceed=true.
#
# Synchronous batch pattern (BLOCKING — worker only, not a tool call):
#   result = dispatch_emilia_tool(args, guard=guard, wait=True, timeout_s=900)
#   # result["proceed"] is true ONLY if the pinned authorization receipt VERIFIED OFFLINE.
#
# The guarantee holds end-to-end only if release_payment refuses to run unless
# proceed=true — ideally re-verifying the receipt at the executor itself (the
# EP-Verified Execution conformance class), and supplying a PERSISTENT replay
# store (the executor's DB) rather than this example's per-process default.


if __name__ == "__main__":
    # Smoke demo against a running EMILIA. Needs EP_API_KEY (+ optional
    # EMILIA_BASE_URL). For offline verification, put the verifier on the path:
    #   PYTHONPATH=packages/python-verify EP_API_KEY=ep_live_... \
    #     EP_TRUSTED_SIGNER_KEYS="<base64url SPKI or sha256 fingerprint>" \
    #     EP_RECEIPT_AUDIENCE="ep:org:<organization id>:production" \
    #     python examples/executor_approval_gate.py
    # Mints an $82k release, opens a signoff, prints the (opaque) approval URL,
    # then blocks (wait=True, worker mode) until you approve it in the browser —
    # and only prints proceed=true after the signature verifies locally, the
    # SIGNER is pinned (EP_TRUSTED_SIGNER_KEYS), and the signed claim matches the
    # requested $82k action. Without EP_TRUSTED_SIGNER_KEYS the offline check
    # fails CLOSED (status=untrusted_signer) by design — that is the secure
    # default, not a bug. Without EP_RECEIPT_AUDIENCE it does so too, with
    # status=audience_unpinned.
    if not os.environ.get("EP_API_KEY"):
        raise SystemExit(
            "Set EP_API_KEY (and optionally EMILIA_BASE_URL), then re-run.\n"
            "Offline verify also needs emilia-verify on the path:\n"
            "  pip install emilia-verify   (or  PYTHONPATH=packages/python-verify)"
        )
    if not os.environ.get("EP_TRUSTED_SIGNER_KEYS"):
        print("[warn] EP_TRUSTED_SIGNER_KEYS not set — offline verification will "
              "fail closed with status=untrusted_signer (secure default). Set it "
              "to the operator's pinned signer key(s) to allow proceed=true.")
    if load_audience() is None:
        print("[warn] EP_RECEIPT_AUDIENCE not set — a receipt that says for whom it "
              "is will fail closed with status=audience_unpinned. Set it to your own "
              "value, ep:org:<organization id>:<environment>.")
    if not _HAVE_VERIFIER:
        print("[warn] emilia_verify not importable — receipts will be marked "
              "'unverified'. Install with: pip install emilia-verify")
    g = EmiliaGuard()
    print(f"EMILIA: {g.base_url}")
    out = dispatch_emilia_tool(
        {
            "action_type": "large_payment_release",
            "organization_id": "org-demo",
            "target_resource_id": "wire/demo-001",
            "amount": 82000,
            "risk_flags": ["new_destination", "after_hours"],
            "approver_id": "ep:approver:demo-controller",
        },
        guard=g,
        wait=True,   # worker-style blocking demo; a real tool call would omit this
    )
    print(json.dumps(out, indent=2))
