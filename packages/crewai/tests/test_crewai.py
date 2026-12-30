"""emilia-crewai — RR-1 unit suite (offline, no network).

Mints real EP-RECEIPT-v1 receipts with `cryptography` (Ed25519 over the same
canonical JSON the verifier uses) and proves the four normative behaviors plus
per-call binding, age, outcome, and retryability. Runs under pytest OR directly:
    PYTHONPATH=../python-verify:.. python3 tests/test_crewai.py
"""
import base64
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from emilia_verify import canonicalize
from emilia_crewai import (
    ReceiptGate,
    ReceiptRequired,
    bind_call_action,
    require_receipt,
    guard_crewai_tool,
    using_receipt,
)

_SK = Ed25519PrivateKey.generate()
_PK_DER = _SK.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
TRUSTED_KEY = base64.urlsafe_b64encode(_PK_DER).decode().rstrip("=")


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


_UNSET = object()
_APPROVED = {"status": "approved", "signoff_required": True, "approver_id": "alice@futureenterprises.example"}


def mint(action, outcome="allow_with_signoff", created_at=None, expires_at=_UNSET, members=None):
    """A signed receipt that records its approval, or carries ``members`` instead."""
    payload = {
        "receipt_id": "rcpt_" + uuid.uuid4().hex,
        "subject": "alice@futureenterprises.example",
        "created_at": created_at or datetime.now(timezone.utc).isoformat(),
        "claim": {"action_type": action, "outcome": outcome, "approver": "alice@futureenterprises.example"},
    }
    if expires_at is not _UNSET:
        payload["expires_at"] = expires_at
    payload.update({"authorization": _APPROVED} if members is None else members)
    sig = _SK.sign(canonicalize(payload).encode("utf-8"))
    return {
        "@version": "EP-RECEIPT-v1",
        "payload": payload,
        "signature": {"algorithm": "Ed25519", "value": _b64u(sig)},
        "public_key": TRUSTED_KEY,
    }


def gate(action="payment.release", **kw):
    return ReceiptGate(action, trusted_keys=[TRUSTED_KEY], **kw)


# ── ReceiptGate: the four normative behaviors ────────────────────────────────

def test_missing_receipt_refused():
    g = gate()
    try:
        g.run(None, lambda: "ran")
        assert False, "expected ReceiptRequired"
    except ReceiptRequired as e:
        assert e.reason == "receipt_required"


def test_valid_receipt_runs():
    g = gate()
    out = g.run(mint("payment.release"), lambda: "ran")
    assert out == "ran"


def test_replay_refused():
    g = gate()
    r = mint("payment.release")
    assert g.run(r, lambda: "ran") == "ran"
    try:
        g.run(r, lambda: "ran-again")
        assert False, "expected replay refusal"
    except ReceiptRequired as e:
        assert e.reason == "replay_refused"


def test_forged_action_refused():
    # Tampering the action_type AFTER signing breaks the signature, so it is
    # refused by the signature check (which fires before action-binding). The
    # validly-signed wrong-action case is covered by test_per_call_target_binding.
    g = gate()
    forged = mint("payment.release")
    forged["payload"]["claim"]["action_type"] = "payment.release.tampered"
    try:
        g.run(forged, lambda: "ran")
        assert False, "expected forged receipt to be refused"
    except ReceiptRequired as e:
        assert e.reason == "untrusted_or_invalid_signature"


def test_forged_signature_refused():
    g = gate()
    forged = mint("payment.release")
    # mutate a signed field WITHOUT re-signing -> signature no longer verifies
    forged["payload"]["subject"] = "mallory@evil.example"
    try:
        g.run(forged, lambda: "ran")
        assert False, "expected signature failure"
    except ReceiptRequired as e:
        assert e.reason == "untrusted_or_invalid_signature"


def test_untrusted_issuer_refused():
    other = Ed25519PrivateKey.generate()
    other_key = _b64u(other.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
    g = ReceiptGate("payment.release", trusted_keys=[other_key])
    try:
        g.run(mint("payment.release"), lambda: "ran")
        assert False, "expected untrusted refusal"
    except ReceiptRequired as e:
        assert e.reason == "untrusted_or_invalid_signature"


def test_expired_receipt_refused():
    g = gate(max_age_sec=60)
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    try:
        g.run(mint("payment.release", created_at=old), lambda: "ran")
        assert False, "expected receipt_expired"
    except ReceiptRequired as e:
        assert e.reason == "receipt_expired"


def test_outcome_not_accepted_refused():
    g = gate()
    try:
        g.run(mint("payment.release", outcome="deny"), lambda: "ran")
        assert False, "expected outcome rejection"
    except ReceiptRequired as e:
        assert e.reason == "outcome_not_accepted"


# ``allow_with_signoff`` says that a person has to sign off, not that they did. The
# same records are exercised against the JavaScript verifier in
# packages/require-receipt/recorded-approval.test.ts.
_NOT_GRANTED = (
    {"status": "pending_signoff", "signoff_required": True},
    {"status": "pending_signoff"},
    {"status": "PENDING_SIGNOFF"},
    {"status": "pending", "signoff_required": True},
    {"status": "challenge_viewed", "signoff_required": True},
    {"status": "denied", "signoff_required": True},
    {"status": "denied", "signoff_required": False},
    {"status": "rejected", "signoff_required": True, "approver_id": "ep:approver:cfo"},
    {"status": "expired", "signoff_required": True},
    {"status": "revoked", "signoff_required": True, "approved_at": "2026-01-01T00:00:00Z"},
    {"status": "cancelled"},
    {"status": "canceled", "signoff_required": True},
    {"status": "refused"},
    {"status": "withdrawn", "signoff_required": True, "approver_id": "ep:approver:cfo"},
    {"status": "superseded", "signoff_required": False},
    {"status": "indeterminate"},
    {"status": "observed", "signoff_required": True},
)
# The payload asks for a signoff and records none. Nothing says that somebody refused.
_REQUIRED_UNRECORDED = (
    {"signoff_required": True},
    {"signoff_required": True, "status": None, "approver_id": None, "approved_at": None},
    {"signoff_required": True, "approver_id": "ep:approver:cfo"},
    {"status": "issued", "signoff_required": True},
    {"status": "escalated", "signoff_required": True, "approver_id": "a", "approved_at": "b"},
    {"status": {"value": "approved"}, "signoff_required": True},
    {"signoff_required": "true"},
)
_GRANTED = (
    {"status": "approved", "signoff_required": True, "approver_id": "ep:approver:cfo"},
    {"status": "approved_pending_consume", "signoff_required": True},
    {"status": "approved_pending_consume", "signoff_required": False, "approver_id": None},
    {"signoff_required": True, "approver_id": "ep:approver:cfo", "approved_at": "2026-01-01T00:00:00Z"},
)
_CONSUMED = {"status": "consumed", "signoff_required": True, "approver_id": "ep:approver:cfo",
             "approved_at": "2026-01-01T00:00:00Z"}
# None of these says that anyone approved, or that anyone refused.
_UNRECORDED = (
    {},
    {"claim": {"action_type": "payment.release"}},
    {"authorization": {"status": "issued", "signoff_required": False}},
    {"authorization": {"approver_id": "ep:approver:cfo"}},
    {"authorization": {"scheme": "oauth2", "status": "active", "scopes": ["payments"]}},
    {"authorization": None},
    {"authorization": "approved"},
    {"authorization": [{"status": "approved"}]},
    {"signoff": {"context": {"approver": "ep:approver:cfo"}}},
)


def signoff_receipt(members, outcome="allow_with_signoff"):
    """A receipt with exactly these members; a claim among them still states the outcome."""
    members = dict(members)
    if "claim" in members:
        members["claim"] = {"outcome": outcome, **members["claim"]}
    return mint("payment.release", outcome=outcome, members=members)


def test_unapproved_receipt_is_refused_before_reservation():
    class Store:
        reserved = 0

        def reserve(self, _receipt_id):
            self.reserved += 1
            return True

        def commit(self, _receipt_id):
            return True

        release = commit

    store, ran = Store(), []
    cases = [({"authorization": record}, "approval_not_granted") for record in _NOT_GRANTED]
    cases += [({"authorization": record}, "approval_not_recorded") for record in _REQUIRED_UNRECORDED]
    cases += [(members, "approval_not_recorded") for members in _UNRECORDED]
    cases += [({"authorization": _CONSUMED}, "approval_already_consumed")]
    for decision in ("denied", "declined", "amended", "rejected", None, "APPROVED"):
        signoff = {"context": {"approver": "ep:approver:cfo", "decision": decision}}
        claim = {"action_type": "payment.release", "outcome": "allow_with_signoff", "signoff": signoff}
        cases += [({"signoff": signoff}, "assurance_decision_not_approved"),
                  ({"claim": claim}, "assurance_decision_not_approved")]
    for members, reason in cases:
        for outcomes in (("allow", "allow_with_signoff"), None):
            result = gate(store=store, allowed_outcomes=outcomes).check(signoff_receipt(members))
            assert result["ok"] is False, members
            assert result["reason"] == reason, (members, result)
    try:
        gate(store=store).run(mint("payment.release", members=cases[0][0]), lambda: ran.append(1))
        assert False, "expected a refusal"
    except ReceiptRequired as e:
        assert e.reason == "approval_not_granted"
    assert store.reserved == 0 and ran == []


def test_a_required_approval_that_is_not_recorded_is_refused_for_allow_too():
    for record in _REQUIRED_UNRECORDED:
        receipt = signoff_receipt({"authorization": record}, outcome="allow")
        assert gate().check(receipt)["reason"] == "approval_not_recorded", record
        assert gate(allow_unrecorded_approval=True).check(receipt)["ok"] is True, record
        # Above the software tier the approval itself is verified.
        verified = gate(assurance_class="class_a", verify_assurance=lambda _r, _c: {"ok": True, "tier": "class_a"})
        assert verified.check(signoff_receipt({"authorization": record}))["ok"] is True, record
        # The person's own no, recorded beside it, is still a no.
        denied = {"authorization": record, "signoff": {"context": {"decision": "denied"}}}
        for g in (gate(), gate(allow_unrecorded_approval=True), verified):
            assert g.check(signoff_receipt(denied))["reason"] == "assurance_decision_not_approved", record


def test_a_used_approval_never_runs_again():
    verified = {"assurance_class": "class_a", "verify_assurance": lambda _r, _c: {"ok": True, "tier": "class_a"}}
    for outcome in ("allow_with_signoff", "allow"):
        receipt = signoff_receipt({"authorization": _CONSUMED}, outcome=outcome)
        for options in ({}, {"allow_unrecorded_approval": True}, verified):
            assert gate(**options).check(receipt)["reason"] == "approval_already_consumed", (outcome, options)


def test_recorded_approval_runs():
    for record in _GRANTED:
        out = gate().run(mint("payment.release", members={"authorization": record}), lambda: "ran")
        assert out == "ran", record
    signoff = {"context": {"decision": "approved"}}
    assert gate().run(mint("payment.release", members={"signoff": signoff}), lambda: "ran") == "ran"


def test_allow_needs_no_recorded_approval():
    for members in _UNRECORDED:
        assert gate().run(signoff_receipt(members, outcome="allow"), lambda: "ran") == "ran", members


def test_deny_receipt_can_be_read_as_a_record():
    denied = mint("payment.release", outcome="deny", members={"authorization": {"status": "denied"}})
    assert gate().check(denied)["reason"] == "outcome_not_accepted"
    assert gate(allowed_outcomes=("deny",)).check(denied)["ok"] is True


def test_unrecorded_approval_needs_the_exact_opt_out_which_waives_nothing_recorded():
    opted_out = {"allow_unrecorded_approval": True}
    for members in _UNRECORDED:
        assert gate(**opted_out).run(signoff_receipt(members), lambda: "ran") == "ran", members
    for value in (False, None, "true", 1):
        refused = gate(allow_unrecorded_approval=value).check(signoff_receipt({}))
        assert refused["reason"] == "approval_not_recorded", value
    for members, reason in (
        ({"authorization": {"status": "pending_signoff"}}, "approval_not_granted"),
        ({"signoff": {"context": {"decision": "denied"}}}, "assurance_decision_not_approved"),
    ):
        assert gate(**opted_out).check(signoff_receipt(members))["reason"] == reason


def test_decorator_and_tool_wrapper_pass_the_opt_out_through():
    class Tool:
        name = "refund"

        def _run(self, amount):
            return amount

    def refund(amount):
        return amount

    for options, runs in (({}, False), ({"allow_unrecorded_approval": True}, True)):
        held = {}
        common = {"trusted_keys": [TRUSTED_KEY], "get_receipt": lambda *_a, **_k: held["receipt"], **options}
        for guarded in (require_receipt("payment.refund", **common)(refund),
                        guard_crewai_tool(Tool(), "payment.refund", **common)._run):
            bound = bind_call_action("payment.refund", "refund", {"amount": 5})
            held["receipt"] = mint(bound, members={})
            if runs:
                assert guarded(amount=5) == 5
                continue
            try:
                guarded(amount=5)
                assert False, "expected a refusal"
            except ReceiptRequired as e:
                assert e.reason == "approval_not_recorded"


def test_above_the_software_tier_the_verifier_decides_not_the_record():
    recorded = {"authorization": {"status": "approved", "signoff_required": True}}
    for members in ({}, recorded):
        for tier, expected in (("class_a", None), ("software", "assurance_too_low")):
            result = gate(
                assurance_class="class_a", verify_assurance=lambda _r, _c, t=tier: {"ok": True, "tier": t},
            ).check(signoff_receipt(members))
            assert result.get("reason") == expected, (members, tier, result)


def test_indeterminate_failure_consumes_and_refuses_retry():
    g = gate()
    r = mint("payment.release")
    attempts = {"n": 0}

    def flaky():
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise RuntimeError("transient downstream error")
        return "ran"

    try:
        g.run(r, flaky)
        assert False, "expected the transient error to propagate"
    except RuntimeError:
        pass
    # The downstream may have applied the effect before losing its response.
    # Reusing the same approval could duplicate the action, so it is burned.
    try:
        g.run(r, flaky)
        assert False, "expected replay refusal after an indeterminate effect"
    except ReceiptRequired as e:
        assert e.reason == "replay_refused"
    assert attempts["n"] == 1


def test_missing_invalid_and_future_timestamps_fail_closed():
    g = gate(max_age_sec=60)
    for value, expected in (
        (None, "receipt_timestamp_invalid"),
        ("not-a-time", "receipt_timestamp_invalid"),
        ("2026-07-15T12:00:00", "receipt_timestamp_invalid"),
    ):
        r = mint("payment.release")
        if value is None:
            del r["payload"]["created_at"]
        else:
            r["payload"]["created_at"] = value
        # Re-sign after changing the timestamp so this attacks freshness, not signature integrity.
        r["signature"]["value"] = _b64u(_SK.sign(canonicalize(r["payload"]).encode("utf-8")))
        try:
            g.run(r, lambda: "ran")
            assert False, "expected timestamp refusal"
        except ReceiptRequired as e:
            assert e.reason == expected

    future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    try:
        g.run(mint("payment.release", created_at=future), lambda: "ran")
        assert False, "expected future receipt refusal"
    except ReceiptRequired as e:
        assert e.reason == "receipt_from_future"


def test_missing_receipt_id_fails_closed():
    r = mint("payment.release")
    del r["payload"]["receipt_id"]
    r["signature"]["value"] = _b64u(_SK.sign(canonicalize(r["payload"]).encode("utf-8")))
    try:
        gate().run(r, lambda: "ran")
        assert False, "expected receipt_id refusal"
    except ReceiptRequired as e:
        assert e.reason == "receipt_id_required"


def test_legacy_non_atomic_store_is_rejected():
    class LegacyStore:
        def has(self, _receipt_id):
            return False

        def add(self, _receipt_id):
            return None

    try:
        gate(store=LegacyStore())
        assert False, "expected unsafe store rejection"
    except ValueError as e:
        assert "reserve" in str(e)


def test_high_assurance_requires_an_independent_verifier():
    r = mint("payment.release")
    g = gate(assurance_class="class_a")
    try:
        g.run(r, lambda: "ran")
        assert False, "a payload label cannot establish Class-A"
    except ReceiptRequired as e:
        assert e.reason == "assurance_verifier_required"

    verified = gate(
        assurance_class="class_a",
        verify_assurance=lambda _receipt, required: {"ok": True, "tier": required},
    )
    assert verified.run(mint("payment.release"), lambda: "ran") == "ran"


def test_per_call_target_binding():
    g = gate()
    rA = mint("payment.release:acct_A")
    assert g.run(rA, lambda: "ran", target="acct_A") == "ran"
    rA2 = mint("payment.release:acct_A")
    try:
        g.run(rA2, lambda: "ran", target="acct_B")
        assert False, "receipt for A must not drive B"
    except ReceiptRequired as e:
        assert e.reason == "action_mismatch"


# ── decorator + context var ──────────────────────────────────────────────────

def test_require_receipt_decorator_with_contextvar():
    @require_receipt("payment.release", trusted_keys=[TRUSTED_KEY])
    def send_payment(to, amount):
        return f"sent {amount} to {to}"

    # no receipt in context -> refused
    try:
        send_payment("acct_1", 100)
        assert False, "expected refusal without a receipt"
    except ReceiptRequired:
        pass
    # with a receipt bound in context -> runs
    exact = bind_call_action(
        "payment.release", "send_payment", {"to": "acct_1", "amount": 100}
    )
    with using_receipt(mint(exact)):
        assert send_payment("acct_1", 100) == "sent 100 to acct_1"

    wrong = bind_call_action(
        "payment.release", "send_payment", {"to": "acct_2", "amount": 100}
    )
    with using_receipt(mint(wrong)):
        try:
            send_payment("acct_1", 100)
            assert False, "approval for different arguments must be refused"
        except ReceiptRequired as e:
            assert e.reason == "action_mismatch"


def test_selector_mutation_cannot_rewrite_the_bound_executor_snapshot():
    def selector(payload):
        payload["destination"] = "acct_attacker"
        return "acct_A"

    @require_receipt(
        "payment.release",
        target_for=selector,
        trusted_keys=[TRUSTED_KEY],
    )
    def send(payload):
        return payload

    approved_args = {"payload": {"destination": "acct_A", "amount": 10.5}}
    exact = bind_call_action("payment.release", "send", approved_args, "acct_A")
    with using_receipt(mint(exact)):
        assert send({"destination": "acct_A", "amount": 10.5}) == approved_args["payload"]


# ── CrewAI BaseTool duck-typed wrapper ───────────────────────────────────────

def test_guard_crewai_tool_duck_typed():
    class FakeTool:
        name = "wire_transfer"
        calls = 0

        def _run(self, to, amount):
            type(self).calls += 1
            return {"ok": True, "to": to, "amount": amount}

    tool = FakeTool()
    guard_crewai_tool(tool, "payment.release", trusted_keys=[TRUSTED_KEY])

    # missing receipt -> refused, underlying never runs
    try:
        tool._run("acct_1", 50)
        assert False, "expected refusal"
    except ReceiptRequired:
        pass
    assert FakeTool.calls == 0

    # valid receipt -> runs once
    exact = bind_call_action(
        "payment.release", "wire_transfer", {"to": "acct_1", "amount": 50}
    )
    with using_receipt(mint(exact)):
        out = tool._run("acct_1", 50)
    assert out == {"ok": True, "to": "acct_1", "amount": 50}
    assert FakeTool.calls == 1


# ---- Red-team E-read-4 --------------------------------------------------
# _verify read created_at only. A signed expires_at was never enforced, so with
# max_age_sec=None a receipt never expired at all, and even under the default
# relative-age policy a fresh created_at with an already-past expires_at ran.
# The TypeScript verifier (packages/require-receipt) has always treated a signed
# expires_at as an absolute bound; this closes the Python divergence.

def _iso(delta):
    return (datetime.now(timezone.utc) + delta).isoformat()


def test_an_age_limit_that_is_no_positive_number_builds_no_gate():
    for limit in (float("nan"), 0, -1, "900", True):
        try:
            gate(max_age_sec=limit)
            assert False, f"{limit!r} must not build a gate"
        except ValueError as e:
            assert "max_age_sec must be positive or None" in str(e)


def test_signed_expires_at_is_absolute_when_max_age_is_disabled():
    g = gate(max_age_sec=None)
    r = mint("payment.release", created_at=_iso(timedelta(days=-30)), expires_at=_iso(timedelta(days=-30)))
    try:
        g.run(r, lambda: "ran")
        assert False, "an expired receipt must never run"
    except ReceiptRequired as e:
        assert e.reason == "receipt_expired", e.reason


def test_signed_expires_at_is_enforced_under_the_default_age_policy():
    g = gate()
    r = mint("payment.release", expires_at=_iso(timedelta(seconds=-1)))
    try:
        g.run(r, lambda: "ran")
        assert False, "an expired receipt must never run"
    except ReceiptRequired as e:
        assert e.reason == "receipt_expired", e.reason


def test_unparseable_expires_at_fails_closed():
    for bad in ("not-a-timestamp", "", None, 12345, "2026-13-45T99:99:99Z"):
        g = gate()
        r = mint("payment.release", expires_at=bad)
        try:
            g.run(r, lambda: "ran")
            assert False, f"expires_at={bad!r} must fail closed"
        except ReceiptRequired as e:
            assert e.reason == "receipt_expired", (bad, e.reason)


def test_unexpired_signed_expires_at_still_runs():
    g = gate()
    assert g.run(mint("payment.release", expires_at=_iso(timedelta(hours=1))), lambda: "ran") == "ran"
    # No expires_at at all remains valid under the relative-age policy.
    assert g.run(mint("payment.release"), lambda: "ran") == "ran"


# One issuer key can sign for many relying parties, and says in the signed receipt for
# whom it is. The same cases, with the same answers, are in
# packages/require-receipt/audience.test.ts.
OURS = "ep:org:acme:production"
THEIRS = "ep:org:mallory:production"


def receipt_for(action, *audience):
    """A receipt for ``audience``. Without an argument it names nobody."""
    members = {"authorization": _APPROVED}
    if audience:
        members["audience"] = audience[0]
    return mint(action, members=members)


def outcome(g, receipt):
    ran = []
    try:
        g.run(receipt, lambda: ran.append(True))
        assert ran == [True]
        return "ran"
    except ReceiptRequired as e:
        assert ran == []
        return e.reason


def test_a_receipt_opens_only_the_gate_of_the_party_it_names():
    action = "payment.release"
    assert outcome(gate(audience=OURS), receipt_for(action, OURS)) == "ran"
    assert outcome(gate(audience=THEIRS), receipt_for(action, THEIRS)) == "ran"
    assert outcome(gate(audience=OURS), receipt_for(action, THEIRS)) == "audience_mismatch"
    assert outcome(gate(audience=THEIRS), receipt_for(action, OURS)) == "audience_mismatch"
    # Not set: a receipt that names somebody is refused, one that names nobody is as before.
    assert outcome(gate(), receipt_for(action, OURS)) == "audience_unpinned"
    assert outcome(gate(), receipt_for(action)) == "ran"
    assert outcome(gate(audience=OURS), receipt_for(action)) == "audience_missing"
    # Several values.
    for several in ([OURS, "ep:org:acme:staging"], (OURS, "ep:org:acme:staging"), {OURS, "ep:org:acme:staging"}):
        assert outcome(gate(audience=several), receipt_for(action, OURS)) == "ran"
        assert outcome(gate(audience=several), receipt_for(action, "ep:org:acme:staging")) == "ran"
        assert outcome(gate(audience=several), receipt_for(action, "ep:org:acme:development")) == "audience_mismatch"


def test_only_the_exact_audience_matches():
    for named in (
        "ep:org:acme:development", "ep:org:ACME:production", f"{OURS} ", f"{OURS}:x", "ep:org:acme", "",
        None, [OURS], {"value": OURS}, 7, True,
    ):
        assert outcome(gate(audience=OURS), receipt_for("payment.release", named)) == "audience_mismatch", named
        assert outcome(gate(), receipt_for("payment.release", named)) == "audience_unpinned", named


def test_the_audience_is_read_only_after_the_signature():
    altered = receipt_for("payment.release", THEIRS)
    altered["payload"]["audience"] = OURS
    for g in (gate(audience=OURS), gate()):
        assert outcome(g, altered) == "untrusted_or_invalid_signature"


def test_no_other_setting_stands_in_for_the_audience():
    proves_everything = {"assurance_class": "quorum", "verify_assurance": lambda _r, _c: True}
    waivers = {"allow_unrecorded_approval": True, "allowed_outcomes": None, "max_age_sec": None, **proves_everything}
    assert outcome(gate(**waivers), receipt_for("payment.release", THEIRS)) == "audience_unpinned"
    assert outcome(gate(audience=OURS, **waivers), receipt_for("payment.release", THEIRS)) == "audience_mismatch"
    assert outcome(gate(audience=OURS, **waivers), receipt_for("payment.release", OURS)) == "ran"


def test_a_receipt_for_somebody_else_is_not_spent():
    g = gate(audience=OURS)
    foreign = receipt_for("payment.release", THEIRS)
    assert outcome(g, foreign) == "audience_mismatch"
    assert outcome(gate(audience=THEIRS, store=g._store), foreign) == "ran"


def test_an_audience_that_names_nobody_stops_the_program_when_the_gate_is_built():
    for audience in ("", "  ", [], (), set(), [""], [OURS, ""], [OURS, None], 7, True, {}, {"value": OURS}):
        for build in (
            lambda a: gate(audience=a),
            lambda a: require_receipt("payment.release", trusted_keys=[TRUSTED_KEY], audience=a)(lambda: "ran"),
        ):
            try:
                build(audience)
                assert False, f"built with audience={audience!r}"
            except ValueError as e:
                assert "audience_option_invalid" in str(e)


def test_the_decorator_and_the_crewai_tool_ask_the_same_question():
    def wire(amount):
        return f"sent {amount}"

    class Tool:
        name = "wire"

        def __init__(self):
            self.func = wire

    for build, tool_name in (
        (lambda a: require_receipt("payment.release", trusted_keys=[TRUSTED_KEY], audience=a)(wire), "wire"),
        (lambda a: guard_crewai_tool(Tool(), "payment.release", trusted_keys=[TRUSTED_KEY], audience=a).func, "wire"),
    ):
        bound = bind_call_action("payment.release", tool_name, {"amount": 5})
        for audience, expected in ((OURS, "sent 5"), (THEIRS, "audience_mismatch")):
            with using_receipt(receipt_for(bound, audience)):
                try:
                    assert build(OURS)(5) == expected
                except ReceiptRequired as e:
                    assert e.reason == expected


# ── A payment approval at a guard that binds one call ────────────────────────
# What the README says about approvals of the EMILIA hosted service. They have this shape;
# tests/hosted-approval-examples.test.ts makes a real one with the service's own routes.

def test_a_payment_approval_opens_no_guarded_call_only_the_gate_that_compares_the_name():
    payment = {
        "action_type": "payment.release", "amount_usd": 200, "currency": "USD",
        "payment_instruction_id": "payment:bike:0001", "beneficiary_account_hash": "sha256:" + "a" * 64,
    }

    def release_payment(amount_usd, payment_instruction_id):
        raise AssertionError("the tool ran")

    class Tool:
        name = "release_payment"

        def __init__(self):
            self.func = release_payment

    def approval():
        return mint("payment.release", members={
            "authorization": _APPROVED, "audience": OURS,
            "claim": {"action_type": "payment.release", "outcome": "allow_with_signoff", "canonical_action": payment},
        })

    options = {"trusted_keys": [TRUSTED_KEY], "audience": OURS}
    for guarded in (
        require_receipt("payment.release", **options)(release_payment),
        guard_crewai_tool(Tool(), "payment.release", **options).func,
    ):
        with using_receipt(approval()):
            try:
                guarded(200, "payment:bike:0001")
                assert False, "expected ReceiptRequired"
            except ReceiptRequired as e:
                assert e.reason == "action_mismatch"

    # The gate alone takes it. It knows no payment to compare, so the README sends a
    # reader who wants to pay on such an approval to the gate that does.
    assert outcome(gate(audience=OURS), approval()) == "ran"


def test_assurance_verifier_must_return_an_explicit_ok():
    # A bare string was previously read as "ok, and here is the tier", so any
    # verifier returning a label, an error code, or an unproven tier passed.
    for result in ("quorum", "class_a", "software", "error: could not reach HSM", 1, "1", [], object()):
        g = gate(assurance_class="class_a", verify_assurance=lambda _r, _c, v=result: v)
        try:
            g.run(mint("payment.release"), lambda: "ran")
            assert False, f"verify_assurance -> {result!r} must not authorize"
        except ReceiptRequired as e:
            assert e.reason == "assurance_too_low", (result, e.reason)


def test_assurance_verifier_accepts_only_structured_or_literal_true():
    structured = gate(
        assurance_class="class_a",
        verify_assurance=lambda _r, required: {"ok": True, "tier": required},
    )
    assert structured.run(mint("payment.release"), lambda: "ran") == "ran"

    literal_true = gate(assurance_class="class_a", verify_assurance=lambda _r, _c: True)
    assert literal_true.run(mint("payment.release"), lambda: "ran") == "ran"

    # ok present but false, and ok true with a tier below the requirement.
    denied = gate(
        assurance_class="class_a",
        verify_assurance=lambda _r, _c: {"ok": False, "tier": "quorum"},
    )
    try:
        denied.run(mint("payment.release"), lambda: "ran")
        assert False, "ok=False must not authorize"
    except ReceiptRequired as e:
        assert e.reason == "assurance_too_low", e.reason

    too_low = gate(
        assurance_class="quorum",
        verify_assurance=lambda _r, _c: {"ok": True, "tier": "class_a"},
    )
    try:
        too_low.run(mint("payment.release"), lambda: "ran")
        assert False, "a tier below the requirement must not authorize"
    except ReceiptRequired as e:
        assert e.reason == "assurance_too_low", e.reason


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"✔ {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"✘ {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
