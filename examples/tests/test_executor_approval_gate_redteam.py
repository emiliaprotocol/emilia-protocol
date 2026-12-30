# SPDX-License-Identifier: Apache-2.0
"""Permanent red-team regression suite for examples/executor_approval_gate.py.

Re-runs every adversarial vector the red-team found, plus the genuine
happy-path control, against the OFFLINE verification gate (`_verify_evidence_offline`
and the `EmiliaGuard.verify_receipt_offline` path). NO network, NO Supabase, NO
prod: the operator's own JavaScript signer signed the genuine fixture
(scripts/gen-operator-fixture.mts), and attacker keys are generated locally with
`cryptography` exactly as packages/python-verify/tests/test_verify.py does.

    # direct (mirrors test_verify.py):
    PYTHONPATH=packages/python-verify python3 examples/tests/test_executor_approval_gate_redteam.py
    # or via pytest:
    PYTHONPATH=packages/python-verify pytest examples/tests/test_executor_approval_gate_redteam.py

The vectors (red-team finding -> expected verdict after hardening):
  1. tampered action under the enrolled key            -> signature_invalid
  2. attacker self-signs, serves own pubkey (unpinned) -> untrusted_signer
  3. genuinely-signed DIFFERENT receipt (id/amount)    -> claim_mismatch
  4. stale or not-yet-valid signed approval            -> expired / not_yet_valid
  5a. anchor stripped/partial when require_anchor=True  -> anchor_required
  5b. same receipt presented twice / consumed status    -> replay / already_consumed
  5c. signed outcome that allows nothing                -> outcome_not_accepted
      embedded signoff that does not say approved       -> assurance_decision_not_approved
  6. hostile evidence bodies (str/int/list/junk/raise)  -> verified=False, never raises
  7. key document marks a key compromised/revoked/retired -> key is not pinned
  8. genuine receipt of the same operator for somebody else -> audience_mismatch,
     audience_unpinned when we have not said who we are, audience_missing when it
     names nobody and we have
Plus CONTROL: genuine fixture + matching expected + fixture key pinned + the
fixture's audience set (+ anchor) -> verified/proceed True.
"""
import asyncio
import base64
import copy
import json
import os
import sys
import time
from types import SimpleNamespace

# Put the pure-Python verifier and the examples/ package on the path so this
# runs both directly and under pytest, from the repo root.
_THIS = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.abspath(os.path.join(_THIS, "..", ".."))
sys.path.insert(0, os.path.join(_REPO, "packages", "python-verify"))
sys.path.insert(0, _REPO)

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)

from emilia_verify import canonicalize  # noqa: E402

from examples.executor_approval_gate import (  # noqa: E402
    AsyncEmiliaGuard,
    EmiliaAPIError,
    EmiliaGuard,
    InMemoryReplayStore,
    VerifiedReceipt,
    _ahttp,
    _http,
    expected_from_args,
    fetch_well_known_signer_keys,
    load_audience,
    load_trusted_signer_keys,
)
from examples.executor_approval_gate import (  # noqa: E402
    _verify_evidence_offline as _verify_evidence_offline_for,
)
from examples.tests.redirecting_hosts import REDIRECTS, redirecting_hosts  # noqa: E402

FIX = os.path.join(_THIS, "fixtures")

# Whom the genuine fixture is for: the organization whose account created it.
GENUINE_AUDIENCE = "ep:org:org_demo:production"


def _verify_evidence_offline(evidence, *, audience=GENUINE_AUDIENCE, **settings):
    """The gate as that organization runs it, unless a test sets another audience."""
    return _verify_evidence_offline_for(
        evidence, audience=None if audience is None else load_audience(audience), **settings
    )


# ── Fixtures + helpers ───────────────────────────────────────────────────────
def _load_fixture():
    """The genuine JS-signed EP-RECEIPT-v1 + its base64url SPKI public key."""
    with open(os.path.join(FIX, "operator-receipt.json")) as f:
        doc = json.load(f)
    with open(os.path.join(FIX, "operator-pubkey.txt")) as f:
        pub = f.read().strip()
    return doc, pub


def _evidence(doc, pub):
    """Wrap a signed document the way /evidence serves it."""
    return {
        "document": doc,
        "public_key": pub,
        "signed": True,
        "verify_with": "@emilia-protocol/verify",
    }


# The request the agent actually made — must match the genuine fixture's claim.
# Field paths: receipt_id=payload.receipt_id, amount/currency/destination=
# payload.claim.canonical_action.*, approver=payload.authorization.approver_id.
GENUINE_ARGS = {
    "action_type": "large_payment_release",
    "amount": 50000,
    "currency": "USD",
    "target_resource_id": "acct_9f12",
    "approver_id": "operator:iman.schrock",
}
GENUINE_EXPECTED = expected_from_args(GENUINE_ARGS, "ep_demo_8c1f2a")


def _attacker_keypair():
    priv = Ed25519PrivateKey.generate()
    der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pub_b64 = base64.urlsafe_b64encode(der).decode().rstrip("=")
    return priv, pub_b64


def _sign_doc(payload, priv, anchor=None):
    """Build an EP-RECEIPT-v1 document signed over `payload` with `priv`,
    canonicalizing exactly as emilia_verify does."""
    sig = priv.sign(canonicalize(payload).encode("utf-8"))
    doc = {
        "@version": "EP-RECEIPT-v1",
        "payload": payload,
        "signature": {
            "algorithm": "ed25519",
            "value": base64.urlsafe_b64encode(sig).decode().rstrip("="),
        },
    }
    if anchor is not None:
        doc["anchor"] = anchor
    return doc


# ── CONTROL: genuine receipt proceeds ────────────────────────────────────────
def test_control_genuine_receipt_proceeds():
    """Genuine fixture + matching expected + fixture key pinned + anchor required
    -> verified True. This is the happy path that MUST keep working."""
    doc, pub = _load_fixture()
    pinned = load_trusted_signer_keys([pub])
    r = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=pinned,
        require_anchor=True,  # the genuine fixture carries a valid Merkle anchor
        replay_store=InMemoryReplayStore(),
    )
    assert isinstance(r, VerifiedReceipt)
    assert r.verified is True, r
    assert r.status == "verified"
    assert r.checks.get("signature") is True
    assert r.checks.get("anchor") is True


def test_control_proceeds_via_fingerprint_pin():
    """Pinning by SHA-256 fingerprint (not the raw key) also proceeds — the
    server-independent trust root can be a fingerprint."""
    doc, pub = _load_fixture()
    from examples.executor_approval_gate import _spki_fingerprint

    pinned = load_trusted_signer_keys([_spki_fingerprint(pub)])
    r = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=pinned,
        replay_store=InMemoryReplayStore(),
    )
    assert r.verified is True, r


def test_control_two_person_receipt_proceeds_and_half_approved_does_not():
    """A receipt that needs two people names both in authorization.approvals.
    The gate accepts the added members, which the signature covers, and refuses
    the unsigned packet the server returns after the first of two approvals."""
    ada = {"approver_id": "approver:ada", "approved_at": "2026-12-30T09:01:00Z", "approver_key_class": "A"}
    ben = {"approver_id": "approver:ben", "approved_at": "2026-12-30T09:02:00Z", "approver_key_class": "A"}
    payload = {
        "receipt_id": "tr_two_people",
        "audience": GENUINE_AUDIENCE,
        "claim": {
            "action_type": "large_payment_release",
            "outcome": "allow_with_signoff",
            "canonical_action": {"amount": 5000000, "currency": "USD", "target_resource_id": "wire:42"},
        },
        "authorization": {
            "status": "approved_pending_consume",
            "signoff_required": True,
            **ada,
            "approvals_required": 2,
            "approvals": [ada, ben],
        },
        "created_at": "2026-12-30T09:00:00Z",
    }
    expected = expected_from_args({
        "action_type": "large_payment_release", "amount": 5000000, "currency": "USD",
        "target_resource_id": "wire:42", "approver_id": "approver:ada",
    }, "tr_two_people")
    private_key, public_key = _attacker_keypair()

    def verify(evidence):
        return _verify_evidence_offline(
            evidence, expected=expected, trusted_signer_keys=load_trusted_signer_keys([public_key]),
            replay_store=InMemoryReplayStore(),
        )

    signed = _sign_doc(payload, private_key)
    assert verify(_evidence(signed, public_key)).verified is True

    one_removed = copy.deepcopy(signed)
    one_removed["payload"]["authorization"]["approvals"].pop()
    assert verify(_evidence(one_removed, public_key)).status == "signature_invalid"

    half_approved = {
        "schema_version": "ep-guard-evidence-v1", "signed": False, "document": None, "public_key": None,
        "signoff": {"approvals_required": 2, "approvals_counted": 1, "approvals": [ada]},
    }
    assert verify(half_approved).status == "unsigned_evidence"


# ── Vector 1: tampered action under the enrolled key ─────────────────────────
def test_vector1_tampered_action_signature_invalid():
    """The amount is changed AFTER signing under the genuine enrolled key. The
    signature no longer covers these bytes -> signature_invalid (the gate never
    even reaches the binding/pinning checks)."""
    doc, pub = _load_fixture()
    tampered = copy.deepcopy(doc)
    tampered["payload"]["claim"]["canonical_action"]["amount"] = 82000  # tamper
    pinned = load_trusted_signer_keys([pub])
    r = _verify_evidence_offline(
        _evidence(tampered, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=pinned,
        replay_store=InMemoryReplayStore(),
    )
    assert r.verified is False
    assert r.status == "signature_invalid", r
    assert r.checks.get("signature") is False


# ── Vector 2: attacker self-signs and serves its own pubkey ──────────────────
def test_vector2_attacker_key_untrusted_signer():
    """A fully compromised server forges a document, signs it with its OWN key,
    and serves its OWN pubkey. The signature is internally valid, but the key is
    not in the pinned set -> untrusted_signer. THIS is the FIX-2 defense."""
    doc, pub = _load_fixture()  # pin the GENUINE key only
    priv_atk, pub_atk = _attacker_keypair()
    # Attacker forges an $82k release that otherwise looks legitimate.
    payload = copy.deepcopy(doc["payload"])
    payload["claim"]["canonical_action"]["amount"] = 82000
    forged = _sign_doc(payload, priv_atk)
    pinned = load_trusted_signer_keys([pub])  # attacker key NOT pinned
    r = _verify_evidence_offline(
        _evidence(forged, pub_atk),  # server also serves attacker's pubkey
        expected=None,  # even with no binding, pinning blocks it
        trusted_signer_keys=pinned,
        replay_store=InMemoryReplayStore(),
    )
    assert r.verified is False
    assert r.status == "untrusted_signer", r


def test_vector2b_no_pinned_set_fails_closed():
    """Secure-by-default: with NO pinned set at all, even the genuine receipt is
    rejected -> untrusted_signer. The guard NEVER falls back to trusting the
    inline key."""
    doc, pub = _load_fixture()
    r = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=None,  # nothing configured
        replay_store=InMemoryReplayStore(),
    )
    assert r.verified is False
    assert r.status == "untrusted_signer", r
    assert "no trusted signer keys configured" in (r.detail or "")


# ── Vector 3: genuinely-signed DIFFERENT receipt ─────────────────────────────
def test_vector3_different_amount_claim_mismatch():
    """A genuinely-signed $50k receipt (the fixture) is presented to authorize an
    $82k wire. The signature and signer are fine, but the signed amount != the
    requested amount -> claim_mismatch. THIS is the FIX-1 defense."""
    doc, pub = _load_fixture()
    pinned = load_trusted_signer_keys([pub])
    expected_82k = expected_from_args({**GENUINE_ARGS, "amount": 82000}, "ep_demo_8c1f2a")
    r = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=expected_82k,
        trusted_signer_keys=pinned,
        replay_store=InMemoryReplayStore(),
    )
    assert r.verified is False
    assert r.status == "claim_mismatch", r
    assert "amount mismatch" in (r.detail or "")


def test_vector3b_different_receipt_id_claim_mismatch():
    """A genuinely-signed receipt for a DIFFERENT receipt_id cannot be substituted
    for the one this agent minted -> claim_mismatch on the PRIMARY binding."""
    doc, pub = _load_fixture()
    pinned = load_trusted_signer_keys([pub])
    expected_other = expected_from_args(GENUINE_ARGS, "ep_some_other_receipt")
    r = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=expected_other,
        trusted_signer_keys=pinned,
        replay_store=InMemoryReplayStore(),
    )
    assert r.verified is False
    assert r.status == "claim_mismatch", r
    assert "receipt_id mismatch" in (r.detail or "")


def test_vector3c_different_destination_claim_mismatch():
    """Same amount + same id, but the destination account differs from what the
    agent requested -> claim_mismatch (money-destination binding)."""
    doc, pub = _load_fixture()
    pinned = load_trusted_signer_keys([pub])
    expected_dest = expected_from_args(
        {**GENUINE_ARGS, "target_resource_id": "acct_attacker"}, "ep_demo_8c1f2a"
    )
    r = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=expected_dest,
        trusted_signer_keys=pinned,
        replay_store=InMemoryReplayStore(),
    )
    assert r.verified is False
    assert r.status == "claim_mismatch", r
    assert "destination mismatch" in (r.detail or "")


def test_vector3d_missing_material_fields_and_action_substitution_fail_closed():
    """Signed omission is not a wildcard: every expected material field and
    the mapped action type must be present and equal."""
    fixture, _fixture_pub = _load_fixture()
    cases = []

    missing_currency = copy.deepcopy(fixture["payload"])
    del missing_currency["claim"]["canonical_action"]["currency"]
    cases.append((missing_currency, "currency mismatch"))

    missing_destination = copy.deepcopy(fixture["payload"])
    del missing_destination["claim"]["canonical_action"]["target_resource_id"]
    cases.append((missing_destination, "destination mismatch"))

    missing_approver = copy.deepcopy(fixture["payload"])
    del missing_approver["authorization"]["approver_id"]
    cases.append((missing_approver, "approver mismatch"))

    wrong_action = copy.deepcopy(fixture["payload"])
    wrong_action["claim"]["action_type"] = "database.delete"
    cases.append((wrong_action, "action_type mismatch"))

    for payload, expected_detail in cases:
        private_key, public_key = _attacker_keypair()
        signed = _sign_doc(payload, private_key)
        result = _verify_evidence_offline(
            _evidence(signed, public_key),
            expected=GENUINE_EXPECTED,
            trusted_signer_keys=load_trusted_signer_keys([public_key]),
            replay_store=InMemoryReplayStore(),
        )
        assert result.verified is False, result
        assert result.status == "claim_mismatch", result
        assert expected_detail in (result.detail or ""), result


def test_vector3e_amount_comparison_does_not_round_through_float():
    """Adjacent integers above binary-float precision cannot compare equal."""
    fixture, _fixture_pub = _load_fixture()
    payload = copy.deepcopy(fixture["payload"])
    payload["claim"]["canonical_action"]["amount"] = "9007199254740993"
    private_key, public_key = _attacker_keypair()
    signed = _sign_doc(payload, private_key)
    expected = {**GENUINE_EXPECTED, "amount": "9007199254740992"}
    result = _verify_evidence_offline(
        _evidence(signed, public_key),
        expected=expected,
        trusted_signer_keys=load_trusted_signer_keys([public_key]),
        replay_store=InMemoryReplayStore(),
    )
    assert result.verified is False, result
    assert result.status == "claim_mismatch", result
    assert "amount mismatch" in (result.detail or ""), result


# ── Vector 4: signed approval freshness ─────────────────────────────────────
def test_vector4_fresh_signed_receipt_proceeds_under_relying_party_window():
    """The relying party may impose a short lifetime over signed created_at."""
    doc, pub = _load_fixture()
    result = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=load_trusted_signer_keys([pub]),
        replay_store=InMemoryReplayStore(),
        evaluated_at="2026-06-04T00:05:00Z",
        max_receipt_age_s=900,
    )
    assert result.verified is True, result


def test_vector4_stale_signed_receipt_is_expired():
    """A valid old signature is not authority for a new execution attempt."""
    doc, pub = _load_fixture()
    result = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=load_trusted_signer_keys([pub]),
        replay_store=InMemoryReplayStore(),
        evaluated_at="2026-06-04T00:15:01Z",
        max_receipt_age_s=900,
    )
    assert result.verified is False, result
    assert result.status == "expired", result


def test_vector4_receipt_issued_in_future_fails_closed():
    """A future-dated signed approval cannot bypass the freshness window."""
    doc, pub = _load_fixture()
    result = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=load_trusted_signer_keys([pub]),
        replay_store=InMemoryReplayStore(),
        evaluated_at="2026-06-03T23:59:59Z",
        max_receipt_age_s=900,
    )
    assert result.verified is False, result
    assert result.status == "not_yet_valid", result


# ── Vector 5a: anchor stripped/partial when required ─────────────────────────
def test_vector5a_anchor_stripped_anchor_required():
    """With require_anchor=True, a receipt whose Merkle anchor was stripped is
    rejected -> anchor_required. The signature still verifies; the missing
    inclusion proof is what blocks it."""
    doc, pub = _load_fixture()
    no_anchor = copy.deepcopy(doc)
    no_anchor.pop("anchor", None)  # strip the inclusion proof
    pinned = load_trusted_signer_keys([pub])
    r = _verify_evidence_offline(
        _evidence(no_anchor, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=pinned,
        require_anchor=True,
        replay_store=InMemoryReplayStore(),
    )
    assert r.verified is False
    assert r.status == "anchor_required", r


def test_vector5a_anchor_optional_still_proceeds():
    """When require_anchor=False (the default), the SAME anchorless-but-genuine
    receipt still proceeds — anchor enforcement is opt-in so the happy path with
    pre-anchor receipts is not default-broken."""
    doc, pub = _load_fixture()
    no_anchor = copy.deepcopy(doc)
    no_anchor.pop("anchor", None)
    pinned = load_trusted_signer_keys([pub])
    r = _verify_evidence_offline(
        _evidence(no_anchor, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=pinned,
        require_anchor=False,
        replay_store=InMemoryReplayStore(),
    )
    assert r.verified is True, r


def test_vector5a_tampered_anchor_blocked():
    """A present-but-INVALID anchor (merkle_root flipped) is rejected. Note: the
    verifier's OWN overall-validity gate fails closed on a bad anchor
    (valid = signature AND anchor in (None, True)), so this surfaces as
    signature_invalid with checks[anchor] is False — and it blocks REGARDLESS of
    require_anchor. Both the stripped-anchor (-> anchor_required) and the
    tampered-anchor (-> signature_invalid) paths fail closed; the point is that a
    bad inclusion proof can never proceed."""
    doc, pub = _load_fixture()
    bad = copy.deepcopy(doc)
    bad["anchor"]["merkle_root"] = "0" * 64
    pinned = load_trusted_signer_keys([pub])
    # Even with require_anchor=False it must block — a tampered anchor is never OK.
    for require_anchor in (False, True):
        r = _verify_evidence_offline(
            _evidence(bad, pub),
            expected=GENUINE_EXPECTED,
            trusted_signer_keys=pinned,
            require_anchor=require_anchor,
            replay_store=InMemoryReplayStore(),
        )
        assert r.verified is False, r
        assert r.status == "signature_invalid", r
        assert r.checks.get("anchor") is False


# ── Vector 5b: replay (same receipt twice) + consumed ────────────────────────
def test_vector5b_replay_second_presentation_blocked():
    """The genuine receipt verifies the FIRST time and is rejected the SECOND
    time from the SAME replay store -> replay. Single-use is enforced on the
    SIGNED receipt_id."""
    doc, pub = _load_fixture()
    pinned = load_trusted_signer_keys([pub])
    store = InMemoryReplayStore()
    first = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=pinned,
        replay_store=store,
    )
    assert first.verified is True, first
    second = _verify_evidence_offline(
        _evidence(doc, pub),
        expected=GENUINE_EXPECTED,
        trusted_signer_keys=pinned,
        replay_store=store,  # same store -> id already recorded
    )
    assert second.verified is False
    assert second.status == "replay", second


def test_vector5b_in_memory_test_and_set_is_thread_safe():
    """Concurrent presentations cannot all observe an unused receipt."""
    from concurrent.futures import ThreadPoolExecutor

    store = InMemoryReplayStore()
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _n: store.seen("rcpt_concurrent"), range(128)))
    assert results.count(False) == 1, results
    assert results.count(True) == 127, results


def test_vector5b_consumed_status_blocked():
    """A receipt_status of 'consumed' (already spent) is NOT an approval to act
    on — wait_for_approval routes it to already_consumed, verified=False. We
    assert the status partition directly: 'consumed' is no longer in
    APPROVED_STATUSES and is its own non-approval terminal."""
    from examples.executor_approval_gate import (
        APPROVED_STATUSES,
        CONSUMED_STATUSES,
        TERMINAL_STATUSES,
    )

    assert "consumed" not in APPROVED_STATUSES
    assert "consumed" in CONSUMED_STATUSES
    assert "consumed" in TERMINAL_STATUSES
    assert "approved_pending_consume" in APPROVED_STATUSES

    # The same partition over the state the operator SIGNED. A pinned signature
    # over a payload that records no approval is not an approval.
    genuine, _pub = _load_fixture()
    key, pub = _attacker_keypair()  # any key works: the test pins this one
    for authorization, expected_status in (
        ({"status": "approved_pending_consume"}, "verified"),
        ({"status": "approved"}, "verified"),
        ({"status": "consumed"}, "already_consumed"),
        ({"status": "pending_signoff"}, "approval_not_granted"),
        ({"status": "denied"}, "approval_not_granted"),
        ({"status": "expired"}, "approval_not_granted"),
        ({"status": {"value": "approved"}}, "approval_not_granted"),
        ({"status": None}, "approval_not_recorded"),
        ({}, "approval_not_recorded"),
        (None, "approval_not_recorded"),
    ):
        payload = copy.deepcopy(genuine["payload"])
        approver = {"approver_id": GENUINE_EXPECTED["approver_id"]}
        payload["authorization"] = None if authorization is None else {**approver, **authorization}
        expected = {**GENUINE_EXPECTED, **({"approver_id": None} if authorization is None else {})}
        store = InMemoryReplayStore()
        r = _verify_evidence_offline(
            _evidence(_sign_doc(payload, key), pub),
            expected=expected,
            trusted_signer_keys=load_trusted_signer_keys([pub]),
            replay_store=store,
        )
        assert r.status == expected_status, (authorization, r)
        assert r.verified is (expected_status == "verified"), (authorization, r)
        if not r.verified:
            assert store.seen(GENUINE_EXPECTED["receipt_id"]) is False, "a refused receipt must not be spent"


# ── Vector 5c: a signed record of an action nobody allowed ───────────────────
def test_vector5c_only_an_allowed_action_with_an_approving_person_proceeds():
    """The operator also signs what it decided. A record that says `approved` does not
    turn a denied or observed action into an allowed one, and it does not outweigh the
    decision that the person signed."""
    genuine, _pub = _load_fixture()
    key, pub = _attacker_keypair()  # any key works: the test pins this one
    absent = object()

    def ask(outcome="allow_with_signoff", signoff=absent, place="payload", authorization=absent):
        payload = copy.deepcopy(genuine["payload"])
        del payload["claim"]["outcome"]
        if outcome is not absent:
            payload["claim"]["outcome"] = outcome
        if signoff is not absent:
            (payload if place == "payload" else payload["claim"])["signoff"] = signoff
        if authorization is not absent:
            payload["authorization"] = {**payload["authorization"], **authorization}
        store = InMemoryReplayStore()
        r = _verify_evidence_offline(
            _evidence(_sign_doc(payload, key), pub),
            expected=GENUINE_EXPECTED,
            trusted_signer_keys=load_trusted_signer_keys([pub]),
            replay_store=store,
        )
        assert r.verified is (r.status == "verified"), r
        if not r.verified:
            assert store.seen(GENUINE_EXPECTED["receipt_id"]) is False, "a refused receipt must not be spent"
        return r.status

    assert ask("allow") == ask("allow_with_signoff") == "verified"
    for outcome in ("deny", "observe", "ALLOW", "allowed", "", None, True, ["allow"], {"value": "allow"}, absent):
        assert ask(outcome) == "outcome_not_accepted", outcome
    # The outcome is read before the record of the approval.
    assert ask("deny", authorization={"status": "denied"}) == "outcome_not_accepted"

    for place in ("payload", "claim"):
        assert ask(signoff={"context": {"decision": "approved"}}, place=place) == "verified"
        for signoff in (
            {"context": {"decision": "denied"}}, {"context": {"decision": "Approved"}}, {"context": {"decision": None}},
            {"context": {"decision": ["approved"]}}, {"context": {}}, {"context": "approved"}, {}, "approved", [], False,
        ):
            for outcome in ("allow", "allow_with_signoff"):
                assert ask(outcome, signoff, place) == "assurance_decision_not_approved", (place, signoff)
        # A signoff that approves does not stand in for the operator's record.
        assert ask(signoff={"context": {"decision": "approved"}}, place=place, authorization={"status": "denied"}) == "approval_not_granted"


# ── Vector 6: hostile evidence bodies never raise ────────────────────────────
def test_vector6_hostile_bodies_fail_closed_never_raise():
    """Document as str/int/list, junk public_key, missing fields, and a verifier
    that RAISES — every one yields verified=False and NONE raises."""
    doc, pub = _load_fixture()
    pinned = load_trusted_signer_keys([pub])

    hostile_evidences = [
        {"document": "not-a-dict", "public_key": pub},
        {"document": 12345, "public_key": pub},
        {"document": ["a", "list"], "public_key": pub},
        {"document": doc, "public_key": ["not", "a", "str"]},
        {"document": doc, "public_key": ""},
        {"document": doc, "public_key": "!!!not-base64!!!"},
        {"document": doc},  # no public_key
        {"public_key": pub},  # no document
        {},  # empty
        {"document": None, "public_key": None},
        "the whole evidence packet is a string",
        12345,
        ["evidence", "as", "list"],
        None,
    ]
    for ev in hostile_evidences:
        r = _verify_evidence_offline(
            ev,
            expected=GENUINE_EXPECTED,
            trusted_signer_keys=pinned,
            replay_store=InMemoryReplayStore(),
        )
        assert isinstance(r, VerifiedReceipt)
        assert r.verified is False, (ev, r)
        assert r.verified is not True  # strict: never a truthy non-True


def test_vector6_verifier_raise_is_verifier_error():
    """If the underlying verifier RAISES, the gate returns verifier_error,
    verified=False — never propagates the exception to the agent."""
    import examples.executor_approval_gate as g

    doc, pub = _load_fixture()
    pinned = load_trusted_signer_keys([pub])
    original = g._verify_receipt

    def _boom(*_a, **_k):
        raise RuntimeError("verifier exploded")

    g._verify_receipt = _boom
    try:
        r = _verify_evidence_offline(
            _evidence(doc, pub),
            expected=GENUINE_EXPECTED,
            trusted_signer_keys=pinned,
            replay_store=InMemoryReplayStore(),
        )
    finally:
        g._verify_receipt = original
    assert r.verified is False
    assert r.status == "verifier_error", r
    assert "verifier raised" in (r.detail or "")


# ── Vector 7: a key the operator withdrew is never pinned ─────────────────────
def test_vector7_withdrawn_keys_are_not_pinned():
    """The bootstrap pins the keys the operator still stands behind. A marker on
    any copy of a key leaves it out; ordinary entries stay in."""
    import io
    from unittest import mock

    def pinned(**doc):
        body = io.BytesIO(json.dumps(doc).encode("utf-8"))
        with mock.patch("urllib.request.OpenerDirector.open", return_value=body):
            return fetch_well_known_signer_keys("https://operator.example")

    good = {
        "operator_signing_keys": {"ep-signing-key-1": {"public_key": "OPERATOR", "algorithm": "Ed25519"}},
        "keys": {"acme": {"public_key": "ACME", "status": "active", "compromised_at": None}},
        "historical_keys": {"acme": [{"public_key": "OLD", "retired_at": "2026-07-01T00:00:00Z"}]},
    }
    assert pinned(**good) == ["OPERATOR", "ACME"]

    for marker in (
        {"compromised_at": "2026-06-30T00:00:00Z"}, {"compromised_at": "yesterday"},
        {"revoked_at": "2026-06-30T00:00:00Z"}, {"status": "compromised"}, {"status": "suspended"},
        {"revoked": True}, {"retired_at": "2026-06-30T00:00:00Z"},
    ):
        assert pinned(keys={"acme": {"public_key": "ACME", **marker}}) == [], marker
        elsewhere = {**good, "historical_keys": {"acme": [{"public_key": "ACME=", **marker}]}}
        assert pinned(**elsewhere) == ["OPERATOR"], marker


# ── Vector 8: a genuine receipt for somebody else ────────────────────────────
_ABSENT = object()
_AUDIENCES = (
    # (what the receipt names, what we set, verdict)
    (GENUINE_AUDIENCE, GENUINE_AUDIENCE, "verified"),
    (GENUINE_AUDIENCE, ["ep:org:org_demo:staging", GENUINE_AUDIENCE], "verified"),
    ("ep:org:org_mallory:production", GENUINE_AUDIENCE, "audience_mismatch"),
    ("ep:org:org_demo:staging", GENUINE_AUDIENCE, "audience_mismatch"),
    (GENUINE_AUDIENCE.upper(), GENUINE_AUDIENCE, "audience_mismatch"),
    (GENUINE_AUDIENCE + " ", GENUINE_AUDIENCE, "audience_mismatch"),
    ([GENUINE_AUDIENCE], GENUINE_AUDIENCE, "audience_mismatch"),
    ("", GENUINE_AUDIENCE, "audience_mismatch"),
    (None, GENUINE_AUDIENCE, "audience_mismatch"),
    ("ep:org:org_mallory:production", None, "audience_unpinned"),
    (GENUINE_AUDIENCE, None, "audience_unpinned"),
    (None, None, "audience_unpinned"),
    (_ABSENT, GENUINE_AUDIENCE, "audience_missing"),
    (_ABSENT, None, "verified"),
)


def _addressed(named, key):
    """The genuine action, signed just now by the operator key for `named` (or for nobody)."""
    payload = copy.deepcopy(_load_fixture()[0]["payload"])
    payload["created_at"], payload["expires_at"] = (
        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + offset)) for offset in (-60, 600)
    )
    del payload["audience"]
    if named is not _ABSENT:
        payload["audience"] = named
    return _sign_doc(payload, key)


def test_vector8_receipt_for_somebody_else_is_refused():
    """One operator key signs for every customer. Pinning it lets the receipts of all
    of them through, and only the signed audience says whose a receipt is."""
    key, pub = _attacker_keypair()  # stands for the operator key both customers pin
    for named, setting, status in _AUDIENCES:
        store = InMemoryReplayStore()
        r = _verify_evidence_offline(
            _evidence(_addressed(named, key), pub),
            expected=GENUINE_EXPECTED,
            trusted_signer_keys=load_trusted_signer_keys([pub]),
            replay_store=store,
            audience=setting,
        )
        assert r.status == status, (named, setting, r)
        assert r.verified is (status == "verified"), (named, setting, r)
        if not r.verified:
            assert store.seen(GENUINE_EXPECTED["receipt_id"]) is False, "a refused receipt must not be spent"


def test_vector8_both_guards_ask_for_the_audience_they_were_built_with():
    """The sync and the async guard hand their own setting to the same check."""
    import asyncio
    from unittest import mock

    key, pub = _attacker_keypair()
    for named, setting, status in _AUDIENCES:
        answer = (200, _evidence(_addressed(named, key), pub))
        settings = {
            "api_key": "ep_live_test", "base_url": "https://operator.example",
            "trusted_signer_keys": [pub], "audience": setting,
        }

        async def served(*_request, answer=answer):
            return answer

        async def ask(settings=settings):
            # _ahttp is replaced, so the client sends nothing and httpx need not be installed.
            client = mock.AsyncMock()
            async with AsyncEmiliaGuard(replay_store=InMemoryReplayStore(), client=client, **settings) as guard:
                return await guard.verify_receipt_offline("ep_demo_8c1f2a", expected=GENUINE_EXPECTED)

        with mock.patch.dict(os.environ), \
                mock.patch("examples.executor_approval_gate._http", return_value=answer), \
                mock.patch("examples.executor_approval_gate._HAVE_HTTPX", True), \
                mock.patch("examples.executor_approval_gate._ahttp", served):
            os.environ.pop("EP_RECEIPT_AUDIENCE", None)
            guard = EmiliaGuard(replay_store=InMemoryReplayStore(), **settings)
            asked = guard.verify_receipt_offline("ep_demo_8c1f2a", expected=GENUINE_EXPECTED)
            assert asked.status == status, (named, setting, asked)
            asked = asyncio.run(ask())
            assert asked.status == status, (named, setting, asked)


def test_vector8_a_setting_that_names_nobody_is_an_error_not_a_missing_setting():
    from unittest import mock

    def from_env(value):
        with mock.patch.dict(os.environ, {"EP_RECEIPT_AUDIENCE": value}):
            return load_audience()

    assert from_env("") is None and from_env("  ") is None
    assert from_env(f" {GENUINE_AUDIENCE} , ep:org:org_demo:staging") == {GENUINE_AUDIENCE, "ep:org:org_demo:staging"}
    with mock.patch.dict(os.environ, {"EP_RECEIPT_AUDIENCE": "ep:org:from_env:production"}):
        assert load_audience(GENUINE_AUDIENCE) == {GENUINE_AUDIENCE}
    for broken in (lambda: from_env(","), lambda: load_audience(""), lambda: load_audience([]),
                   lambda: load_audience([GENUINE_AUDIENCE, None]), lambda: load_audience(7)):
        try:
            accepted = broken()
        except ValueError:
            continue
        raise AssertionError(f"a setting that names nobody was taken as {accepted!r}")


# ── Redirects ────────────────────────────────────────────────────────────────

def test_redirect_is_refused_and_its_target_gets_nothing():
    approval = {"receipt_id": "tr_1", "decision": "allow", "keys": {"x": {"public_key": "k"}}}
    with redirecting_hosts(json.dumps(approval).encode()) as hosts:
        for hosts.status in REDIRECTS:
            for method, body in (("GET", None), ("POST", {"amount": 1})):
                hosts.received.clear()
                result = _http(method, "https://configured.example/api", "key", body)
                assert result == (hosts.status, {"error": "redirect_refused"}), result
                assert hosts.received == [("configured.example", method, "Bearer key")], hosts.received

            hosts.received.clear()
            try:
                keys = fetch_well_known_signer_keys("https://configured.example")
            except EmiliaAPIError:
                keys = None
            assert keys is None, "took signer keys from a redirect: %r" % (keys,)
            assert hosts.received == [("configured.example", "GET", None)], hosts.received

        guard = EmiliaGuard(base_url="https://configured.example", api_key="key")
        result = guard.guard("large_payment_release", "invoice", "org")
        assert result.allowed is False and "redirect_refused" in result.reason, result

        # The target would have approved, so its silence above counts.
        assert _http("GET", "https://other.example/api", "key")[1]["decision"] == "allow"


def test_async_redirect_is_refused_even_if_the_client_would_follow():
    sent = {}

    class Client:
        async def request(self, method, url, **options):
            sent.update(options)
            return SimpleNamespace(status_code=302, content=b"{}", json=lambda: {"decision": "allow"})

    result = asyncio.run(_ahttp(Client(), "GET", "https://configured.example/api", "key"))
    assert result == (302, {"error": "redirect_refused"}), result
    assert sent["follow_redirects"] is False, sent


# ── Direct runner (mirrors packages/python-verify/tests/test_verify.py) ──────
def _run_all():
    tests = [
        ("CONTROL: genuine receipt proceeds", test_control_genuine_receipt_proceeds),
        ("CONTROL: fingerprint pin proceeds", test_control_proceeds_via_fingerprint_pin),
        ("CONTROL: two-person receipt proceeds, half-approved does not", test_control_two_person_receipt_proceeds_and_half_approved_does_not),
        ("Vector 1: tampered action -> signature_invalid", test_vector1_tampered_action_signature_invalid),
        ("Vector 2: attacker key -> untrusted_signer", test_vector2_attacker_key_untrusted_signer),
        ("Vector 2b: no pinned set -> untrusted_signer (fail closed)", test_vector2b_no_pinned_set_fails_closed),
        ("Vector 3: wrong amount -> claim_mismatch", test_vector3_different_amount_claim_mismatch),
        ("Vector 3b: wrong receipt_id -> claim_mismatch", test_vector3b_different_receipt_id_claim_mismatch),
        ("Vector 3c: wrong destination -> claim_mismatch", test_vector3c_different_destination_claim_mismatch),
        ("Vector 3d: signed omission/action swap -> claim_mismatch", test_vector3d_missing_material_fields_and_action_substitution_fail_closed),
        ("Vector 3e: amount precision collision -> claim_mismatch", test_vector3e_amount_comparison_does_not_round_through_float),
        ("Vector 4: fresh receipt inside policy window", test_vector4_fresh_signed_receipt_proceeds_under_relying_party_window),
        ("Vector 4: stale receipt -> expired", test_vector4_stale_signed_receipt_is_expired),
        ("Vector 4: future-dated receipt -> not_yet_valid", test_vector4_receipt_issued_in_future_fails_closed),
        ("Vector 5a: anchor stripped -> anchor_required", test_vector5a_anchor_stripped_anchor_required),
        ("Vector 5a: anchor optional still proceeds", test_vector5a_anchor_optional_still_proceeds),
        ("Vector 5a: tampered anchor -> blocked", test_vector5a_tampered_anchor_blocked),
        ("Vector 5b: replay -> blocked", test_vector5b_replay_second_presentation_blocked),
        ("Vector 5b: concurrent test-and-set -> one winner", test_vector5b_in_memory_test_and_set_is_thread_safe),
        ("Vector 5b: consumed status partition", test_vector5b_consumed_status_blocked),
        ("Vector 5c: not allowed or not approved -> refused", test_vector5c_only_an_allowed_action_with_an_approving_person_proceeds),
        ("Vector 6: hostile bodies fail closed", test_vector6_hostile_bodies_fail_closed_never_raise),
        ("Vector 6: verifier raise -> verifier_error", test_vector6_verifier_raise_is_verifier_error),
        ("Vector 7: withdrawn keys are not pinned", test_vector7_withdrawn_keys_are_not_pinned),
        ("Vector 8: receipt for somebody else -> refused", test_vector8_receipt_for_somebody_else_is_refused),
        ("Vector 8: both guards ask for their audience", test_vector8_both_guards_ask_for_the_audience_they_were_built_with),
        ("Vector 8: a setting that names nobody -> error", test_vector8_a_setting_that_names_nobody_is_an_error_not_a_missing_setting),
        ("Redirect -> refused, target gets nothing", test_redirect_is_refused_and_its_target_gets_nothing),
        ("Redirect (async) -> refused", test_async_redirect_is_refused_even_if_the_client_would_follow),
    ]
    failures = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as e:
            failures += 1
            print(f"  FAIL  {name}\n        {e}")
    if failures:
        print(f"\n{failures} test(s) FAILED.")
        sys.exit(1)
    print(f"\nALL {len(tests)} PASS — red-team vectors blocked, control proceeds.")


if __name__ == "__main__":
    _run_all()
