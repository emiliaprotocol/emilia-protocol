# SPDX-License-Identifier: Apache-2.0
"""What the members of a quorum signed.

A device signs whatever its person answered, so every quorum below carries
genuine signatures of distinct people over one action, admitted by the policy.
Only the signed text decides whether those people approved. Mirrors
packages/verify/quorum.test.ts and packages/go-verify/quorum_decisions_test.go.
"""
import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import emilia_verify
from emilia_verify import action_digest, canonicalize, verify_authorization_chain, verify_quorum

RP_ID = "emiliaprotocol.ai"
ORIGIN = "https://www.emiliaprotocol.ai"
OPTS = {"rpId": RP_ID, "allowedOrigins": [ORIGIN]}
ACTION = {"action_type": "wire.release", "amount": "25000.00", "currency": "USD"}
DIGEST = "sha256:" + action_digest(ACTION)
APPROVED = {"decision": "approved"}


def _b64u(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _member(seat, extra):
    key = ec.generate_private_key(ec.SECP256R1())
    context = {
        "ep_version": "1.0", "context_type": "ep.signoff.v1", "action_hash": DIGEST, "policy": "policy:wires",
        "nonce": f"n{seat}", "approver": f"ep:approver:p{seat}", "initiator": "ep:agent:7",
        "issued_at": f"2026-06-11T00:0{seat}:00.000Z", "expires_at": "2026-06-11T01:00:00.000Z", **extra,
    }
    client = json.dumps({
        "type": "webauthn.get", "origin": ORIGIN, "crossOrigin": False,
        "challenge": _b64u(hashlib.sha256(canonicalize(context).encode()).digest()),
    }).encode()
    auth = hashlib.sha256(RP_ID.encode()).digest() + bytes([5, 0, 0, 0, 1])
    signature = key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {
        "role": f"r{seat}", "approver_public_key": _b64u(spki),
        "signoff": {"@type": "ep.signoff", "context": context, "webauthn": {
            "authenticator_data": _b64u(auth), "client_data_json": _b64u(client), "signature": _b64u(signature)}},
    }


def _quorum(*extras, required=2):
    members = [_member(seat, extra) for seat, extra in enumerate(extras, start=1)]
    return {
        "@type": "ep.quorum", "action_hash": DIGEST, "members": members,
        "policy": {"mode": "threshold", "required": required, "distinct_humans": True, "window_sec": 900,
                   "approvers": [{"role": m["role"], "approver": m["signoff"]["context"]["approver"]} for m in members]},
    }


def _judge(*extras):
    result = verify_quorum(_quorum(*extras), OPTS)
    return result["valid"], [name for name, ok in result["checks"].items() if not ok], result.get("reason")


@pytest.mark.parametrize("first, second", [(APPROVED, APPROVED), ({}, {}), (APPROVED, {})])
def test_approvals_and_contexts_without_a_decision_make_a_quorum(first, second):
    assert _judge(first, second) == (True, [], None)


def test_two_signed_refusals_are_not_an_approval():
    valid, failing, reason = _judge({"decision": "denied"}, {"decision": "denied"})
    assert (valid, reason) == (False, "quorum_decision_not_approved")
    assert "threshold_met" in failing, "a refusal fills no seat"
    assert "all_signatures_valid" not in failing, "the signatures are genuine"


@pytest.mark.parametrize("decision", ["denied", "rejected", "Approved", "approved ", "", None, True, 1, ["approved"]])
def test_one_member_that_did_not_approve_invalidates_the_document(decision):
    assert _judge(APPROVED, APPROVED, {"decision": decision}) == (
        False, ["decisions_approved"], "quorum_decision_not_approved")


def test_a_member_whose_issued_at_cannot_be_read_is_inside_no_window():
    assert _judge({}, {"issued_at": "2026-06-11T02:02:00.0000000001+02:00"}) == (True, [], None)
    for issued_at in ("2026-06-11", "2026-06-11T00:02:00", "2026-06-11 00:02:00Z", "2026-06-11t00:02:00z", 1781136120000, None):
        assert _judge({}, {"issued_at": issued_at}) == (False, ["within_window"], None), issued_at


@pytest.mark.parametrize("field, check, reason", [
    ("authorization_instance", "authorization_instance_shared", "quorum_authorization_instance_mismatch"),
    ("audience", "audience_shared", "quorum_audience_mismatch"),
])
def test_members_share_one_instance_and_one_audience(field, check, reason):
    def named(value):
        return {**APPROVED, field: value}

    assert _judge(named("one"), named("one")) == (True, [], None)
    for first, second in [(named("one"), named("two")), (named("one"), APPROVED), (APPROVED, named("one")),
                          (named(""), named("")), (named(None), named(None)), (named(["one"]), named(["one"]))]:
        assert _judge(first, second) == (False, [check], reason)


@pytest.mark.parametrize("decisions, satisfied", [
    (("approved", "approved"), True), (("denied", "denied"), False), (("approved", "rejected"), False)])
def test_ep_quorum_leg_of_an_evidence_chain_reads_the_decisions(decisions, satisfied):
    quorum = _quorum(*({"decision": decision} for decision in decisions))
    profile = {
        "policy": quorum["policy"], "rp_id": RP_ID, "allowed_origins": [ORIGIN], "context_policy": "policy:wires",
        "max_age_sec": 900, "registry_checked_at": "2026-06-11T00:04:00Z", "max_registry_age_sec": 900,
        "approvers": {m["approver_public_key"]: {
            "approver_id": m["signoff"]["context"]["approver"], "public_key": m["approver_public_key"],
            "roles": [m["role"]], "status": "active", "valid_from": "2026-01-01T00:00:00Z",
            "valid_to": "2027-01-01T00:00:00Z"} for m in quorum["members"]},
    }
    result = verify_authorization_chain(
        {"@version": "EP-AEC-v1", "action": ACTION, "components": [{"type": "ep-quorum", "evidence": quorum}]},
        requirement="ep-quorum", expected_action=ACTION, verification_time="2026-06-11T00:05:00Z",
        policies_by_type={"ep-quorum": profile})
    assert result["satisfied"] is satisfied


def test_a_provenance_root_counts_only_signed_approvals():
    """A valid receipt can carry a signed denial, or a context nobody signed."""
    def signed(context, key_id, key_class):
        digest = hashlib.sha256(canonicalize(context).encode()).hexdigest()
        return {"context_hash": "sha256:" + digest, "approver_key_id": key_id, "key_class": key_class}

    def root(answer):
        person = {"approver": "person", "expires_at": "2026-06-13T18:00:00Z", **answer}
        service = {"approver": "service", "expires_at": "2026-06-13T14:00:00Z", **APPROVED}
        unsigned = {"approver": "never-signed", "expires_at": "2036-06-13T14:00:00Z"}
        return {"contexts": [person, service, unsigned],
                "signoffs": [signed(person, "key:person", "A"), signed(service, "key:service", "B")]}

    for answer in (APPROVED, {}):
        assert emilia_verify._receipt_approvers(root(answer)) == {"person", "key:person", "service", "key:service"}
        assert emilia_verify._has_human_signoff(root(answer), ["A"]) is True
        assert emilia_verify._latest_approval_expiry(root(answer)) == "2026-06-13T18:00:00Z"
    for answer in ({"decision": "denied"}, {"decision": "later"}, {"decision": None}):
        assert emilia_verify._receipt_approvers(root(answer)) == {"service", "key:service"}
        assert emilia_verify._has_human_signoff(root(answer), ["A"]) is False
        assert emilia_verify._latest_approval_expiry(root(answer)) == "2026-06-13T14:00:00Z"


def test_a_role_and_a_name_cannot_be_split_at_another_blank():
    """Smith signs as "cfo John". The seat belongs to John Smith, the cfo."""
    quorum = _quorum({**APPROVED, "approver": "Smith"}, APPROVED)
    quorum["members"][0]["role"] = "cfo John"
    quorum["policy"]["approvers"][0] = {"role": "cfo", "approver": "John Smith"}
    result = verify_quorum(quorum, OPTS)
    assert (result["valid"], result["checks"]["roles_admitted"], result["checks"]["threshold_met"]) == (False, False, False)

    named = _quorum({**APPROVED, "approver": "John Smith"}, APPROVED)
    named["members"][0]["role"] = named["policy"]["approvers"][0]["role"] = "cfo of the group"
    assert verify_quorum(named, OPTS)["valid"] is True
