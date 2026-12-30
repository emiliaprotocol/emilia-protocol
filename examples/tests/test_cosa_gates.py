# SPDX-License-Identifier: Apache-2.0
"""What the gates of the two COSA examples let through.

A valid signature under the pinned key says who issued a receipt. It does not say for
whom, and it does not say that the approval was given. Every receipt here is genuinely
signed by the key that the example pins. NO network.

    PYTHONPATH=packages/python-verify python3 examples/tests/test_cosa_gates.py
    # or via pytest:
    PYTHONPATH=packages/python-verify pytest examples/tests/test_cosa_gates.py
"""
import importlib.util
import os
import secrets
import sys

_EXAMPLES = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(_EXAMPLES, "..", "packages", "python-verify"))

from emilia_verify import canonicalize  # noqa: E402

ACTION = "l5.broadcast.publish"


def _load(name, *path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_EXAMPLES, *path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


COMPOSE = _load("cosa_compose", "cosa-l5-l7-compose.py")
WIRED = _load("cosa_wired", "cosa", "cosa_l5_l7.py")


def _receipt(module, outcome, claim=None, **members):
    payload = {
        "receipt_id": "rcpt_" + secrets.token_hex(6),
        "subject": "agent:cosa-l5-plane",
        "created_at": module._now_iso(),
        "claim": {"action_type": ACTION, "outcome": outcome, "approver": "ep:approver:operator", **(claim or {})},
        **members,
    }
    value = module._b64u(module._APPROVER_SK.sign(canonicalize(payload).encode("utf-8")))
    return {"@version": "EP-RECEIPT-v1", "payload": payload, "signature": {"algorithm": "Ed25519", "value": value}}


def _publish(receipt_for):
    """Ask both gates. True when the irreversible action ran."""
    answers = []
    for ask in (
        lambda: COMPOSE.publish_broadcast("plane", "cogobj", receipt=receipt_for(COMPOSE)),
        lambda: WIRED.authorize(ACTION, receipt_for(WIRED), set()),
    ):
        try:
            answers.append(bool(ask()))
        except (PermissionError, WIRED.ReceiptRequired) as refusal:
            assert str(refusal), "a refusal says why"
            answers.append(False)
    assert answers[0] == answers[1], f"the two examples disagree: {answers}"
    return answers[0]


APPROVED = {"status": "approved", "signoff_required": True, "approver_id": "ep:approver:operator"}


def test_the_receipts_the_examples_issue_run():
    assert _publish(lambda module: (
        module.issue_receipt(ACTION, "ep:approver:operator", module._APPROVER_SK)
        if module is COMPOSE else module.issue_receipt(ACTION, "ep:approver:operator")
    ))


def test_a_given_approval_runs():
    for outcome in ("allow", "allow_with_signoff"):
        assert _publish(lambda module, o=outcome: _receipt(module, o, authorization=APPROVED))
        assert _publish(lambda module, o=outcome: _receipt(module, o, authorization={"status": "approved_pending_consume"}))
        assert _publish(lambda module, o=outcome: _receipt(
            module, o, authorization=APPROVED, signoff={"context": {"decision": "approved"}}))
    # The issuer's policy asked for no approval.
    assert _publish(lambda module: _receipt(module, "allow"))
    assert _publish(lambda module: _receipt(module, "allow", authorization={"signoff_required": False}))


def test_a_receipt_that_names_an_audience_is_refused():
    """The gates set no audience, so they cannot tell whether such a receipt is for them."""
    for audience in ("ep:org:acme:production", "ep:org:mallory:production", "", None, ["ep:org:acme:production"]):
        for outcome in ("allow", "allow_with_signoff"):
            assert not _publish(lambda module, o=outcome, a=audience: _receipt(module, o, authorization=APPROVED, audience=a)), audience


def test_a_required_approval_that_is_not_recorded_as_given_is_refused():
    for record in (
        {"signoff_required": True}, {"signoff_required": True, "status": None}, {"signoff_required": "yes"}, {"signoff_required": 0},
        {"status": "pending_signoff"}, {"status": "denied"}, {"status": "consumed"}, {"status": "APPROVED"},
        {"status": ""}, {"status": False}, {"status": {"value": "approved"}}, {"status": "denied", "signoff_required": False},
        "approved", ["approved"],
    ):
        for outcome in ("allow", "allow_with_signoff"):
            assert not _publish(lambda module, o=outcome, r=record: _receipt(module, o, authorization=r)), (outcome, record)
    assert not _publish(lambda module: _receipt(module, "allow_with_signoff"))
    assert not _publish(lambda module: _receipt(module, "allow_with_signoff", authorization={"signoff_required": False}))


def test_an_embedded_signoff_that_does_not_say_approved_is_refused():
    for signoff in (
        {"context": {"decision": "denied"}}, {"context": {"decision": "Approved"}}, {"context": {"decision": None}},
        {"context": {"decision": ["approved"]}}, {"context": {}}, {"context": "approved"}, {}, "approved", ["approved"], False,
    ):
        for outcome in ("allow", "allow_with_signoff"):
            assert not _publish(lambda module, o=outcome, s=signoff: _receipt(module, o, authorization=APPROVED, signoff=s)), signoff
            assert not _publish(lambda module, o=outcome, s=signoff: _receipt(module, o, claim={"signoff": s}, authorization=APPROVED)), signoff


def test_an_outcome_that_allows_nothing_is_refused():
    for outcome in ("deny", "observe", "", None, "ALLOW", ["allow"]):
        assert not _publish(lambda module, o=outcome: _receipt(module, o, authorization=APPROVED)), outcome


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    failures = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as error:
            failures += 1
            print(f"  FAIL  {name}\n        {error}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
