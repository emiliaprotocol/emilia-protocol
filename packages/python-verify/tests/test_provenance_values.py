# SPDX-License-Identifier: Apache-2.0
"""Provenance documents are written by whoever presents them.

Scope containment is checked against its definition on generated scopes and stays
fast on long ones; whatever a presenter puts into a member, the verifiers answer
with a verdict. Mirrors tests/provenance-scope-containment.test.ts,
tests/provenance-hostile-values.test.ts and packages/go-verify/provenance_values_test.go.
"""
import copy
import json
import random
import re
import time
from pathlib import Path

import pytest

from emilia_verify import _scope_containment_violations, verify_provenance_offline, verify_trust_receipt

VECTOR = next(
    v for v in json.loads((Path(__file__).resolve().parents[3] / "conformance" / "vectors" / "provenance.exec.v1.json")
                          .read_text(encoding="utf-8"))["vectors"]
    if v["expect"]["valid"] and len(v["provenance_chain"]["delegation_chain"]) == 2)


# ── scope containment ────────────────────────────────────────────────────────
def _contained(parent, child):
    return not _scope_containment_violations({"scope": parent}, {"scope": child})


def _well_formed(token):
    base = token[:-2] if isinstance(token, str) and token.endswith(".*") else token
    return isinstance(token, str) and (
        token == "*" or re.fullmatch(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*", base) is not None)


def _contained_by_definition(parent, child):
    """Every child token tested against every parent token."""
    def permits(action):
        return any(_well_formed(grant) and (
            grant in ("*", action) or (grant.endswith(".*") and (action + ".").startswith(grant[:-1])))
            for grant in parent)

    return all(_well_formed(token) and (
        "*" in parent if token == "*" else permits(token[:-2] if token.endswith(".*") else token)) for token in child)


def test_scope_containment_agrees_with_its_definition():
    pick = random.Random(7)
    odd = ["*", "", ".*", "a..b", ".a", "a.", "a*", "a.*.b", 7, None, ["a"], "a\n"]

    def scope():
        tokens = []
        for _ in range(pick.randrange(7)):
            path = ".".join(pick.choice(["a", "b", "ab", "a-b", "c_1"]) for _ in range(pick.randrange(1, 5)))
            tokens.append(pick.choice([path, path, path + ".*", path + ".*", pick.choice(odd)]))
        return tokens

    contained = 0
    for _ in range(20_000):
        parent, child = scope(), scope()
        expected = _contained_by_definition(parent, child)
        contained += expected
        assert _contained(parent, child) is expected, (parent, child)
    assert 2_000 < contained < 18_000, "the generated scopes must exercise both answers"


def test_scope_containment_time_follows_the_length_of_the_scopes():
    parent = [f"area{i}.desk{i}.*" for i in range(8_000)]
    child = [f"area{i}.desk{i}.release" for i in range(8_000)]
    started = time.process_time()
    assert _contained(parent, child) is True
    assert _contained(parent, [*child, "area8000.desk8000.release"]) is False
    assert time.process_time() - started < 3


@pytest.mark.parametrize("child", ["payment.release", {"0": "payment.release"}, 7, True, ""])
def test_a_child_scope_that_is_not_a_list_is_a_violation(child):
    assert _contained(["*"], child) is False
    assert _contained(["*"], None) is True, "a missing scope is judged at the leaf"


def test_a_value_cap_is_a_number_or_plain_decimal_text_and_never_no_cap():
    def caps(parent, child):
        return not _scope_containment_violations({"max_value_usd": parent}, {"max_value_usd": child})

    for parent, child in ((1000, 500), ("1000.50", "1000.50"), ("1000.50", 1000), (None, 5000), (1000, None)):
        assert caps(parent, child) is True, (parent, child)
    assert caps("1000.50", 1001) is False
    for cap in ("", " 500 ", "0x10", "1e2", "5_0", "+5", ".5", "5.", "1,000", "NaN", "Infinity", "9" * 400, "\u0665",
                True, [], [5], {}, float("nan"), float("inf"), 10 ** 400):
        assert caps(None, cap) is False, cap
        assert caps(1000, cap) is False, cap


# ── misplaced values ─────────────────────────────────────────────────────────
def _verify(doc, now=VECTOR["now_ms"]):
    return verify_provenance_offline(doc, {
        "delegationKeys": VECTOR["delegation_keys"], "rootVerification": VECTOR["root_verification"],
        "actionVerification": VECTOR["action_verification"], "now": now})


@pytest.mark.parametrize("now", [float("nan"), float("inf"), float("-inf"), "2026-06-13T12:00:00Z", True, []])
def test_a_clock_that_is_not_a_finite_number_is_refused(now):
    result = _verify(VECTOR["provenance_chain"], now)
    assert (result["valid"], result["checks"]["delegations_not_expired"], result["errors"]) == (
        False, False, ["verification reference time must be finite"])


@pytest.mark.parametrize("delegatee", [None, "", 7, ["ep:agent:A"]])
def test_nobody_continues_a_delegation_that_names_nobody(delegatee):
    for claimed in (delegatee, "ep:agent:stranger"):
        doc = _with_value(("delegation_chain", 0, "delegatee"), delegatee)
        doc["delegation_chain"][1].update(delegator=claimed, parent_ref=claimed)
        assert _verify(doc)["checks"]["chain_links_bound"] is False, claimed


def _paths(value, prefix=()):
    members = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for key, member in members:
        yield (*prefix, key)
        yield from _paths(member, (*prefix, key))


def _with_value(path, value):
    doc = copy.deepcopy(VECTOR["provenance_chain"])
    target = doc
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return doc


def test_every_misplaced_value_gets_a_verdict():
    assert _verify(VECTOR["provenance_chain"])["valid"] is True
    paths = [*_paths(VECTOR["provenance_chain"]), ("agent_identity",), ("liability",),
             *(("delegation_chain", 1, key) for key in ("constraints", "max_value_usd", "parent_ref", "sequence"))]
    pins = VECTOR["root_verification"]
    for path in paths:
        for value in ({"toString": 1}, [{"toString": 1}], [], None, 7, "\ud800"):
            doc = _with_value(path, value)
            assert isinstance(_verify(doc)["valid"], bool), path
            if path[:2] == ("root_signoff", "receipt") and len(path) > 2:
                receipt = verify_trust_receipt(doc["root_signoff"]["receipt"], {
                    "approverKeys": pins["approver_keys"], "logPublicKey": pins["log_public_key"],
                    "rpId": pins["rp_id"], "allowedOrigins": pins["allowed_origins"]})
                assert isinstance(receipt["valid"], bool), path


@pytest.mark.parametrize("chain", [
    lambda links: [links[0], None],
    lambda links: [links[0], []],
    lambda links: {"0": links[0], "1": links[1]},
    lambda links: "none",
    lambda links: [links[0], {**links[1], "sequence": "1"}],
    lambda links: [links[0], {**links[1], "sequence": True}],
])
def test_a_chain_that_is_not_a_list_of_links_is_named(chain):
    doc = _with_value(("delegation_chain",), chain(copy.deepcopy(VECTOR["provenance_chain"]["delegation_chain"])))
    result = _verify(doc)
    assert (result["valid"], result["checks"]["chain_links_bound"]) == (False, False)
    assert result["errors"][-1] == "delegation_chain is not a list of delegation objects in numeric sequence"


@pytest.mark.parametrize("parent, child", [
    ({"max": 5}, "max"), ("eu-only", "anywhere"), (["eu"], ["us"]), ("eu-only", None), (5, 6)])
def test_constraints_without_named_keys_must_be_repeated_unchanged(parent, child):
    def checks(second):
        doc = _with_value(("delegation_chain", 0, "constraints"), parent)
        doc["delegation_chain"][1]["constraints"] = second
        return _verify(doc)["checks"]["constraints_monotonic"]

    assert checks(child) is False
    assert checks(copy.deepcopy(parent)) is True
