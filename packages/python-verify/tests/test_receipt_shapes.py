# SPDX-License-Identifier: Apache-2.0
"""Malformed nested receipt values return VerifyResult, never exceptions."""

import hashlib
import json
from pathlib import Path

import pytest
from emilia_verify import canonicalize, verify_merkle_anchor, verify_receipt

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("field,value", [
    ("signature", ["bad"]), ("signature", 1), ("signature", "bad"),
    ("signature", None), ("payload", ["bad"]), ("payload", 1),
    ("payload", None), ("anchor", ["bad"]), ("anchor", 1),
    ("anchor", "bad"),
])
def test_nested_field_types_fail_closed(field, value):
    doc = json.loads((FIXTURES / "receipt.json").read_text())
    public_key = (FIXTURES / "pubkey.txt").read_text().strip()
    doc[field] = value
    result = verify_receipt(doc, public_key)
    assert result.valid is False


# The Node, browser and Go suites run the same anchor table: web.test.ts and
# verify_test.go.
ANCHOR_SHAPE_ERROR = (
    "anchor_incomplete: an anchor must be an object with a string leaf_hash, "
    "an array merkle_proof and a string merkle_root"
)


def _anchored_receipt():
    doc = json.loads((FIXTURES / "receipt.json").read_text())
    public_key = (FIXTURES / "pubkey.txt").read_text().strip()
    leaf = hashlib.sha256(b"\x00" + canonicalize(doc["payload"]).encode("utf-8")).hexdigest()
    sibling = hashlib.sha256(b"sibling").hexdigest()
    anchor = {
        "alg": "EP-MERKLE-v2",
        "leaf_hash": leaf,
        "merkle_proof": [{"hash": sibling, "position": "right"}],
        "merkle_root": hashlib.sha256(b"\x01" + (leaf + sibling).encode("utf-8")).hexdigest(),
    }
    del doc["anchor"]
    return doc, public_key, anchor


def _assert_anchor_result(doc, public_key, anchor, error=None, modes=(False, True)):
    """The result is exactly this one, by default with and without the legacy opt-in."""
    for legacy in modes:
        result = verify_receipt(doc, public_key, allow_legacy_merkle=legacy)
        assert result.checks == {"version": True, "signature": True, "anchor": anchor}
        assert result.valid is (anchor is not False)
        assert result.error == error


def test_missing_or_null_anchor_is_no_anchor():
    doc, public_key, _ = _anchored_receipt()
    _assert_anchor_result(doc, public_key, None)
    _assert_anchor_result({**doc, "anchor": None}, public_key, None)


def test_complete_anchor_is_checked_including_an_empty_proof():
    doc, public_key, anchor = _anchored_receipt()
    _assert_anchor_result({**doc, "anchor": anchor}, public_key, True)
    one_leaf = {**anchor, "merkle_proof": [], "merkle_root": anchor["leaf_hash"]}
    _assert_anchor_result({**doc, "anchor": one_leaf}, public_key, True)


def test_complete_legacy_anchor_verifies_only_under_the_opt_in():
    doc, public_key, anchor = _anchored_receipt()
    pair = sorted((anchor["leaf_hash"], anchor["merkle_proof"][0]["hash"]))
    legacy = {key: value for key, value in anchor.items() if key != "alg"}
    legacy["merkle_root"] = hashlib.sha256("".join(pair).encode("utf-8")).hexdigest()
    _assert_anchor_result({**doc, "anchor": legacy}, public_key, False, modes=(False,))
    _assert_anchor_result({**doc, "anchor": legacy}, public_key, True, modes=(True,))


def _refused_anchors():
    _, _, anchor = _anchored_receipt()
    yield from ("x", "", [1], [], 1, 0, True, False)
    yield from ({}, {"alg": "EP-MERKLE-v2"})
    for member in ("leaf_hash", "merkle_proof", "merkle_root"):
        yield {key: value for key, value in anchor.items() if key != member}
    for member, values in (
        ("leaf_hash", (None, "", 5, 0, False, [], {})),
        ("merkle_proof", (None, "x", "", 5, 0, False, {})),
        ("merkle_root", (None, "", 5, 0, False, [], {})),
    ):
        for value in values:
            yield {**anchor, member: value}


@pytest.mark.parametrize("anchor", list(_refused_anchors()), ids=json.dumps)
def test_any_other_anchor_is_refused_with_a_reason(anchor):
    doc, public_key, _ = _anchored_receipt()
    _assert_anchor_result({**doc, "anchor": anchor}, public_key, False, ANCHOR_SHAPE_ERROR)


def _without(member):
    return lambda anchor: {k: v for k, v in anchor.items() if k != member}


@pytest.mark.parametrize("incomplete", [
    lambda a: {}, _without("leaf_hash"), _without("merkle_root"), _without("merkle_proof"),
    lambda a: {**a, "leaf_hash": ""}, lambda a: {**a, "merkle_root": ""}, lambda a: {**a, "leaf_hash": None},
    lambda a: {**a, "merkle_proof": None}, lambda a: {**a, "merkle_proof": {}}, lambda a: {**a, "merkle_root": 7},
    lambda a: {"status": "pending"}, lambda a: "pending", lambda a: [], lambda a: 1, lambda a: False, lambda a: "",
])
@pytest.mark.parametrize("legacy", [False, True])
def test_incomplete_anchor_is_invalid_not_skipped(incomplete, legacy):
    doc = json.loads((FIXTURES / "receipt.json").read_text())
    public_key = (FIXTURES / "pubkey.txt").read_text().strip()
    assert verify_receipt(doc, public_key).checks["anchor"] is True
    doc["anchor"] = incomplete(doc["anchor"])
    result = verify_receipt(doc, public_key, allow_legacy_merkle=legacy)
    assert result.valid is False
    assert result.checks == {"version": True, "signature": True, "anchor": False}
    assert result.error.startswith("anchor_incomplete: ")


def test_absent_and_null_anchor_are_complete_receipts():
    doc = json.loads((FIXTURES / "receipt.json").read_text())
    public_key = (FIXTURES / "pubkey.txt").read_text().strip()
    doc["anchor"] = None
    assert verify_receipt(doc, public_key).valid is True
    del doc["anchor"]
    result = verify_receipt(doc, public_key)
    assert result.valid is True
    assert result.checks["anchor"] is None


@pytest.mark.parametrize("invalid_hash", [chr(0xD800), chr(0xDFFF)])
def test_malformed_anchor_proof_unicode_returns_structured_failure(invalid_hash):
    # JSON decoders accept escaped lone surrogates. The valid signed payload
    # must not let malformed, unsigned Merkle material escape as an exception.
    doc = json.loads((FIXTURES / "receipt.json").read_text())
    public_key = (FIXTURES / "pubkey.txt").read_text().strip()
    leaf = hashlib.sha256(b"\x00" + canonicalize(doc["payload"]).encode("utf-8")).hexdigest()
    proof = [{"position": "right", "hash": invalid_hash}]
    doc["anchor"] = {
        "alg": "EP-MERKLE-v2",
        "leaf_hash": leaf,
        "merkle_proof": proof,
        "merkle_root": "0" * 64,
    }
    result = verify_receipt(doc, public_key)
    assert result.valid is False
    assert result.checks["signature"] is True
    assert result.checks["anchor"] is False
    assert verify_merkle_anchor(leaf, proof, "0" * 64, v2=True) is False
    assert verify_merkle_anchor(leaf, proof, "0" * 64, v2=False) is False
