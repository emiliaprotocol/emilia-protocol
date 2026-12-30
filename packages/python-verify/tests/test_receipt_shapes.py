# SPDX-License-Identifier: Apache-2.0
"""Malformed nested receipt values return VerifyResult, never exceptions."""

import base64
import hashlib
import json
from pathlib import Path

import emilia_verify
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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


# A presenter chooses every value in a document. The JavaScript suite walks the
# same vectors in hostile-input.test.js.
VECTORS = Path(__file__).parents[3] / "conformance" / "vectors"
ODD_VALUES = [{"a": 1}, {}, [], ["x"], [None], None, 1.5, 10 ** 400, -1, True, "", "x"]


def _vector(name, vector_id):
    corpus = json.loads((VECTORS / f"{name}.json").read_text(encoding="utf-8"))
    return next(v for v in corpus["vectors"] if v["id"] == vector_id)


def _paths(value, path=()):
    keys = value if isinstance(value, dict) else range(len(value)) if isinstance(value, list) else ()
    for key in keys:
        yield (*path, key)
        yield from _paths(value[key], (*path, key))


def _planted(value, path, odd):
    changed = json.loads(json.dumps(value))
    at = changed
    for key in path[:-1]:
        at = at[key]
    at[path[-1]] = odd
    return changed


def _time_attestation(v, attestation):
    opts = {"tsaKeys": v["tsa_keys"], "expectedHash": v["expected_hash"]}
    return emilia_verify.verify_time_attestation(attestation, opts)["valid"]


def _trust_receipt(v, receipt):
    pins = {"approverKeys": v["verification"]["approver_keys"], "logPublicKey": v["verification"]["log_public_key"]}
    return emilia_verify.verify_trust_receipt(receipt, {**pins, **(v.get("verify_opts") or {})})["valid"]


@pytest.mark.parametrize("name,vector_id,member,verify", [
    ("time-attestation.v1", "accept_pinned_hash_bounds", "time_attestation", _time_attestation),
    ("trust-receipt.exec.v1", "accept_valid_receipt", "trust_receipt", _trust_receipt),
    ("receipts.v1", "accept_with_merkle_anchor_v2", "document",
     lambda v, document: verify_receipt(document, v["public_key"]).valid),
])
def test_a_value_of_the_wrong_kind_is_refused_and_never_raises(name, vector_id, member, verify):
    vector = _vector(name, vector_id)
    assert verify(vector, vector[member]) is True
    for path in _paths(vector[member]):
        for odd in ODD_VALUES:
            assert verify(vector, _planted(vector[member], path, odd)) in (True, False), (path, odd)


@pytest.mark.parametrize("keys", [None, "x", ["x"], {"ep:tsa:roughtime-1": "x"}, {"ep:tsa:roughtime-1": ["x"]}, 1.5])
def test_a_time_authority_directory_of_the_wrong_kind_pins_nobody(keys):
    v = _vector("time-attestation.v1", "accept_pinned_hash_bounds")
    result = emilia_verify.verify_time_attestation(v["time_attestation"], {"tsaKeys": keys})
    assert result["valid"] is False and result["checks"]["tsa_key_pinned"] is False


# TestTrustReceiptLeafHashIsReadOrRefused in trust_receipt_test.go runs the same table.
@pytest.mark.parametrize("leaf_hash,valid", [
    ("absent", True), (None, True), ("", True),
    ("x", False), ("sha256:", False), (0, False), (False, False), ([], False), ({}, False), ([None], False),
])
def test_a_leaf_hash_that_cannot_be_read_is_not_an_absent_one(leaf_hash, valid):
    v = _vector("trust-receipt.exec.v1", "accept_valid_receipt")
    v["trust_receipt"]["log_proof"].pop("leaf_hash", None)
    if leaf_hash != "absent":
        v["trust_receipt"]["log_proof"]["leaf_hash"] = leaf_hash
    assert _trust_receipt(v, v["trust_receipt"]) is valid


@pytest.mark.parametrize("now", [8.64e15 + 1, 1e21, 10 ** 400, float("inf"), float("nan")])
def test_a_clock_beyond_every_date_is_unknown(now):
    args = {**_vector("currency.v1", "stale_status_list_revokes_this")["currency"]["args"], "now": now}
    assert emilia_verify.evaluate_currency(args)["currency_at_T"]["status"] == "unknown"


def _b64u(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


# TestExpectedHashIsComparedWithItsAlgorithm in instant_test.go and
# packages/verify/time-attestation.test.ts run the same cases.
def test_an_expected_hash_is_compared_with_its_algorithm_and_has_to_be_readable():
    key = Ed25519PrivateKey.generate()
    public = _b64u(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    seed = _vector("time-attestation.v1", "accept_pinned_hash_bounds")["time_attestation"]

    def verdict(hashed, expected):
        attestation = {**seed, "hashed": hashed, "proof": {**seed["proof"], "public_key": public}}
        attestation["proof"]["signature_b64u"] = _b64u(key.sign(emilia_verify._time_signed_payload(attestation)))
        return emilia_verify.verify_time_attestation(attestation, {
            "tsaKeys": {seed["ts_authority_id"]: {"public_key": public}}, "expectedHash": expected})["valid"]

    for algorithm, length in (("sha384", 96), ("sha512", 128)):
        covered, other = (f"{algorithm}:{digit * length}" for digit in "ab")
        assert verdict(covered, covered) is True
        assert verdict(covered, other) is False
    covered = "sha256:" + "c" * 64
    assert verdict(covered, "C" * 64) is True, "bare hex means SHA-256"
    # digest() instead of hexdigest() gives bytes, not text.
    for unreadable in (b"\xcc" * 32, "", "sha256:", "cc", {}, [covered], 0, False):
        assert verdict(covered, unreadable) is False, unreadable
    assert verdict(covered, None) is True


def test_an_artifact_hash_of_the_wrong_kind_matches_no_evidence_record():
    v = _vector("evidence-record.v1", "accept_two_link_sha256_then_sha384")

    def verdict(protected_hash):
        opts = {"tsaKeys": v["tsa_keys"], "protectedHash": protected_hash}
        return emilia_verify.verify_evidence_record(v["evidence_record"], opts)["valid"]

    hexadecimal = v["protected_hash"].removeprefix("sha256:")
    for wrong in (bytes.fromhex(hexadecimal), [v["protected_hash"]], {}, 0, "", "sha256:"):
        assert verdict(wrong) is False, wrong
    for right in (v["protected_hash"], hexadecimal, None):
        assert verdict(right) is True, right
