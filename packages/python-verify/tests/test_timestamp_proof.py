# SPDX-License-Identifier: Apache-2.0
"""RFC 3161 timestamp-proof Python port coverage.

Runs the SHARED conformance/vectors/timestamp-proof.v1.json (the same file the
JS and Go lanes consume, produced by conformance/vectors/generate-timestamp-proof.mjs)
through verify_timestamp_proof and asserts every vector's expect.valid, plus the
DISTINCT refusal reason per reject vector so the Python port refuses along the
same path as the JS/Go references (not merely "some" refusal).

    pytest packages/python-verify -k timestamp_proof
"""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from emilia_verify import (  # noqa: E402
    TIMESTAMP_PROOF_ALG,
    _tsp_decode_oid,
    _tsp_read_tlv,
    verify_timestamp_proof,
)

_VECTORS = os.path.join(
    os.path.dirname(__file__), "..", "..", "..",
    "conformance", "vectors", "timestamp-proof.v1.json",
)


def _load():
    with open(_VECTORS) as f:
        return json.load(f)["vectors"]


def _by_id():
    return {v["id"]: v for v in _load()}


def test_alg_identifier():
    assert TIMESTAMP_PROOF_ALG == "RFC3161"


def test_every_vector_matches_expected():
    vectors = _load()
    assert len(vectors) >= 13
    for v in vectors:
        r = verify_timestamp_proof(v["timestamp_proof"], v.get("expected_digest"), v.get("pinned_tsa_keys"))
        assert r["verified"] == v["expect"]["valid"], f"{v['id']}: got {r}"


def test_accept_reports_key_id_and_gen_time():
    v = _by_id()["accept_authentic_pinned_rsa_sha256"]
    r = verify_timestamp_proof(v["timestamp_proof"], v["expected_digest"], v["pinned_tsa_keys"])
    assert r["verified"] is True, r
    assert "reason" not in r  # success carries no reason (parity with JS)
    assert r["tsa_key_id"].startswith("sha256:")
    assert len(r["tsa_key_id"]) == len("sha256:") + 64
    assert r["gen_time"].endswith("Z")


def test_reject_reasons_are_distinct():
    byid = _by_id()
    expected = {
        "reject_missing_token": "missing_token",
        "reject_malformed_expected_digest": "missing_or_malformed_expected_digest",
        "reject_unpinned_tsa_empty": "unpinned_tsa",
        "reject_unloadable_pinned_key": "unpinned_tsa",
        "reject_digest_mismatch": "digest_mismatch",
        "reject_wrong_pinned_key": "bad_signature",
        "reject_tampered_signature": "bad_signature",
        "reject_unparseable_garbage": "unparseable_token",
        "reject_not_signed_data": "not_signed_data",
    }
    for vid, want in expected.items():
        v = byid[vid]
        r = verify_timestamp_proof(v["timestamp_proof"], v.get("expected_digest"), v.get("pinned_tsa_keys"))
        assert r["verified"] is False, f"{vid}: expected refusal"
        assert r["reason"] == want, f"{vid}: reason={r['reason']} want {want}"


def test_digest_binds_before_signature():
    # Correct signer key, but the caller expected a different digest: must refuse
    # with digest_mismatch, never leak a signature-based verdict first.
    v = _by_id()["accept_authentic_pinned_rsa_sha256"]
    wrong = "sha256:" + ("a" * 64)
    r = verify_timestamp_proof(v["timestamp_proof"], wrong, v["pinned_tsa_keys"])
    assert r["verified"] is False
    assert r["reason"] == "digest_mismatch"


def test_never_raises_on_garbage_inputs():
    for bad in (None, "", "   ", b"", 12345, {"not": "a token"}):
        r = verify_timestamp_proof(bad, "sha256:" + ("a" * 64), "not-a-key")
        assert r["verified"] is False
        assert isinstance(r["reason"], str)


# Malformed DER. The cases mirror packages/verify/timestamp-proof.test.ts.
def _accept_token():
    v = _by_id()["accept_authentic_pinned_rsa_sha256"]
    return base64.b64decode(v["timestamp_proof"]), v["expected_digest"], v["pinned_tsa_keys"]


def _content_info(body: bytes) -> bytes:
    return b"\x30\x82" + len(body).to_bytes(2, "big") + body


def test_out_of_range_lengths_are_refused():
    token, digest, keys = _accept_token()
    body = token[4:]
    assert verify_timestamp_proof(_content_info(body), digest, keys)["verified"] is True
    tokens = [bytes.fromhex("30060284fffffffa"), bytes.fromhex("30090201000284fffffff7")]
    tokens += [_content_info(body + bytes.fromhex("0584" + n)) for n in ("7fffffff", "80000000", "ffff0000")]
    for bad in tokens:
        r = verify_timestamp_proof(bad, digest, keys)
        assert r["verified"] is False
        assert r["reason"] == "unparseable_token"


def test_malformed_signed_attributes_are_refused_not_raised():
    token, digest, keys = _accept_token()
    at = token.index(bytes.fromhex("a081a4301a")) + 3
    # A length past the end, lengths of 2^31 and more, and a type that is not an OID.
    for h in ("3083ffffff", "308480000000", "3084fffffffa", "301a0509"):
        patch = bytes.fromhex(h)
        r = verify_timestamp_proof(token[:at] + patch + token[at + len(patch):], digest, keys)
        assert r["verified"] is False
        assert r["reason"] == "unparseable_token", h


def test_large_oid_arcs_and_tag_numbers_match_nothing():
    token, digest, keys = _accept_token()
    after_content_type = token[15:]
    # contentType 1.2.840.113549.1.7.x: x is 2^32 + 2, 2^64 + 2, then 5000 septets.
    for arc in (b"\x90\x80\x80\x80\x02", b"\x82" + b"\x80" * 8 + b"\x02", b"\xff" * 4999 + b"\x7f"):
        oid = bytes.fromhex("2a864886f70d0107") + arc
        header = b"\x06" + (bytes([len(oid)]) if len(oid) < 0x80 else b"\x82" + len(oid).to_bytes(2, "big"))
        r = verify_timestamp_proof(_content_info(header + oid + after_content_type), digest, keys)
        assert r["verified"] is False
        assert r["reason"] == "not_signed_data"
    # The outer SEQUENCE (tag number 16) with tag numbers 2^32 + 16 and 2^64 + 16.
    for tag in ("3f9080808010", "3f82808080808080808010"):
        r = verify_timestamp_proof(bytes.fromhex(tag) + token[1:], digest, keys)
        assert r["verified"] is False
        assert r["reason"] == "unparseable_token"


def test_uuid_based_oid_is_decoded_not_refused():
    # 2.25.<128-bit arc>, a valid signed attribute type.
    node = _tsp_read_tlv(bytes.fromhex("06146983f09da7ebcfdee0c7a1a7b2c0948cc8f9d776"), 0)
    assert _tsp_decode_oid(node).startswith("2.25.")


def test_signature_algorithm_must_not_be_ecdsa_under_an_rsa_key():
    # signatureAlgorithm is not signed, so the authentic token still verifies with
    # another RSA OID in it. The ECDSA OIDs are padded to the same length.
    token, digest, keys = _accept_token()
    rsa_encryption = bytes.fromhex("300d06092a864886f70d0101010500")
    assert token.count(rsa_encryption) == 1
    for algorithm, reason in {
        "300d06092a864886f70d01010b0500": None,  # sha256WithRSAEncryption
        "300d06092a864886f70d01010c0500": None,  # sha384WithRSAEncryption
        "300d06092a864886f70d01010d0500": None,  # sha512WithRSAEncryption
        "300d06082a8648ce3d040302040100": "bad_signature",  # ecdsa-with-SHA256
        "300d06082a8648ce3d040303040100": "bad_signature",  # ecdsa-with-SHA384
        "300d06082a8648ce3d040304040100": "bad_signature",  # ecdsa-with-SHA512
    }.items():
        r = verify_timestamp_proof(token.replace(rsa_encryption, bytes.fromhex(algorithm)), digest, keys)
        assert (r["verified"], r.get("reason")) == (reason is None, reason), algorithm
