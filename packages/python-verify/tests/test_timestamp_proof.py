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
import hashlib
import json
import os
import sys

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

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


# Tokens minted here, for shapes that openssl does not emit. The cases mirror
# packages/verify/timestamp-proof.test.ts.
def _tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    n = len(body)
    length = bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else b"\x82" + n.to_bytes(2, "big")
    return bytes([tag]) + length + body


_DIGEST_ALGORITHM = {
    "sha256": bytes.fromhex("300d06096086480165030402010500"),
    "sha384": bytes.fromhex("300d06096086480165030402020500"),
    "sha512": bytes.fromhex("300d06096086480165030402030500"),
}
# ecdsa-with-SHA256, ecdsa-with-SHA384 and ecdsa-with-SHA512.
_ECDSA_ALGORITHM = {
    "sha256": bytes.fromhex("300a06082a8648ce3d040302"),
    "sha384": bytes.fromhex("300a06082a8648ce3d040303"),
    "sha512": bytes.fromhex("300a06082a8648ce3d040304"),
}
_HASH = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}
_MINTED_KEY = ec.generate_private_key(ec.SECP256R1())


def _verify_minted(
    digest="sha256",           # digestAlgorithm
    signature_algorithm=None,  # the hash that signatureAlgorithm names, default digest
    signed_over=None,          # the hash that the signature is over, default digest
    hash_algorithm=_DIGEST_ALGORITHM["sha256"],
    gen_time=_tlv(0x18, b"20260701120000Z"),
    attribute=b"",             # appended to the signed attributes
):
    """Mint a token, sign it with _MINTED_KEY and verify it under that key. The
    signature covers the TSTInfo and the signed attributes as given, so only the
    given fields can cause a refusal. Returns (verified, gen_time, reason)."""
    tst_info_type = bytes.fromhex("060b2a864886f70d0109100104")
    imprint = bytes(32)
    tst_info = _tlv(0x30, bytes.fromhex("020101"), bytes.fromhex("06028837"),
                    _tlv(0x30, hash_algorithm, _tlv(0x04, imprint)), bytes.fromhex("020101"), gen_time)
    attributes = b"".join([
        _tlv(0x30, bytes.fromhex("06092a864886f70d010903"), _tlv(0x31, tst_info_type)),
        _tlv(0x30, bytes.fromhex("06092a864886f70d010904"), _tlv(0x31, _tlv(0x04, hashlib.new(digest, tst_info).digest()))),
        attribute,
    ])
    signature = _MINTED_KEY.sign(_tlv(0x31, attributes), ec.ECDSA(_HASH[signed_over or digest]))
    signer_info = _tlv(0x30, bytes.fromhex("020103"), _tlv(0x80, bytes(20)), _DIGEST_ALGORITHM[digest],
                       _tlv(0xA0, attributes), _ECDSA_ALGORITHM[signature_algorithm or digest], _tlv(0x04, signature))
    token = _tlv(0x30, bytes.fromhex("06092a864886f70d010702"), _tlv(0xA0, _tlv(
        0x30, bytes.fromhex("020103"), _tlv(0x31, _DIGEST_ALGORITHM[digest]),
        _tlv(0x30, tst_info_type, _tlv(0xA0, _tlv(0x04, tst_info))), _tlv(0x31, signer_info))))
    spki = _MINTED_KEY.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    r = verify_timestamp_proof(token, imprint, base64.b64encode(spki).decode())
    return r["verified"], r["gen_time"], r.get("reason")


@pytest.mark.parametrize("digest, signature_algorithm, signed_over", [
    (digest, named, signed_over)
    for digest in _HASH for named in _HASH for signed_over in dict.fromkeys((digest, named))
])
def test_ecdsa_algorithm_fields_must_name_the_same_hash(digest, signature_algorithm, signed_over):
    # Neither field is signed. RFC 5753 section 2.1.1 requires them to agree.
    verified, _, reason = _verify_minted(digest, signature_algorithm, signed_over)
    assert (verified, reason) == ((True, None) if digest == signature_algorithm else (False, "bad_signature"))


def test_outer_element_must_not_run_past_its_parent():
    # The accept vector with an outer SEQUENCE one octet shorter than its contents.
    token, digest, keys = _accept_token()
    short = token[:2] + (int.from_bytes(token[2:4], "big") - 1).to_bytes(2, "big") + token[4:]
    r = verify_timestamp_proof(short, digest, keys)
    assert (r["verified"], r.get("reason")) == (False, "unparseable_token")


@pytest.mark.parametrize("attribute", [
    pytest.param("3006" + "06028837" + "310c", id="attribute values"),
    pytest.param("3008" + "06028837" + "3102050c", id="attribute value"),
    pytest.param("3014" + "06028837" + "31020500", id="attribute"),
])
def test_signed_element_must_not_run_past_its_parent(attribute):
    # The 12 octets after the last signed attribute are the signatureAlgorithm,
    # which is not signed.
    assert _verify_minted(attribute=bytes.fromhex(attribute)) == (False, None, "unparseable_token")


@pytest.mark.parametrize("hash_algorithm", [
    pytest.param("30020500", id="NULL in place of the OID"),
    pytest.param("30020600", id="an empty OID"),
    pytest.param("3000", id="an empty SEQUENCE"),
])
def test_malformed_imprint_hash_algorithm_is_refused(hash_algorithm):
    assert _verify_minted(hash_algorithm=bytes.fromhex(hash_algorithm)) == (False, None, "unparseable_token")


@pytest.mark.parametrize("tag, value, gen_time", [
    (0x18, "20260701120000Z", "2026-07-01T12:00:00Z"),
    (0x18, "20260701235959.9999999999Z", "2026-07-01T23:59:59.9999999999Z"),
    (0x18, "20280229000000Z", "2028-02-29T00:00:00Z"),
    (0x18, "20000229000000Z", "2000-02-29T00:00:00Z"),
    (0x18, "00000101000000Z", "0000-01-01T00:00:00Z"),
    (0x18, "99991231235959Z", "9999-12-31T23:59:59Z"),
    # Month and day.
    (0x18, "20260001120000Z", None),
    (0x18, "20261301120000Z", None),
    (0x18, "20260700120000Z", None),
    (0x18, "20260732120000Z", None),
    (0x18, "20260431120000Z", None),
    (0x18, "20260230120000Z", None),
    (0x18, "20260229120000Z", None),
    (0x18, "21000229120000Z", None),
    # Time of day. The last one was a leap second.
    (0x18, "20260701240000Z", None),
    (0x18, "20260701250000Z", None),
    (0x18, "20260701126000Z", None),
    (0x18, "20260701120060Z", None),
    (0x18, "20161231235960Z", None),
    # Trailing newline.
    (0x18, "20260701120000Z\n", None),
    (0x18, "20260701120000.5Z\n", None),
    # UTCTime.
    (0x17, "260701120000Z", "2026-07-01T12:00:00Z"),
    (0x17, "261301120000Z", None),
    (0x17, "260230120000Z", None),
    (0x17, "260701240000Z", None),
    (0x17, "161231235960Z", None),
    (0x17, "260701120000Z\n", None),
])
def test_gen_time_must_be_a_real_utc_date_and_time_of_day(tag, value, gen_time):
    want = (True, gen_time, None) if gen_time else (False, None, "unparseable_token")
    assert _verify_minted(gen_time=_tlv(tag, value.encode())) == want
