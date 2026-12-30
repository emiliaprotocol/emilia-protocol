# SPDX-License-Identifier: Apache-2.0
"""One reading of time text in every verifier of this package.

The table is shared with the JavaScript and Go packages, which run the same test
(packages/verify/instant.test.ts, packages/go-verify/instant_test.go).
"""
import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from emilia_verify import canonicalize, evaluate_agent_binding, evaluate_currency, verify_time_attestation
from emilia_verify._instant import instant_ms, instant_text

VECTORS = Path(__file__).resolve().parents[3] / "conformance" / "vectors"
TABLE = json.loads((VECTORS / "time-text.v1.json").read_text(encoding="utf-8"))
READABLE = [case["text"] for case in TABLE["cases"] if case["ms"] is not None]
UNREADABLE = [case["text"] for case in TABLE["cases"] if case["ms"] is None]


def test_the_shared_table_of_time_texts():
    assert len(READABLE) > 10 and len(UNREADABLE) > 30
    for case in TABLE["cases"]:
        assert instant_ms(case["text"]) == case["ms"], (case["text"], case["why"])
    for value in [*TABLE["not_text"], b"2026-06-13T11:00:00Z", object()]:
        assert instant_ms(value) is None, value


def test_an_instant_is_written_as_javascript_writes_it():
    for text in ("2026-06-13T11:00:00.000Z", "0000-01-01T00:00:00.000Z", "9999-12-31T23:59:59.999Z", "1969-12-31T23:59:59.999Z"):
        assert instant_text(instant_ms(text)) == text
    assert instant_text(instant_ms("9999-12-31T23:59:59-23:59")) == "+010000-01-01T23:58:59.000Z"


def _attested(time):
    key = Ed25519PrivateKey.generate()
    public = base64.urlsafe_b64encode(
        key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).decode().rstrip("=")
    fields = {"@version": "EP-TIME-ATTESTATION-v1", "hashed": "a" * 64, "time": time, "ts_authority_id": "tsa:one"}
    signature = base64.urlsafe_b64encode(key.sign(canonicalize(fields).encode())).decode().rstrip("=")
    attestation = {**fields, "proof": {"algorithm": "Ed25519", "signature_b64u": signature, "public_key": public}}
    return lambda **bounds: verify_time_attestation(attestation, {"tsaKeys": {"tsa:one": {"public_key": public}}, **bounds})


def test_a_genuine_signature_does_not_make_an_unreadable_time_readable():
    for text in READABLE:
        assert _attested(text)()["valid"] is True, text
    for text in UNREADABLE:
        result = _attested(text)()
        assert (result["valid"], result["checks"]["signature_valid"], result["checks"]["time_present"]) == (
            False, True, False), text


@pytest.mark.parametrize("text", UNREADABLE)
def test_an_unreadable_clock_or_observation_certifies_nothing(text):
    head = {"observed_at": "2026-06-13T11:00:00Z"}
    args = {"authentic_as_of_commit": True, "maxStalenessSeconds": 60, "freshHead": head}
    assert evaluate_currency({**args, "now": "2026-06-13T11:00:30Z"})["currency_at_T"]["status"] == "fresh"
    assert evaluate_currency({**args, "now": text})["currency_at_T"]["reason"] == "now_invalid"
    stale = evaluate_currency({**args, "now": "2026-06-13T11:00:30Z", "freshHead": {"observed_at": text}})
    assert stale["currency_at_T"]["reason"] == "fresh_head_malformed"

    context = {"agent_binding": {"agent_id": "a", "delegation": {"observed_at": "2026-06-13T11:00:00Z"}}}
    assert evaluate_agent_binding(context, 60, "2026-06-13T11:00:30Z")["fresh"] is True
    assert evaluate_agent_binding(context, 60, text)["fresh"] is False
