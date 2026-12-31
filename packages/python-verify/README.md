# emilia-verify (Python)

Zero-infrastructure verification of **EMILIA Protocol** trust receipts — pure Python,
one dependency (`cryptography`). A faithful port of [`@emilia-protocol/verify`](https://www.npmjs.com/package/@emilia-protocol/verify):
recursive canonical JSON + Ed25519 (SPKI-DER public key) + `EP-MERKLE-v2` anchors.

**The guarantee:** a receipt signed on the Node side verifies here, and vice versa —
proven by a cross-language test (`tests/test_verify.py` verifies a JS-signed fixture).
No EP account, no API key. Just math.

## Install
```bash
pip install emilia-verify
# or, from the repo:  pip install packages/python-verify
```

## Use
```python
from emilia_verify import verify_receipt

result = verify_receipt(receipt_doc, signer_public_key_base64url)
if result.valid:
    print("authorized by", receipt_doc["payload"]["claim"]["approver"])
else:
    print("rejected:", result.checks, result.error)
```

`verify_receipt(doc, public_key_base64url) -> VerifyResult(valid, checks, error)` checks
the version, the Ed25519 signature over the canonical payload, and (when present) the
Merkle anchor. It never raises on bad input — a malformed receipt returns `valid=False`.
So does a receipt that carries an incomplete anchor; one without an anchor is complete.

An authentic receipt is not yet a receipt for you. One issuer can sign for many customers with
one key, as the hosted EMILIA service does, and names the customer in the signed member
`audience`, `ep:org:<organization id>:<environment>`. Compare it with your own value before you
act on a receipt, or let [`emilia-crewai`](https://github.com/emiliaprotocol/emilia-protocol/blob/main/packages/crewai/README.md#only-receipts-that-are-for-you)
decide, which takes your value as `audience`.

An anchor's `alg` must be `EP-MERKLE-v2`. Its `leaf_hash` must equal hex
`SHA-256(0x00 || canonicalize(payload))`, which binds the anchor to this receipt, and its
proof must fold back to `merkle_root`. Each step is hex `SHA-256(0x01 || left || right)`
over the hex strings themselves; `position` says which side the sibling is on. An anchor
without that `alg` is the legacy `EP-MERKLE-v1` form (sorted pairs, not bound to the
payload), which is refused unless you pass `allow_legacy_merkle=True`.

Also exported: `verify_merkle_anchor(leaf_hash, proof, expected_root)` and
`canonicalize(value)` (the exact canonical-JSON used for signing). `verify_merkle_anchor`
only folds a proof, and it uses the legacy sorted-pair form unless you pass `v2=True`.

`verify_trust_receipt(receipt, opts)` also accepts pinned `approverKeys`, a
trusted `logPublicKey`, and an optional RFC 3339 `now`. A key entry containing
`compromised_at` is terminal regardless of the receipt's claimed `issued_at`;
when `now` is supplied, issuance more than five minutes in the future is
refused. Omitting `now` retains offline historical verification.

Dates and times are RFC 3339 text with an upper-case `T` and `Z` and an explicit
offset, such as `2026-06-13T11:00:00Z` or `2026-06-13T13:00:00.25+02:00`. The date
and the time must exist. A fraction may have any number of digits; what lies below
a millisecond is cut off before two times are compared. The JavaScript, Python and
Go verifiers are tested against one table of readable and unreadable texts,
`conformance/vectors/time-text.v1.json`.

A date that is missing or `None` sets no limit. A date that is present but cannot
be read closes the window it bounds: a pinned key with such a `valid_to` signs
nothing. The same holds for the `notBefore` and `notAfter` options of a time
attestation.

For a quorum, call `verify_quorum(quorum, {"expectedPolicy": trusted_policy,
"rpId": rp_id, "allowedOrigins": origins})`. `expectedPolicy` pins the entire
policy; without it, a valid result means internal consistency, not satisfaction
of the relying party's required floor. Every member must be an approval: its
signed context says exactly `approved`, or predates typed decisions and carries
none. One member with any other decision makes the whole document invalid
(`reason: "quorum_decision_not_approved"`), even when enough others approved.
Members that name an `authorization_instance` or `audience` must all name the
same one. Strong ordered policies require
`ordered_chain_profile: "EP-QUORUM-SIGNOFF-CHAIN-v1"` and signed
`prev_signoff_hash` links to completed predecessor proofs. Legacy context-only
chains are refused and need new signatures, not relabelling. Plain roster
ordering and threshold policies remain available where explicitly permitted.
The new chain proves causal proof dependence, not trusted time, human
comprehension, or correct enrollment.

## Why this exists
A trust receipt is only as useful as the number of places that can check it. Shipping a
verifier in the Python agent ecosystem (LangChain, CrewAI, AutoGen, LlamaIndex) means a
receipt minted anywhere can be verified offline, in the language your agent already speaks.

## Publishing (maintainers)

Direct local upload is intentionally unsupported. Create the version-matching
`python-verify-v<version>` tag from merged `main`, then manually dispatch
`publish-python-verify.yml` with the exact typed confirmation and approve the
protected `registry-publishing-approval` job. The workflow builds twice,
attests the exact wheel and source distribution, publishes through PyPI OIDC,
and byte-compares both registry artifacts.

Apache-2.0.


## Experimental BME-04 resolution profile

`emilia_verify.resolution_bme04.verify_bme04_resolution_receipt(raw_receipt, opts)` provides a separate opt-in
`EP-RESOLUTION-BME04-v1` verifier for published binding-moment-envelope -04.
It consumes raw JSON, checks exact per-option action binding and native decline,
and admits only P-256/ES256. Independently configured profile, source, mapping,
role key and WebAuthn pins are required. A valid historical record never grants
authority without the actual action, nonce, initiator and evaluation time.

Existing v1 behavior is unchanged. This source addition is not yet a package
release, so the PyPI wheel and source distribution do not contain this module,
and it is not an automatic Gate integration. See [the exact contract](../../docs/EP-RESOLUTION-BME04-CONTRACT.md)
for inputs, parser/time limits, tests, and required caller-side atomic consumption.
