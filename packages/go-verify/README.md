# emilia-verify (Go)

Zero-dependency, **offline** verification of [EMILIA Protocol](https://www.emiliaprotocol.ai) trust receipts in Go. Standard library only — no EP account, no API key, no network. Just math.

It is a faithful port of [`@emilia-protocol/verify`](https://www.npmjs.com/package/@emilia-protocol/verify) (JavaScript) and [`emilia-verify`](https://pypi.org/project/emilia-verify/) (Python), and is **byte-compatible** with both: a receipt signed on the Node or Python side verifies here, and vice versa.

## Install

```bash
go get github.com/emiliaprotocol/emilia-protocol/packages/go-verify/v2
```

## Use

```go
import (
	"fmt"
	"os"

	emiliaverify "github.com/emiliaprotocol/emilia-protocol/packages/go-verify/v2"
)

func main() {
	raw, _ := os.ReadFile("receipt.json")
	pub := "MCowBQYDK2Vw..." // signer's Ed25519 public key, base64url SPKI DER

	res := emiliaverify.VerifyReceiptJSON(raw, pub)
	fmt.Println(res.Valid)            // true if every present check passed
	fmt.Println(res.Checks.Version)   // format is EP-RECEIPT-v1
	fmt.Println(res.Checks.Signature) // Ed25519 over the canonical payload
	fmt.Println(res.Checks.Anchor)    // *bool: nil if no Merkle anchor
}
```

## What it checks

`VerifyReceiptJSON` (or `VerifyReceipt` for an already-decoded `map[string]any`) runs up to three independent checks on an `EP-RECEIPT-v1` document:

1. **Version** — the document is a supported receipt format.
2. **Signature** — Ed25519 over the **recursive canonical JSON** of `payload`, using the signer's SPKI-DER public key.
3. **Anchor** *(if present)* — `alg` must be `EP-MERKLE-v2`. The leaf must equal hex `SHA-256(0x00 || canonicalize(payload))`, which binds the anchor to this receipt, and the inclusion proof must fold back to the claimed root. Each step is hex `SHA-256(0x01 || left || right)` over the hex strings themselves; `position` says which side the sibling is on. An anchor without that `alg` is the legacy `EP-MERKLE-v1` form (sorted pairs, not bound to the payload), which is refused unless the caller passes `WithAllowLegacyMerkle()`.

`Valid` is true when the version and signature pass and the anchor is either absent or valid.
An anchor that is present but incomplete is not absent: it makes the receipt invalid.

An authentic receipt is not yet a receipt for you. One issuer can sign for many customers with
one key, as the hosted EMILIA service does, and names the customer in the signed member
`audience`, `ep:org:<organization id>:<environment>`. Compare it with your own value before you
act on a receipt.

Also exported: `VerifyMerkleAnchor` and `Canonicalize` for lower-level use.
`VerifyMerkleAnchor` folds only the legacy sorted-pair form. To check an
`EP-MERKLE-v2` anchor, use `VerifyReceiptJSON` or `VerifyReceipt`.

The v2 fixed-arity `VerifyWebAuthnSignoff` and `VerifyQuorum` APIs remain
source-compatible. Relying parties that pin browser origins use
`VerifyWebAuthnSignoffWithOrigins` and `VerifyQuorumWithOrigins`.

For an externally required quorum floor, use
`VerifyQuorumWithPolicy(quorum, rpID, allowedOrigins, expectedPolicy)`. It compares
the complete policy with the relying party's trusted pin before verification;
the unpinned APIs establish internal consistency only. Every member must be an
approval: its signed context says exactly `approved`, or predates typed decisions
and carries none. One member with any other decision makes the whole document
invalid (`Reason: "quorum_decision_not_approved"`), even when enough others
approved. Members that name an `authorization_instance` or `audience` must all
name the same one. Strong ordered policies
now require `ordered_chain_profile: "EP-QUORUM-SIGNOFF-CHAIN-v1"` and signed
`prev_signoff_hash` links to completed predecessor proofs. Legacy
`prev_context_hash` chains are refused by this profile. They cannot be upgraded
by relabelling: collect new signatures. Plain roster ordering and threshold
policies remain available only where the relying party permits those weaker
requirements. The new chain proves causal proof dependence, not trusted time,
human comprehension, or correct enrollment.

`VerifyTrustReceipt` accepts pinned `approverKeys`, a trusted `logPublicKey`,
and an optional RFC 3339 `now`. A key entry containing `compromised_at` is
terminal regardless of the receipt's claimed `issued_at`; when `now` is
supplied, issuance more than five minutes in the future is refused. Omitting
`now` retains offline historical verification.

Dates and times are RFC 3339 text with an upper-case `T` and `Z` and an explicit
offset, such as `2026-06-13T11:00:00Z` or `2026-06-13T13:00:00.25+02:00`. The date
and the time must exist. A fraction may have any number of digits; what lies below
a millisecond is cut off before two times are compared. The JavaScript, Python and
Go verifiers are tested against one table of readable and unreadable texts,
`conformance/vectors/time-text.v1.json`.

A date that is missing or nil sets no limit. A date that is present but cannot be
read closes the window it bounds: a pinned key with such a `valid_to` signs
nothing. The same holds for the `notBefore` and `notAfter` options of a time
attestation.

## Cross-language guarantee

`go test ./...` verifies the **same JS-signed receipt fixture** that the Python
suite checks (`packages/python-verify/tests/fixtures`), and confirms tampering,
a wrong key, and a broken anchor are all rejected. Agreement on the shared
corpus is evidence of implementation consistency; it is not a proof that every
possible canonicalization input is correct.

These are same-team ports in one repository. Agreement is a cross-language
consistency check, not evidence of independent implementation.

## Release integrity

`go-release.json` binds the module path, version, and required submodule tag.
The owner-dispatched release workflow tests and attests the exact dispatched
`main` commit without write credentials. After human approval, an isolated API
job creates that tag; a final read-only job validates the public proxy origin,
checksums, and complete source tree. Direct manual tag publication is not the
supported release path.

## License

Apache-2.0


## Experimental BME-04 resolution profile

`VerifyBME04ResolutionReceipt(rawReceipt, BME04ResolutionOptions)` provides a separate opt-in
`EP-RESOLUTION-BME04-v1` verifier for published binding-moment-envelope -04.
It consumes raw JSON, checks exact per-option action binding and native decline,
and admits only P-256/ES256. Independently configured profile, source, mapping,
role key and WebAuthn pins are required. A valid historical record never grants
authority without the actual action, nonce, initiator and evaluation time.

Existing v1 behavior is unchanged. This source addition is not yet part of a
package release or of automatic Gate integration: it is built only with
`-tags bme04`. See [the exact contract](../../docs/EP-RESOLUTION-BME04-CONTRACT.md)
for inputs, parser/time limits, tests, and required caller-side atomic consumption.
