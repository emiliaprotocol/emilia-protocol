# Changelog

## Unreleased

### Fixed

- Timestamp proof: DER lengths are bounds-checked before conversion to `int`,
  so 32-bit builds give the same results as 64-bit builds, and large tag
  numbers and OID arcs saturate instead of wrapping. Valid tokens verify as
  before.
- Timestamp proof: a token signed by an RSA key verifies when its
  `signatureAlgorithm` also names the digest, such as
  `sha256WithRSAEncryption`. It was refused as `bad_signature`.
- Timestamp proof: a malformed signed attribute is refused as
  `unparseable_token` instead of being skipped. Both changes match the
  JavaScript and Python verifiers.
- Timestamp proof: an ECDSA token whose `signatureAlgorithm` and
  `digestAlgorithm` name different hashes is refused as `bad_signature`, as RFC
  5753 requires them to match. One signed over the `digestAlgorithm` hash used to
  verify.
- Timestamp proof: a malformed `messageImprint` hash algorithm, and a `genTime`
  that is not a real UTC date and time of day, such as month 13, 30 February, hour
  24 or a leap second, are refused as `unparseable_token`. Both used to verify.
- Timestamp proof: a DER element that runs past the end of its parent is refused
  as `unparseable_token`. It used to verify when it stayed inside the token.

### Changed

- `VerifyReceipt` and `VerifyReceiptJSON` treat `anchor` as absent only when
  the member is missing or `null`. Any other value must be an object with a
  string `leaf_hash`, an array `merkle_proof` and a string `merkle_root`.
  Otherwise the receipt is refused: `Checks.Anchor` points to `false` and
  `Error` names the expected shape.

### Compatibility

- Until now a receipt with an incomplete or malformed `anchor`, such as `{}`,
  could verify as if it had no anchor. It is now refused. Leave `anchor` out, or
  set it to `null`, when there is nothing to anchor. Receipts that have no
  anchor, or an anchor that verifies, are unaffected.

## 2.5.0 (2026-10-04)

### Added

- Add `CompileAECRequirementExpression`, `EvaluateAECRequirementExpression`,
  `AECCompiledExpression`, `AECExpressionEvaluation`, and
  `AECExpressionParseDomain` for AEC -08 expression diagnostics. One parse
  supplies the canonical parse, parse identity, token count, and evaluation;
  syntax validity and refusal class remain separate from the Boolean value.
  A matching parse identity is an interpretation diagnostic, not a guarantee
  of equivalent verdicts.

### Fixed

- Evaluate a pinned requirement exactly as supplied instead of trimming
  Unicode whitespace. Only SP, HTAB, CR, and LF are expression whitespace;
  a requirement such as a non-breaking space followed by `a` is now refused
  rather than silently evaluated as `a`.
- Reuse the compiled tree in the legacy authorization-chain verifier, with
  caps of 4096 UTF-8 octets, 256 tokens, and 32 nesting levels. Length refusal
  precedes lexical and parser refusals, and every branch is validated before
  satisfaction.

### Scope

- The diagnostic APIs and legacy wrapper cover requirement-expression
  evaluation. This package does not implement the structured AEC -07/-08
  requirement or replay contract; expression agreement with the JavaScript
  reference is not conformance to that contract.
- Retain the `/v2` module path, Go 1.21 language declaration, and existing
  wire-envelope versions.

## 2.4.5 (2026-08-30)

### Maintenance

- Update the verified build toolchain to Go 1.27.0 while retaining the module's
  Go 1.21 language-compatibility declaration.
- Add an explicit Go 1.21.13 Linux compatibility lane so current-toolchain
  verification and minimum-language compatibility remain separate claims.

## 2.4.4 (2026-08-21)

### Added

- Add same-team Go verification for the opt-in Ed25519 and ML-DSA-65 hybrid
  signature profiles, including hybrid authorization receipts and refusal-code
  parity with the JavaScript and Python conformance runners.

### Security

- Bind the declared hybrid algorithm set into the signed bytes and refuse
  stripped, duplicated, unsupported, malformed, or incomplete signature legs.
- Update the verified build toolchain to Go 1.26.7 and Cloudflare CIRCL 1.6.5;
  the module retains Go 1.21 language compatibility.

## 2.4.3 (2026-08-15)

### Fixed

- Align the Go conformance reason code with the JavaScript and Python
  evaluators when `predicted_effects` is present but is not an array. The
  malformed value now reports `effect_commitment_missing` instead of
  `effect_incomparable`; the fail-closed verdict is unchanged.

### Security

- Pin repository and release verification to Go 1.26.7, which closes the
  invoked `encoding/asn1` recursion vulnerability reported as GO-2026-5972,
  while retaining Go 1.21 language compatibility for the module source.

## 2.4.2 (2026-08-01)

### Security

- Enforce the closed provenance action-scope grammar, reject the malformed
  empty-prefix wildcard `.*`, and require a universal child scope to be funded
  by a universal parent scope, matching the TypeScript verifier.

## 2.4.1 (2026-07-29)

- Trust Receipt verification treats pinned `compromised_at` as terminal and
  supports an optional relying-party `now` for refusing future-issued receipts,
  matching the JavaScript and Python conformance behavior.

All notable changes to the Go verifier are documented here.

## 2.4.0 (2026-07-21)

### Added

- Same-team Go implementations and shared-vector coverage for authority
  document/proof joining and outcome binding.
- Ordered-prefix quorum conformance and stricter revocation statement grammar,
  key identity binding, and closed-member validation.

### Security

- Relying-party authority, action, executor, and revoker pins remain distinct
  from cryptographic validity; malformed or presenter-expanded artifacts fail
  closed.

## 2.3.1 (2026-07-16)

### Security

- Authentic signed negative human decisions remain inspectable evidence but no
  longer satisfy authorization, approval quorum, or separation-of-duties
  predicates.
- Strict JSON and hostile-value handling now refuse duplicate members,
  ambiguous numeric coercions, unsafe timestamps, malformed provenance bounds,
  and invalid evidence-chain role substitutions instead of throwing or
  silently weakening a check.
- Shared conformance vectors exercise the security fixes across the JavaScript,
  Python, and Go one-team ports.
- The existing fixed-arity `VerifyWebAuthnSignoff` and `VerifyQuorum` entry
  points remain source-compatible; origin-pinning variants are exposed as new
  `WithOrigins` functions.

### Release

- The module now carries its Apache-2.0 license, this changelog, and a
  machine-readable release identity in `go-release.json`.
- `publish-go-verify.yml` is the sole supported release path. It requires owner
  dispatch and protected-environment approval, tests the exact dispatched
  `main` commit read-only, creates the module tag in an isolated API job, and
  validates the public proxy checksums, VCS origin, and complete source tree.
