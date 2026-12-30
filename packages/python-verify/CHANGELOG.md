<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## Unreleased

### Fixed

- Timestamp proof: malformed signed attributes are refused as
  `unparseable_token` instead of raising, and large tag numbers and OID arcs
  saturate. Valid tokens verify as before.
- Timestamp proof: a token signed by an RSA key is refused as `bad_signature`
  when its `signatureAlgorithm` is an ECDSA OID, as in the JavaScript and Go
  verifiers.
- Timestamp proof: an ECDSA token whose `signatureAlgorithm` and
  `digestAlgorithm` name different hashes is refused as `bad_signature`, as RFC
  5753 requires them to match. One signed over the `signatureAlgorithm` hash used
  to verify.
- Timestamp proof: a `genTime` that is not a real UTC date and time of day, such
  as month 13, 30 February, hour 24 or a leap second, or that ends in a newline is
  refused as `unparseable_token`. It used to verify.
- Timestamp proof: a DER element that runs past the end of its parent is refused
  as `unparseable_token`. It used to verify when it stayed inside the token.

### Changed

- `verify_receipt` treats `anchor` as absent only when the member is missing or
  `None`. Any other value must be an object with a string `leaf_hash`, an array
  `merkle_proof` and a string `merkle_root`. Otherwise the receipt is refused
  with `checks["anchor"]` set to `False` and an `error` that names the expected
  shape.

### Compatibility

- Until now a receipt with an incomplete or malformed `anchor`, such as `{}`,
  could verify as if it had no anchor. It is now refused. Leave `anchor` out, or
  set it to `None`, when there is nothing to anchor. Receipts that have no
  anchor, or an anchor that verifies, are unaffected.

## 2.9.0 (2026-10-04)

### Added

- Add `compile_aec_requirement_expression`,
  `evaluate_aec_requirement_expression`, `AecCompiledExpression`, and
  `AEC_EXPRESSION_PARSE_DOMAIN` for AEC -08 expression diagnostics. One parse
  supplies the canonical parse, parse identity, token count, and evaluation;
  syntax validity and refusal class remain separate from the Boolean value.
  A matching parse identity is an interpretation diagnostic, not a guarantee
  of equivalent verdicts.

### Fixed

- Measure the requirement limit as 4096 UTF-8 octets, with the existing caps
  of 256 tokens and 32 nesting levels. Length refusal precedes lexical and
  parser refusals, and every branch is validated before satisfaction.
- Treat only SP, HTAB, CR, and LF as expression whitespace. Evaluate a pinned
  requirement exactly as supplied and reuse its compiled tree in the legacy
  authorization-chain verifier.

### Scope

- The diagnostic APIs and legacy wrapper cover requirement-expression
  evaluation. This package does not implement the structured AEC -07/-08
  requirement or replay contract; expression agreement with the JavaScript
  reference is not conformance to that contract.
- Retain the Python 3.10 minimum and the existing wire-envelope versions.

## 2.8.6 (2026-09-13)

### Security

- Add the relying-party `expectedPolicy` pin to `verify_quorum`. A missing,
  altered, or weakened policy is refused when that pin is supplied; without
  it, internal consistency does not establish the relying party's policy
  floor.
- Require `EP-QUORUM-SIGNOFF-CHAIN-v1` and signed `prev_signoff_hash` links to
  completed predecessor signoffs for strong ordered chains. Legacy
  context-only chains are refused and require new signatures. Plain roster
  ordering and threshold policies remain available when explicitly allowed.

## 2.8.5 (2026-09-05)

- Pin wheel and source-distribution metadata to version 2.4, which the pinned
  release checker supports. The 2.8.4 release failed this check before upload.
- Carry the 2.8.4 security fixes unchanged under a fresh immutable release tag.

## 2.8.4 (2026-09-05)

### Security

- Refuse malformed nested payload, signature, and anchor fields through a
  structured verification result. Unencodable Merkle-proof hash text now fails
  verification instead of raising an exception.

### Changed

- Publish the corrected installation guidance with the current reproducible
  Python release toolchain.
- Set the supported Python floor to 3.10 so runtime metadata and the pinned
  build toolchain describe the same supported interpreter line.
- Parse the full one-through-nine-digit RFC 3339 fractional-second profile on
  Python 3.10 instead of relying on interpreter-version-specific
  `datetime.fromisoformat` behavior.

## 2.8.3 (2026-08-01)

### Security

- Enforce the closed provenance action-scope grammar, reject the malformed
  empty-prefix wildcard `.*`, and require a universal child scope to be funded
  by a universal parent scope, matching the TypeScript verifier.

## 2.8.2 (2026-07-29)

- Reissues the unreleased 2.8.1 verifier behavior from the exact protected-main
  commit after its immutable tag was created before the final release merge.
  No verifier API or acceptance behavior changes from 2.8.1.

## 2.8.1 (2026-07-29)

- Trust Receipt verification treats pinned `compromised_at` as terminal and
  supports an optional relying-party `now` for refusing future-issued receipts,
  matching the JavaScript and Go conformance behavior.

## 2.8.0 (2026-07-21)

### Added

- Same-team Python implementations and shared-vector coverage for authority
  document/proof joining and outcome binding.
- Ordered-prefix quorum conformance and stricter revocation statement grammar,
  key identity binding, and closed-member validation.

### Security

- Relying-party authority, action, executor, and revoker pins remain distinct
  from cryptographic validity; malformed or presenter-expanded artifacts fail
  closed.
