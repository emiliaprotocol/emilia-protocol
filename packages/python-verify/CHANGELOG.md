<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## 2.10.0 (2026-12-31)

### Not in this package

- The experimental `EP-RESOLUTION-BME04-v1` verifier is in the source tree but not
  in the wheel or the source distribution. Releasing it means removing the two
  `exclude` lines in `pyproject.toml`.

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

### Security: an incomplete anchor makes a receipt invalid

- `verify_receipt` no longer skips an anchor that is present but incomplete. A receipt
  whose `anchor` lacks `leaf_hash`, `merkle_proof` or `merkle_root`, has one that
  is empty or of the wrong type, or is not an object, is invalid with
  `checks["anchor"]` false and an error that begins `anchor_incomplete`. The
  JavaScript, browser, Python and Go verifiers now give one answer.
- What to change: an issuer that has no anchor yet leaves `anchor` out or sets it
  to `null`. Both stay valid, and so does every complete anchor.

### Security: every member of a quorum must be an approval

- `verify_quorum` reads what each member signed. A context must say exactly
  `decision: "approved"`, or carry no decision at all (contexts older than typed
  decisions). Any other value makes the whole document invalid:
  `checks["decisions_approved"]` is false and `reason` is
  `quorum_decision_not_approved`.
- If any member's context carries `authorization_instance` or `audience`, all
  members must carry the same non-empty string. The new checks are
  `authorization_instance_shared` and `audience_shared`; the reasons are
  `quorum_authorization_instance_mismatch` and `quorum_audience_mismatch`.
- The `ep-quorum` leg of `verify_authorization_chain` follows.
- A seat is found by its role and its person separately, as in the JavaScript
  package. This matters only for roles or names that contain a blank.
- `verify_provenance_offline` takes the human signoff, the approvers a
  delegation may hang on, and the root's time limit only from contexts that
  somebody signed and that approve.

What to change: leave signed denials out of the `members` of a quorum document
and keep them as separate evidence. If your contexts name an instance or an
audience, give every member of one quorum the same one.

### Security: a validity date that cannot be read closes its window

- A date that is present but unreadable now always refuses, also when it is an
  empty string or another empty value. Only a date that is missing or `None` sets
  no limit. This covers `valid_from` and `valid_to` of a pinned key and the
  `issued_at` and `expires_at` of a context in `verify_trust_receipt`.
- `verify_time_attestation` refuses an attestation when `notBefore` or `notAfter`
  was given but cannot be read. Such a bound used to be ignored.

What to change: leave a date out, or set it to `None`, when there is no limit.

### Changed: one reading of time text in JavaScript, Python and Go

- Every verifier in this package reads time text by one rule:
  `YYYY-MM-DDThh:mm:ss`, an optional fraction of any length, and `Z` or `+hh:mm` /
  `-hh:mm`. The date and time must exist. Times are compared in whole
  milliseconds; what lies below is cut off.
- Trust receipts, time attestations, provenance chains, evidence chains, authority
  documents and outcome bindings no longer refuse more than nine fraction digits.
- `verify_quorum` and `evaluate_agent_binding` used to take whatever the Python
  version could read. They now refuse a date alone, a time without an offset, a
  space for the `T` and lower case. A trailing newline and digits other than 0 to
  9 are refused everywhere.
- The result no longer depends on the Python version, and the year 0000 is read
  as in the other languages. `EP-RESOLUTION-BME04-v1` keeps the narrower form its
  contract states.

### Security: a signed revocation is honored however precise its clock

- `verify_revocation` accepts a `revoked_at` with more than nine fraction digits, as RFC 3339
  allows. All three languages used to call such a statement malformed, and so
  ignored a genuine revocation. The time is read to the millisecond. The spec, the
  JSON Schema and the vectors say the same.

### Security: an expectation that you give has to be met

- `verify_time_attestation` compares `expectedHash` with the attested hash for SHA-384
  and SHA-512 too, algorithm and digest. It read only SHA-256 before, and any other
  digest was not compared.
- An `expectedHash`, or a `protectedHash` of `verify_evidence_record`, that is not text
  refuses, for example the bytes from `digest()` where `hexdigest()` belongs. It used
  to be ignored. `None` still means that nothing is expected.
- What to change: pass a digest as hex text, with `sha384:` or `sha512:` in front where
  it is not SHA-256.

### Security: a misplaced value is refused, never raised

- `verify_provenance_offline`, `verify_trust_receipt` and
  `verify_time_attestation` return a refusal for a value of the wrong kind
  anywhere in the document. They used to raise. `evaluate_currency` answers
  `unknown` for a clock beyond every date instead of raising.
- `verify_trust_receipt` refuses a `log_proof.leaf_hash` that is there but is not a
  digest. An empty list, `0` or `false` used to count as none.
- A `delegation_chain` that is present but is not a list of objects in numeric
  `sequence`, and a `scope` that is not a list, are refused by name. Constraints
  that are not an object of named limits must be repeated unchanged by the next
  delegation.

### Security: a delegation's cap, recipient and clock must be readable

- `verify_provenance_offline` reads `max_value_usd` as a number, or as a plain
  decimal number written as text (`"1000.50"`). A cap that is there but is anything
  else makes the delegation exceed its parent, whether or not the parent has a
  cap. It used to count as no cap when the parent had none.
- A delegation that names no `delegatee` cannot be continued. The link after it
  used not to be checked against anything.
- An `opts["now"]` that is given but is not a finite number refuses the document
  instead of switching the expiry checks off or falling back to the local clock.

### Fixed

- `verify_provenance_offline` checks scope containment in time that follows the
  length of the scopes, not their product. The answers are unchanged.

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
