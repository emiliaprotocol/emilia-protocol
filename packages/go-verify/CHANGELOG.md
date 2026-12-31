# Changelog

## 2.5.1 (2026-12-31)

The experimental BME-04 resolution verifier is built only with `-tags bme04`;
it is not part of this release's API.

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

### Security: an incomplete anchor makes a receipt invalid

- `VerifyReceipt` no longer skips an anchor that is present but incomplete. A receipt
  whose `anchor` lacks `leaf_hash`, `merkle_proof` or `merkle_root`, has one that
  is empty or of the wrong type, or is not an object, is invalid with
  `Checks.Anchor` false and an error that begins `anchor_incomplete`. The
  JavaScript, browser, Python and Go verifiers now give one answer.
- What to change: an issuer that has no anchor yet leaves `anchor` out or sets it
  to `null`. Both stay valid, and so does every complete anchor.

### Security: every member of a quorum must be an approval

- `VerifyQuorum`, `VerifyQuorumWithOrigins` and `VerifyQuorumWithPolicy` read
  what each member signed. A context must say exactly `decision: "approved"`, or
  carry no decision at all (contexts older than typed decisions). Any other value
  makes the whole document invalid: `Checks["decisions_approved"]` is false and
  `Reason` is `quorum_decision_not_approved`.
- If any member's context carries `authorization_instance` or `audience`, all
  members must carry the same non-empty string. The new checks are
  `authorization_instance_shared` and `audience_shared`; the reasons are
  `quorum_authorization_instance_mismatch` and `quorum_audience_mismatch`.
- The `ep-quorum` leg of `VerifyAuthorizationChain` follows.
- A seat is found by its role and its person separately, as in the JavaScript
  package. This matters only for roles or names that contain a blank.
- `VerifyProvenanceOffline` takes the human signoff, the approvers a delegation
  may hang on, and the root's time limit only from contexts that somebody signed
  and that approve.

What to change: leave signed denials out of the `members` of a quorum document
and keep them as separate evidence. If your contexts name an instance or an
audience, give every member of one quorum the same one.

### Security: a validity date that cannot be read closes its window

- `VerifyTrustReceipt` refuses a signature when the pinned key's `valid_from` or
  `valid_to`, or the context's `issued_at` or `expires_at`, is present but cannot
  be read. Such a date used to be ignored in this package, unlike in the
  JavaScript and Python verifiers. Only a date that is missing or null sets no
  limit. Provenance chains and evidence chains follow.
- `VerifyTimeAttestation` refuses an attestation when `notBefore` or `notAfter`
  was given but cannot be read. Such a bound used to be ignored.

What to change: write the dates of your key directory in RFC 3339 form, with a
time and an offset. Leave a date out, or set it to null, when there is no limit.

### Changed: one reading of time text in JavaScript, Python and Go

- Every verifier in this package reads time text by one rule:
  `YYYY-MM-DDThh:mm:ss`, an optional fraction of any length, and `Z` or `+hh:mm` /
  `-hh:mm`. The date and time must exist. Times are compared in whole
  milliseconds; what lies below is cut off.
- One-digit hours, a comma before the fraction and offsets of 24 hours or
  60 minutes are now refused, as in JavaScript and Python. Authority documents,
  outcome bindings and resolution receipts compare milliseconds instead of
  nanoseconds, and no longer stop at nine fraction digits.
  `EP-RESOLUTION-BME04-v1` keeps the narrower form its contract states.

### Security: a signed revocation is honored however precise its clock

- `VerifyRevocation` accepts a `revoked_at` with more than nine fraction digits, as RFC 3339
  allows. All three languages used to call such a statement malformed, and so
  ignored a genuine revocation. The time is read to the millisecond. The spec, the
  JSON Schema and the vectors say the same.

### Security: an expectation that you give has to be met

- `VerifyTimeAttestation` compares `opts["expectedHash"]` with the attested hash for
  SHA-384 and SHA-512 too, algorithm and digest. It read only SHA-256 before, and any
  other digest was not compared.
- An `expectedHash`, or a `protectedHash` of `VerifyEvidenceRecord`, that is not a
  string refuses, for example a `[]byte`. It used to be ignored. `nil` still means that
  nothing is expected.
- What to change: pass a digest as hex text, with `sha384:` or `sha512:` in front where
  it is not SHA-256.

### Security: a leaf hash that cannot be read is not an absent one

- `VerifyTrustReceipt` refuses a `log_proof.leaf_hash` that is there but is not a
  digest, as the JavaScript and Python verifiers do. The leaf itself was and is
  always recomputed.

### Security: a misplaced value in a delegation chain is refused

- `VerifyProvenanceOffline` refuses a `delegation_chain` that is present but is not
  a list of objects in numeric `sequence`, and a `scope` that is not a list. Such a
  chain used to count as no chain at all. Constraints that are not an object of
  named limits must be repeated unchanged by the next delegation; they used to be
  dropped.

### Security: a delegation's cap, recipient and clock must be readable

- `VerifyProvenanceOffline` reads `max_value_usd` as a number, or as a plain decimal
  number written as text (`"1000.50"`). A cap that is there but is anything else
  makes the delegation exceed its parent, whether or not the parent has a cap. A
  cap written as text used to be ignored when the parent had none, and refused
  otherwise.
- A delegation that names no `delegatee` cannot be continued.
- An `opts["now"]` that is given but is not a finite number refuses the document
  instead of switching the expiry checks off or falling back to the local clock.
  `int64` milliseconds are read as well.

### Fixed

- `VerifyProvenanceOffline` checks scope containment in time that follows the
  length of the scopes, not their product. The answers are unchanged.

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
