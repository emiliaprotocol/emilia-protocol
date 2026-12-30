# EP-RECEIPT-v1 conformance vectors

`agent-edge-continuity.v1.json` is the executable TypeScript reference-profile
refusal registry for provenance/action continuity and its AEB execution
composition. It is loaded by
`packages/verify/agent-edge-continuity.test.ts`. It is not included in the
JS/Python/Go verifier totals: no independent cross-language implementation or
static signed-fixture suite is claimed yet.

`proposal-to-effect.v1.json` is the executable TypeScript reference-profile
suite for the non-authoritative proposal, exact CAID/AEB/Gate join, one-time
operation admission, and indeterminate-effect reconciliation lifecycle. It is
loaded by `packages/gate/proposal-to-effect.test.ts`. It is not included in the
JS/Python/Go receipt-verifier totals because Proposal-to-Effect is a Gate
orchestration profile, not a new portable receipt-verification format.

`model-to-matter.v1.json` is the deterministic executor-side clearance and
effect-statement suite for the Model-to-Matter profile. Regenerate it with
`node conformance/vectors/generate-model-to-matter.mjs` and execute it with
`npm run m2m:conformance`. It deliberately claims neither biological screening,
scientific safety, nor physical truth.

`receipts.v1.json` is the canonical, adversarial test-vector battery for the
EMILIA Protocol authorization-receipt format. Every EP-conformant verifier MUST
return each vector's `expect.valid`.

- **Self-contained:** each vector carries its own `public_key` (base64url SPKI)
  and `document`. No EP server, no shared state.
- **Adversarial:** the `reject` vectors each pin one invariant (tamper, wrong
  key, replay-by-version, malformed signature, broken or incomplete Merkle
  anchor, …).
- **Deterministic:** regenerate byte-identically with `node generate.mjs`
  (fixed Ed25519 seeds).

Run the cross-language suite (JavaScript + Python + Go must all agree):

```bash
node conformance/run.mjs     # or: npm run conformance
```

Format, claiming conformance, and adding a new-language implementation:
see [`../../CONFORMANCE.md`](../../CONFORMANCE.md).

## `time-text.v1.json` — how time text is read

A table of time texts with the millisecond each one means, or `null` when it is
unreadable. The JavaScript, Python and Go packages load it in their own tests
(`packages/verify/instant.test.ts`, `packages/python-verify/tests/test_instant.py`,
`packages/go-verify/instant_test.go`), and so does the browser quorum verifier. It
is data for those tests, not a verifier suite, so it is not in the JS/Python/Go
vector totals.

## `canonicalization.v1.json` — EP-CANONICALIZATION-v1

Differential canonicalization-malleability battery: raw JSON texts that pin
RFC 8785 / I-JSON behavior byte-for-byte across the JavaScript, Python, and Go
lanes (Unicode normalization non-application, escape aliases, UTF-16 member
sort, duplicate member names, unpaired surrogates, number-token aliases, a
pinned nesting bound of 64). Accept vectors carry a pinned SHA-256 of the
canonical bytes. The duplicate-name, surrogate, and depth gates are enforced at
the parse boundary of each runner (see `../runners/strict-json.mjs` for the
shared contract); the profile predicate, canonicalization, and digests exercise
the verify packages. Regenerate with `node generate-canonicalization.mjs`.

## `trust-receipt.exec.v1.json` and `quorum.v1.json` — one rule per vector

A vector file only notices that a verifier lacks a rule if it holds a vector in
which that rule is the only thing wrong. In a vector with two mistakes the other
rule still refuses, and the missing one goes unseen.

- In `trust-receipt.exec.v1.json` every vector with a `failure_class` breaks one
  rule of the §6.2 verification algorithm. `failure_class` is the check the rule
  belongs to (`action_hash`, `context_commitments`, `signoff_signatures`, `sod`,
  `inclusion`, `windows`), and `description` says in a sentence what is wrong.
  The tests of the three packages pin that no other check fails, except that
  without a valid signoff nothing is left to count (`sod`) or to date
  (`windows`).
- In `quorum.v1.json` each check of the quorum verifier has a vector in which it
  is the only one that fails.

A new rule needs a vector of that kind. Remove the rule from a private copy of a
verifier and run the file: the vector has to give a wrong answer.

`node generate-trustreceipt.mjs` and `node generate-quorum.mjs` use random keys.
They keep every vector whose id is already in the file, byte for byte, and mint
only the new ones. To mint a vector anew, delete it from the file first.

What passing these files shows, and what it does not, is set out in
[`../../CONFORMANCE.md`](../../CONFORMANCE.md#what-passing-shows-and-what-it-does-not).

## `jws.json` — EP-RECEIPT-JWS-PROFILE-v1

`jws.json` carries vectors for the OPTIONAL JWS (RFC 7515) serialization of EP
receipts — see [`../../docs/EP-RECEIPT-JWS-PROFILE.md`](../../docs/EP-RECEIPT-JWS-PROFILE.md).
Each vector is a compact JWS over the JCS-canonical bytes of an `EP-RECEIPT-v1`
payload, signed `EdDSA`/Ed25519 (RFC 8037). A conformant verifier — EP-native or
any standard JOSE library — MUST return each vector's `expect.valid`. The
reference verifier is `verifyReceiptJws` in
[`../../packages/require-receipt/jws.js`](../../packages/require-receipt/jws.js);
`jose`-library cross-verification is proven in that package's `jws.test.js`.
Regenerate byte-identically with `node generate-jws.mjs` (fixed Ed25519 seeds,
same canonical signer as `receipts.v1.json`).

## `succession-authorization-binding.v1.json` — cross-format succession binding

This small vector checks a succession receipt's optional `authorization_binding`
claim against a derived CAID and canonical authorization-receipt hash. Native
verification of both formats is an explicit precondition: the fixture does not
verify signatures, freshness, audience, succession state, or replay state. It
therefore demonstrates internal binding consistency after native verification;
it does not independently prove cross-format composition, turn a succession
receipt into authorization, or make an absent optional claim invalid.

`caid_derivation.definition_sha256` pins the type by its CAID definition
digest (draft-schrock-canonical-action-identifier-04, Section 4.2.2), the same
value `caid/registry/digests.json` lists for `travel.cancel-notify.1`. It
replaced a whole-registry-entry digest, which also changed with status and
notes.

## `aeb-audit-provenance-join.v1.json` — staged composition profile

This synthetic opaque-reference fixture checks the narrow join between an AEB
decision and an AUDIT-shaped record carrying C2PA, OTEL, and SCITT references.
It derives and parses the CAID and binds the exact session, provenance-reference
set, and outcome label. It does not parse or natively verify those external
formats and makes no claim of C2PA, AUDIT, OTEL, or SCITT conformance.

## `aec-expression.v1.json` — EP-AEC-EXPRESSION-v1 (frozen)

The requirement-expression corpus for the AEC -08 expression contract
(evaluator `EP-AEC-EVALUATOR-08-v1`). Each vector gives an expression and the
eligible component types, and states five things separately: syntax validity
(`VALID` or `INVALID`), the refusal class of an invalid expression (`syntax`
or `limit`), the Boolean value of a valid one, the `SATISFIED` or
`UNSATISFIED` result, and the canonical parse with its parse identity. A
parser that refused everything would still fail every syntax assertion on a
valid row, so validity and truth cannot be confused.

The 104 vectors cover every row of the -08 acceptance table, the four permitted whitespace characters and the ones that are not
(NBSP, EM SPACE, U+2028, U+2029, NEL, BOM, zero-width space, VT, FF),
operator-looking substrings inside dotted, colon, hyphen and underscore
identifiers, the `&&` and `||` aliases, grouping without reassociation, and
each cap at, below and beyond its threshold, including overflowing branches
behind a true OR and a false AND prefix.

Expectations are written by hand in `generate-aec-expression.mts`; only the
parse identity is derived (SHA-256 over `EP-AEC-EXPRESSION-PARSE-v1`, one zero
octet and the canonical parse). `node generate-aec-expression.mjs --check`
proves the checked-in bytes and `aec-expression.v1.SHA256SUMS` match. v1 is
frozen: a changed vector is a new corpus version. Runtime verification never
fetches the corpus.

Immutable locator for v1 (cite both values; the path alone is not a locator):

- URL: `https://raw.githubusercontent.com/emiliaprotocol/emilia-protocol/2ebba2d8439b8e268ba6c3bc2fbbfdd42d2fb318/conformance/vectors/aec-expression.v1.json`
- SHA-256: `927e3663299bd6c11836d4ad22a6dd398b85d16478100921bf68cf03ed459d4b`

The URL names the commit that introduced the corpus. A reader checks the
bytes against the SHA-256, not the URL.

The JavaScript, Python and Go ports run it in `npm run conformance`, and the
manifest records it under `profile_suites`, outside the live totals. It covers
expression evaluation only. Python and Go agreement on it is not conformance
to the structured -07/-08 requirement and replay contract, which only the
JavaScript `createAuthorizationChainEvaluator` implements; the JavaScript
package tests also run every vector through that evaluator and through the
legacy `verifyAuthorizationChain`. Passing a finite corpus is necessary for
the profile, not proof of correctness for every input, and a matching parse
identity does not prove a matching verdict.

## `aec-replay-07.v1.json` — genuine AEC -07 replay record (frozen)

A replay record made by the released -07 evaluator, kept as stored, for the
-08 replay migration tests in `packages/verify/aec-expression.test.ts`. The
producer is the published npm package `@emilia-protocol/verify` 6.0.0, whose
`AEC_EVALUATOR_REVISION` is `EP-AEC-EVALUATOR-07-v1` (tarball integrity
`sha512-47L+T0rzZ6vyQHnd+rvdQJvBsRWab0XdK6wOsueCgmy6gIxNWuRpIDy1JhzUTfhGWootI+01rFwLT0SxnJvQ5A==`).
The inputs are the frozen `aec-role.v1.json` vector
`accept_pinned_human_receipt` (a real Class-A WebAuthn Trust Receipt with its
pinned RP profile and verification time), checked by the built-in
`ep-receipt` verifier under the requirement expression `ep-receipt`; it
evaluates SATISFIED, and 6.0.0's own `replay()` matches the record.

- `aec-replay-07.v1.json`: inputs, producer provenance and a record summary.
- `aec-replay-07.v1.record.json`: the record exactly as 6.0.0 serialized it
  (RFC 8785 bytes, no trailing newline). Its SHA-256,
  `de32112e9e9f47925e6ad6b3e05d039fb26901471033f9980bcfc03bb2306365`, is the
  replay digest 6.0.0 reported.
- `aec-replay-07.v1.SHA256SUMS`: SHA-256 of both files.

`node generate-aec-replay-07.mjs --check` needs no package: it proves the
inputs still equal the source vector, the record is canonical and matches the
summary, and the checksums hold. Regenerating, or adding `--tarball` to the
check to re-run the producer, needs only the published package:
`npm pack @emilia-protocol/verify@6.0.0`, then
`node generate-aec-replay-07.mjs --tarball emilia-protocol-verify-6.0.0.tgz`.
The generator refuses a tarball whose npm integrity differs and never loads
this repository's evaluator. The fixture is not a conformance suite and is
not counted in the manifest.

## Opt-in profile suites (cross-language)

Five opt-in verify profiles ship shared, cross-language vector suites that the
JavaScript, Python, and Go verifiers all run in `conformance/run.mjs` and must
agree on. The first four regenerate byte-identically with
`node generate-optin-profiles.mjs` (fixed Ed25519 seeds for the witness
cosignatures); the timestamp-proof suite is minted separately (see below):

- `currency.v2.json` — **EP-CURRENCY-v1**: valid iff
  `evaluateCurrency(currency.args).currency_at_T.status === currency.expect_status`.
  Pins the two-valued authentic-as-of-commit vs currency-at-T result; `unknown`
  is the honest offline default (offline verification can NEVER prove currency).
- `initiator-attestation.v1.json` — **EP-INITIATOR-ATTESTATION-v1**: valid iff
  `validateInitiatorAttestation(initiator_attestation).ok`. Fail-closed field
  validation plus hostile-text neutralization (bidi / C0-C1 / zero-width escaped,
  codepoint-capped, homoglyph/mixed-script flagged).
- `consumption-proof.v1.json` — **EP-SMT-CONSUME-v1**: valid iff
  `verifyConsumptionProof(consumption_proof).valid`. Sparse-Merkle-over-nonce
  one-time consumption (absent → present transition on an append-only tree).
- `witness.v1.json` — **EP-WITNESS-v1**: valid iff
  `requireWitnessQuorum(witness_quorum.checkpoint, witness_quorum.cosignatures,
  witness_quorum.pinned, witness_quorum.k).ok`. k-of-n distinct pinned witnesses
  cosigning one checkpoint head (seeded Ed25519; the same committed bytes verify
  in all three languages).
- `timestamp-proof.v1.json` — **EP-TIMESTAMP-PROOF-v1** (RFC 3161): valid iff
  `verifyTimestampProof(timestamp_proof, expected_digest, pinned_tsa_keys).verified`.
  An INDEPENDENT proof of WHEN: a pinned external TSA's `TimeStampToken` (CMS
  SignedData carrying a TSTInfo) over the caller's expected digest, fail-closed on
  any refusal (unpinned TSA, digest mismatch, wrong pinned key, tampered
  signature, non-SignedData, unparseable token). The JS minimal DER/CMS reader was
  ported faithfully to pure Python (with `cryptography` used only for the
  RSA/ECDSA signature verify, so no new dependency) and pure-stdlib Go, so all
  three lanes agree over real `openssl`-minted tokens. Regenerate with
  `node generate-timestamp-proof.mjs` (mints a fresh local test TSA + tokens and
  self-checks against the JS reference before writing; requires `openssl` on
  PATH). The suite is self-contained: the signer SPKI (pinned key) and a decoy
  SPKI are embedded per vector, so no key material lives outside the file.
