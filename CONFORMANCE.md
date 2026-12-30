# EMILIA Protocol — Conformance

EMILIA is a *protocol*, not just a product: the value is that **anyone can
implement it and anyone can verify it, identically, with no EP server in the
trust path.** This document defines what a conformant implementation is and how
to prove it.

---

## 1. Authorization-receipt conformance (EP-RECEIPT-v1)

This is the core of the protocol: a signed, offline-verifiable authorization
receipt. An implementation is **EP-RECEIPT-v1 conformant** if, for every vector
in [`conformance/vectors/receipts.v1.json`](conformance/vectors/receipts.v1.json),
its verifier returns `expect.valid`. That is a statement about this one format
and these vectors; [what it shows and what it does not](#what-passing-shows-and-what-it-does-not)
is set out below.

The vectors are an adversarial battery — each one pins a single protocol
invariant:

| Class | Vectors |
|---|---|
| **accept** | minimal receipt · deeply-nested payload (recursive canonicalization) · key-order-independence · valid Merkle anchor · `anchor: null` |
| **reject** | unsupported version · other signature algorithm · missing signature · tampered payload · wrong key · malformed signature |
| **reject (anchor)** | legacy form · leaf of another receipt · proof that does not reach the root · more than 20 steps · incomplete anchor (empty `leaf_hash`, no `merkle_root`, empty object) |

### Three cross-language reference verifiers, proven to agree

The repository ships JavaScript/TypeScript, Python, and Go reference verifiers
in one repository. They are a cross-language consistency check, not clean-room
independent implementations:

| Language | Package |
|---|---|
| JavaScript / TypeScript | [`packages/verify`](packages/verify) (Node + `/web` Web Crypto build) |
| Python | [`packages/python-verify`](packages/python-verify) |
| Go | [`packages/go-verify`](packages/go-verify) |

Run the cross-language conformance suite — it feeds the **same** vectors through
all three and asserts they agree with each other and with the expected outcome:

```bash
node conformance/run.mjs
```

```
EP-RECEIPT-v1                   — 22 vectors   JavaScript ✓   Python ✓   Go ✓
EP-SIGNOFF-v1                   — 13 vectors   JavaScript ✓   Python ✓   Go ✓
EP-RESOLUTION-v1                — 33 vectors   JavaScript ✓   Python ✓   Go ✓
EP-QUORUM-v1                    — 39 vectors   JavaScript ✓   Python ✓   Go ✓
EP-REVOCATION-v1               — 19 vectors   JavaScript ✓   Python ✓   Go ✓
EP-OUTCOME-BINDING-v1 semantic — 36 vectors   JavaScript ✓   Python ✓   Go ✓
EP-OUTCOME-BINDING-v1 real-crypto — 10 vectors JavaScript ✓   Python ✓   Go ✓
EP-AUTHORITY-DOC-PROOF-JOIN-v1 — 26 vectors   JavaScript ✓   Python ✓   Go ✓
EP-TIME-ATTESTATION-v1         —  6 vectors   JavaScript ✓   Python ✓   Go ✓
EP-TRUST-RECEIPT-v1 (§6.2)     — 49 vectors   JavaScript ✓   Python ✓   Go ✓
EP-TRUST-RECEIPT-v1 ts-profile —  7 vectors   JavaScript ✓   Python ✓   Go ✓
EP-PROVENANCE-CHAIN-v1         — 14 vectors   JavaScript ✓   Python ✓   Go ✓
EP-EVIDENCE-RECORD-v1          —  5 vectors   JavaScript ✓   Python ✓   Go ✓
EP-CANONICALIZATION-v1         — 35 vectors   JavaScript ✓   Python ✓   Go ✓
EP-BOUNDARY-v1                 —  5 vectors   JavaScript ✓   Python ✓   Go ✓
EP-AEC-ROLE-v1                 — 30 vectors   JavaScript ✓   Python ✓   Go ✓
EP-CURRENCY-v1                 — 12 vectors   JavaScript ✓   Python ✓   Go ✓
EP-INITIATOR-ATTESTATION-v1    — 11 vectors   JavaScript ✓   Python ✓   Go ✓
EP-SMT-CONSUME-v1              —  6 vectors   JavaScript ✓   Python ✓   Go ✓
EP-WITNESS-v1                  —  6 vectors   JavaScript ✓   Python ✓   Go ✓
EP-TIMESTAMP-PROOF-v1          — 13 vectors   JavaScript ✓   Python ✓   Go ✓

✅ 397 vectors · 21 suites — JavaScript, Python, and Go verifiers agree.
   (One team's three-language ports in one repository: a consistency check,
    not independent reimplementations.)
```

The same run then executes one profile suite outside those totals:
`EP-AEC-EXPRESSION-v1` (`conformance/vectors/aec-expression.v1.json`, 104
vectors), the frozen requirement-expression corpus for the AEC -08 evaluator
revision `EP-AEC-EVALUATOR-08-v1`. Each vector asserts syntax validity, the
refusal class, the Boolean value, the result, the canonical parse and the
parse identity separately, and all three ports must agree on every field. It
covers expression evaluation only: Python and Go agreement here is not
conformance to the structured -07/-08 requirement and replay contract, which
only the JavaScript evaluator implements. The manifest records it under
`profile_suites`.

The externally portable clean-room bundle remains a separately pinned
16-suite/164-vector baseline; the newer 30-vector AEC acceptance and 33-vector
four-outcome resolution suites have not been attributed to that external
implementation. An externally authored Rust
verifier is evaluated in a separate CI lane from
the immutable source commit pinned in
[`conformance/external/rust-cleanroom-jdieselny.v1.json`](conformance/external/rust-cleanroom-jdieselny.v1.json).
It passes the pinned 16-suite/164-vector clean-room bundle. That is external interoperability
evidence, but not yet strict clean-room acceptance: the construction claim is
signed by the implementation organization rather than a separate attestor.
The evaluator-controlled rebuild also passes the pinned differential-hostility
campaign: 353 structured attacks plus 6 raw-parser refusals across Unicode,
timestamps, SPKI encodings, action permutations, hostile types, and evidence
graphs, with zero divergences. CI requires both results to pass. A separate
third-party-attested GUV'NOR result is not counted until its corrected manifest
and independently pinned attestor key are checked in and re-evaluated.

The CI job `aggregate-conformance-case` waits for both the same-team manifest
and the external Rust campaign, revalidates their source pins, suite hashes,
hostility corpus, evaluator commit, and construction-attestation boundary, then
emits and GitHub-attests `EP-CONFORMANCE-CASE-v1`. The current case reports three
same-team ports, one externally authored implementation passing its pinned 164 vectors and
359 hostile cases, and zero strict independently attested clean-room
acceptances. That counter can change only when checked-in evidence passes the
strict intake; prose cannot promote it.

The three cross-language verifiers agree across the core artifact surface:
not only Ed25519 authorization **receipts**, but Class-A WebAuthn device
**signoffs**, **EP-QUORUM-v1 multi-party approval** (M-of-N / ordered — the
"two-person rule," with a strong cryptographic ordering chain, distinct-key checks
and every member a signed approval, fail-closed), portable **revocation** statements, typed semantic and
real-crypto **Outcome Binding** (see the scope note below), document-anchored **Authority Proof issuer
joins**, **trusted-time
attestations**, the full **§6.2 Trust Receipt** (signoff signatures + Merkle
inclusion + Ed25519-signed checkpoint), **provenance chains** (human-authority
root → delegation chain → action, with scope containment), **EP-AEC acceptance**
(executor-action binding, Class-A or quorum profiles, registry freshness), and five **opt-in
profiles**: **EP-CURRENCY-v1** (the two-valued authentic-as-of-commit vs
currency-at-T result, where `unknown` is the honest offline default),
**EP-INITIATOR-ATTESTATION-v1** (fail-closed field validation + hostile-text
neutralization), **EP-SMT-CONSUME-v1** (sparse-Merkle one-time-consumption
transition), **EP-WITNESS-v1** (k-of-n witness cosignatures over one
checkpoint head), and **EP-TIMESTAMP-PROOF-v1** (an INDEPENDENT RFC 3161
proof of WHEN: a pinned external TSA's TimeStampToken over the caller's expected
digest, fail-closed on any refusal). Publishing a public, cross-language
conformance suite of this breadth, re-proven on every push (CI job
`conformance`), is itself uncommon.

**Scope note on Outcome Binding: 25 of its 36 vectors are library-to-library
agreement; 11 are not.** Python and Go both ship an outcome-binding
implementation (`emilia_verify/outcome_binding.py`, `outcome_binding.go`), and
the 25 `kind: predicate` vectors exercise those libraries in all three
languages. The 11 `kind: graph` vectors do not: neither package ships an
evidence-graph evaluator, so JavaScript calls the shipped
`evaluateEvidenceGraph` while the Python and Go paths are evaluated by logic
hand-written inside the conformance runners themselves
(`conformance/runners/run_py.py`, `packages/go-verify/cmd/conformance/main.go`).
Those 11 rows are therefore runner-local ports, not agreement between three
libraries, and this document should not be read as claiming otherwise.

The two ports are also not equivalent today. On a malformed
`approved.predicted_effects`, JavaScript and Python report
`effect_commitment_missing` while Go reports `effect_incomparable`. Verdict
parity holds — all three return `conflicted`, and the shipped primitive is
fail-closed on every malformed input, so this cannot turn a refusal into an
acceptance — but a relying party that branches on the reason code gets a
different answer from Go. Promoting the evaluator into the Python and Go
packages (or marking the graph vectors JavaScript-only, as WYSIWYS,
execution-integrity and the JWS profile already are) is the durable fix.

**What `in_bounds` says, and what it does not.** `in_bounds` means that every
prediction held. A prediction constrains only the effect type and the target it
names. An observed effect that no prediction names, of another type or on another
target, is compared with nothing and changes nothing, so `in_bounds` never says
that nothing else happened. This is intended, and the vectors `absent_pass` and
`effects_that_no_prediction_names_do_not_change_the_outcome` pin it. Whoever needs
an effect ruled out has to name it, with its target and the predicate `absent`.
Targets are literal and wildcards are refused, so "everything else" cannot be
ruled out by a prediction; compare the observed effects with a list of your own.

**timestamp-proof (RFC 3161) is now cross-language.** It began as a JavaScript-only
reference verifier (a purpose-built minimal DER/CMS reader in pure `node:crypto`)
because neither the Python dependency (`cryptography`) nor the Go standard
library exposes an RFC 3161 TimeStampToken / TSTInfo / CMS SignedData API that
returns the signed bytes. Rather than pull in a heavy CMS dependency, the same
minimal DER/CMS reader was ported faithfully to **pure Python** (the structural
parse is hand-rolled; `cryptography` is used only for the RSA/ECDSA signature
verification, so no new dependency) and to **pure-stdlib Go** (`crypto/rsa` +
`crypto/ecdsa` + `crypto/x509` for the verify). All three lanes now agree over
real `openssl`-minted TimeStampTokens in
[`conformance/vectors/timestamp-proof.v1.json`](conformance/vectors/timestamp-proof.v1.json),
including the exact per-vector refusal path (unpinned TSA, digest mismatch, wrong
pinned key, tampered signature, non-SignedData, unparseable token). Other
artifacts still remain outside the three-language run today (WYSIWYS rendering,
execution-integrity, the JWS profile) and are exercised in
JavaScript only; bringing them into the cross-language run, and independent
implementations, are the next bar. The
companion Internet-Drafts are
[`draft-schrock-ep-authorization-receipts`](standards/) and
[`draft-schrock-ep-quorum`](standards/).

### Canonicalization-malleability battery (EP-CANONICALIZATION-v1)

Every signed EP artifact is verified over recursive canonical JSON, so
canonicalization divergence between implementations is a signature-forgery
surface. [`conformance/vectors/canonicalization.v1.json`](conformance/vectors/canonicalization.v1.json)
is a differential battery of raw JSON texts that pins the RFC 8785 / I-JSON
behavior byte-for-byte across all three languages: Unicode normalization is NOT
applied (NFC and NFD spellings pin distinct digests on purpose), escaped and
literal spellings of the same code points pin the same digest, member names
sort by UTF-16 code units, integer-valued number tokens (`1`, `1.0`, `1e0`,
`-0`) pin one canonical serialization, and duplicate member names, unpaired
surrogate escapes, out-of-profile numbers, and nesting deeper than the
suite-pinned bound of 64 must all reject. Accept vectors carry a pinned SHA-256
of the canonical bytes, so agreement is proven on the exact bytes, not just the
verdict. Scope, stated honestly: the duplicate-name, surrogate, and depth gates
live in each conformance runner at the parse boundary (the verify packages
receive already-parsed values); the profile predicate, canonical serialization,
and digests exercise the verify packages themselves. Regenerate with
`node conformance/vectors/generate-canonicalization.mjs`.

> **Scope, stated honestly.** Multi-party quorum is a *verifiable protocol
> capability* with cross-language reference verifiers and a live in-browser demo
> ([`/try/multi-party`](https://www.emiliaprotocol.ai/try/multi-party)). The
> server-side enforcement is wired into the live authorization path and is
> **verified end-to-end**: an automated test drives three independent virtual
> authenticators through an ordered signoff (program officer → authorizing
> official → inspector general) and asserts a quorum-gated trust receipt
> *cannot* be consumed until the full quorum is satisfied — re-verified through
> the same fail-closed predicate (distinct humans, roles, order, window,
> action-binding, signatures), with an early-reject gate at signoff time
> ([`e2e/multi-party-quorum.spec.ts`](e2e/multi-party-quorum.spec.ts)). What
> remains before calling it *fielded*: a production deployment of that flow and
> (for defense) an accredited environment. The orchestration is built, merged,
> and end-to-end verified; the verifier proves a quorum is satisfiable and
> checkable offline.

### The format, in one paragraph

A receipt is `{ "@version": "EP-RECEIPT-v1", "payload": {…}, "signature":
{ "algorithm": "Ed25519", "value": <base64url> } }`, optionally with an
`anchor` (Merkle inclusion proof). Verification: (1) the version is recognized;
(2) the Ed25519 signature verifies over the **recursive key-sorted canonical
JSON** of `payload` (RFC 8785-style — sort keys at every depth, no whitespace);
(3) if an `anchor` is present, its `alg` is `EP-MERKLE-v2`; its `leaf_hash` is
the lowercase hex `SHA-256(0x00 || canonicalize(payload))`, over the canonical
JSON from (2); and its `merkle_proof` (at most 20 steps) folds that leaf to
`merkle_root`. Each step is hex `SHA-256(0x01 || left || right)` over the hex
strings themselves, not decoded bytes; its `position` (`left` or `right`) says
which side the sibling `hash` is on. An anchor without that `alg` is the legacy
`EP-MERKLE-v1` form (sorted pairs, not bound to the payload), which verifiers
refuse unless the caller opts in.
`valid = version ∧ signature ∧ (anchor ∈ {absent, true})`.

### Claiming conformance for a new implementation

1. Implement `verifyReceipt(document, publicKeyBase64url) → { valid }` for the
   format above.
   An anchor that is present has to be complete: `leaf_hash` and `merkle_root` are
   non-empty strings and `merkle_proof` is a list, which may be empty. Otherwise
   the receipt is invalid. Only an absent anchor or `anchor: null` means that
   there is none.
2. Run your verifier against every vector in `receipts.v1.json`; return
   `expect.valid` for each.
3. Add a runner under `conformance/runners/` and wire it into `conformance/run.mjs`
   so your implementation is proven against the others on every push.

Conformance is self-certified against the published vectors. An implementation
that passes all of them may state, with its own values:

> **EP-RECEIPT-v1 conformant: 22 of 22 vectors, `receipts.v1.json` with SHA-256 `<digest of the file>`.**

Name the number and the digest. Vectors are added without a new
`vectors_version`, so "vectors v1.0.0" alone does not say which ones were run,
and a claim made over 14 vectors stays a claim about those 14.

Do not carry the claim over to another format. A verifier that passes
`receipts.v1.json` may not call itself conformant for the §6.2 Trust Receipt,
for EP-SIGNOFF-v1 or for EP-QUORUM-v1, nor simply "EMILIA conformant". Each has
its own vectors, and each claim names its own file in the same way.

### What passing shows, and what it does not

Passing a vector file shows one thing: this verifier gave the expected answer to
every input in that file. It is evidence, not proof, about any other input, and
each file speaks for its own format only.

| File | A verifier that passes it | What it does not show |
|---|---|---|
| [`receipts.v1.json`](conformance/vectors/receipts.v1.json) (EP-RECEIPT-v1) | tells a receipt signed by the given key from one that was changed, signed by another key, labelled with another algorithm, or anchored wrongly | Whether anybody approved anything. The format is a signed envelope; it has no rule about approvals, expiry, self-approval or counting people. |
| [`signoffs.v1.json`](conformance/vectors/signoffs.v1.json) (EP-SIGNOFF-v1) | tells one genuine passkey approval of an exact context from a changed, misdirected or unattended one | Whether that one approval is enough, was still valid, or had been used before. |
| [`trust-receipt.exec.v1.json`](conformance/vectors/trust-receipt.exec.v1.json) (§6.2 Trust Receipt) | refuses a receipt that breaks one of the rules in the next table | Whether the receipt was used before, whether a key was withdrawn later, in which order people signed, and whether they signed before the action was committed. The additional rules for receipts made from an authorization bundle have no vector. |
| [`quorum.v1.json`](conformance/vectors/quorum.v1.json) (EP-QUORUM-v1) | refuses a quorum with a signature that is not genuine, a member who signed another action or a refusal, members from different ceremonies or for different relying parties, one person or one key in two seats, the requester as a member, somebody who is not on the roster, too few approvals, a wrong order or chain, an exceeded window, or a missing required algorithm | Whether roster and policy are the right ones. |

These rules of the §6.2 Trust Receipt have a vector, by step of the verification
algorithm (draft-schrock-ep-authorization-receipts, Section 7.3):

| Step | Refused |
|---|---|
| 1. Action hash | the hash of another action |
| 2. Contexts | an approval of another action · approvals under different policies · a context without a policy or without a person |
| 3. Signoffs | the key of another person · a key that is unknown, names nobody, is marked compromised, or was not valid when the approval was issued · a signature by another key or over another context · a passkey ceremony without user presence or user verification, for another relying party, on another origin, in a cross-origin frame, or of the wrong type · a pinned passkey answered with a plain signature · one bad signoff beside enough good ones |
| 4. Separation of duties | the requester as an approver beside a real second one · one person in two seats · fewer approvals than required · a signed refusal or an unknown decision |
| 5. Log | a receipt changed after logging · a broken inclusion path · another log key · an empty path outside a one-entry log · the legacy tree |
| 6. Time | signed or committed before the approval was issued, or after it ran out · no commit time |

For every rule named in this table and in the quorum row above it there is a
vector in which nothing else is wrong. A verifier that lacks the rule accepts that
vector, so it cannot pass.

No vector file shows that a relying party uses its verifier rightly. It still has
to pin the right keys, people, origins and roster, use its own clock, compare the
approved action with the one it is about to carry out, and spend an approval only
once. Nor does a vector file show who wrote an implementation, or that anybody
else checked it.

### Class A (device signoff) conformance — EP-SIGNOFF-v1

The Class-A human device-signoff primitive (a WebAuthn ECDSA P-256 assertion
whose challenge is the SHA-256 of the JCS-canonicalized authorization context)
has its own adversarial vector battery in
[`conformance/vectors/signoffs.v1.json`](conformance/vectors/signoffs.v1.json),
verified by the JavaScript reference in both Node and browser (Web Crypto)
builds:

```bash
node conformance/run-signoffs.mjs    # or: npm run conformance:signoffs
```

Each reject vector is tagged with its **failure class**, so the suite doubles as
a verifier decision table:

| Failure class | Vectors |
|---|---|
| structural | ceremony type is a registration, not an assertion |
| cryptographic | wrong approver key · malformed signature |
| action-binding | action-hash altered after signing · nonce (consumption key) altered — challenge no longer binds |
| operation / audience | assertion scoped to the wrong relying party |
| lifecycle / UV | user-verification absent (no biometric/PIN) · user-presence absent |

Scope note: these exercise the **offline** assertion verifier. Replay /
one-time consumption (the nonce is the global consumption key) and
enrollment-active are **server-state** checks, out of scope for offline
assertion vectors. The signoff verifiers agree across JavaScript, Python, and Go
today (see EP-SIGNOFF-v1 above); signoffs are part of the three-language interop
surface, not a pending milestone.

---

## 2. Legacy: scoring-layer conformance

The earlier trust-scoring layer (hashes, trust profiles, policy decisions) has
its own fixtures in `conformance/fixtures.json`, exercised by
`conformance/conformance.test.js` and `conformance/verify_hashes.py`.

| Level | Requirements |
|-------|-------------|
| **Hash-compatible** | All hash fixtures produce identical SHA-256 outputs |
| **Score-compatible** | All scoring fixtures produce outputs within ±0.1 tolerance |
| **Policy-compatible** | All policy fixtures produce identical Trust Decisions (allow/review/deny) |

### Scoring-layer invariants

1. **Hash determinism** — identical receipt inputs produce identical SHA-256 hashes regardless of language.
2. **Trust barrier** — pure unestablished volume cannot cross the establishment threshold.
3. **Policy monotonicity** — if an entity passes `strict`, it passes `standard`, `permissive`, and `discovery`.
4. **Appeal supremacy** — every negative trust effect must be challengeable.

---

## Reporting issues

If the reference implementations disagree, or contradict the spec, **that is a
bug worth a GitHub issue** — protocol correctness outranks backward
compatibility, and the cross-language suite exists precisely to catch it.
