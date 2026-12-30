<!-- SPDX-License-Identifier: Apache-2.0 -->
# EP-AUTHORITY-REGISTRY-v1

**Scoped human authority: from "a human approved" to "the right human had authority for this exact action."**

## The gap this closes

EMILIA already proves a great deal about an approval: a signature proves a key
produced the bytes; a Class-A signoff proves a *named human* was present with a
device-bound ceremony under user verification. None of that proves the human was
**entitled** to approve *this* action, at *this* amount, under *this* policy, at
*that* time. Until now the mint path fabricated that entitlement — it fed the
rules engine a stub authority with `max_amount_usd: Number.MAX_SAFE_INTEGER` and
`scope: [the requested action]`, so the four authority-side hard-deny checks
(amount, scope, revocation, expiry) could never fire.

EP-AUTHORITY-REGISTRY-v1 resolves **real** scoped authority and binds a closed
verdict into the receipt. It completes the chain the rest of the stack leaves
open:

```
identity → ceremony → AUTHORITY → policy → receipt → admissibility
```

## The closed verdict set

The resolver (`lib/authority/resolver.js`, `evaluateAuthorityVerdict`) returns
exactly one of a fixed, closed set. Nothing outside this set is ever returned, so
a relying party can switch on it exhaustively:

| Verdict | Meaning |
|---|---|
| `authorized` | The subject held a valid, in-scope, in-limit, in-window, non-revoked authority for this action under the pinned policy. |
| `unknown_authority` | No authority record exists for this subject in this org. |
| `revoked_authority` | The authority was revoked, or its status is not `active`. |
| `expired_authority` | `valid_to` is before the authorization time. |
| `not_yet_valid` | `valid_from` is after the authorization time. |
| `wrong_role` | A role was required and the record's role does not match. |
| `wrong_scope` | The action_type is not in the authority's `action_scopes`. |
| `amount_exceeded` | The amount is above the ceiling, or is in a currency the ceiling is not denominated in (no FX oracle → fail closed). |
| `policy_mismatch` | The authority is pinned to a policy hash that differs from the action's. |
| `delegation_broken` | A delegated authority widened its parent's organization, scope, ceiling/currency, policy, or assurance; an ancestor is missing/revoked/out-of-window/malformed; or the chain cycles or is too deep. |
| `insufficient_assurance` | The record's assurance class is below the required class. |
| `registry_unavailable` | The registry could not be read, or is staler than the relying party's pinned minimum epoch. |

**The non-negotiable invariant.** A non-`authorized` verdict never becomes
"unknown but allow." Under enforcement it yields `not_admissible`; an unresolved
authority (registry unavailable / no record) carries the umbrella code
`authority_unresolved`.

## Registry data model

The `authorities` table (migrations 033/102/118/119, extended by **131**) is the
substrate. 131 adds the scope/limit/delegation/policy columns:

| Column | Role |
|---|---|
| `subject_type`, `subject_ref`, `organization_id` | who the grant is for, in which org |
| `role` | the role the grant confers |
| `assurance_class` | highest deployment-local authority tier the subject may act at. Existing stored values are `A`/`B`/`C` (ordered `C` < `B` < `A`). They are neither receipt key-custody classes nor a proposed cross-protocol assurance taxonomy. No letter migration is planned; portable policies should state verifier-visible proof predicates instead. The abandoned migration is recorded in `standards/archive/ASSURANCE-LETTER-MIGRATION-RETIRED.md`. |
| `status`, `valid_from`, `valid_to`, `revoked_at` | lifecycle and window |
| `action_scopes TEXT[]` | action_type values this grant covers; NULL = unscoped |
| `max_amount_usd NUMERIC` | amount ceiling in `currency`; NULL = unbounded |
| `currency TEXT` | denomination of the ceiling (default `USD`) |
| `delegation_parent TEXT` | the authority this one narrows; constrained dimensions are inherited, so omission cannot reopen them |
| `policy_hash TEXT` | when set, pins the grant to a specific policy |

### Whose ceiling is compared

One rule applies to everybody who takes part in an action: a grant covers an amount up
to and including its ceiling, in the currency of the ceiling. An amount in another
currency is not covered (`currency_mismatch`), a higher one is not either
(`over_ceiling`), and a grant with a ceiling does not cover an action that states no
amount or no currency (`amount_or_ceiling_unprovable`). A grant without a ceiling covers
every amount.

- The grant of whoever starts the action is compared when the receipt is created. The
  verdict is `amount_exceeded`.
- The grant of every person who approves it is compared when the receipt is consumed,
  and in every answer that says how many approvals count. An approval that no grant of
  this person covers does not count: not alone, not as one of two people and not in a
  seat of a quorum. The refusal names the reason, and with several people the person.
- An approver whose grants do not cover the amount is told so before the passkey is
  asked for, and can still reject.

A receipt that was already consumed stays as it is when a ceiling changes later.

## Registry epoch and head

Each org's registry has a monotonic `epoch` (a counter bumped by trigger on any
`authorities` change) and a `head` — a `sha256` commitment over the org's grant
set at that epoch (`lib/authority/registry-head.js`, order-independent). Both are
bound into every receipt as `authority_registry_epoch` / `authority_registry_head`.
They let an offline relying party:

- **refuse a stale registry** — "I will not rely on an epoch older than N"; and
- **detect equivocation** — the head it recomputes from the registry snapshot it
  holds must equal the head the receipt committed to.

The epoch counter lives in SQL (trivial trigger); the cryptographic head is
computed in the application layer so its canonicalization is byte-identical to
the verifier and the conformance vectors (RFC 8785 / JCS, `lib/canonical-json.js`).

## Receipt binding

The six binding fields are folded into the canonical action **before** it is
hashed, so they are covered by `action_hash` and, transitively, by every
approver signature over `context_hash`. They cannot be altered after the fact to
pretend a different authority decision was relied on:

```json
{
  "authority_id": "…",
  "authority_verdict": "authorized",
  "authority_result_hash": "sha256:…",
  "authority_registry_head": "sha256:…",
  "authority_registry_epoch": 17,
  "policy_hash": "sha256:…"
}
```

`authority_result_hash` commits to the *request facts* (action, amount, currency,
subject, issued_at) alongside the verdict, so two authorizations that share a
verdict but differ in amount produce different hashes.

## Amounts, and the v1 and v2 records

`authority_result_hash` and the registry head are SHA-256 over the canonical JSON
of a record. Canonical JSON holds whole numbers only, up to 2^53 - 1, because
implementations write other numbers in different ways. A record can hold two kinds
of amounts: the `amount` of the action, and the `max_amount_usd` of a grant.

- A whole amount is a JSON number, such as `82000`.
- Any other amount is a decimal string, such as `"129.99"`, `"1000.5"` or `"0.1"`:
  digits, a point, and one to six decimals of which the last is not zero, with at
  most 15 digits in all. It has no exponent, and no leading zero other than the one
  before the point. A negative amount starts with `-`.
- Every other amount is refused, because a JSON number may no longer hold it exactly.
  A request gets 400 `invalid_amount`. A grant with such a ceiling makes the registry
  unavailable.

A record that holds a decimal string says `"@version": "EP-AUTHORITY-REGISTRY-v2"`.
Every other record says `EP-AUTHORITY-REGISTRY-v1`, and its hash is the one it has
always had. The receipt does not repeat the version: it follows from the amounts in
the record. For the registry head, those are the ceilings of all grants of the
organization.

This record of an authorized payment of 129.99 has the hash
`sha256:b10be33f4e02cdc413339e567d1b5cce7edc69a4864e254de03434165178be18`:

```json
{
  "@version": "EP-AUTHORITY-REGISTRY-v2",
  "action_type": "large_payment_release",
  "amount": "129.99",
  "authority_id": "auth_ada",
  "currency": "USD",
  "issued_at": "2026-07-07T00:00:00.000Z",
  "max_amount_usd": 1000,
  "policy_hash": null,
  "registry_epoch": 17,
  "role": "cfo",
  "scope": ["large_payment_release"],
  "subject_ref": "ada",
  "verdict": "authorized"
}
```

The canonical action carries `amount` and `benefit_amount` in the same form. So
`"129.99"` is what the approver reads and signs, what the evidence receipt carries,
and what `executed_action` repeats. An executor may report the amount in
`observed_action` as a JSON number; it is compared in this form.

## Staged enforcement (server-pinned)

Authority enforcement rolls out on its own axis, resolved from the environment
(`EP_AUTHORITY_ENFORCEMENT`) and **never** from the request body — unlike the
guard enforcement mode, which the caller sets and which can downgrade a block to
observe. Authority must not inherit that hole.

```
shadow  →  warn  →  enforce_critical  →  enforce_default
```

- **shadow** — resolve, bind into the receipt, and log what *would* have been
  denied. Never blocks. An explicit opt-out for populating a registry, and not a
  supported production configuration: a deployment that sets it is declaring
  that unauthorized actions may proceed.
- **warn** — same, surfaced to the caller as a warning. Never blocks.
- **enforce_critical** — critical actions (money movement, payee change, the
  Class-A set — anything the guard escalates to a named human or signoff) **fail
  closed** on a non-`authorized` verdict. Non-critical actions still only warn.
- **enforce_default** (default) — every action fails closed on a
  non-`authorized` verdict, including `registry_unavailable` and a revoked
  authority. An unset or unrecognized `EP_AUTHORITY_ENFORCEMENT` resolves here,
  so a missing or misspelled variable cannot silently disable enforcement.

**Where it applies.** `POST /api/v1/trust-receipts` and the finance and government
prechecks (`/api/v1/adapters/fin/*/precheck`, `/api/v1/adapters/gov/*/precheck`)
run the same check (`lib/guard-receipt-checks.ts`) and give the same answers, in
every enforcement mode the caller names. A key that calls one of them needs an
entry whose `subject_ref` is its entity id, in its organization, that covers the
action type and the amount. The operator adds the entry; there is no address for it. In
an [air-gapped install](../deploy/airgap/README.md#let-a-person-approve), `authority.sh`
adds it.

There is one exception. A key that the server itself issued as a self-serve pilot
(`/api/pilot/sandbox/provision`) can do nothing but observe, and its organization
starts with an empty registry. For such a key a missing entry does not refuse. The
verdict is written into the receipt and the audit event with
`admissibility: "observed"`. An entry that is revoked, has expired or does not cover
the action refuses a pilot key too, and so does a registry that cannot be read. An
observe receipt can be neither approved, signed, consumed nor attested.

The rollout discipline runs the other way: a deployment that is still populating
its registry sets `shadow` or `warn` deliberately, reads the
`rules-engine.v0.shadow` and `guard.authority.denied` events until the registry
denies nothing legitimate, and then removes the variable to return to the
fail-closed default.

## Portable proof

A verdict alone forces the relying party to trust EP's live database at
verification time. `EP-AUTHORITY-PROOF-v1` (see
[EP-AUTHORITY-PROOF-SPEC.md](EP-AUTHORITY-PROOF-SPEC.md)) is a signed, offline
snapshot of one grant, accepted only against a pinned registry issuer key.

## Verified vs. accepted

Registered in the [Admissibility Invariant Registry](ADMISSIBILITY-INVARIANT-REGISTRY.md)
as `scoped-human-authority-valid-at-authorization`:

- **VERIFIED** = the resolver returns a closed verdict over the registry snapshot
  it was handed, and any proof signature checks out.
- **ACCEPTED** = that snapshot is the org's real registry — the relying party
  pinned the registry issuer key out of band, and the receipt's epoch/head meet
  its freshness pin. A closed verdict against an unpinned or stale registry is
  verified, not accepted.

## Conformance

`conformance/vectors/authority.v1.json` carries a positive case and a reject
case for every failure mode (unknown, revoked, expired, not-yet-valid,
out-of-scope, wrong-role, over-limit, currency-mismatch, policy-mismatch,
delegation-broken, unavailable, stale, plus proof unpinned/tampered/head-
mismatch/stale/forged-key-id). `conformance/vectors/authority.v2.json` carries the
exact records and hashes for amounts and ceilings that are not whole, next to whole
ones that stay v1. Both are driven by `tests/authority-registry.test.ts`. The
authority-claim guard (`scripts/check-authority-claims.mjs`, CI) fails the build
if any public surface claims enforced/scoped authority without this registry
entry and these passing vectors.
