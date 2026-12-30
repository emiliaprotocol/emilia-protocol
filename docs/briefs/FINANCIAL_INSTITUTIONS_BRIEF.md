# Financial Institutions Brief

## What's new (June 2026)
- **21 suites / 397 vectors:** JavaScript, Python, and Go same-team ports agree on the public suite; a separately authored Rust verifier rebuilt from pinned public source passes the pinned 16-suite/164-vector clean-room bundle plus 359 hostile cases. Strict independently attested construction acceptance remains pending.
- **Payment-redirect / BEC defense, demonstrably:** the payee account is *inside* the signed action, so swapping it after approval breaks verification rather than sailing through. Run `npx -y @emilia-protocol/crash-test --scenario procurement` to watch it reject a post-approval account swap, offline.
- **Composition (EP-AEC):** EP composes delegation, policy-permit, and named-human receipts into one offline SATISFIED/UNSATISFIED evidence verdict. The financial executor separately authorizes the transaction, and can require both evidence legs to be satisfied first.

## Problem
Many of the most expensive failures in finance happen inside approved-looking workflows. EP strengthens the final mile of authorization before execution.

## Best first workflow
- beneficiary change
- payout destination change
- remittance update
- treasury release approval

## What EP proves before action
- actor identity
- authority chain
- exact transaction binding
- policy version and hash
- replay resistance
- one-time consumption
- accountable signoff when required

## Proof points

| Metric | Result |
|--------|--------|
| **Internal security review (self-administered, see docs/security/AUDIT_METHODOLOGY.md)** | **100/100** (2026-04-02, all 10 categories at maximum) |
| Automated Vitest cases | 7,000+ across 370+ files; all platform-applicable cases must pass |
| Formal verification | 26 TLA+ properties verified (TLC 2.19, 413,137 states, 0 errors); 35 Alloy facts + 32 assertions across four models (Alloy 6.2.0, 0 counterexamples) — both enforced in CI |
| Mutation testing | ≥80% kill threshold on protocol core (Stryker.js) |
| Red team cases | 85 cataloged cases |
| Release security status | Repository checks pass; Strix reports all 24 STRIX-25 through STRIX-48 targeted retests `Fixed`; production deployment and schema validation are separately recorded in the public finding register |
| Signoff chain | Full 7-step Accountable Signoff proven end-to-end in the load test of 28 and 29 March 2026 (production setup, 50 concurrent users, 0% error rate): median 2.1 seconds, p90 10.4 seconds |
| Load-test chains | 329 complete, zero correctness violations |
| DB integrity | 11/11 post-load-test checks passing |
| Data discipline | Zero duplicate consumptions, zero orphaned bindings, zero missing events |
| Transaction model | All endpoints use single-roundtrip atomic RPCs; creating a handshake took 253ms at the median and 336ms at p90 in the same test |
| Database isolation | 46 EP-only tables, zero foreign artifacts |
| CI / supply chain | 27 quality gates, all Actions SHA-pinned, SBOM + provenance on every release |

## Why it matters
This reduces ambiguity in approvals, improves evidence quality, and creates stronger control over high-risk financial changes.
