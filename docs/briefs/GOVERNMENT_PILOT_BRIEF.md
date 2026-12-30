# Government Pilot Brief

## What's new (June 2026)
- **21 suites / 397 vectors across three same-team language ports**, plus a separately authored Rust verifier rebuilt from pinned public source and tested against 359 hostile cases — external interoperability evidence a relying party can reproduce without trusting the vendor.
- **Composition (EP-AEC):** EP composes delegation, policy-permit, and human-authorization receipts into one offline SATISFIED/UNSATISFIED evidence verdict. The agency's executor makes the separate authorization decision.
- **Regulated-domain reach:** EU AI Act Article 14 alignment plus a healthcare profile (the mandated independent double-check, PHI-free receipts) extend the same primitive across oversight regimes.

## Problem
Government fraud and unauthorized action often occur inside approved-looking workflows. Authentication alone is not enough.

## Best first workflow
- payment destination change
- benefit redirect
- operator override
- delegated case action

## What EP proves before action
- actor identity
- authority chain
- exact action binding
- policy version and hash
- replay resistance
- one-time consumption
- accountable signoff when required

## What the agency gets
- decision record
- event chain
- policy snapshot
- signoff trace if required
- reconstruction-ready export

## Operational evidence
- **Internal security review (self-administered, see docs/security/AUDIT_METHODOLOGY.md): 100/100** (2026-04-02) — all 10 categories at maximum: formal verification, test quality, documentation, security, CI/CD, developer experience, MCP server, performance, licensing, and production readiness
- Load test of 28 and 29 March 2026 on the production setup (Vercel Pro, Supabase; k6, 50 concurrent users): full 7-step Accountable Signoff chain end to end with a 0% error rate. The whole chain took 2.1 seconds at the median and 10.4 seconds at p90; creating a handshake took 253ms at the median and 336ms at p90
- 329 complete chains in the final run of that test, with zero correctness violations
- 11/11 post-load-test DB integrity checks passing
- Atomic transactions: all endpoints use single-roundtrip atomic RPCs, no partial state
- 7,000+ automated Vitest cases across 370+ files, with all platform-applicable cases required to pass; Stryker.js mutation gate ≥90%; property-based and linearizability testing included
- 86 red team cases documented; repository checks pass; Strix reports all 24 STRIX-25 through STRIX-48 targeted retests `Fixed`, with production deployment and schema validation separately recorded in the public finding register
- 26 TLA+ safety properties verified (TLC 2.19, 413,137 states, 0 errors); 35 Alloy facts + 32 assertions across four models verified (Alloy 6.2.0, 0 counterexamples) — both enforced in CI on every change
- Zero duplicate consumptions, zero orphaned bindings, zero missing events
- Database: 46 EP-only tables, zero foreign artifacts
- 27 CI quality gates across 12 automated workflows; all GitHub Actions SHA-pinned for supply chain security
- Production observability: structured JSON logging with correlation IDs, Sentry error reporting on client/server/edge runtimes, graceful shutdown, Kubernetes liveness/readiness probe documentation
- Operating envelope from the March 2026 load test published
- Rate limits per endpoint category: a request over the limit gets HTTP 429 with the time to wait, and almost every write endpoint refuses requests while the limiter is down

## 30-day pilot outcome
- One payment destination change workflow protected
- Event export produced for oversight review
- Accountable signoff visible to supervisors
- Reconstruction-ready audit packet available

## Who buys this internally
- Payment integrity
- Program integrity
- Fraud operations
- Security / architecture
- Compliance / oversight

## 30–60 day success metric
Demonstrate that one selected workflow now requires policy-bound, replay-resistant, attributable control before execution.
