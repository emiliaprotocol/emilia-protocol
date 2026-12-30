# Performance Benchmark Baseline

This document holds the performance targets for the EMILIA Protocol, the limits
that CI enforces, and what was measured. **The targets are not met.**

## Environment of the March 2026 tests

| Attribute | Value |
|-----------|-------|
| Date | 2026-03-28 and 2026-03-29 |
| Platform | Vercel Pro (pdx1) |
| Database | Supabase (us-west-2, pooler mode) |
| Cache | Upstash Redis (us-west-1, 256 MB) |
| Protocol version | EP/1.1-v2 |
| Test tool | k6 v0.54 |

## Targets

No test enforces these targets. Those for creating a handshake equal the
code-path targets in [BENCHMARK_RESULTS.md](../architecture/BENCHMARK_RESULTS.md),
which leave out the database.

| Route | p50 | p95 | p99 | Error rate |
|-------|-----|-----|-----|------------|
| `POST /api/handshake` (create) | < 60ms | < 150ms | < 300ms | < 1% |
| `POST /api/trust/evaluate` | < 40ms | < 100ms | < 200ms | < 1% |
| `POST /api/receipts/submit` | < 80ms | < 200ms | < 500ms | < 1% |
| `POST /api/signoff/challenge` | < 80ms | < 200ms | < 500ms | < 1% |

## Limits in CI

The daily smoke test (`.github/workflows/k6.yml`, `tests/k6/baseline.ts`) sends
the requests of one virtual user to the live site for 30 seconds. It fails when
1% of the requests fail, or when a route needs more server time than this:

| Route | p95 | p99 |
|-------|-----|-----|
| `POST /api/handshake` (create) | 1,500ms | 2,500ms |
| `POST /api/trust/evaluate` | 2,500ms | 3,500ms |

Each run prints what it measured. A run that breaks a limit must be
investigated; see [Regression Policy](#regression-policy).

## Measured Results

These are the results for creating a handshake in the load tests of 28 and 29
March 2026, from [PERFORMANCE_PROOF.md](../operations/PERFORMANCE_PROOF.md). The
note at the top of that document says what has changed since.

| Test | p50 | p90 | p95 | Succeeded |
|------|-----|-----|-----|-----------|
| Part of the 7-step signoff flow, 50 VUs | 253ms | 336ms | not recorded | 100% |
| Create only, 50 VUs | 236ms | 364ms | 575ms | 83% |
| Create only, 10 → 500 VUs | 468ms | not recorded | not recorded | 86.6% |

### Withdrawn figures

Until 30 December 2026 this document gave two other results for creating a
handshake: a p95 of 87ms at 500 VUs with no errors on 28 March 2026 (p50 41ms,
p99 142ms), and a p95 of 420ms on 15 March 2026. There is no raw data for either.
The workflow that stores k6 results ran for the first time on 5 May 2026. For the
test that the 87ms was said to come from, PERFORMANCE_PROOF.md recorded a p50 of
478ms, a p90 of 20,145ms and 95.4% success. Do not use the withdrawn figures.

## Regression Policy

The k6 workflow cannot test a pull request: it runs only from `main`, refuses
any target outside `emiliaprotocol.ai`, and pull requests here get no deployment
of their own. Measure a change by hand before it merges, and with the workflow
once it is live.

**Before merging** a PR that touches `POST /api/handshake` or
`POST /api/trust/evaluate` (the routes the smoke test covers), run the smoke
test under [Running Locally](#running-locally) on the PR's base commit and then
on the PR, using the same machine and database. The PR must not be merged if its
run shows either of these:

- p95 for either route more than 20% above the base run
- Error rate above 0.5%

A smoke run is short, so repeat both runs if the result is close.

**After release**, the k6 workflow must pass against the live site. It runs
daily. To run it sooner, start it from `main` with `workflow_dispatch` and
`base_url` set to `https://www.emiliaprotocol.ai`. Merging alone does not update
the live site; see "Deployment ownership" in
[DEPLOYMENT.md](../operations/DEPLOYMENT.md). Treat a failed run as a regression
unless its log shows another cause, such as a rejected API key.

To investigate a regression:
1. Compare the failing run with the last good one, route by route. k6 prints the
   p95 for each route at the end of a run; for the workflow, look in the log of
   the smoke test step.
2. Identify the hot path (check `PERFORMANCE_PROOF.md` optimization history)
3. Fix before merging, or fix or roll back if the change is already live; do not
   bump thresholds without a documented justification

## Running Locally

```bash
# Install k6 (macOS)
brew install k6

# Smoke test against local dev server. The header of the script lists the
# entities and policy that must exist in the database.
k6 run tests/k6/baseline.ts \
  -e BASE_URL=http://localhost:3000 \
  -e API_KEY=ep_test_your_key \
  -e ENTITY_ID=your-entity-id

# Full staircase load test (requires your own staging deployment)
k6 run tests/k6/staircase.ts \
  -e BASE_URL=https://staging.example.com \
  -e API_KEY="${EP_PERF_API_KEY}" \
  -e ENTITY_ID=perf-test-entity-001
```
