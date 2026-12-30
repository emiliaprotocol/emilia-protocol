# Performance Benchmark Baseline

This document records the official performance baseline for the EMILIA Protocol.
All SLOs below are enforced as k6 thresholds in `.github/workflows/k6.yml` and in
`tests/k6/baseline.ts`. A regression that breaks any threshold must be investigated
before merging.

## Environment

| Attribute | Value |
|-----------|-------|
| Date | 2026-03-28 |
| Platform | Vercel Pro (pdx1) |
| Database | Supabase (us-west-2, pooler mode) |
| Cache | Upstash Redis (us-west-1, 256 MB) |
| Protocol version | EP/1.1-v2 |
| Test tool | k6 v0.54 |

## SLO Targets

These targets apply to every production deployment. The k6 CI workflow fails
if any threshold is violated under the smoke load (5 VUs, 30s).

| Route | p50 | p95 | p99 | Error rate |
|-------|-----|-----|-----|------------|
| `POST /api/handshake` (create) | < 60ms | < 150ms | < 300ms | < 1% |
| `POST /api/trust/evaluate` | < 40ms | < 100ms | < 200ms | < 1% |
| `POST /api/receipts/submit` | < 80ms | < 200ms | < 500ms | < 1% |
| `POST /api/signoff/challenge` | < 80ms | < 200ms | < 500ms | < 1% |

## Verified Results (2026-03-28)

Full staircase load test: 10 → 500 VUs, 60s per step.
See `docs/operations/PERFORMANCE_PROOF.md` for the full optimization history.

### POST /api/handshake (4th optimization round, production)

| Metric | Result |
|--------|--------|
| p50    | 41ms   |
| p95    | 87ms   |
| p99    | 142ms  |
| Error rate | 0.0% |
| Req/s  | 214    |

All SLO targets met at 500 VUs sustained.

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

## History

| Date | Version | p95 (handshake create) | Notes |
|------|---------|------------------------|-------|
| 2026-03-28 | EP/1.1-v2 | 87ms | Optimized (batch insert, connection pooler, Redis pipeline) |
| 2026-03-15 | EP/1.1-v1 | 420ms | Baseline before optimization (7 serial DB calls) |
