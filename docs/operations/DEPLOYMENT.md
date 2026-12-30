# EMILIA Protocol -- Deployment Guide

## Deployment ownership

The company-operated `emiliaprotocol.ai` site, including Works, is deployed from
the private `emiliaprotocol/emilia-company` repository at
`commercial/emilia-works`. Do not deploy this public checkout over the existing
company production project: the public tree does not contain the Works app.

This guide covers independent deployments of the public protocol application
in a separate project. Changes to shared public code reach the company site
through a reviewed update to the private application's `source-lock.json`.
Moving the Works source does not remove its production database tables or
relax their live schema, access-control, or migration-journal checks.

Every build of the company site must name the public commit from that lock in
`NEXT_PUBLIC_EMILIA_SOURCE_REVISION`, so that `/proof` can pin its source links
to the code it runs. Read the value from the lock in the build itself: one kept
by hand names the wrong revision after the next update. Do not use
`VERCEL_GIT_COMMIT_SHA`, which is a commit of the deployed repository and does
not open for visitors when that repository is private. Without the variable the
links follow `main`, and the page says so.

## Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Node.js | >= 18.x | Required for `crypto.randomUUID()` and native fetch |
| npm | >= 9.x | Ships with Node 18+ |
| Supabase project | N/A | Postgres database with Row Level Security support |
| Vercel account | N/A | Production deployment target (or any Node.js hosting) |
| Upstash Redis | N/A | Required for production rate limiting; optional in dev |

## Environment Variables

All environment variables are accessed through `lib/env.js`. No other file reads `process.env` directly (except `next.config.js`).

### Required in All Environments

| Variable | Purpose | Example |
|---|---|---|
| `NEXT_PUBLIC_SUPABASE_URL` | Supabase project URL | `https://xxxx.supabase.co` |
| `SUPABASE_SERVICE_ROLE_KEY` | Server-side Supabase client (never exposed to browser) | `eyJhbGciOiJI...` |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Client-side Supabase key (public, RLS-enforced) | `eyJhbGciOiJI...` |

### Required in Production

| Variable | Purpose | Example |
|---|---|---|
| `CRON_SECRET` | Authenticates the scheduled jobs. Vercel Cron sends it once it is set, but does not create it | 16+ char random string |
| `EP_COMMIT_SIGNING_KEY` | Base64-encoded 32-byte Ed25519 seed for commit signing | Base64 string |
| `EP_AGENT_RECORD_CREATION_CAPABILITY` | Application-only Agent Record creation authorization; must match the private database capability | `earc1_` + 64 lowercase hex |
| `UPSTASH_REDIS_REST_URL` | Upstash Redis endpoint for distributed rate limiting | `https://xxxx.upstash.io` |
| `UPSTASH_REDIS_REST_TOKEN` | Upstash Redis auth token | `AXxx...` |
| `NEXT_PUBLIC_APP_URL` | Canonical HTTPS origin used for redirects and emailed links; never derive these from request Host headers in production | `https://www.emiliaprotocol.ai` |
| `SSO_STATE_SECRET` | Independent random secret for tenant-bound SAML RelayState envelopes | 32+ random bytes |
| `SSO_SESSION_SECRET` | Independent random secret for authenticated SSO sessions | 32+ random bytes |
| `TRUST_DESK_SESSION_SECRET` | Independent random secret for Trust Desk reviewer sessions | 32+ random bytes |

### Optional

| Variable | Purpose | Default |
|---|---|---|
| `EP_COMMIT_SIGNING_KEY_ID` | Label (`kid`) of the current commit signing key; a new key needs a new one | `ep-signing-key-1` |
| `EP_COMMIT_SIGNING_KEYS` | JSON map of `kid` to base64 public keys for [key rotation](KEY_MANAGEMENT.md#5-commit-signing-key-ep_commit_signing_key) | `null` |
| `EP_RATE_LIMIT_BACKEND` | `postgres` counts requests in the deployment's own database instead of Upstash. Only for installs without egress, whose database has `deploy/airgap/sql/rate-limit.sql` | unset |
| `EP_POSTGREST_DIRECT` | `true` when `NEXT_PUBLIC_SUPABASE_URL` points at PostgREST itself, which serves no `/rest/v1` prefix (see `deploy/airgap`) | `false` |
| `EP_AIRGAP` | `1` in an install without egress (see `deploy/airgap`): `/api/pilot/sandbox/provision` then gives out a key only while `EP_ENABLE_PUBLIC_ENTITY_REGISTRATION` is `true` | unset |
| `EP_API_KEY` | Platform-level API key | `''` |
| `EP_BASE_URL` | Base URL of this EP instance | `https://www.emiliaprotocol.ai` |
| `EP_AUTO_SUBMIT_SECRET` | Not needed. `/api/receipts/auto-submit` takes an API key and refuses this secret | N/A |
| `EP_AUTO_RECEIPT_URL` | Receipt server for the MCP server's automatic receipts. The EMILIA service does not accept them | `https://www.emiliaprotocol.ai` |
| `BASE_NETWORK` | Blockchain network for anchoring (`sepolia` or `mainnet`) | `sepolia` |
| `EP_WALLET_PRIVATE_KEY` | Wallet private key for blockchain anchoring | N/A |
| `EP_BLOCKCHAIN_SIGNING_MODE` | Blockchain transaction signer (`env`, `kms`, or `hsm`) | `env` |
| `EP_BLOCKCHAIN_SIGNING_KEY_ID` | Auditable external signer key id; required for `kms`/`hsm` | N/A |
| `OPENAI_API_KEY` | OpenAI key (if AI features are enabled) | `null` |
| `GITHUB_TOKEN` | GitHub token for CI/integration features | `null` |
| `NEXT_PUBLIC_EMILIA_SOURCE_REVISION` | Full commit of this public repository that the build's code came from; `/proof` pins its source links to it. Read at build time | Unset: the links follow `main`, and the page says so |

## Environment Setup

### 1. Clone and Install

```bash
git clone https://github.com/your-org/emilia-protocol.git
cd emilia-protocol
npm install
```

### 2. Create `.env.local`

```bash
# Supabase (required)
NEXT_PUBLIC_SUPABASE_URL=https://your-project.supabase.co
NEXT_PUBLIC_SUPABASE_ANON_KEY=your-anon-key
SUPABASE_SERVICE_ROLE_KEY=your-service-role-key

# Cron (required for production; Vercel does not set it for you)
CRON_SECRET=your-cron-secret

# Commit signing (required for production; auto-generated in dev)
EP_COMMIT_SIGNING_KEY=base64-encoded-32-byte-ed25519-seed

# Rate limiting (required for production; falls back to in-memory in dev)
UPSTASH_REDIS_REST_URL=https://your-redis.upstash.io
UPSTASH_REDIS_REST_TOKEN=your-redis-token
```

### 3. Validate Environment

A deployment with missing variables still starts, because the application does not call `assertServerEnv()` from `lib/env.js`. To check variables yourself, pass it their names. In production it throws if one is missing; in development it logs a warning:

```js
import { assertServerEnv } from '@/lib/env';

assertServerEnv({
  required: [
    'NEXT_PUBLIC_SUPABASE_URL',
    'SUPABASE_SERVICE_ROLE_KEY',
  ],
});
```

## Database Setup

EP uses Supabase (Postgres). The schema includes these trust-bearing tables that are protected by the write guard (`lib/write-guard.js`):

- `receipts`, `commits`, `disputes`, `trust_reports`
- `protocol_events` (append-only event log)
- `handshakes`, `handshake_parties`, `handshake_presentations`
- `handshake_bindings`, `handshake_results`, `handshake_policies`
- `handshake_events` (append-only), `handshake_consumptions`

Supporting tables (not write-guarded):
- `entities`, `api_keys`

Apply schema through the Supabase dashboard SQL editor or CLI. The `protocol_events` and `handshake_events` tables must have database triggers that prevent UPDATE and DELETE operations (append-only enforcement).

## Cron Jobs

Defined in `vercel.json`. Times are UTC.

| Job | Schedule | Purpose |
|---|---|---|
| `/api/blockchain/anchor` | Every 6 hours | Anchors a Merkle root of new receipt hashes to Base L2 blockchain |
| `/api/cron/expire` | Every hour | Expires bilateral confirmations and continuity claims past their deadline, moves disputes with no response by their deadline to `under_review`, and deletes expired Agent Adoption sessions |
| `/api/cron/trust-desk-monitor` | Daily at 13:00 | Emails customers when their published trust page is within 30 days of expiry, and again when it has expired |
| `/api/cron/collusion-scan` | Mondays at 08:00 | Scans receipts for signs of collusion and records high and medium findings in `security_events` |
| `/api/cron/webhook-retry` | Every 5 minutes | Sends failed webhook deliveries again when they are due, and marks them `failed` after the last attempt or after 24 hours ([Retry Policy](../api/WEBHOOKS.md#retry-policy)) |

Each job returns `401` unless the request carries `CRON_SECRET` or a per-operator token. In production the anchor job also needs Upstash Redis, for the lease that keeps two runs from overlapping; `EP_RATE_LIMIT_BACKEND=postgres` does not replace it. An [air-gapped install](../../deploy/airgap/README.md#scheduled-jobs) starts its jobs from the host's cron.

Four of the five are not rate limited (`rateCategory: null` in `middleware.ts`). `/api/cron/trust-desk-monitor` is not listed there, so it gets the default for unlisted `GET` routes: `read`, 120 requests per minute per client IP address. No route uses the `anchor` category in `lib/rate-limit.ts`.

## Deployment Checklist

### Pre-Deployment

- [ ] All required environment variables are set (see matrix above)
- [ ] `EP_COMMIT_SIGNING_KEY` is set (without it the application starts, but it is not ready and cannot sign)
- [ ] `EP_COMMIT_SIGNING_KEYS` is usable if set: valid JSON, only public keys, and no other key under the current label (otherwise the application starts, but it is not ready)
- [ ] `EP_AGENT_RECORD_CREATION_CAPABILITY` is configured in Vercel and matches the one-way private database capability
- [ ] `NEXT_PUBLIC_APP_URL` is the canonical HTTPS production origin
- [ ] `SSO_STATE_SECRET`, `SSO_SESSION_SECRET`, and `TRUST_DESK_SESSION_SECRET` are distinct random production values
- [ ] `TRUST_DESK_INTERNAL_TOKEN` has been rotated if it ever appeared in a URL; store the current bootstrap outside repository and deployment logs
- [ ] The host lets the service start a Node process from the application root and leaves about 450 MB of memory for it. Trust Desk reads `.xlsx`, `.xls`, `.pdf`, and `.docx` files there, one at a time. Check it after deployment with one small file per format on `POST /api/trust-desk/triage`: 415 means that the service cannot read that format and sends it to a reviewer
- [ ] Upstash Redis is configured, or `EP_RATE_LIMIT_BACKEND=postgres` in an install without egress (without either, almost every write route returns `429`, and other limits are counted per serverless instance)
- [ ] Database schema is applied and append-only triggers are active on `protocol_events` and `handshake_events`
- [ ] `npm run check:protocol` passes (write-discipline CI enforcement)
- [ ] `npm run test:run` passes

### Deployment

For Agent Record and other forward-compatible database changes, deploy in this
order:

1. Generate the Agent Record creation capability in a secure operator context.
   It must be `earc1_` followed by 64 lowercase hexadecimal characters. Do not
   print it to build output, application logs, or public readiness responses.
2. Apply the forward-compatible Supabase migration first.
3. Using the same hosted non-superuser migration operator, call
   `public.configure_agent_record_creation_capability(secret)` as documented in
   [Agent Record creation capability](../AGENT-RECORD-CREATION-CAPABILITY.md).
   The migration grants that operator only this configuration RPC after
   removing every temporary `agent_record_store_owner` membership edge. Do not grant
   the private table, private helper, public configuration RPC, or base creator
   to `service_role`.
4. Verify the live database contract before application promotion: confirm the
   expected function signatures and grants, confirm direct execution of the
   base creator remains denied to `service_role`, and run the non-mutating
   capability and RPC contract checks.
5. Set the same value as `EP_AGENT_RECORD_CREATION_CAPABILITY` in the target
   Vercel environment alongside the signer, Supabase, and Upstash prerequisites.
6. Only after the database verification passes, promote or merge the Vercel
   application that calls the new contract. Vercel must also have the blocking
   deployment check below before any new production deployment is allowed to
   auto-alias.

This ordering keeps the old application compatible while the database moves
forward and prevents a new application from reaching RPCs that are not live yet.

### Required external Vercel production-alias gate

`vercel.json` cannot register project Deployment Checks. Production aliasing
remains unsafe until this external check exists in the linked Vercel project.
The GitHub Actions check-run name is intentionally unique and stable:
`emilia-production-schema-contract-v2`. Do not rename it without replacing the
Vercel configuration and branch-protection requirement in the same controlled
change.

From a directory linked to the intended Vercel project, first inspect and list;
then add exactly one blocking production check:

```bash
vercel project inspect
vercel project checks --format json
vercel project checks add \
  --check-name "emilia-production-schema-contract-v2" \
  --requires build-ready \
  --blocks deployment-alias \
  --targets production \
  --timeout 5000 \
  --source '{"kind":"git-provider","provider":"github","externalCheckName":"emilia-production-schema-contract-v2"}' \
  --format json
vercel project checks --blocks deployment-alias --format json
```

The equivalent API operation is `POST /v2/projects/{projectIdOrName}/checks`
with a team-scoped token that can manage the intended project:

```bash
curl --fail-with-body --request POST \
  --url "https://api.vercel.com/v2/projects/${VERCEL_PROJECT_ID}/checks?teamId=${VERCEL_TEAM_ID}" \
  --header "Authorization: Bearer ${VERCEL_TOKEN}" \
  --header "Content-Type: application/json" \
  --data '{
    "name": "emilia-production-schema-contract-v2",
    "requires": "build-ready",
    "blocks": "deployment-alias",
    "targets": ["production"],
    "timeout": 5000,
    "source": {
      "kind": "git-provider",
      "provider": "github",
      "externalCheckName": "emilia-production-schema-contract-v2"
    }
  }'
```

Use the CLI path when possible because it resolves the already-linked project
and scope. Never paste token values into the command or repository. If creation
returns an ambiguous error, list checks before retrying so a duplicate is not
created. The resulting object must have `requires=build-ready`,
`blocks=deployment-alias`, `targets=["production"]`, `timeout=5000`, and the
exact GitHub source above. Also require
`emilia-production-schema-contract-v2` in GitHub rules for `main`. A Vercel
`Force Promote` bypasses Deployment Checks and requires an explicit incident
decision; it is not a normal release path.

GitHub Actions reruns retain the failed check run and create another attempt.
Vercel can therefore bind a redeploy of the same commit to the historical
failure even after the rerun succeeds. Preserve both results as audit evidence:
do not delete the Actions run or bypass the deployment check. Release a new
reviewed commit, or rotate this exact external check name together with the
workflow, Vercel project configuration, and GitHub rule.

Rotate the name fail-closed. Add the new Vercel check while the old check still
blocks production aliasing. Merge the reviewed workflow rename under the old
GitHub requirement; the first new production deployment may remain deliberately
unaliased. After the new check succeeds on `main`, replace the GitHub required
context with the v2 name, remove the old Vercel check by its inspected id, and
redeploy that exact reviewed commit so only the successful v2 verdict controls
aliasing:

```bash
vercel project checks --format json
vercel project checks remove "${OLD_VERCEL_CHECK_ID}"
vercel redeploy "${REVIEWED_DEPLOYMENT_ID}" --target production
vercel project checks --blocks deployment-alias --format json
```

Never delete the historical GitHub Actions run. If the GitHub rule cannot be
updated, keep the old Vercel check in place and leave the deployment unaliased;
do not create an unguarded transition window.

```bash
# Build
npm run build

# Deploy to Vercel
vercel --prod

# Or start locally
npm run start
```

### Post-Deployment Verification

1. **Readiness check**: `GET /api/health`

   Expected response:
   ```json
   { "status": "ready" }
   ```

   Verify:
   - HTTP status is `200`; any unavailable production dependency returns `503`
     with exactly `{ "status": "not_ready" }`.
   - The body contains no dependency, schema, count, latency, or secret detail.
   - `GET /api/live` separately returns `200` with exactly
     `{ "status": "live" }` and proves process liveness only.

2. **Entity registration**: `POST /api/entities/register` with a test entity. Confirm a `201` response and that an `ep_live_` API key is returned.

3. **Write discipline**: Attempt a direct insert on a trust table through a route handler. The write guard must throw `WRITE_DISCIPLINE_VIOLATION`.

4. **Rate limiting**: Send requests exceeding the configured limit for any category. Confirm `429` responses with `X-RateLimit-*` headers.

5. **Cron execution**: Manually trigger `/api/blockchain/anchor` and `/api/cron/expire` to verify they complete without errors.

6. **Proof links**: Open `/proof`. It must name the public commit that was deployed as its source revision, and a source link must open without signing in to GitHub.

## Health Check Endpoint

**`GET /api/health`** -- unauthenticated readiness. Production returns `200`
only when the signer, durable limiter, Supabase configuration, matching creation
capability, and every Agent Record RPC probe pass. False, missing, malformed,
or thrown checks return a detail-free `503`. Responses are never cached.

**`GET /api/live`** -- unauthenticated process-only liveness. It does not query
the database and must not be used to decide whether a deployment may receive
traffic.

## Rollback Procedure

1. Revert to the previous Vercel deployment via the Vercel dashboard or `vercel rollback`.
2. Retain the already-applied forward-compatible database migration. Application rollback does not roll back the Supabase schema.
3. Do not invent or apply an Agent Record rollback migration. There is no destructive Agent Record down migration; use a separately reviewed forward repair if the live database contract itself needs correction.
4. Verify via `/api/health` that the rolled-back application is healthy against the retained schema.
5. Protocol events are append-only and cannot be rolled back. If a bad state was materialized, use the reconstitution script: `npm run reconstitute` to replay events and rebuild projections.
