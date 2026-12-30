# EMILIA Protocol -- Environment Configuration

## Environment Tiers

### Development (Local)

**Purpose**: Local development and testing.

**Characteristics**:
- `NODE_ENV=development`
- Supabase: local instance via `supabase start` or a dedicated dev project
- Rate limiting: in-memory fallback (does not persist across restarts, does not work across multiple instances)
- Commit signing: ephemeral key auto-generated if `EP_COMMIT_SIGNING_KEY` is not set
- Missing env vars do not block startup, and nothing reports them at startup. Each feature handles its own missing variables when it is first used (see [Fail Modes by Environment](#fail-modes-by-environment))
- Write guard is active (same enforcement as production)
- `EP_AUTO_SUBMIT_SECRET`: if not set, auto-submit requests are rejected with 401

**Setup**:
```bash
cp .env.example .env.local
# Edit .env.local with your local Supabase credentials
npm run dev
```

### Staging

**Purpose**: Pre-production validation. Mirrors production configuration with a separate database.

**Characteristics**:
- `NODE_ENV=production` (to exercise production code paths)
- Separate Supabase project (never shares a database with production)
- Upstash Redis configured (separate instance from production)
- All secrets set to staging-specific values (never reuse production secrets)
- Cron jobs active (on Vercel preview deployments, crons do not run automatically)
- Blockchain anchoring: configured to `sepolia` testnet

**Key differences from production**:
- Separate `SUPABASE_SERVICE_ROLE_KEY` pointing to staging database
- Separate `EP_COMMIT_SIGNING_KEY` (commits signed in staging are not verifiable in production)
- Separate `UPSTASH_REDIS_REST_URL` (rate limit state is isolated)

### Production

**Characteristics**:
- `NODE_ENV=production`
- Missing required variables do not block startup: `assertServerEnv()` in `lib/env.ts` throws on them, but nothing calls it. `GET /api/health` returns `503` when a variable it checks is missing (see [HEALTH_PROBES.md](HEALTH_PROBES.md))
- `EP_COMMIT_SIGNING_KEY` is required. Without it the application starts, but signing fails when it is first used
- `EP_COMMIT_SIGNING_KEYS` must be usable if set. If it is not, the application starts, but `GET /api/health` returns `503`, and signing or verifying fails, depending on the mistake (see [KEY_MANAGEMENT.md](KEY_MANAGEMENT.md#5-commit-signing-key-ep_commit_signing_key))
- Rate limiting: Upstash Redis (distributed across all serverless instances)
- Rate limit categories in `FAIL_CLOSED_CATEGORIES` (`lib/rate-limit.ts`), which cover almost every write route, fail closed if Redis is unreachable: the middleware returns `503` rather than allowing unthrottled writes. If neither Redis nor `EP_RATE_LIMIT_BACKEND=postgres` is configured it returns `429`; see [Missing `UPSTASH_REDIS_REST_URL`](#missing-upstash_redis_rest_url)
- Other categories, including `read`, fail open if Redis is unreachable (availability over throttling). The public Agent Record and adoption share pages are exceptions and return `503`
- Blockchain anchoring: configured to production chain
- Cron jobs active via `vercel.json`

## Environment Variable Matrix

| Variable | Development | Staging | Production |
|---|---|---|---|
| `NODE_ENV` | `development` | `production` | `production` |
| `NEXT_PUBLIC_SUPABASE_URL` | Local/dev project | Staging project | Production project |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Dev anon key | Staging anon key | Production anon key |
| `SUPABASE_SERVICE_ROLE_KEY` | Dev service key | Staging service key | Production service key |
| `EP_AUTO_SUBMIT_SECRET` | Optional (rejects if unset) | Staging secret | Production secret |
| `CRON_SECRET` | Test value | Staging secret | Production secret |
| `EP_COMMIT_SIGNING_KEY` | Optional (ephemeral) | Staging key | **Required** |
| `EP_COMMIT_SIGNING_KEY_ID` | Optional | Label of the staging key | Label of the production key; new for every new key |
| `EP_COMMIT_SIGNING_KEYS` | Optional | Staging key map | Production key map |
| `UPSTASH_REDIS_REST_URL` | Optional (in-memory) | Staging Redis | Production Redis |
| `UPSTASH_REDIS_REST_TOKEN` | Optional | Staging token | Production token |
| `BASE_NETWORK` | `sepolia` | `sepolia` | `mainnet` or as configured |
| `EP_WALLET_PRIVATE_KEY` | Test wallet | Test wallet | Production wallet |
| `OPENAI_API_KEY` | Optional | Optional | Optional |
| `GITHUB_TOKEN` | Optional | Optional | Optional |
| `EP_API_KEY` | Optional | Optional | Optional |
| `EP_BASE_URL` | `http://localhost:3000` | Staging URL | `https://www.emiliaprotocol.ai` |

## Fail Modes by Environment

### Missing `SUPABASE_SERVICE_ROLE_KEY`

- **Development**: `getServiceClient()` throws `Missing Supabase environment variables`. Application starts but any API call that needs the database fails.
- **Production**: Same behavior. `GET /api/health` returns `503` with `{"status":"not_ready"}`; the response does not say which dependency failed.

### Missing `EP_COMMIT_SIGNING_KEY`

- **Development**: Ephemeral key generated. Commits are signed but not verifiable across restarts.
- **Production**: The application starts. `GET /api/live` returns `200`, and `GET /api/health` returns `503` with `{"status":"not_ready"}`. Signing fails when it is first used: issuing a commit, or verifying an active one, returns `500`. Evidence packets for trust receipts are still returned, but unsigned (`"signed": false`).

### Missing `UPSTASH_REDIS_REST_URL`

- **Development**: Rate limiting uses in-memory sliding window. Works for a single process. State is lost on restart.
- **Production**: Almost every write route is refused. A request in a fail-closed category (`FAIL_CLOSED_CATEGORIES` in `lib/rate-limit.ts`), such as `POST /api/handshake`, gets `429` from the first request on, not the `503` it gets when Redis is configured but unreachable. Other categories, including `read`, use the same fallback as development, counted per serverless instance, so they have effectively no global limit. `GET /api/health` returns `503` with `{"status":"not_ready"}`, because readiness requires Redis to be configured. An install without egress sets `EP_RATE_LIMIT_BACKEND=postgres` instead (see [`deploy/airgap`](../../deploy/airgap/README.md)).

### Missing `EP_AUTO_SUBMIT_SECRET`

- **All environments**: `getAutoSubmitSecret()` returns `null`. Auto-submit requests are rejected with 401.

## Vercel Environment Variable Configuration

Set environment variables in the Vercel dashboard under Project Settings > Environment Variables. Use the scope selectors:

- **Production**: variables used only in production deployments
- **Preview**: variables used in staging/preview deployments
- **Development**: variables pulled via `vercel env pull .env.local`

Never store secrets in `.env.local` in version control. The `.gitignore` must include `.env*`.
