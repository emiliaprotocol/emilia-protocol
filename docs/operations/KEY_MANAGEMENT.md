# EMILIA Protocol -- Key Management

## Key Inventory

EP uses five categories of secrets. Each has different generation, storage, and rotation requirements.

### 1. Entity API Keys (`ep_live_` prefix)

**Purpose**: Authenticate entities (users, services, organizations) making API requests.

**Format**: `ep_live_` followed by 64 hex characters (32 random bytes).

**Generation** (`lib/supabase.js`):
```js
const key = `ep_live_${crypto.randomBytes(32).toString('hex')}`;
const hash = crypto.createHash('sha256').update(key).digest('hex');
// Store hash in api_keys table, return plaintext key to entity once
```

**Storage**:
- The plaintext key is returned to the entity exactly once at registration time.
- Only the SHA-256 hash is stored in the `api_keys` table (`key_hash` column).
- The key plays no part in the middleware's rate limits. They count by client IP address, because the key has not been checked yet at that point.

**Authentication flow** (`authenticateRequest` in `lib/supabase.js`):
1. Extract `Bearer ep_...` from the `Authorization` header.
2. Compute `SHA-256(key)` and look up in `api_keys.key_hash`.
3. Reject if no match (`key_not_found`, 401).
4. Reject if `revoked_at` is set (`key_revoked`, 403).
5. Reject if the linked entity's `status` is not `active` (`entity_inactive`, 403).
6. Update `last_used_at` on the key record.
7. Return the entity object and permissions.

**Rotation**:
1. Issue a new API key for the entity via the registration endpoint.
2. Update the entity's integration to use the new key.
3. Revoke the old key by setting `revoked_at` on the `api_keys` record.
4. The old key will receive `403 key_revoked` on subsequent use.

### 2. Supabase Service Role Key (`SUPABASE_SERVICE_ROLE_KEY`)

**Purpose**: Server-side database access with full privileges, bypassing Row Level Security.

**Where it is used**: `lib/supabase.js` -- `getServiceClient()` creates a Supabase client with this key.

**Security constraints**:
- NEVER exposed to the browser. It is not prefixed with `NEXT_PUBLIC_`.
- Only `protocolWrite()` and `getServiceClient()` use this key for trust-bearing writes.
- Route handlers use `getGuardedClient()` from `lib/write-guard.js`, which proxies the service client and blocks mutations on trust tables.

**Rotation**:
1. Generate a new service role key in the Supabase dashboard (Settings > API).
2. Update `SUPABASE_SERVICE_ROLE_KEY` in Vercel environment variables.
3. Redeploy. The old key is invalidated by Supabase immediately.
4. Verify that `GET /api/health` returns `200` with `{"status":"ready"}` (live site: `https://www.emiliaprotocol.ai/api/health`). In production this check calls the database with the service role key, so a missing or rejected key returns `503` with `{"status":"not_ready"}`. Any other failed dependency returns the same `503`; see [HEALTH_PROBES.md](HEALTH_PROBES.md).

### 3. Auto-Submit Machine Secret (`EP_AUTO_SUBMIT_SECRET`)

**Purpose**: Authenticates machine-to-machine requests to `/api/receipts/auto-submit`. This endpoint accepts high-volume automated receipt submissions from trusted integrations.

**Where it is used**: `lib/env.js` -- `getAutoSubmitSecret()`.

**Security constraints**:
- Must be at least 64 characters of cryptographic randomness.
- Transmitted in request headers, never in query strings or request bodies.
- In production, a missing secret causes all auto-submit requests to be rejected with 401.
- In development, a missing secret also causes rejection (no fallback).

**Rotation**:
1. Generate a new secret: `openssl rand -hex 64`.
2. Update `EP_AUTO_SUBMIT_SECRET` in Vercel environment variables.
3. Update all machine clients that call `/api/receipts/auto-submit` to use the new secret.
4. Redeploy. There is no grace period -- the old secret stops working immediately.

### 4. Cron Secret (`CRON_SECRET`)

**Purpose**: Authenticates Vercel Cron Job requests to the scheduled jobs in `vercel.json` (see [Cron Jobs](DEPLOYMENT.md#cron-jobs)).

**Where it is used**: `lib/env.js` -- `getCronSecret()`.

**How it works**: Set `CRON_SECRET` in the Vercel project's environment variables; Vercel does not create it. Vercel then sends it as the `Authorization: Bearer <CRON_SECRET>` header on cron invocations, and the cron route handler validates this header. Without the variable every scheduled job returns `401`.

**Rotation**: Set a new random value in the Vercel dashboard under project settings, then redeploy. The old value stays in use until the new deployment is live.

### 5. Commit Signing Key (`EP_COMMIT_SIGNING_KEY`)

**Purpose**: Ed25519 signing key for commits, for the receipts that the operator signs, and for Agent Records.

**Format**: Base64-encoded 32-byte Ed25519 seed.

**Where it is used**: `lib/env.js` -- `getCommitSigningConfig()`.

**Behavior by environment**:
- **Production**: `EP_COMMIT_SIGNING_KEY` is REQUIRED. The application starts without it, but `GET /api/health` returns `503` and signing fails when it is first used; see [ENVIRONMENTS.md](ENVIRONMENTS.md#missing-ep_commit_signing_key).
- **Development/Test**: If absent, an ephemeral key is generated for convenience.

**Labels**: whatever this key signs carries the key's label (`kid`), and a verifier looks the public key up by that label. Three variables belong together:

| Variable | Value |
|---|---|
| `EP_COMMIT_SIGNING_KEY` | The seed of the current key. Secret. |
| `EP_COMMIT_SIGNING_KEY_ID` | The label of the current key: 1 to 64 letters, digits, `.`, `_`, `:` or `-`, starting with a letter or digit. `ep-signing-key-1` when unset. |
| `EP_COMMIT_SIGNING_KEYS` | A JSON object that maps labels to public keys. Each value is the base64 of the raw 32-byte public key, never a seed. |

A label names one key for good. Every new key needs a label that was never used before, also when the old key is gone. With a KMS or HSM signer (`EP_KEY_CUSTODY_MODE`), commits carry the id of that key instead; receipts and Agent Records still use this key and its label.

Nothing is signed under a revoked label. Until a key with a new label is deployed, issuing a new commit returns `503 commit_signing_key_revoked`, evidence packets are unsigned, and no approval receipt or Agent Record is created. `GET /api/health` still returns `200`.

**Key rotation**:

A rotation takes two deployments. After the first, every running instance knows the new public key; only the second one signs with it. Commits signed before, during and after the change therefore verify on every instance.

1. Generate a new seed and derive its public key with the commands in [Secret Generation Commands](#secret-generation-commands).
2. Read the current key's label and public key from `GET /api/commit/keys`. Set `EP_COMMIT_SIGNING_KEYS` to a map with the current key under its label and the new key under a new label. Keep the entries that are already in it:

   ```json
   {
     "ep-signing-key-1": "<current public key>",
     "ep-signing-key-2": "<new public key>"
   }
   ```

   This map is published, so make sure that it holds the new public key and not the seed. If `EP_AGENT_RECORD_SIGNING_KEY_ID` is set to a label of its own, add the current public key under that label too.
3. Deploy, with `EP_COMMIT_SIGNING_KEY` and `EP_COMMIT_SIGNING_KEY_ID` unchanged. Check that `GET /api/health` returns `200` and that `GET /api/commit/keys` lists both keys.
4. Set `EP_COMMIT_SIGNING_KEY` to the new seed and `EP_COMMIT_SIGNING_KEY_ID` to its label, here `ep-signing-key-2`. If `EP_AGENT_RECORD_SIGNING_KEY_ID` is set, set it to the new label too. Deploy these changes together.
5. Check that `GET /api/health` returns `200`. New commits carry the new label. Commits issued before step 4 verify until they expire, at most 15 minutes after they were issued.
6. Keep the old public key in `EP_COMMIT_SIGNING_KEYS` for as long as anything it signed must verify. For Agent Records that is at least 365 days after the last one ([AGENT-RECORD.md](../AGENT-RECORD.md#operator-signing-key-rotation)). Receipts that were exported before step 4 also verify against `/.well-known/ep-keys.json` only while the entry is there. Then remove it.

**If `EP_COMMIT_SIGNING_KEYS` cannot be used in production**, the application still starts, but `GET /api/health` returns `503`, and the server log names the problem (`[health] commit signing is not ready`):

| Problem | Effect |
|---|---|
| It is not valid JSON, or not an object | Issuing or verifying a commit returns `500`, evidence packets are unsigned, and Agent Record answers `503` |
| A value is not the base64 of a 32-byte public key | The entry is ignored, so nothing its key signed verifies |
| It lists a different public key under the label of the current key | Nothing is signed under that label: issuing a commit returns `500`, evidence packets are unsigned, and no Agent Record is created. What the listed key signed still verifies |

## Compromise Response Procedures

### API Key Compromised (`ep_live_*`)

1. **Immediate**: Set `revoked_at` on the compromised key's `api_keys` record.
2. The entity will receive `403 key_revoked` on subsequent requests.
3. Issue a new key for the entity.
4. Review `protocol_events` for any unauthorized writes made with the compromised key's entity.
5. If unauthorized trust-changing writes occurred, file disputes against affected receipts.

### Service Role Key Compromised (`SUPABASE_SERVICE_ROLE_KEY`)

**Severity: Critical** -- this key bypasses all Row Level Security.

1. **Immediate**: Rotate the key in the Supabase dashboard. This invalidates the old key instantly.
2. Update `SUPABASE_SERVICE_ROLE_KEY` in Vercel and redeploy.
3. Audit the `protocol_events` table for any events that lack corresponding legitimate API requests.
4. Check for direct database modifications that bypassed `protocolWrite()` -- these would not appear in `protocol_events`.
5. Run `npm run reconstitute` to rebuild projections from the event log and compare against current state.

### Auto-Submit Secret Compromised (`EP_AUTO_SUBMIT_SECRET`)

1. **Immediate**: Rotate the secret in Vercel environment variables and redeploy.
2. Update all legitimate machine clients with the new secret.
3. Review recent auto-submit receipts in `protocol_events` for anomalous volumes or patterns.
4. If fraudulent receipts were submitted, dispute them through the standard dispute process.

### Commit Signing Key Compromised (`EP_COMMIT_SIGNING_KEY`)

The full response procedure is in the private operator runbook. When it is complete, all of these are true:

- `EP_COMMIT_SIGNING_KEY` holds a new seed.
- `EP_COMMIT_SIGNING_KEY_ID` is a label that was never used before.
- The old label is revoked (`POST /api/commit-keys/revoke`), and so is the old Agent Record label if there was a separate one.
- The old public key is not in `EP_COMMIT_SIGNING_KEYS`.

Commits with the old label are refused. Commits with the new label are not affected. Agent Records signed with the old key stop verifying.

## Secret Generation Commands

```bash
# API key (done programmatically, but for reference)
node -e "console.log('ep_live_' + require('crypto').randomBytes(32).toString('hex'))"

# Auto-submit secret
openssl rand -hex 64

# Ed25519 signing key (32-byte seed, base64)
openssl rand -base64 32

# Public key of such a seed, as EP_COMMIT_SIGNING_KEYS takes it. Paste the seed,
# press Enter and then Ctrl-D: that way it is not in the shell history.
node -e '
const crypto = require("crypto");
const seed = Buffer.from(require("fs").readFileSync(0, "utf8"), "base64");
const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
const key = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
console.log(crypto.createPublicKey(key).export({ type: "spki", format: "der" }).subarray(12).toString("base64"));
'

# Cron secret
openssl rand -hex 32
```
