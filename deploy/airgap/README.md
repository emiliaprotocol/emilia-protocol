# EMILIA Protocol — Air-Gapped Deployment

A self-contained bundle that installs and runs EP on an **isolated host with no
internet access** — the deployment shape government and defense buyers require.
Build the bundle once on a connected machine, transfer a single tarball, install
on the isolated host. Nothing is pulled at install time, and the running stack
has no route off the host.

```
connected build machine                 isolated host (no network)
─────────────────────────               ──────────────────────────
bundle.sh                               install.sh
  docker build (app)                      docker load images.tar
  docker pull (db, rest)                  set up roles, apply migrations
  docker save → images.tar                docker compose up  (internal network)
  tar → ep-airgap-<ver>.tar.gz   ──USB──▶ verify.sh  (ready + offline verify + no-egress)
```

## What's in the bundle

| File | Purpose |
|---|---|
| `images.tar` | the EP app image + Postgres with pgvector + PostgREST (`docker save`) |
| `docker-compose.airgap.yml` | the stack on an `internal: true` network (no egress) |
| `sql/*.sql` | roles, extensions and the rate limiter that hosted EP gets from its platform |
| `migrations/*.sql` | the EP schema, applied at install |
| `skip-migrations.txt` | the few migrations that concern only the hosted database, each with its reason |
| `install.sh` | offline install + bring-up; safe to run again |
| `scripts/airgap-keys.mjs` | makes the secrets, and later new tokens, on the isolated host |
| `verify.sh` | post-install smoke: readiness, rate limiter, offline verification, **proves no egress** |
| `verify-offline.sh` | EP receipts verify with zero network (the core property), with the verifier and test vectors in `packages/`, `lib/` and `conformance/` |
| `.env.airgap.example` | settings and secrets template |
| `docs/` | the documents this page links to |

## Build (connected machine)

```bash
deploy/airgap/bundle.sh            # → dist/ep-airgap-<version>.tar.gz (+ .sha256)
```

This is the only step that touches the network (to fetch base + dependency
images). Verify the checksum, then transfer the tarball to the isolated host.

## Install (isolated host)

Needs Linux, Docker Engine with Compose v2, `curl`, and Node.js 20 or newer.

```bash
tar xzf ep-airgap-<version>.tar.gz && cd ep-airgap-<version>
install -m 600 .env.airgap.example .env.airgap   # readable by its owner alone
sed -i '/=CHANGE_ME/d' .env.airgap               # removes the placeholders
node scripts/airgap-keys.mjs >> .env.airgap      # makes the secrets, on this host
./install.sh                                     # load → set up → migrate → up → verify
```

EP comes up on `http://172.30.250.10:3000`. Docker publishes no ports from an
internal network, so there is no `localhost` address, but the host itself can
reach this one and no other machine can. If the subnet is already in use in your
enclave, change `EP_AIRGAP_SUBNET` and `EP_AIRGAP_APP_ADDRESS`.

Put your own reverse proxy / mTLS in front, on the same host, per your enclave's
policy. Have it pass the client address in a header and name that header in
`EP_TRUSTED_CLIENT_IP_HEADER`. Until then, all clients share one rate limit.

### The secrets

| Secret | What it is for |
|---|---|
| `POSTGRES_PASSWORD` | the database superuser, used by `install.sh` only |
| `POSTGREST_DB_PASSWORD` | the login of the REST service, which has no privileges of its own |
| `SUPABASE_JWT_SECRET` | signs and checks the two tokens below |
| `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_ANON_KEY` | the app's tokens for the REST service; they expire after 90 days (see [Later](#later)) |
| `EP_COMMIT_SIGNING_KEY` | signs commits and receipts; keep it for as long as anyone verifies them |
| `EP_SECRET_KEY` | seals what the app may not store in the clear, such as the signing key of an account. **Keep it:** sealed data cannot be read without it, and nobody can restore it |
| `EP_AGENT_RECORD_CREATION_CAPABILITY` | lets the app, and nothing else with database access, create Agent Records |
| `CRON_SECRET` | starts the scheduled jobs |

They are made on the isolated host and never have to leave it. `install.sh` refuses
to run while one of them is missing or malformed, and makes `.env.airgap` readable by
its owner alone. (Members of the `docker` group can still read the secrets of a
running container.) Back up `EP_SECRET_KEY` and `EP_COMMIT_SIGNING_KEY` in a safe
place: a backup of the database is not enough without them.

### The first API key

Registration is closed. Open it for one request, from the host:

```bash
compose="docker compose --env-file .env.airgap -f docker-compose.airgap.yml"
EP_ENABLE_PUBLIC_ENTITY_REGISTRATION=true $compose up -d --wait app
curl -X POST http://172.30.250.10:3000/api/entities/register \
  -H 'content-type: application/json' \
  -d '{"entity_id":"operator","display_name":"Operator","entity_type":"agent","description":"First key"}'
$compose up -d --wait app              # closes registration again
```

The answer contains the key (`api_key`) once. Store it.

### Let a person approve

A browser uses a passkey only on an `https` page, and only
for the domain of that page. Give your reverse proxy a name and a certificate that
your people's browsers trust, and let it pass everything on to
`http://172.30.250.10:3000`. Then set these four lines in `.env.airgap` (they are
there, behind a `#`) and run `./install.sh` again:

```bash
WEBAUTHN_ORIGIN=https://ep.enclave.example
WEBAUTHN_RP_ID=ep.enclave.example
EP_PUBLIC_BASE_URL=https://ep.enclave.example
NEXT_PUBLIC_APP_URL=https://ep.enclave.example
```

Passkeys belong to this name. If you change it later, every approver enrolls again.

### Scheduled jobs

Nothing in the bundle starts them. Let the host's cron do it, for the user who owns
`.env.airgap` (`crontab -e`):

```bash
BUNDLE=/opt/ep-airgap-<version>
JOBS=http://172.30.250.10:3000/api/cron
0 * * * *    . $BUNDLE/.env.airgap && echo "authorization: Bearer $CRON_SECRET" | curl -fsS -o /dev/null -H @- $JOBS/expire
*/5 * * * *  . $BUNDLE/.env.airgap && echo "authorization: Bearer $CRON_SECRET" | curl -fsS -o /dev/null -H @- $JOBS/webhook-retry
0 8 * * 1    . $BUNDLE/.env.airgap && echo "authorization: Bearer $CRON_SECRET" | curl -fsS -o /dev/null -H @- $JOBS/collusion-scan
```

`expire` closes confirmations and claims past their deadline and escalates overdue
disputes, `webhook-retry` sends failed webhook deliveries again and gives them up after
the last attempt, and `collusion-scan` looks for signs of collusion among receipts. The
two other jobs of the hosted service, `/api/blockchain/anchor` and
`/api/cron/trust-desk-monitor`, need services outside and answer 500 here.

### Later

- **Upgrade:** unpack the new bundle, copy your `.env.airgap` into it, and run its
  `install.sh`. It applies only the migrations that are new. If it asks for a secret
  that your file does not have yet, run `node scripts/airgap-keys.mjs` and add that
  one line. Put the new directory into the crontab.
- **Renew the tokens** within 90 days, on the isolated host. After that, the app
  refuses writes and is not ready until you do:

  ```bash
  tokens="$(. ./.env.airgap && SUPABASE_JWT_SECRET=$SUPABASE_JWT_SECRET node scripts/airgap-keys.mjs --tokens)"
  sed -i '/^SUPABASE_SERVICE_ROLE_KEY=/d; /^SUPABASE_ANON_KEY=/d' .env.airgap
  echo "$tokens" >> .env.airgap
  ./install.sh
  ```
- **Replace a secret:** put the new value into `.env.airgap` and run `install.sh`. A
  new `SUPABASE_JWT_SECRET` needs new tokens, as above. This does not work for
  `EP_SECRET_KEY`, which you have to keep, and the signing key has steps of its own:
- **Replace the commit signing key:** follow the steps in
  [KEY_MANAGEMENT.md](../../docs/operations/KEY_MANAGEMENT.md#5-commit-signing-key-ep_commit_signing_key).
  `node scripts/airgap-keys.mjs` prints a new seed as `EP_COMMIT_SIGNING_KEY`. The
  variables go into `.env.airgap`, the JSON in single quotes, and each of the two
  deployments is one run of `install.sh`.

## What does not work here

- **Without the four address lines:** approvals. The app then names
  `emiliaprotocol.ai`, and a browser refuses to use a passkey for another domain than
  the one it shows. `/.well-known/ep-keys.json` also sends people there to check a
  receipt.
- **Without the cron lines:** what has passed its deadline stays open, and failed
  webhook deliveries stay marked for another attempt.
- **Not in this install, because it needs a service outside or settings that the
  bundle does not pass on:** single sign-on, e-mail, Trust Desk, anchoring on the Base
  chain, and per-operator tokens with the actions that ask for one, such as deciding a
  dispute or revoking a signing key.
- **Webhooks** go to public addresses only, which this network cannot reach.
- The app contains the public website. Its texts, its links and
  `/.well-known/ep-trust.json` name `emiliaprotocol.ai`.

## The air-gap guarantee

The `epnet` network is `internal: true`: Docker gives the containers **no route
off the host**. `verify.sh` asks Docker whether that holds for every network they
are on, and tries to reach the internet from inside the app container, which has to
fail. EP's value still holds with no network — receipts, Merkle anchors, and Class-A
signoffs verify with pure crypto (`verify-offline.sh`).

**The host itself is within reach of the containers:** they can connect to each of its
services that listens on all addresses, or on `172.30.250.1`. A proxy that passes
connections on, running on the host like that, would be a way out of the closed
network. Let it listen on another address only, or do not run one there. Your reverse
proxy in front of EP is no way out as long as it leads to EP alone.

Hosted EP counts requests in Upstash Redis, which this network cannot reach. Here
the bundled Postgres counts them (`EP_RATE_LIMIT_BACKEND=postgres`), so the limits
are the same and outlive a restart. If the database does not answer, writes are
refused.

The container check is `/api/live`, so that a supervisor does not restart the app
because of a database outage. `verify.sh` waits for `/api/health`, which also
covers the database. See
[HEALTH_PROBES.md](../../docs/operations/HEALTH_PROBES.md).

## What is tested, and where

- **Statically (CI, no Docker):** `deploy/airgap/audit.sh` asserts the network
  is internal, every image is built/vendored (no surprise pulls), `install.sh`
  performs no network fetch, and the bundle's files make the secrets and pass
  `verify-offline.sh` by themselves.
- **Offline core (anywhere):** `deploy/airgap/verify-offline.sh` proves EP
  receipt verification runs with zero network.
- **The whole install (CI, Docker):** `deploy/airgap/test-install.sh` builds the
  bundle, installs it as described above, creates an API key, writes and verifies
  a handshake, restarts the app, and installs again.
- **On your host:** `verify.sh` runs on every install and proves readiness + no
  egress on the actual stack.

> **Boundary — honest:** CI installs this on an ordinary, connected Docker host.
> It has not been run on a specific agency's certified-isolated hardware — that is
> the deployment step performed with the agency during onboarding. Everything that
> step needs is in this bundle.
