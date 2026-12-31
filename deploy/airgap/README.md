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

At the end of this page, software on your network can ask for an action, a named
person approves or declines it with a passkey, and the approval works once. Follow
it from top to bottom: build, install, the first API key, let a person approve,
scheduled jobs.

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
| `authority.sh` | who may ask for which actions, who may approve them, who may enroll approvers |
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

Needs Linux, Docker Engine with Compose v2, `curl`, and Node.js 24 or newer.

These commands are for a new install. To install a newer bundle over one that runs,
see **Upgrade** under [Later](#later).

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
| `POSTGRES_PASSWORD` | the database superuser, used by `install.sh` and `authority.sh` only |
| `POSTGREST_DB_PASSWORD` | the login of the REST service, which has no privileges of its own |
| `SUPABASE_JWT_SECRET` | signs and checks the two tokens below |
| `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_ANON_KEY` | the app's tokens for the REST service; they expire after 90 days (see [Later](#later)) |
| `EP_COMMIT_SIGNING_KEY` | signs commits and receipts; keep it for as long as anyone verifies them |
| `EP_SECRET_KEY` | seals what the app may not store in the clear, such as the signing key of an account. **Keep it:** sealed data cannot be read without it, and nobody can restore it |
| `EP_AGENT_RECORD_CREATION_CAPABILITY` | lets the app, and nothing else with database access, create Agent Records |
| `CRON_SECRET` | starts the scheduled jobs |

They are made on the isolated host and never have to leave it. `install.sh` refuses
to run while one of them is missing, malformed or set twice, and makes `.env.airgap` readable by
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
  -d '{"entity_id":"payments-agent","display_name":"Payments agent","entity_type":"agent","description":"Prepares vendor payments"}'
$compose up -d --wait app              # closes registration again
```

The answer contains the key (`api_key`) once. Store it. It belongs to the software
that will ask for actions, here called `payments-agent`. If somebody else may have it,
`./authority.sh agent-key payments-agent` ends it and prints a new one.

### Let a person approve

Until you say who may ask and who may approve, every request for an approval is
refused.

**1. Give EP an address.** A browser uses a passkey only on an `https` page, and only
for the domain of that page. Give your reverse proxy a name and a certificate that
your people's browsers trust, and let it pass everything on to
`http://172.30.250.10:3000`. Then set these four lines in `.env.airgap` (they are
there, behind a `#`) and run `./install.sh` again. The three addresses are the same one,
with `https`, without a `/` at the end and without `:443`:

```bash
WEBAUTHN_ORIGIN=https://ep.enclave.example
WEBAUTHN_RP_ID=ep.enclave.example
EP_PUBLIC_BASE_URL=https://ep.enclave.example
NEXT_PUBLIC_APP_URL=https://ep.enclave.example
```

Passkeys belong to this name. If you change it later, every approver enrolls again.

**2. Say who may do what.** Here `payments-agent` may ask to change a vendor's bank
account, `jane.chen` may approve that, and `it-security` may enroll approvers:

```bash
./authority.sh agent payments-agent --actions vendor_bank_account_change --until 2027-12-31
./authority.sh approver payments-agent jane.chen --actions vendor_bank_account_change --until 2027-12-31
./authority.sh admin-key payments-agent it-security
```

The last command prints an API key that can enroll approvers and do nothing else.
Whoever holds it decides whose passkey counts as Jane's. A new one ends the old one,
so run the command again when everybody is enrolled and throw the result away.

`./authority.sh` without arguments lists the action types and explains the rest. An
entry can start later (`--from`), and can hold up to an amount (`--limit`), for the
agent and for each approver. An action that states no amount is then refused.
`./authority.sh list payments-agent` shows what is in force.

**3. Enroll the passkey.** On Jane's own device, open
`https://ep.enclave.example/approvers/enroll`, enter the key from step 2, the approver
ID `jane.chen` and her name, and let her create the passkey.

**4. Ask.** This is what your software does. Here it is with `curl`, on the host:

```bash
AGENT_KEY=ep_live_...                  # the first API key
EP=http://172.30.250.10:3000           # from another machine: your https address
# The key goes to curl on standard input, so that other users cannot see it.
ask() { echo "authorization: Bearer $AGENT_KEY" | curl -sS -H @- -H 'content-type: application/json' "$EP$1" ${2:+-d "$2"}; echo; }
ask /api/v1/trust-receipts '{"action_type":"vendor_bank_account_change","target_resource_id":"vendor-4021",
  "payee_name":"Northwind Paper","bank_account":"NW-778-4021","target_changed_fields":["bank_account"]}'
```

The answer says `"signoff_required":true`: a person is needed. Ask for Jane:

```bash
receipt_id=tr_...                      # both from that answer
action_hash=...
ask /api/v1/signoffs/request '{"receipt_id":"'$receipt_id'","approver_id":"jane.chen"}'
```

**5. Approve.** Send Jane the address `https://ep.enclave.example/signoff/` followed by
the `signoff_id` from the last answer. The page shows the action as your software
stated it, and says so if payee or account are missing. She reads it, types the phrase
that the page shows, and confirms with her passkey, or declines. She has four hours for
that, and can approve at most five such actions an hour.

**6. Use it once.** The system that carries out the change calls this first and goes
ahead only if the answer says `"status":"consumed"`:

```bash
ask /api/v1/trust-receipts/$receipt_id/consume '{"action_hash":"'$action_hash'","executing_system":"vendor-master"}'
```

Before the approval the answer is `signoff_required`, and the second time
`receipt_already_consumed`. A receipt nobody has used expires after 24 hours.

**7. Keep the proof.** It can be checked without this service and without a network:

```bash
ask /api/v1/trust-receipts/$receipt_id/evidence > evidence.json
node -e 'const evidence = JSON.parse(fs.readFileSync("evidence.json"));
  fs.writeFileSync("receipt.json", JSON.stringify(evidence.document));
  fs.writeFileSync("signature.json", JSON.stringify(evidence.signoff.decision_evidence.signoff));'
```

`receipt.json` is signed by your install and `signature.json` by Jane's passkey. Get
the two public keys from the install, not from the evidence: the first is under
`operator_signing_keys` in `http://172.30.250.10:3000/.well-known/ep-keys.json`, the
second in `./authority.sh list payments-agent`.

```bash
operator_key=...
approver_key=...
node packages/verify/cli.js receipt.json --key $operator_key
node packages/verify/cli.js signature.json --key $approver_key \
  --rp-id ep.enclave.example --allowed-origin https://ep.enclave.example
```

**To take a permission back,** or when Jane loses her device:
`./authority.sh end payments-agent jane.chen`. It ends at once her entry and the
passkeys she enrolled for `payments-agent`. An approval she gave that nobody has used
yet stops working too. Each agent has its own entries and passkeys, so run it once for
every agent that Jane approves for: the command names those that still hold her.
`./authority.sh end payments-agent` without a name ends what the agent may ask for: a
new request is refused. **It does not withdraw a receipt that already exists.** Until
that receipt expires, 24 hours at the most after the request, it can still be used if it
needed nobody, or if the people who approved it still hold their entries. To stop an
approved one, end its approver with the command above. To stop either kind, run
`agent-key`: the old key can then use nothing. The new key that it prints can, so hand it
out only after those 24 hours. Without `agent-key`, the agent's API key keeps working.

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

- **Upgrade:** unpack the new bundle, copy your `.env.airgap` into it, and run this
  in the new directory. It adds the secrets that your file does not have yet, and
  leaves every line that is there as it is:

  ```bash
  echo >> .env.airgap
  node scripts/airgap-keys.mjs | while IFS= read -r line; do
    grep -q "^${line%%=*}=" .env.airgap || echo "$line" >> .env.airgap
  done
  ```

  Then run `./install.sh`. It applies only the migrations that are new. Put the new
  directory into the crontab.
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
  bundle and follows this page: it takes the commands of every step out of it and
  runs them. A program with a software passkey stands in for Jane, her browser and
  your reverse proxy. It also writes and verifies a handshake, restarts the app,
  replaces passwords, and installs again.
- **On your host:** `verify.sh` runs on every install and proves readiness + no
  egress on the actual stack.

> **Boundary — honest:** CI installs this on an ordinary, connected Docker host.
> It has not been run on a specific agency's certified-isolated hardware — that is
> the deployment step performed with the agency during onboarding. Everything that
> step needs is in this bundle.
