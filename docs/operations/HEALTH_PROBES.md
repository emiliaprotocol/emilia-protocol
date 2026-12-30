# Application health probes

EMILIA exposes separate liveness and readiness contracts. Neither response is
cached, and neither discloses dependency names, schema versions, counts,
latencies, or secret values.

## Process liveness

`GET /api/live` proves only that the Next.js process can answer HTTP:

```json
{ "status": "live" }
```

It always returns HTTP 200 while the process can serve the route. Database or
Agent Record dependency failure must not turn liveness into a restart loop.

## Application readiness

`GET /api/health` is the traffic-readiness contract. In production it checks
that the commit signing key can sign under its label and that every key in
`EP_COMMIT_SIGNING_KEYS` is usable, then the Agent Record signing and durable
rate-limit configuration, Supabase configuration, the one-way database creation
capability match, and all bounded Agent Record RPC entry points. It also checks
the private storage ACL, forced RLS, source-reader policy, and immutable-trigger
contract. Results are briefly coalesced per process, but the HTTP response
itself is `no-store`.

Ready response (HTTP 200):

```json
{ "status": "ready" }
```

Any false, missing, malformed, unavailable, or thrown dependency response
(HTTP 503):

```json
{ "status": "not_ready" }
```

When the commit signing configuration is the reason, the server log says what is
wrong with it, for example which label is listed with another key.

A revoked signing key does not make the service unready. Nothing is signed under
its label until a key with a new label is deployed, but the routes that do not
sign, including the one that revokes a key, stay in traffic.

A healthy check makes five Data API calls and waits at most three seconds for
all of them. Three return HTTP 200. Two return HTTP 400 because they send input
that the function must refuse. None returns 5xx, so a server error on these
paths is a real fault, and an error-rate alarm on the Data API stays usable.

One exception: until the migration `20261230050000_agent_record_reader_check` is
applied, the check calls the three Agent Record readers directly, and the Data
API records each healthy answer as HTTP 500.

## Kubernetes

```yaml
livenessProbe:
  httpGet:
    path: /api/live
    port: 3000
  initialDelaySeconds: 15
  periodSeconds: 30
  timeoutSeconds: 5
  failureThreshold: 3

readinessProbe:
  httpGet:
    path: /api/health
    port: 3000
  initialDelaySeconds: 10
  periodSeconds: 10
  timeoutSeconds: 5
  failureThreshold: 2
  successThreshold: 2

startupProbe:
  httpGet:
    path: /api/live
    port: 3000
  failureThreshold: 30
  periodSeconds: 10
  timeoutSeconds: 3
```

For Docker or standalone process supervision, use `/api/live` for restart
decisions and `/api/health` for load-balancer admission. The
[air-gapped install](../../deploy/airgap/README.md) does so: its container check
is `/api/live`, and `verify.sh` waits for `/api/health`. A successful liveness
probe is never evidence that migrations, capability provisioning, or production
dependencies are ready.
