# EMILIA Protocol -- API Route Map

> This document covers the protocol-essential endpoints classified in
> `docs/architecture/API_SURFACE_CLASSIFICATION.md`, the handshake policies, and
> the implemented cloud control-plane routes that operate them.

## Authentication

All authenticated endpoints require:

```
Authorization: Bearer ep_live_...
```

The token is hashed with SHA-256 and looked up in the `api_keys` table. Public endpoints (marked below) do not require authentication.

When a key cannot be looked up, every endpoint answers `503` (`auth_service_unavailable`). That says nothing about the key.

## Error Format

Most errors use RFC 7807 Problem Details:

```json
{
  "type": "https://emiliaprotocol.ai/errors/{code}",
  "title": "Human Readable Code",
  "status": 400,
  "detail": "Specific description of what went wrong"
}
```

See `docs/api/ERRORS.md` for the full error code reference.

The handshake endpoints, except `revoke`, answer with a numbered code instead. `docs/api/ERROR_CODES.md` lists those codes.

```json
{
  "error": {
    "code": "EP-2001",
    "message": "Invalid input",
    "detail": "Specific description of what went wrong",
    "timestamp": "2025-01-01T00:00:00.000Z"
  }
}
```

---

## 1. Policy

### GET /api/policies

List all available trust policies.

**Auth**: None (public)

**Parameters**: None

**Response** (200):

```json
{
  "protocol_version": "EP/1.1",
  "policies": [
    {
      "name": "strict",
      "description": "High-value transactions...",
      "min_score": 70,
      "min_confidence": "confident",
      "min_receipts": 5,
      "max_dispute_rate": 0.02,
      "software_requirements": null,
      "family": "commerce"
    }
  ],
  "families": ["commerce", "software", "marketplace", "custom"]
}
```

**Error codes**: `policy_list_failed` (500)

---

## 2. Handshake

`openapi.yaml` describes every field, and `docs/api/EXAMPLES.md` shows two handshakes from start to end.

### GET /api/handshake-policies

List the active policies that a handshake can be checked against. They are not the trust policies of `GET /api/policies`.

**Auth**: Required.

**Query parameters**:

| Param | Type | Description |
|---|---|---|
| `policy_key` | string | Only the policy with this key |

**Response** (200):

```json
{
  "protocol_version": "EP/1.1",
  "policies": [
    {
      "policy_id": "38d189ec-cfa8-4d10-a3ae-31b027a985db",
      "policy_key": "mutual_counterparty_high_value_v1",
      "version": 1,
      "name": "Mutual Counterparty High Value",
      "mode": "mutual",
      "status": "active"
    }
  ],
  "_note": "Use policy_id as the policy_id field in POST /api/handshake."
}
```

**Error codes**: `EP-1001` (401)

---

### POST /api/handshake

Initiate a new handshake.

**Auth**: Required. Initiator `entity_ref` must match authenticated entity.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `mode` | string | Yes | `basic`, `mutual` (needs a responder), `selective`, `delegated` (needs a delegate, which must be the authenticated entity too) |
| `policy_id` | string | Yes | ID of a handshake policy (a UUID), from `GET /api/handshake-policies` |
| `parties` | array | Yes | At least 2 party objects (see below), exactly one of them the initiator |
| `payload` | object | No | Canonical payload to bind. `verify` has to repeat it |
| `interaction_id` | string | No | Reference to subject interaction |
| `action_type` | string | No | `install`, `connect`, `delegate`, `transact`. The trust gate refuses a handshake without it |
| `resource_ref` | string | No | Target resource reference |
| `intent_ref` | string | No | Intent reference |
| `binding_ttl_ms` | number | No | Binding TTL in ms (default 600s, clamped to 60s--1800s) |
| `idempotency_key` | string | No | Client-provided dedup key, a new one for every new handshake. It belongs to the caller: a repeat with the same key returns the caller's own handshake, with everything `verify` needs and `idempotent: true`. The handshake record shows a hash of the key |

**Party object**:

| Field | Type | Required |
|---|---|---|
| `role` | string | Yes (`initiator`, `responder`, `verifier`, `delegate`) |
| `entity_ref` | string | Yes |
| `assurance_level` | string | No (`low`, `medium`, `substantial`, `high`). The level that the initiator states for this party. Nothing proves it yet. A party without one counts as `low`, and a policy that asks for more does not accept the handshake |
| `delegation_chain` | object | For a `delegate` (`scope`, `expires_at`) |

**Response** (201): Handshake record with parties and binding. `verify` needs its `action_hash`, `policy_hash` and `binding.nonce`.

**Error codes**: `EP-2001` (400), `EP-1001` (401), `EP-3007` and `EP-1002` (403), `EP-5001` (404)

---

### GET /api/handshake

List handshakes for the authenticated entity.

**Auth**: Required. Results are scoped to the authenticated entity (forced filter).

**Query parameters**:

| Param | Type | Description |
|---|---|---|
| `status` | string | `initiated`, `pending_verification`, `verified`, `rejected`, `expired`, `revoked` |
| `mode` | string | Filter by handshake mode |

**Response** (200): `{ "handshakes": [...] }`, the newest 100 with `handshake_id`, `mode`, `policy_id`, `status`, `interaction_id` and `created_at`.

**Error codes**: `EP-1001` (401)

---

### GET /api/handshake/{handshakeId}

Get full handshake state including parties, presentations, binding, and result.

**Auth**: Required. Only parties to the handshake may view it.

**Response** (200): Full handshake record with nested parties, presentations, binding, and result objects.

**Error codes**: `EP-2001` (400, the ID is not a UUID), `EP-1001` (401), `EP-1002` (403, also for a handshake that does not exist)

---

### POST /api/handshake/{handshakeId}/present

Add an identity presentation to a handshake that has no verdict yet.

**Auth**: Required. Authenticated entity must match the party's `entity_ref`.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `party_role` | string | Yes | `initiator`, `responder`, `verifier`, `delegate` |
| `presentation_type` | string | Yes | `self_asserted`, `verifiable_credential`, `certificate`, `attestation`, `delegation_proof` |
| `claims` | object | Yes | Identity claims (non-array object) |
| `issuer_ref` | string | No | Issuing authority's registered `key_id`; a reference is not proof by itself |
| `issuer_proof` | object | No | Exact `{profile, algorithm, key_id, signature}` proof; required for issuer-backed verification and described below |
| `disclosure_mode` | string | No | `full`, `selective`, `commitment` (default: `full`) |

**Response** (201): Presentation record with `presentation_hash`, `issuer_status`, `verified` and `revocation_status`.

For issuer-backed verification, `issuer_proof.profile` must be
`EP-HANDSHAKE-ISSUER-PROOF-v1`, `algorithm` must be `Ed25519`, and `key_id`
must exactly equal `issuer_ref`. The unpadded base64url signature covers:

```
EP-HANDSHAKE-ISSUER-PROOF-v1 || 0x00 || JCS(statement)
```

The statement contains exactly `@version`, `handshake_id`, `party_role`,
`presentation_type`, `issuer_ref`, `actor_entity_ref`, `disclosure_mode`,
`presentation_hash`, and `canonical_claims_hash`. The server derives this
statement from the authenticated actor and canonicalized request data. An
issuer reference without a valid proof is retained for audit but is stored as
unverified.

**Error codes**: `EP-2001` (400), `EP-1001` (401), `EP-1002` (403), `EP-3003` (409, the handshake has its verdict or was revoked, or this party has already made a presentation of this type)

---

### POST /api/handshake/{handshakeId}/verify

Evaluate presentations against the policy. Every verdict is final and closes the handshake.

**Auth**: Required. Initiator, responder or verifier of the handshake.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `nonce` | string | Yes | `binding.nonce` of the handshake |
| `action_hash` | string | Yes | `action_hash` of the handshake |
| `policy_hash` | string | Yes | `policy_hash` of the handshake |
| `payload` | object | Yes | The `payload` of the handshake, or `{}` if it has none |

A request that lacks one of them is answered, with `outcome: "rejected"`.

**Response** (200): `handshake_id`, `outcome` (`accepted`, `partial`, `rejected`, `expired`), `reason_codes[]`, `assurance_achieved` and `policy_version`. A handshake that was accepted before gets `rejected` with `binding_already_consumed`, also after it was revoked.

**Error codes**: `EP-2001` (400), `EP-1001` (401), `EP-1002` (403), `EP-3003` (409, the handshake was rejected, expired or revoked without being accepted)

---

### POST /api/handshake/{handshakeId}/revoke

Revoke a handshake that is open, or that is accepted and not used yet.

**Auth**: Required. Only parties to the handshake may revoke it.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `reason` | string | Yes | Reason for revocation, up to 1000 characters |

**Response** (200): `handshake_id`, `status: "revoked"` and `reason`.

**Error codes**: `bad_request` (400), `unauthorized` (401), `not_party` (403), `invalid_state` (409, the handshake was used, was not accepted, or was revoked before)

---

## 3. Commit

### POST /api/commit/issue

Issue a signed pre-action authorization token.

**Auth**: Required. Caller must own `entity_id` or hold a verified delegation.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `entity_id` | string | Yes | Issuing entity |
| `action_type` | string | Yes | `install`, `connect`, `delegate`, `transact` |
| `principal_id` | string | No | For whom the entity acts, as the caller states it. It is recorded in the signed commit, so it is not an authorization by that principal. Without a `delegation_id` it is not checked. With one it has to be the delegation's principal |
| `counterparty_entity_id` | string | No | Counterparty entity |
| `delegation_id` | string | No | Delegation reference. The caller has to be its delegate, also when `entity_id` is the caller. If it has a `max_value_usd`, this request has to state one that is not higher. Only that field is limited: amounts in `scope`, `context` or elsewhere are not compared with the limit |
| `scope` | object | No | Additional scope constraints |
| `max_value_usd` | number | No | Transaction value cap. A number that is not negative; anything else, also a number written as text, is refused with `400 invalid_max_value_usd` |
| `context` | object | No | Additional context. A member `gate_ref` in it is not stored: the service writes it itself |
| `policy` | string | No | Policy name |
| `gate_ref` | string | Conditional | Required for `transact` and `connect` actions -- must reference a prior gate `allow` commit. The commit then carries it as `context.gate_ref`. Other actions ignore it |

**Response** (201):

```json
{
  "decision": "allow",
  "commit": {
    "commit_id": "...",
    "entity_id": "...",
    "action_type": "install",
    "decision": "allow",
    "status": "active",
    "scope": {},
    "expires_at": "..."
  }
}
```

**Error codes**: `missing_action_type` (400), `invalid_action_type` (400), `missing_entity_id` (400), `unauthorized` (401), `not_authorized` (403), `gate_required` (403), `invalid_gate_ref` (403), `gate_denied` (403), `gate_entity_mismatch` (403), `gate_action_mismatch` (403)

---

### POST /api/commit/verify

Verify a commit's validity. Public endpoint.

**Auth**: None (public)

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `commit_id` | string | Yes | Commit to verify: `epc_` and 32 hexadecimal digits |

**Response** (200):

```json
{
  "valid": true,
  "status": "active",
  "decision": "allow",
  "expires_at": "2025-01-01T00:00:00.000Z",
  "reasons": []
}
```

Minimum disclosure: verification does not expose the full commit payload (no scope, entity_id, action_type, or context).

**Error codes**: `missing_commit_id` (400), `invalid_commit_id` (400, the value cannot be the id of a commit)

---

### GET /api/commit/{commitId}

Get full commit status and metadata.

**Auth**: Required. Only the issuing entity or principal may view.

**Response** (200):

```json
{
  "commit": {
    "commit_id": "...",
    "entity_id": "...",
    "action_type": "...",
    "decision": "allow",
    "status": "active",
    "scope": {},
    "context": {},
    "created_at": "...",
    "expires_at": "..."
  }
}
```

**Error codes**: `unauthorized` (401), `not_authorized` (403), `commit_not_found` (404)

---

### POST /api/commit/{commitId}/revoke

Revoke an active commit.

A decision of the trust gate can be revoked until it is used. Afterwards the commit that was made from it is the one to revoke, and the answer names it.

**Auth**: Required. Only the issuing entity or principal may revoke.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `reason` | string | Yes | Reason for revocation |

**Response** (200):

```json
{
  "commit_id": "...",
  "status": "revoked",
  "revoked_at": "2025-01-01T00:00:00.000Z"
}
```

**Error codes**: `missing_reason` (400), `unauthorized` (401), `not_authorized` (403), `commit_not_found` (404), `invalid_state_transition` (409, the commit is used, revoked or expired), `gate_already_consumed` (409, the gate decision was already used)

---

### POST /api/commit/{commitId}/receipt

Bind a receipt to a commit and mark it as fulfilled.

**Auth**: Required. Only the issuing entity may bind a receipt.

The receipt has to exist. It has to be about the entity of the commit, or about the agent that acted for that entity under the delegation of the commit. A receipt that is refused leaves the commit active.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `receipt_id` | string | Yes | Receipt to bind |

**Response** (200):

```json
{
  "commit_id": "...",
  "status": "fulfilled",
  "receipt_id": "..."
}
```

**Error codes**: `missing_receipt_id` (400), `unauthorized` (401), `not_authorized` (403), `commit_not_found` (404), `receipt_not_found` (404), `receipt_entity_mismatch` (409), `receipt_already_bound` (409), `invalid_state_for_receipt` (409)

---

### POST /api/commit/{commitId}/dispute

File a dispute against a commit's bound receipt.

**Auth**: Required.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `reason` | string | No | Dispute reason (default: `context_mismatch`) |
| `description` | string | No | Dispute description |
| `evidence` | object | No | Supporting evidence |

**Response** (201): Dispute record with `dispute_id`, `commit_id`, and message.

**Error codes**: `unauthorized` (401), `commit_not_found` (404), `no_receipt_bound` (409), `dispute_filing_failed` (500)

---

## 4. Trust Evaluation

### POST /api/trust/evaluate

Evaluate an entity against a trust policy.

**Auth**: None (public)

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `entity_id` | string | Yes | Entity to evaluate |
| `policy` | string | No | Policy name (default: `standard`) |
| `context` | object | No | Additional evaluation context |

**Response** (200): Trust Decision (see `docs/architecture/TRUST_DECISION.md`):

```json
{
  "decision": "allow",
  "entity_id": "...",
  "policy_used": "standard",
  "confidence": "confident",
  "reasons": [],
  "warnings": [],
  "appeal_path": "/api/disputes/report",
  "profile_summary": {
    "confidence": "confident",
    "evidence_level": 45.2,
    "dispute_rate": 0
  },
  "pass": true,
  "display_name": "...",
  "score": 82,
  "_protocol_version": "EP/1.1-v2"
}
```

**Error codes**: `bad_request` (400), `not_found` (404)

---

### POST /api/trust/gate

Pre-action trust gate. Returns `allow` with a commit, or `deny` with the reasons. Both have status 200.

**Auth**: Required.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `entity_id` | string | Yes | Entity requesting action. Must be the authenticated entity, unless `delegation_id` is given |
| `action` | string | Yes | `install`, `connect`, `delegate`, `transact`. Any other action is denied |
| `policy` | string | No | `strict`, `standard`, `permissive` (default: `standard`) |
| `value_usd` | number | No | Transaction value (triggers escalation above $10,000). Required under a delegation that has a `max_value_usd`, and not above it. Only this field is limited: amounts in `scope`, `context` or elsewhere are not compared with the limit |
| `delegation_id` | string | No | Delegation to verify |
| `handshake_id` | string | No | Accepted handshake that `entity_id` initiated for this action |
| `counterparty_entity_id` | string | No | Other side of the action. With `handshake_id`, must be the responder of the handshake |
| `resource_ref` | string | No | Resource reference for handshake binding check |
| `intent_ref` | string | No | Intent reference for action hash check |

**Response** (200): Trust Decision with extensions:

```json
{
  "decision": "allow",
  "entity_id": "...",
  "policy_used": "standard",
  "confidence": "confident",
  "reasons": [],
  "warnings": [],
  "appeal_path": "https://emiliaprotocol.ai/appeal",
  "profile_summary": { "confidence": "confident", "evidence_level": 45, "dispute_rate": 0 },
  "action": "install",
  "display_name": "...",
  "commit_ref": "epc_...",
  "delegation_verified": true,
  "handshake_verified": true
}
```

On `allow`: a commit is issued via `protocolWrite(ISSUE_COMMIT)` and its ID returned as `commit_ref`. If `handshake_id` was provided, the handshake is used up: a second request with it is denied.

**Error codes**: `bad_request` (400), `unauthorized` (401), `cross_entity_authorization_required` (403), `trust_evaluation_unavailable` (503)

---

### GET /api/trust/profile/{entityId}

Canonical read surface for an entity's trust data. Full profiles are
authenticated and self-scoped. Anonymous callers may request only
`?view=capability`, which returns a boolean authorization-receipt capability and
no scores, counts, volume, confidence, or dispute internals.

**Auth**: Required for full profile. `?view=capability` is public.

**Capability response** (200, public):

```json
{
  "entity_id": "...",
  "display_name": "...",
  "capability": "authorization_receipts",
  "capability_on": true,
  "_note": "Capability projection: boolean only — no score, no counts, no volume. Verify a real receipt at /verify.",
  "_protocol_version": "EP/1.1-v2"
}
```

**Error codes**: `unauthorized` (401), `forbidden` (403), `not_found` (404)

---

## 5. Delegation

### POST /api/delegations/create

Create a principal-agent delegation.

**Auth**: Required. `principal_id` must match authenticated entity.

**Request body**:

| Field | Type | Required | Description |
|---|---|---|---|
| `principal_id` | string | No | Defaults to authenticated entity |
| `agent_entity_id` | string | Yes | Agent to authorize |
| `scope` | string[] | Yes | Permitted action types |
| `max_value_usd` | number | No | Highest value of one action, 0 or more. A request under a limited delegation has to state its value. The limit applies to `value_usd` at the trust gate and `max_value_usd` at commit issuance, and to no other amount |
| `expires_at` | ISO8601 | No | Delegation expiry (default: 24h) |
| `constraints` | object | No | Additional constraints |

**Response** (201):

```json
{
  "delegation_id": "ep_dlg_...",
  "principal_id": "...",
  "agent_entity_id": "...",
  "scope": ["install", "connect"],
  "max_value_usd": null,
  "expires_at": "...",
  "constraints": null,
  "status": "active",
  "created_at": "..."
}
```

**Error codes**: `validation_error` (400), `unauthorized` (401), `not_authorized` (403), `entity_not_found` (404), `rate_limited` (429), `delegation_store_unavailable` (503)

---

## 6. Cloud Control Plane (authenticated)

> Runtime cloud routes require an EMILIA Gate Cloud API key:
> `Authorization: Bearer ept_live_...`
>
> The tenant-key bootstrap endpoint is the exception: it requires an
> admin-capable EP entity key plus verified owner/admin membership in the
> target tenant.

### POST /api/cloud/tenants/{tenantId}/api-keys

Issue a tenant-scoped `ept_live_...` or `ept_test_...` cloud key. The plaintext
key is returned once and the response is `no-store`.

**Auth**: Admin-capable EP entity API key; the authenticated entity must be an
owner or admin of `{tenantId}`.

**Request body**:

```json
{
  "name": "production rollout operator",
  "environment": "production",
  "permissions": ["policy_rollout"]
}
```

`environment` is `development`, `staging`, or `production`. Permissions are
deduplicated members of `read`, `write`, `admin`, `policy_rollout`,
`approval_request`, `receipt.read`, `receipt.evidence`, `receipt.consume`, and
`receipt.execute`; omitted permissions default to `["policy_rollout"]`. `admin`
is a super-capability. The four `receipt.*` permissions let an integration mint
an exact grant for reading the receipt envelope, reading its evidence,
consuming it, or recording execution without granting unrelated tenant access.

**Response** (201): The one-time `api_key`, `tenant_id`, `receipt_audience`, and
storage warning. `receipt_audience` is `ep:org:<tenant id>:<environment>`: every
receipt that is made with this key names it, and the verifier or gate that is to
accept those receipts has to be set to exactly this value (option `audience`).

---

### GET /api/cloud/authorities/policy-rollout

Preflight the tenant's currently active, unexpired Class-A human authorities
whose role is `policy_admin` or `control_plane_approver` and whose explicit
scope includes `policy_rollout`.

**Auth**: EMILIA Gate Cloud API key with `admin`.

**Response** (200): `{ ready, count, authorities, tenant_id }`.

---

### POST /api/cloud/authorities/policy-rollout

Grant an enrolled Class-A approver authority over only `policy_rollout`.
The database verifies the active credential and writes the grant and its audit
event atomically.

**Auth**: EMILIA Gate Cloud API key with `admin`.

**Request body**:

```json
{
  "approver_id": "change-manager@example.com",
  "role": "policy_admin",
  "valid_to": "2027-01-01T00:00:00.000Z",
  "reason": "Production change-control duty"
}
```

Validity must be future-dated and no longer than 366 days. The role is
`policy_admin` or `control_plane_approver`.

**Response** (201): The tenant-bound authority grant.

---

### POST /api/cloud/authorities/policy-rollout/{authorityId}/revoke

Irreversibly revoke one tenant-bound policy-rollout authority and append the
actor and reason to the audit trail in the same transaction.

**Auth**: EMILIA Gate Cloud API key with `admin`.

**Request body**: `{ "reason": "Approver changed role" }`

**Response** (200): The revoked authority ID and timestamp.

---

### POST /api/cloud/signoff/escalate

Escalate a pending signoff for review.

**Auth**: EMILIA Gate Cloud API key required.

---

### POST /api/cloud/signoff/notify

Send a signoff notification to the relevant parties.

**Auth**: EMILIA Gate Cloud API key required.

---

### GET /api/cloud/signoff/pending

List the tenant's open signoff challenges.

**Auth**: EMILIA Gate Cloud API key required.

**Query parameters**: `limit` (default 50, at most 200) and `offset`.

**Response** (200): `{ challenges, total, offset, limit, tenant_id }`.

---

### GET /api/cloud/signoff/queue

Retrieve the signoff processing queue.

**Auth**: EMILIA Gate Cloud API key required.

**Response** (200): Ordered queue of signoff items awaiting action.

---

### GET /api/cloud/signoff/dashboard

Dashboard statistics for signoff operations.

**Auth**: EMILIA Gate Cloud API key required.

**Response** (200): Aggregated signoff metrics (counts, latency, status breakdown).

---

### GET /api/cloud/signoff/analytics

Analytics time series for signoff activity.

**Auth**: EMILIA Gate Cloud API key required.

**Response** (200): Time-bucketed signoff analytics data.

---

### GET /api/cloud/events/search

Search protocol events with filters.

**Auth**: EMILIA Gate Cloud API key required.

**Query parameters**: Supports filtering by event type, entity, date range, and free-text search.

**Response** (200): Array of matching event records.

---

### GET /api/cloud/events/timeline/{handshakeId}

Retrieve the full event timeline for a specific handshake.

**Auth**: EMILIA Gate Cloud API key required.

**Response** (200): Chronological array of events associated with the handshake.

---

### GET /api/cloud/audit/export

Export an evidence package for compliance or review.

**Auth**: EMILIA Gate Cloud API key required.

**Response** (200): Downloadable evidence bundle (events, commits, handshakes).

---

### GET /api/cloud/audit/report

Generate a compliance report.

**Auth**: EMILIA Gate Cloud API key required.

**Response** (200): Structured compliance report with policy adherence summary.

---

### GET /api/cloud/audit/integrity

Check event integrity across the audit trail.

**Auth**: EMILIA Gate Cloud API key required.

**Response** (200): Integrity check result with hash verification status.

---

### POST /api/cloud/policies/{policyId}/simulate

Apply one stored policy version to a test scenario. It does not replay past
requests and changes nothing.

**Auth**: EMILIA Gate Cloud API key with `write` permission.

**Path**: `policyId` is the `policy_id` (a UUID) of one of the tenant's policies.

**Request body**: `{ "scenario": { "parties": [{ "role", "claims", "assurance_level" }] } }`

**Response** (200): `{ policy_id, policy_key, policy_version, scenario, result: { passed, roles, evaluated_at }, tenant_id }`, as in Example 4 of [EXAMPLES.md](EXAMPLES.md).

---

### POST /api/cloud/policies/{policyId}/rollout

Activate a policy version. This is a Class-A operation and fails closed unless
the request presents a one-time Accountable Signoff Trust Receipt bound to the
exact rollout configuration.

**Auth**: EMILIA Gate Cloud API key with `policy_rollout` (or the `admin`
super-capability); an environment-scoped key may activate only that
environment.

**Authorization flow**:

1. POST the desired rollout body without `authorization`. The route returns
   HTTP 428 and an `authorization_request` containing the server-derived policy
   rules, currently-active rollout state, requested after-state, executing key,
   and a 15-minute expiry.
2. Submit that object to `POST /api/v1/trust-receipts`, then complete its
   Class-A WebAuthn Accountable Signoff using an authority explicitly scoped to
   `policy_rollout` in role `policy_admin` or `control_plane_approver`.
   If the tenant has made quorum mandatory, the 428 response contains the
   concrete org-pinned roster and threshold. Every counted seat must be a
   distinct active Class-A credential and a current explicitly scoped
   authority; the application re-verifies WebAuthn evidence and the transaction
   re-locks the credential, authority, and current quorum template.
3. Re-submit the unchanged rollout body with only the approved, unconsumed
   receipt ID. Do not call the generic receipt-consume endpoint: the rollout
   function consumes the receipt and activates the rollout in one transaction.

**Request body**:

```json
{
  "version": 2,
  "environment": "production",
  "strategy": "immediate",
  "metadata": { "change_ticket": "CAB-42" },
  "authorization": {
    "receipt_id": "tr_0123456789abcdef0123456789abcdef"
  }
}
```

For `strategy: "canary"`, `canary_pct` is required and must be an integer from
1 through 99. The receipt binds the tenant, executing cloud key, immutable
policy row and rules, environment, strategy, canary percentage, metadata,
current quorum policy, and the complete before/after rollout state. Changing
any of it after approval is refused.

Rules and metadata may hold decimals. Signed material holds whole numbers only,
so the signed action, and with it the approver's page, states a decimal as a
string: a rule of `0.85` reads `"0.85"`. The state hashes in the same action
cover the stored values with their types, and the stored values are what is
activated. A number that is not exact in JSON (a whole one above 2^53 - 1, or one
with more than 15 digits or 6 decimals) is refused when the receipt is created,
with 400 and its place, such as `rollout_policy_rules.limits[0]`.

**Response** (200): The active rollout plus its
`authorization_receipt_id`, `authorization_action_hash`, and
`authorization_execution_reference_id`. Receipt replay and stale before-state
are refused. Receipt consumption, superseding prior active rows, and inserting
the new row occur in one database transaction.

---

### GET /api/cloud/policies/{policyId}/versions

List version history for a policy.

**Auth**: EMILIA Gate Cloud API key required.

**Response** (200): Array of policy versions with timestamps and change summaries.

---

### GET /api/cloud/policies/{policyId}/diff

Compare two versions of a policy.

**Auth**: EMILIA Gate Cloud API key required.

**Query parameters**: `from` and `to` version identifiers.

**Response** (200): Structured diff of policy parameters between versions.

---

## Lifecycle Summary

```
Policy           GET /api/handshake-policies              (discover handshake policies)
                   |
Handshake        POST /api/handshake                      (initiate)
                   |
Present          POST /api/handshake/{id}/present         (add identity proof)
                   |
Verify           POST /api/handshake/{id}/verify          (evaluate + consume binding)
                   |
Evaluate/Gate    POST /api/trust/evaluate                 (policy evaluation)
                 POST /api/trust/gate                     (pre-action gate + commit)
                   |
Commit           POST /api/commit/issue                   (issue pre-authorization)
                 POST /api/commit/verify                  (verify commit validity)
                 GET  /api/commit/{id}                    (get commit state)
                   |
Consume          POST /api/commit/{id}/receipt            (bind receipt, mark fulfilled)
                   |
Signoff          POST /api/commit/{id}/revoke             (revoke pre-authorization)
                 POST /api/commit/{id}/dispute            (challenge the outcome)
```
