# EMILIA Protocol -- Worked API Examples

Three complete flows showing the EP trust lifecycle from initiation to outcome. Each example shows request payloads, response bodies, and the event trail produced.

All requests include `Authorization: Bearer ep_live_test_...` unless marked public.

---

## Example 1: Basic Handshake Flow

**Scenario**: Entity `acme-tools` wants to install a tool. The tool's trust must be evaluated before installation proceeds.

### Step 1: Discover Policy

```
GET /api/policies
```

Response (200):

```json
{
  "protocol_version": "EP/1.1",
  "policies": [
    {
      "name": "standard",
      "description": "Normal transactions. Balanced requirements for confidence and evidence.",
      "min_score": 40,
      "min_confidence": "emerging",
      "min_receipts": 3,
      "max_dispute_rate": 0.05,
      "software_requirements": null,
      "family": "commerce"
    }
  ],
  "families": ["commerce", "software", "marketplace", "custom"]
}
```

### Step 2: Initiate Handshake

```
POST /api/handshake
```

```json
{
  "mode": "basic",
  "policy_id": "<policy_id from GET /api/handshake-policies>",
  "parties": [
    { "role": "initiator", "entity_ref": "acme-tools" },
    { "role": "verifier", "entity_ref": "ep-system" }
  ],
  "action_type": "install",
  "resource_ref": "npm:acme-widget@1.2.0"
}
```

Response (201):

```json
{
  "handshake_id": "hs_a1b2c3d4",
  "status": "initiated",
  "mode": "basic",
  "policy_id": "<policy_id from GET /api/handshake-policies>",
  "action_hash": "b32e054c2afc...",
  "policy_hash": "45847e40f0e5...",
  "action_type": "install",
  "resource_ref": "npm:acme-widget@1.2.0",
  "binding": {
    "nonce": "a8f2e1c9...",
    "expires_at": "2025-01-01T00:30:00.000Z",
    "binding_hash": "sha256:9f86d081884c..."
  },
  "parties": [
    { "role": "initiator", "entity_ref": "acme-tools", "verified_status": "pending" },
    { "role": "verifier", "entity_ref": "ep-system", "verified_status": "pending" }
  ]
}
```

**Event trail**: `handshake_events` row with `event_type: "initiated"`.

### Step 3: Add Presentation

```
POST /api/handshake/hs_a1b2c3d4/present
```

```json
{
  "party_role": "initiator",
  "presentation_type": "self_asserted",
  "claims": {
    "entity_id": "acme-tools",
    "action": "install",
    "resource": "npm:acme-widget@1.2.0"
  },
  "disclosure_mode": "full"
}
```

Response (201):

```json
{
  "presentation_id": "pres_x1y2z3",
  "handshake_id": "hs_a1b2c3d4",
  "party_role": "initiator",
  "presentation_type": "self_asserted",
  "presentation_hash": "sha256:7c222fb2927d...",
  "issuer_status": "self_asserted",
  "verified": false,
  "normalized_claims": {
    "entity_id": "acme-tools",
    "action": "install",
    "resource": "npm:acme-widget@1.2.0"
  }
}
```

**Event trail**: `handshake_events` row with `event_type: "presentation_added"`.

### Step 4: Verify Handshake

```
POST /api/handshake/hs_a1b2c3d4/verify
```

A handshake is verified once. A value that is missing or wrong rejects it for good.

```json
{
  "nonce": "<binding.nonce from the answer that started the handshake>",
  "action_hash": "<action_hash from the same answer>",
  "policy_hash": "<policy_hash from the same answer>",
  "payload": {}
}
```

Response (200):

```json
{
  "handshake_id": "hs_a1b2c3d4",
  "outcome": "accepted",
  "reason_codes": [],
  "assurance_achieved": null,
  "policy_version": "<policy_id>"
}
```

**Event trail**: `handshake_events` row with `event_type: "verified"`. `protocol_events` row with `command_type: "verify_handshake"`. Binding `consumed_at` set.

### Step 5: Trust Gate

```
POST /api/trust/gate
```

```json
{
  "entity_id": "acme-tools",
  "action": "install",
  "policy": "standard",
  "handshake_id": "hs_a1b2c3d4",
  "resource_ref": "npm:acme-widget@1.2.0"
}
```

Response (200):

```json
{
  "decision": "allow",
  "entity_id": "acme-tools",
  "policy_used": "standard",
  "confidence": "confident",
  "reasons": [],
  "warnings": [],
  "appeal_path": "https://emiliaprotocol.ai/appeal",
  "profile_summary": {
    "confidence": "confident",
    "evidence_level": 45.2,
    "dispute_rate": 0
  },
  "action": "install",
  "display_name": "Acme Tools",
  "handshake_verified": true,
  "commit_ref": "ep_commit_f4e5d6c7"
}
```

**Event trail**: `protocol_events` row with `command_type: "issue_commit"`. `handshake_bindings` row updated with `consumed_for: "commit:ep_commit_f4e5d6c7"`.

---

## Example 2: Handshake with Accountable Signoff

**Scenario**: Entity `vendor-corp` connects to `buyer-inc` for a $5,000 transaction. Mutual handshake with commit lifecycle through to receipt binding and dispute.

### Step 1: Initiate Mutual Handshake

```
POST /api/handshake
```

```json
{
  "mode": "mutual",
  "policy_id": "<policy_id from GET /api/handshake-policies>",
  "parties": [
    { "role": "initiator", "entity_ref": "vendor-corp" },
    { "role": "responder", "entity_ref": "buyer-inc" }
  ],
  "action_type": "transact",
  "resource_ref": "order:PO-2025-001"
}
```

Response (201): Handshake record with `handshake_id: "hs_m1m2m3m4"`, status `initiated`.

**Event trail**: `handshake_events` -- `initiated`.

### Step 2: Initiator Presents

```
POST /api/handshake/hs_m1m2m3m4/present
```

```json
{
  "party_role": "initiator",
  "presentation_type": "verifiable_credential",
  "claims": {
    "entity_id": "vendor-corp",
    "business_registration": "US-DE-12345",
    "verified_since": "2023-06-01"
  },
  "issuer_ref": "authority_key_us_commerce",
  "issuer_proof": {
    "profile": "EP-HANDSHAKE-ISSUER-PROOF-v1",
    "algorithm": "Ed25519",
    "key_id": "authority_key_us_commerce",
    "signature": "<unpadded-base64url-ed25519-signature>"
  },
  "disclosure_mode": "full"
}
```

Response (201): Presentation with `issuer_status: "authority_signature_valid"`, `verified: true`.

**Event trail**: `handshake_events` -- `presentation_added`.

### Step 3: Responder Presents

(Authenticated as `buyer-inc`)

```
POST /api/handshake/hs_m1m2m3m4/present
```

```json
{
  "party_role": "responder",
  "presentation_type": "verifiable_credential",
  "claims": {
    "entity_id": "buyer-inc",
    "purchasing_authority": true,
    "department": "procurement"
  },
  "issuer_ref": "authority_key_buyer_org",
  "issuer_proof": {
    "profile": "EP-HANDSHAKE-ISSUER-PROOF-v1",
    "algorithm": "Ed25519",
    "key_id": "authority_key_buyer_org",
    "signature": "<unpadded-base64url-ed25519-signature>"
  },
  "disclosure_mode": "full"
}
```

Response (201): Presentation with `issuer_status: "authority_signature_valid"`, `verified: true`.

**Event trail**: `handshake_events` -- `presentation_added`.

### Step 4: Verify Handshake

```
POST /api/handshake/hs_m1m2m3m4/verify
```

```json
{
  "nonce": "<binding.nonce from the answer that started the handshake>",
  "action_hash": "<action_hash from the same answer>",
  "policy_hash": "<policy_hash from the same answer>",
  "payload": {}
}
```

Response (200): `outcome: "accepted"`, binding consumed.

**Event trail**: `handshake_events` -- `verified`. `protocol_events` -- `verify_handshake`.

### Step 5: Trust Gate with Value

```
POST /api/trust/gate
```

```json
{
  "entity_id": "vendor-corp",
  "action": "transact",
  "policy": "standard",
  "value_usd": 5000,
  "handshake_id": "hs_m1m2m3m4",
  "resource_ref": "order:PO-2025-001"
}
```

Response (200):

```json
{
  "decision": "allow",
  "entity_id": "vendor-corp",
  "policy_used": "standard",
  "confidence": "confident",
  "reasons": [],
  "warnings": [],
  "profile_summary": { "confidence": "confident", "evidence_level": 52, "dispute_rate": 0 },
  "action": "transact",
  "handshake_verified": true,
  "commit_ref": "ep_commit_t1t2t3t4",
  "value_threshold": { "value_usd": 5000, "escalated_to_strict": false }
}
```

**Event trail**: `protocol_events` -- `issue_commit`.

### Step 6: Bind Receipt to Commit (Fulfillment)

After the transaction completes, the vendor binds the receipt:

```
POST /api/commit/ep_commit_t1t2t3t4/receipt
```

```json
{
  "receipt_id": "rcpt_a1b2c3d4"
}
```

Response (200):

```json
{
  "commit_id": "ep_commit_t1t2t3t4",
  "status": "fulfilled",
  "receipt_id": "rcpt_a1b2c3d4"
}
```

**Event trail**: Commit status transitions from `active` to `fulfilled`.

### Step 7: Dispute the Outcome (Signoff Challenge)

If the buyer disputes the transaction:

```
POST /api/commit/ep_commit_t1t2t3t4/dispute
```

```json
{
  "reason": "context_mismatch",
  "description": "Delivered quantity did not match purchase order",
  "evidence": {
    "expected_quantity": 100,
    "received_quantity": 75
  }
}
```

Response (201):

```json
{
  "dispute_id": "dsp_x1y2z3",
  "receipt_id": "rcpt_a1b2c3d4",
  "status": "filed",
  "commit_id": "ep_commit_t1t2t3t4",
  "_message": "Dispute filed from commit. The receipt submitter has 7 days to respond."
}
```

**Event trail**: `protocol_events` -- `file_dispute`.

---

## Example 3: Delegated Authority Handshake

**Scenario**: Human principal `alice` delegates to agent `alice-bot` to perform installations on her behalf. The agent then executes a handshake and gate flow under delegation.

### Step 1: Create Delegation

(Authenticated as `alice`)

```
POST /api/delegations/create
```

```json
{
  "agent_entity_id": "alice-bot",
  "scope": ["install", "connect"],
  "max_value_usd": 1000,
  "expires_at": "2025-01-02T00:00:00.000Z"
}
```

Response (201):

```json
{
  "delegation_id": "ep_dlg_a1b2c3d4e5f6",
  "principal_id": "alice",
  "agent_entity_id": "alice-bot",
  "scope": ["install", "connect"],
  "max_value_usd": 1000,
  "expires_at": "2025-01-02T00:00:00.000Z",
  "constraints": null,
  "status": "active",
  "created_at": "2025-01-01T00:00:00.000Z"
}
```

### Step 2: Initiate Delegated Handshake

(Authenticated as `alice-bot`)

```
POST /api/handshake
```

```json
{
  "mode": "delegated",
  "policy_id": "<policy_id from GET /api/handshake-policies>",
  "parties": [
    { "role": "initiator", "entity_ref": "alice" },
    { "role": "delegate", "entity_ref": "alice-bot" }
  ],
  "action_type": "install",
  "resource_ref": "npm:some-package@2.0.0"
}
```

Response (201): Handshake with `handshake_id: "hs_d1d2d3d4"`, mode `delegated`.

**Event trail**: `handshake_events` -- `initiated`.

### Step 3: Delegate Presents with Delegation Proof

(Authenticated as `alice-bot`)

```
POST /api/handshake/hs_d1d2d3d4/present
```

```json
{
  "party_role": "delegate",
  "presentation_type": "delegation_proof",
  "claims": {
    "delegation_id": "ep_dlg_a1b2c3d4e5f6",
    "principal_id": "alice",
    "agent_entity_id": "alice-bot",
    "scope": ["install", "connect"],
    "action": "install"
  },
  "disclosure_mode": "full"
}
```

Response (201): Presentation with delegation claims verified.

**Event trail**: `handshake_events` -- `presentation_added`.

### Step 4: Verify Delegated Handshake

```
POST /api/handshake/hs_d1d2d3d4/verify
```

```json
{
  "nonce": "<binding.nonce from the answer that started the handshake>",
  "action_hash": "<action_hash from the same answer>",
  "policy_hash": "<policy_hash from the same answer>",
  "payload": {}
}
```

Response (200): `outcome: "accepted"`. Delegation scope and expiry validated as part of the verification pipeline (step 9 in HANDSHAKE.md).

**Event trail**: `handshake_events` -- `verified`. `protocol_events` -- `verify_handshake`.

### Step 5: Trust Gate with Delegation

```
POST /api/trust/gate
```

```json
{
  "entity_id": "alice",
  "action": "install",
  "policy": "standard",
  "delegation_id": "ep_dlg_a1b2c3d4e5f6",
  "handshake_id": "hs_d1d2d3d4",
  "resource_ref": "npm:some-package@2.0.0"
}
```

Response (200):

```json
{
  "decision": "allow",
  "entity_id": "alice",
  "policy_used": "standard",
  "confidence": "confident",
  "reasons": [],
  "warnings": [],
  "profile_summary": { "confidence": "confident", "evidence_level": 38, "dispute_rate": 0 },
  "action": "install",
  "delegation_verified": true,
  "handshake_verified": true,
  "commit_ref": "ep_commit_d5d6d7d8"
}
```

**Event trail**: `protocol_events` -- `issue_commit`. Delegation verified as valid with `install` in scope.

### Step 6: Issue Commit Under Delegation

(Authenticated as `alice-bot`)

```
POST /api/commit/issue
```

```json
{
  "entity_id": "alice",
  "action_type": "install",
  "delegation_id": "ep_dlg_a1b2c3d4e5f6",
  "principal_id": "alice",
  "scope": {
    "resource_ref": "npm:some-package@2.0.0"
  },
  "context": {
    "delegated": true,
    "agent": "alice-bot"
  }
}
```

Response (201):

```json
{
  "decision": "allow",
  "commit": {
    "commit_id": "ep_commit_e9f0a1b2",
    "entity_id": "alice",
    "action_type": "install",
    "decision": "allow",
    "status": "active",
    "delegation_id": "ep_dlg_a1b2c3d4e5f6"
  }
}
```

**Event trail**: `protocol_events` -- `issue_commit`. The commit records both `entity_id: "alice"` (principal) and `delegation_id` (proof of authority chain).

When a receipt is later submitted for this action, the attribution chain will write:
- Agent `alice-bot`: weight 1.0 (primary attribution)
- Principal `alice`: weight 0.15 (delegation authority signal to `principal_delegation_signals`)

---

## Example 4: Cloud Control Plane Usage

**Scenario**: An operations team uses the EMILIA Gate Cloud API to review pending signoffs, check event history for a handshake, and simulate a policy change before rolling it out.

Runtime cloud requests require an EMILIA Gate Cloud API key:

```
Authorization: Bearer ept_live_...
```

### Step 0: Bootstrap the Operator Key and Rollout Authority

An existing admin-capable EP entity key held by a tenant owner/admin issues the
cloud key. The plaintext key appears only in this response:

```
POST /api/cloud/tenants/33333333-3333-4333-8333-333333333333/api-keys
Authorization: Bearer ep_live_...
```

```json
{
  "name": "production rollout operator",
  "environment": "production",
  "permissions": ["admin"]
}
```

The answer also has `receipt_audience`,
`ep:org:33333333-3333-4333-8333-333333333333:production`. Every receipt made with
this key names it. Set the same value as `audience` in the verifier or gate that
checks those receipts.

After the intended human has completed Class-A WebAuthn enrollment, grant only
the authority needed for rollout:

```
POST /api/cloud/authorities/policy-rollout
Authorization: Bearer ept_live_...
```

```json
{
  "approver_id": "change-manager@example.com",
  "role": "policy_admin",
  "valid_to": "2027-01-01T00:00:00.000Z",
  "reason": "Production change-control duty"
}
```

Confirm readiness with `GET /api/cloud/authorities/policy-rollout`. This step
does not invent the approver identity: the grant succeeds only for an already
active Class-A enrollment in the same tenant.

### Step 1: List Pending Signoffs

```
GET /api/cloud/signoff/pending
```

Response (200):

```json
{
  "pending": [
    {
      "signoff_id": "so_a1b2c3",
      "handshake_id": "hs_m1m2m3m4",
      "entity_id": "vendor-corp",
      "action_type": "transact",
      "value_usd": 5000,
      "requested_at": "2025-01-01T00:02:00.000Z"
    }
  ]
}
```

### Step 2: View Event Timeline for a Handshake

```
GET /api/cloud/events/timeline/hs_m1m2m3m4
```

Response (200):

```json
{
  "handshake_id": "hs_m1m2m3m4",
  "events": [
    { "event_type": "initiated", "timestamp": "2025-01-01T00:00:00.000Z" },
    { "event_type": "presentation_added", "party_role": "initiator", "timestamp": "2025-01-01T00:00:30.000Z" },
    { "event_type": "presentation_added", "party_role": "responder", "timestamp": "2025-01-01T00:01:00.000Z" },
    { "event_type": "verified", "outcome": "accepted", "timestamp": "2025-01-01T00:01:30.000Z" }
  ]
}
```

### Step 3: Simulate a Policy Change

```
POST /api/cloud/policies/strict/simulate
```

```json
{
  "override": { "min_score": 60, "max_dispute_rate": 0.03 },
  "time_range": "last_30d"
}
```

Response (200):

```json
{
  "policy_id": "strict",
  "simulation": {
    "total_evaluated": 1240,
    "would_allow": 1105,
    "would_deny": 135,
    "change_from_current": { "newly_allowed": 42, "newly_denied": 7 }
  }
}
```

### Step 4: Roll Out the Policy Change

Policy rollout is a Class-A action. First submit the desired rollout without an
`authorization` field:

```json
{
  "version": 2,
  "environment": "production",
  "strategy": "canary",
  "canary_pct": 10,
  "metadata": { "change_ticket": "CAB-42" }
}
```

The HTTP 428 response contains `authorization_request`. Submit that exact object
to `POST /api/v1/trust-receipts`, request signoff, and approve it with a Class-A
WebAuthn credential whose authority is explicitly scoped to `policy_rollout`.
The authorization request includes the policy rules, current active rollouts,
requested after-state, and executing cloud key so the human sees what will
change.

If the tenant requires quorum, the same 428 response contains the server-chosen
org-pinned roster and threshold. Each named seat completes its own signoff with
a distinct Class-A credential and current `policy_rollout` authority; callers
cannot substitute their own roster.

Do not consume that receipt separately. Re-submit the unchanged rollout with its
approved receipt ID:

```
POST /api/cloud/policies/strict/rollout
```

```json
{
  "version": 2,
  "environment": "production",
  "strategy": "canary",
  "canary_pct": 10,
  "metadata": { "change_ticket": "CAB-42" },
  "authorization": {
    "receipt_id": "tr_0123456789abcdef0123456789abcdef"
  }
}
```

Response (200):

```json
{
  "rollout_id": "92f6692f-6d2e-42cc-97d1-f80dfd20bd86",
  "policy_id": "f61418e4-65d8-4f14-a773-8c783e219aa8",
  "policy_key": "strict",
  "version": 2,
  "environment": "production",
  "strategy": "canary",
  "status": "active",
  "canary_pct": 10,
  "initiated_at": "2026-07-19T19:30:00.000Z",
  "tenant_id": "33333333-3333-4333-8333-333333333333",
  "authorization_receipt_id": "tr_0123456789abcdef0123456789abcdef",
  "authorization_action_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "authorization_execution_reference_id": "policy-rollout:92f6692f-6d2e-42cc-97d1-f80dfd20bd86"
}
```

The database writes the consume event and rollout row together. If activation
fails, the approval remains unconsumed; if the active rollout changed after the
human approved, activation fails stale instead of superseding unseen state.
