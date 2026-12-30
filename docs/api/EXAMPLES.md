# EMILIA Protocol -- Worked API Examples

Complete flows showing the EP trust lifecycle from initiation to outcome. Each example shows request payloads, response bodies, and the event trail produced. The responses leave out members that do not matter here; `openapi.yaml` describes them all.

All requests include `Authorization: Bearer ep_live_...` unless marked public.

<!-- tests/running-service/api-reference.mjs runs examples 1 to 3 against a real install. -->

---

## Example 1: Basic Handshake Flow

**Scenario**: Entity `acme-tools` wants to install a tool, and the policy asks who has authorized that. `acme-tools` names a person, but no issuer vouches for it, so the gate refuses. Example 2 shows a handshake that is accepted.

All requests are authenticated as `acme-tools`.

### Step 1: Discover Handshake Policy

```
GET /api/handshake-policies
```

Response (200):

```json
{
  "protocol_version": "EP/1.1",
  "policies": [
    {
      "policy_id": "61594bad-fb30-4f3e-a005-0dd9a437c911",
      "policy_key": "authorized_signer_basic_v1",
      "version": 1,
      "name": "Authorized Signer Basic",
      "mode": "one_sided",
      "status": "active"
    },
    {
      "policy_id": "38d189ec-cfa8-4d10-a3ae-31b027a985db",
      "policy_key": "mutual_counterparty_high_value_v1",
      "version": 1,
      "name": "Mutual Counterparty High Value",
      "mode": "mutual",
      "status": "active"
    }
  ]
}
```

The IDs differ from one install to the next. The first policy asks the initiator for the claim `authorized_signer`, signed by a registered issuer, at the assurance level `medium` or higher. The policies of `GET /api/policies` are for the trust gate: a handshake does not take them.

### Step 2: Initiate Handshake

```
POST /api/handshake
```

```json
{
  "mode": "basic",
  "policy_id": "61594bad-fb30-4f3e-a005-0dd9a437c911",
  "parties": [
    { "role": "initiator", "entity_ref": "acme-tools", "assurance_level": "medium" },
    { "role": "verifier", "entity_ref": "acme-security" }
  ],
  "action_type": "install",
  "resource_ref": "npm:acme-widget@1.2.0"
}
```

Response (201):

```json
{
  "handshake_id": "905d6ffa-26d7-439b-a576-55ffd84b680a",
  "mode": "basic",
  "policy_id": "61594bad-fb30-4f3e-a005-0dd9a437c911",
  "policy_version": null,
  "policy_version_number": 1,
  "action_hash": "897f7a855c90916bc8fb3e80af730326be9ce326d7dc0a419a20a89cd7f2e592",
  "policy_hash": "7272d6e86317d52b80af1fe3ccdef9e26b17bc0e2d31d0ddf78f06606e3aeec5",
  "status": "initiated",
  "parties": [
    { "party_role": "initiator", "entity_ref": "acme-tools", "assurance_level": "medium", "verified_status": "pending" },
    { "party_role": "verifier", "entity_ref": "acme-security", "verified_status": "pending" }
  ],
  "binding": {
    "nonce": "22df295889d711883a0e55bce763bd68ea8982879831f9ee232ccff6be31b789",
    "expires_at": "2026-12-30T07:11:33.760Z",
    "binding_hash": "0d2fa5b7dce76290719c3a23f2142d4b6695484b719d24d8d7eb53063913600d",
    "initiator_entity_ref": "acme-tools"
  }
}
```

Keep `action_hash`, `policy_hash` and `binding.nonce` for Step 4. The handshake can be verified and used until `binding.expires_at`, ten minutes from now.

**Event trail**: `handshake_events`: `handshake_created`. `protocol_events`: `initiate_handshake`.

### Step 3: Add Presentation

```
POST /api/handshake/905d6ffa-26d7-439b-a576-55ffd84b680a/present
```

```json
{
  "party_role": "initiator",
  "presentation_type": "self_asserted",
  "claims": {
    "authorized_signer": "Dana Reyes"
  },
  "disclosure_mode": "full"
}
```

Response (201):

```json
{
  "id": "62d5689b-6143-47b4-ad6a-b86421288ed7",
  "handshake_id": "905d6ffa-26d7-439b-a576-55ffd84b680a",
  "party_role": "initiator",
  "presentation_type": "self_asserted",
  "presentation_hash": "634ac04fefebc0dde73468bfba3f2d18402a849536a512972f8c7605dfd30f45",
  "actor_entity_ref": "acme-tools",
  "issuer_ref": null,
  "issuer_status": "self_asserted",
  "verified": false
}
```

**Event trail**: `handshake_events`: `presentation_added`, `status_changed` (the first presentation makes the handshake `pending_verification`). `protocol_events`: `add_presentation`.

### Step 4: Verify Handshake

```
POST /api/handshake/905d6ffa-26d7-439b-a576-55ffd84b680a/verify
```

```json
{
  "nonce": "22df295889d711883a0e55bce763bd68ea8982879831f9ee232ccff6be31b789",
  "action_hash": "897f7a855c90916bc8fb3e80af730326be9ce326d7dc0a419a20a89cd7f2e592",
  "policy_hash": "7272d6e86317d52b80af1fe3ccdef9e26b17bc0e2d31d0ddf78f06606e3aeec5",
  "payload": {}
}
```

Response (200):

```json
{
  "handshake_id": "905d6ffa-26d7-439b-a576-55ffd84b680a",
  "outcome": "partial",
  "reason_codes": ["assurance_not_met_initiator", "unverified_presentation_initiator"],
  "assurance_achieved": null,
  "policy_version": "61594bad-fb30-4f3e-a005-0dd9a437c911"
}
```

Every verdict is final. This one closes the handshake as `rejected`, so another attempt starts with Step 2.

**Event trail**: `handshake_events`: `handshake_rejected`. `protocol_events`: `verify_handshake`.

### Step 5: Trust Gate

```
POST /api/trust/gate
```

```json
{
  "entity_id": "acme-tools",
  "action": "install",
  "policy": "standard",
  "handshake_id": "905d6ffa-26d7-439b-a576-55ffd84b680a",
  "resource_ref": "npm:acme-widget@1.2.0"
}
```

Response (200):

```json
{
  "decision": "deny",
  "entity_id": "acme-tools",
  "policy_used": "standard",
  "confidence": "emerging",
  "reasons": ["Handshake status is 'rejected', expected 'verified'"],
  "warnings": [],
  "appeal_path": "https://emiliaprotocol.ai/appeal",
  "profile_summary": {
    "confidence": "emerging",
    "evidence_level": 16,
    "dispute_rate": 0
  },
  "action": "install",
  "handshake_verified": false
}
```

**Event trail**: none, because nothing was authorized.

---

## Example 2: Mutual Handshake with Commit, Receipt and Dispute

**Scenario**: Entity `vendor-corp` connects to `buyer-inc` for a $5,000 transaction. The issuer `authority_key_us_commerce`, whose key the operator of the service has registered, vouches for both. The handshake is accepted, the gate allows the action, and the receipt of the buyer closes the commit. The vendor then disputes that receipt.

All requests are authenticated as `vendor-corp`, unless the step names somebody else.

### Step 1: Initiate Mutual Handshake

The policy is `mutual_counterparty_high_value_v1`, the second one of Example 1. It asks the initiator for `legal_entity` and `authorized_signer` at the level `high`, and the responder for `legal_name` and `sanctions_screened` at `substantial`.

```
POST /api/handshake
```

```json
{
  "mode": "mutual",
  "policy_id": "38d189ec-cfa8-4d10-a3ae-31b027a985db",
  "parties": [
    { "role": "initiator", "entity_ref": "vendor-corp", "assurance_level": "high" },
    { "role": "responder", "entity_ref": "buyer-inc", "assurance_level": "substantial" }
  ],
  "action_type": "transact",
  "resource_ref": "order:PO-2025-001"
}
```

Response (201):

```json
{
  "handshake_id": "a8c668c5-e56f-4d3e-b4c7-8766cf28093d",
  "status": "initiated",
  "action_hash": "d13502f1f68a491a1b4d11a69bb36de2831b748d5318b1fd9ba5ea83e205b787",
  "policy_hash": "b3406b20982848b6a0177a21755c2e1b005487ed41ba005458898da82c6026e7",
  "binding": {
    "nonce": "cc118650edb0aab71751e59a7fbbeea55a3eb09da096620bd1c04bf1a8852156",
    "expires_at": "2026-12-30T07:14:57.200Z"
  }
}
```

**Event trail**: `handshake_events`: `handshake_created`. `protocol_events`: `initiate_handshake`.

### Step 2: Initiator Presents

The issuer signs each presentation for this handshake. `issuer_proof` in `openapi.yaml` describes what it signs.

```
POST /api/handshake/a8c668c5-e56f-4d3e-b4c7-8766cf28093d/present
```

```json
{
  "party_role": "initiator",
  "presentation_type": "verifiable_credential",
  "claims": {
    "legal_entity": "Vendor Corp.",
    "authorized_signer": "Dana Reyes"
  },
  "disclosure_mode": "full",
  "issuer_ref": "authority_key_us_commerce",
  "issuer_proof": {
    "profile": "EP-HANDSHAKE-ISSUER-PROOF-v1",
    "algorithm": "Ed25519",
    "key_id": "authority_key_us_commerce",
    "signature": "<unpadded-base64url-ed25519-signature>"
  }
}
```

Response (201):

```json
{
  "party_role": "initiator",
  "actor_entity_ref": "vendor-corp",
  "issuer_ref": "authority_key_us_commerce",
  "issuer_status": "authority_signature_valid",
  "verified": true
}
```

**Event trail**: `handshake_events`: `presentation_added`, `status_changed`. `protocol_events`: `add_presentation`.

### Step 3: Responder Presents

(Authenticated as `buyer-inc`)

```
POST /api/handshake/a8c668c5-e56f-4d3e-b4c7-8766cf28093d/present
```

```json
{
  "party_role": "responder",
  "presentation_type": "verifiable_credential",
  "claims": {
    "legal_name": "Buyer Inc.",
    "sanctions_screened": true
  },
  "disclosure_mode": "full",
  "issuer_ref": "authority_key_us_commerce",
  "issuer_proof": {
    "profile": "EP-HANDSHAKE-ISSUER-PROOF-v1",
    "algorithm": "Ed25519",
    "key_id": "authority_key_us_commerce",
    "signature": "<unpadded-base64url-ed25519-signature>"
  }
}
```

Response (201):

```json
{
  "party_role": "responder",
  "actor_entity_ref": "buyer-inc",
  "issuer_ref": "authority_key_us_commerce",
  "issuer_status": "authority_signature_valid",
  "verified": true
}
```

**Event trail**: `handshake_events`: `presentation_added`. `protocol_events`: `add_presentation`.

### Step 4: Verify Handshake

```
POST /api/handshake/a8c668c5-e56f-4d3e-b4c7-8766cf28093d/verify
```

```json
{
  "nonce": "cc118650edb0aab71751e59a7fbbeea55a3eb09da096620bd1c04bf1a8852156",
  "action_hash": "d13502f1f68a491a1b4d11a69bb36de2831b748d5318b1fd9ba5ea83e205b787",
  "policy_hash": "b3406b20982848b6a0177a21755c2e1b005487ed41ba005458898da82c6026e7",
  "payload": {}
}
```

Response (200):

```json
{
  "handshake_id": "a8c668c5-e56f-4d3e-b4c7-8766cf28093d",
  "outcome": "accepted",
  "reason_codes": [],
  "assurance_achieved": "substantial",
  "policy_version": "38d189ec-cfa8-4d10-a3ae-31b027a985db"
}
```

**Event trail**: `handshake_events`: `handshake_verified`. `protocol_events`: `verify_handshake`.

### Step 5: Trust Gate with Value

```
POST /api/trust/gate
```

```json
{
  "entity_id": "vendor-corp",
  "counterparty_entity_id": "buyer-inc",
  "action": "transact",
  "policy": "standard",
  "value_usd": 5000,
  "handshake_id": "a8c668c5-e56f-4d3e-b4c7-8766cf28093d",
  "resource_ref": "order:PO-2025-001"
}
```

Response (200):

```json
{
  "decision": "allow",
  "entity_id": "vendor-corp",
  "policy_used": "standard",
  "confidence": "emerging",
  "reasons": [],
  "warnings": [],
  "appeal_path": "https://emiliaprotocol.ai/appeal",
  "profile_summary": { "confidence": "emerging", "evidence_level": 16, "dispute_rate": 0 },
  "action": "transact",
  "value_threshold": { "value_usd": 5000, "escalated_to_strict": false },
  "handshake_verified": true,
  "commit_ref": "epc_4d5df23ad95540fda9e6bcdfb6d28160"
}
```

The handshake is used now: the same request again gets `deny`, with the reason `Handshake binding already consumed`.

**Event trail**: `protocol_events`: `issue_commit`. The use of the handshake is a row in `handshake_consumptions`.

### Step 6: Submit Receipt

After the transaction completes, the buyer reports how it went.

(Authenticated as `buyer-inc`)

```
POST /api/receipts/submit
```

```json
{
  "entity_id": "vendor-corp",
  "transaction_ref": "order:PO-2025-001",
  "transaction_type": "purchase",
  "delivery_accuracy": 75,
  "product_accuracy": 100,
  "price_integrity": 100,
  "agent_behavior": "completed"
}
```

Response (201):

```json
{
  "receipt": {
    "receipt_id": "ep_rcpt_c08f9c3133b294a3c04b23c14c8c995e",
    "receipt_hash": "1432514fe54fa831b1a8130d925999128e17011da35b3fabc0f162364f47e7f2",
    "created_at": "2026-12-30T07:06:12.861Z"
  }
}
```

**Event trail**: `protocol_events`: `submit_receipt`.

### Step 7: Bind Receipt to Commit (Fulfillment)

The receipt has to exist and to be about `vendor-corp`, the entity of the commit.

```
POST /api/commit/epc_4d5df23ad95540fda9e6bcdfb6d28160/receipt
```

```json
{
  "receipt_id": "ep_rcpt_c08f9c3133b294a3c04b23c14c8c995e"
}
```

Response (200):

```json
{
  "commit_id": "epc_4d5df23ad95540fda9e6bcdfb6d28160",
  "status": "fulfilled",
  "receipt_id": "ep_rcpt_c08f9c3133b294a3c04b23c14c8c995e"
}
```

**Event trail**: none. The commit itself goes from `active` to `fulfilled`.

### Step 8: Dispute the Receipt

The buyer reported a poor delivery, and the vendor disagrees. Only the entity of the commit, or its principal, can dispute the receipt this way.

```
POST /api/commit/epc_4d5df23ad95540fda9e6bcdfb6d28160/dispute
```

```json
{
  "reason": "inaccurate_signals",
  "description": "All 100 units were delivered",
  "evidence": {
    "ordered_quantity": 100,
    "delivered_quantity": 100
  }
}
```

Response (201):

```json
{
  "dispute_id": "ep_disp_6f83275a1334440fa0710e882d7359e4",
  "receipt_id": "ep_rcpt_c08f9c3133b294a3c04b23c14c8c995e",
  "status": "open",
  "reason": "inaccurate_signals",
  "filed_by_type": "receipt_subject",
  "response_deadline": "2027-01-06T07:06:14.515Z",
  "commit_id": "epc_4d5df23ad95540fda9e6bcdfb6d28160",
  "_message": "Dispute filed from commit. The receipt submitter has 7 days to respond."
}
```

**Event trail**: `protocol_events`: `file_dispute`.

---

## Example 3: Delegated Authority

**Scenario**: Human principal `alice` delegates installations to the agent `alice-bot`. The agent then asks the gate for an action of `alice`, which needs no handshake.

### Step 1: Create Delegation

(Authenticated as `alice`)

```
POST /api/delegations/create
```

```json
{
  "agent_entity_id": "alice-bot",
  "scope": ["install", "connect"]
}
```

Response (201):

```json
{
  "delegation_id": "ep_dlg_d890f60fc4f54f038974ec961a530868",
  "principal_id": "alice",
  "agent_entity_id": "alice-bot",
  "scope": ["install", "connect"],
  "expires_at": "2026-12-31T07:08:15.731Z",
  "status": "active"
}
```

Without `expires_at` in the request, a delegation ends after 24 hours. A delegation can also set `max_value_usd`: every request under it then has to state a value, and no higher one.

### Step 2: Trust Gate with Delegation

(Authenticated as `alice-bot`)

```
POST /api/trust/gate
```

```json
{
  "entity_id": "alice",
  "action": "install",
  "policy": "standard",
  "delegation_id": "ep_dlg_d890f60fc4f54f038974ec961a530868",
  "resource_ref": "npm:some-package@2.0.0"
}
```

Response (200):

```json
{
  "decision": "allow",
  "entity_id": "alice",
  "policy_used": "standard",
  "confidence": "emerging",
  "reasons": [],
  "warnings": [],
  "profile_summary": { "confidence": "emerging", "evidence_level": 16, "dispute_rate": 0 },
  "action": "install",
  "delegation_verified": true,
  "commit_ref": "epc_439eb840c9394e5d9910d7ea8d897133"
}
```

**Event trail**: `protocol_events`: `issue_commit`.

### Step 3: An Action Outside the Delegation

(Authenticated as `alice-bot`)

```
POST /api/trust/gate
```

```json
{
  "entity_id": "alice",
  "action": "transact",
  "policy": "standard",
  "delegation_id": "ep_dlg_d890f60fc4f54f038974ec961a530868"
}
```

Response (200):

```json
{
  "decision": "deny",
  "entity_id": "alice",
  "reasons": ["Action \"transact\" is not in delegation scope: [install, connect]"],
  "action": "transact",
  "delegation_verified": false
}
```

**Event trail**: none, because nothing was authorized.

### Step 4: Read the Commit

(Authenticated as `alice`)

```
GET /api/commit/epc_439eb840c9394e5d9910d7ea8d897133
```

Response (200):

```json
{
  "commit": {
    "commit_id": "epc_439eb840c9394e5d9910d7ea8d897133",
    "entity_id": "alice",
    "action_type": "install",
    "decision": "allow",
    "status": "active",
    "delegation_id": "ep_dlg_d890f60fc4f54f038974ec961a530868"
  }
}
```

The commit records both `entity_id: "alice"` (principal) and `delegation_id` (proof of authority chain).

When `alice-bot` later submits a receipt for this action with this `delegation_id` and `"context": { "principal_id": "alice" }`, the attribution chain will write:
- Agent `alice-bot`: weight 1.0 (primary attribution)
- Principal `alice`: weight 0.15 (delegation authority signal to `principal_delegation_signals`)

---

## Example 4: Cloud Control Plane Usage

**Scenario**: An operations team uses the EMILIA Gate Cloud API to look for pending signoffs, then checks a new policy version against a test case and rolls it out.

Runtime cloud requests require an EMILIA Gate Cloud API key:

```
Authorization: Bearer ept_live_...
```

### Step 0: Bootstrap the Operator Key and Rollout Authority

An existing admin-capable EP entity key held by a tenant owner/admin issues the
cloud key. The plaintext key appears only in this response, as `api_key.key`:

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
  "valid_to": "2027-12-01T00:00:00.000Z",
  "reason": "Production change-control duty"
}
```

`valid_to` must be in the future and at most 366 days away. Confirm readiness with
`GET /api/cloud/authorities/policy-rollout`, which answers `"ready": true` once an
authority is active. This step does not invent the approver identity: the grant
succeeds only for an already active Class-A enrollment in the same tenant, and
otherwise answers `409 class_a_credential_required`.

### Step 1: List Pending Signoffs

```
GET /api/cloud/signoff/pending
```

Response (200):

```json
{
  "challenges": [],
  "total": 0,
  "offset": 0,
  "limit": 50,
  "tenant_id": "33333333-3333-4333-8333-333333333333"
}
```

`challenges` holds the tenant's open signoff challenges. The service does not issue
signoff challenges at present (`POST /api/signoff/challenge` answers
`503 verified_ceremony_unavailable`), so on a new installation the list is empty.

### Step 2: Check a Policy Version Against a Scenario

`{policyId}` in this step and the next is the `policy_id` of one of your tenant's
policies, a UUID. A policy key such as `strict` is not accepted.

```
POST /api/cloud/policies/f61418e4-65d8-4f14-a773-8c783e219aa8/simulate
```

```json
{
  "scenario": {
    "parties": [
      { "role": "initiator", "assurance_level": "high", "claims": { "authorized_signer": true } },
      { "role": "responder", "claims": {} }
    ]
  }
}
```

Response (200):

```json
{
  "policy_id": "f61418e4-65d8-4f14-a773-8c783e219aa8",
  "policy_key": "strict",
  "policy_version": 2,
  "scenario": {
    "parties": [
      { "role": "initiator", "assurance_level": "high", "claims": { "authorized_signer": true } },
      { "role": "responder", "claims": {} }
    ]
  },
  "result": {
    "passed": false,
    "roles": {
      "initiator": {
        "passed": true,
        "claims": { "satisfied": true, "missing": [] },
        "assurance": { "ok": true, "code": "ASSURANCE_BELOW_MINIMUM", "message": "ok" }
      },
      "responder": {
        "passed": false,
        "claims": { "satisfied": false, "missing": ["legal_name"] },
        "assurance": null
      }
    },
    "evaluated_at": "2026-07-19T19:20:00.000Z"
  },
  "tenant_id": "33333333-3333-4333-8333-333333333333"
}
```

The route applies that one stored version to the scenario you send. It does not
replay past requests. `assurance.ok` says whether the level is high enough; `code`
names the check, also when it passes. `assurance` is `null` for a role without
`minimum_assurance`.

### Step 3: Roll Out the Policy Version

Policy rollout is a Class-A action. First submit the desired rollout without an
`authorization` field:

```
POST /api/cloud/policies/f61418e4-65d8-4f14-a773-8c783e219aa8/rollout
```

```json
{
  "version": 2,
  "environment": "production",
  "strategy": "canary",
  "canary_pct": 10,
  "metadata": { "change_ticket": "CAB-42" }
}
```

The path takes the `policy_id` of any version of the policy; `version` in the body
chooses the version to roll out.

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
POST /api/cloud/policies/f61418e4-65d8-4f14-a773-8c783e219aa8/rollout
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
