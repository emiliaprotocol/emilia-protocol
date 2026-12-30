# EP Quick Start: Protect Your First Workflow in 30 Minutes

> This guide walks through the core EP trust loop: pick a policy, start a
> handshake, present credentials, verify, and gate an action. By the end, your
> workflow asks EP before it acts, and acts only on `allow`.

Two new accounts end with `deny`. Nobody has vouched for them yet, and EP refuses
what it cannot confirm. Every answer says what is missing, and
[From deny to allow](#from-deny-to-allow) says how to change it.

To put a person's approval in front of an AI agent's action instead, use the
[Gate quickstart](https://www.emiliaprotocol.ai/quickstart).

## Prerequisites

- Two registered entities, your agent and a counterparty, each with its own API
  key that can write. On the hosted service,
  [ask for a pilot](https://www.emiliaprotocol.ai/pilot). The key from the
  sign-up page only watches: every step after the first answers it with `401`.
  On your own install, `POST /api/entities/register` creates an entity and
  returns its key.
- `curl` and `jq`

All examples use `https://www.emiliaprotocol.ai` as the base URL. Keep the
`www.`: without it the host answers with a redirect, and many HTTP clients drop
the API key when they follow one. For local development, use
`http://localhost:3000` instead.

Set these once:

```bash
export EP_BASE="https://www.emiliaprotocol.ai"
export EP_KEY="ep_live_your_key_here"
export EP_ENTITY="your-agent-entity-id"
export COUNTERPARTY_KEY="ep_live_counterparty_key_here"
export COUNTERPARTY="counterparty-entity-id"
```

---

## Step 1: Browse Available Policies

A trust policy sets the thresholds for a trust decision. See what there is:

```bash
curl -sS "$EP_BASE/api/policies" \
  -H "Authorization: Bearer $EP_KEY"
```

**Response (200 OK)**, the first two of eight policies:

```json
{
  "protocol_version": "EP/1.1",
  "policies": [
    {
      "name": "strict",
      "description": "High-value transactions. Requires established confidence, low dispute rate, minimum receipt history.",
      "family": "commerce",
      "min_score": 75,
      "min_confidence": "confident",
      "min_receipts": 20,
      "max_dispute_rate": 0.03,
      "software_requirements": null
    },
    {
      "name": "standard",
      "description": "Normal transactions. Balanced requirements for confidence and evidence.",
      "family": "commerce",
      "min_score": 60,
      "min_confidence": "emerging",
      "min_receipts": 5,
      "max_dispute_rate": 0.1,
      "software_requirements": null
    }
  ],
  "families": ["commerce", "software", "marketplace", "custom"],
  "_note": "Authenticated policy view includes thresholds. Evaluate entities with POST /api/trust/evaluate."
}
```

Without an API key, the same call returns each policy's name, description, and
family, but no thresholds. The gate in Step 5 checks these thresholds too. It
also has limits of its own: a minimum of evidence, and a lower dispute rate.

Pick a policy that matches your risk level. For this guide, we use `"standard"`.

---

## Step 2: Start a Handshake

A handshake checks who is on both sides before anything is decided. It has a
policy of its own, which says what each side must present.
`GET /api/handshake-policies` lists them. Take the ID of the one for two parties:

```bash
export POLICY_ID=$(curl -sS "$EP_BASE/api/handshake-policies" \
  -H "Authorization: Bearer $EP_KEY" |
  jq -r '.policies[] | select(.policy_key == "mutual_counterparty_high_value_v1").policy_id')
```

Start the handshake, and keep the answer in a file, because the next steps need
parts of it. `assurance_level` is the level that you state for each side. Nothing
proves it yet, and a side without one counts as `low`. This policy takes no less
than `high` for the initiator and `substantial` for the responder:

```bash
curl -sS -X POST "$EP_BASE/api/handshake" \
  -H "Authorization: Bearer $EP_KEY" \
  -H "Content-Type: application/json" \
  -d @- <<JSON | tee handshake.json
{
  "mode": "mutual",
  "policy_id": "$POLICY_ID",
  "action_type": "transact",
  "parties": [
    { "role": "initiator", "entity_ref": "$EP_ENTITY", "assurance_level": "high" },
    { "role": "responder", "entity_ref": "$COUNTERPARTY", "assurance_level": "substantial" }
  ]
}
JSON
```

**Response (201 Created)**, shortened:

```json
{
  "handshake_id": "e7e8979f-5a89-412f-83c5-726d48a1eab2",
  "mode": "mutual",
  "policy_id": "838c9766-32eb-4e00-ab51-dbe43f08024a",
  "action_hash": "f426942132c3d0d6252e76873ea6804c63893edc818c1855f8b40e802705c46a",
  "policy_hash": "b3406b20982848b6a0177a21755c2e1b005487ed41ba005458898da82c6026e7",
  "status": "initiated",
  "parties": [
    { "party_role": "initiator", "entity_ref": "your-agent-entity-id", "assurance_level": "high", "verified_status": "pending" },
    { "party_role": "responder", "entity_ref": "counterparty-entity-id", "assurance_level": "substantial", "verified_status": "pending" }
  ],
  "binding": {
    "nonce": "e21360ae0c4732aa28a55d41a02779051e3204d1709e51540531003239e7fd43",
    "expires_at": "2026-12-30T06:41:22.348Z"
  }
}
```

```bash
export HS_ID=$(jq -r .handshake_id handshake.json)
```

The handshake expires after 10 minutes, so go on to the next steps right away.

**Error cases:**
- `400` -- A field is missing or invalid, for example fewer than two parties
- `401` -- Missing or invalid API key
- `403` -- The initiator is not the entity that the key belongs to
- `404` -- `policy_id` is not the ID of a handshake policy. A name from Step 1, such as `standard`, is not one.

---

## Step 3: Present Credentials

Each side presents its claims with its own key. The policy above asks the
initiator for `legal_entity` and `authorized_signer`. Your agent presents them:

```bash
curl -sS -X POST "$EP_BASE/api/handshake/$HS_ID/present" \
  -H "Authorization: Bearer $EP_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "party_role": "initiator",
    "presentation_type": "self_asserted",
    "claims": {
      "legal_entity": "Your Company, Inc.",
      "authorized_signer": true
    }
  }'
```

**Response (201 Created)**, shortened:

```json
{
  "id": "57bd15ed-3f3c-4b3d-a67d-776ba66b4150",
  "handshake_id": "e7e8979f-5a89-412f-83c5-726d48a1eab2",
  "party_role": "initiator",
  "presentation_type": "self_asserted",
  "disclosure_mode": "full",
  "issuer_status": "self_asserted",
  "verified": false
}
```

`verified` is `false` because your agent vouches for itself. EP stores the claim
and does not rely on it.

The policy asks the responder for `legal_name` and `sanctions_screened`. The
counterparty presents them with its own key:

```bash
curl -sS -X POST "$EP_BASE/api/handshake/$HS_ID/present" \
  -H "Authorization: Bearer $COUNTERPARTY_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "party_role": "responder",
    "presentation_type": "self_asserted",
    "claims": {
      "legal_name": "Counterparty Ltd.",
      "sanctions_screened": true
    }
  }'
```

**Presentation types:** `self_asserted`, `verifiable_credential`, `certificate`,
`attestation`, `delegation_proof`

**Disclosure modes** (`disclosure_mode`, optional): `full`, `selective`,
`commitment`

**Error cases:**
- `400` -- A field is missing, or the presentation type is not one of the above
- `401` -- Missing or invalid API key
- `403` -- The key's entity does not have this role, or there is no such handshake

---

## Step 4: Verify the Handshake

Once both sides have presented, ask for the verdict. Send back what the handshake
is bound to: its nonce, its two hashes, and its payload, which is empty here.

```bash
jq '{nonce: .binding.nonce, action_hash, policy_hash, payload: {}}' handshake.json |
  curl -sS -X POST "$EP_BASE/api/handshake/$HS_ID/verify" \
  -H "Authorization: Bearer $EP_KEY" \
  -H "Content-Type: application/json" \
  -d @-
```

**Response (200 OK)** for two new accounts:

```json
{
  "handshake_id": "e7e8979f-5a89-412f-83c5-726d48a1eab2",
  "outcome": "partial",
  "reason_codes": [
    "assurance_not_met_initiator",
    "assurance_not_met_responder",
    "unverified_presentation_initiator",
    "unverified_presentation_responder"
  ],
  "assurance_achieved": null,
  "policy_version": "838c9766-32eb-4e00-ab51-dbe43f08024a"
}
```

| `outcome` | Meaning |
|-----------|---------|
| `accepted` | Every check passed, and `reason_codes` is empty |
| `partial` | Only the backing of the claims is missing, or an assurance level is too low |
| `rejected` | Something else is wrong, for example a presentation or the nonce is missing |
| `expired` | The handshake ran out before it was verified |

Only `accepted` counts in Step 5. `partial` and `rejected` both close the
handshake as `rejected`, so start a new one for another try.

**Error cases:**
- `401` -- Missing or invalid API key
- `403` -- The key's entity is not a party, or there is no such handshake

---

## Step 5: Gate the Action

Right before your agent acts, ask the gate. `entity_id` is your own entity, the
one that is about to act.

```bash
curl -sS -X POST "$EP_BASE/api/trust/gate" \
  -H "Authorization: Bearer $EP_KEY" \
  -H "Content-Type: application/json" \
  -d @- <<JSON
{
  "entity_id": "$EP_ENTITY",
  "counterparty_entity_id": "$COUNTERPARTY",
  "action": "transact",
  "policy": "standard",
  "handshake_id": "$HS_ID",
  "value_usd": 500
}
JSON
```

**Response (200 OK)** for a new account, shortened:

```json
{
  "decision": "deny",
  "entity_id": "your-agent-entity-id",
  "policy_used": "standard",
  "confidence": "pending",
  "reasons": [
    "Insufficient evidence: 0.0 (required: 15)",
    "Handshake status is 'rejected', expected 'verified'"
  ],
  "warnings": [],
  "appeal_path": "https://emiliaprotocol.ai/appeal",
  "action": "transact",
  "handshake_verified": false
}
```

**Response (200 OK)** with an accepted handshake and enough evidence, shortened:

```json
{
  "decision": "allow",
  "entity_id": "your-agent-entity-id",
  "policy_used": "standard",
  "confidence": "emerging",
  "reasons": [],
  "warnings": [],
  "appeal_path": "https://emiliaprotocol.ai/appeal",
  "action": "transact",
  "handshake_verified": true,
  "commit_ref": "epc_4f1c0f0e6a4b4a55a3c1b0f7d2e9c8a1"
}
```

Both answers have HTTP status `200`, so check `decision`, not the status. Act only
on `allow`, and store the `commit_ref`: it is your proof that EP authorized this
action. A handshake works for one `allow`. The next action needs a new one.

Every denial includes an `appeal_path`. This is a constitutional guarantee:
trust must never be more powerful than appeal.

**Error cases:**
- `400` -- `entity_id` or `action` is missing, or `policy` is not `strict`, `standard` or `permissive`
- `401` -- Missing or invalid API key
- `403` -- `entity_id` is another entity, and there is no `delegation_id`

---

## From deny to allow

The two reasons in Step 5 are the two things a new account lacks:

- **Somebody who vouches for the claims.** An issuer signs them, and the operator
  of the service has registered the issuer's key. Each side then sends
  `issuer_ref` and `issuer_proof` in Step 3, and EP answers `"verified": true`.
  [Issuer Trust Resolution](../architecture/HANDSHAKE.md#issuer-trust-resolution)
  has the rules, and `issuer_proof` in [`openapi.yaml`](../../openapi.yaml) says
  what to sign. On the hosted service, ask us to register your issuer.
- **Evidence.** It comes from receipts that other entities submit about yours
  (`POST /api/receipts/submit`). `standard` needs 15 points, and one entity can
  add at most 2, so it takes at least eight of them.

A handshake is optional. Without `handshake_id`, the gate decides on the evidence
alone.

---

## The Complete Flow

```
  You                          EP                      Counterparty
   |                           |                           |
   |-- POST /api/handshake --->|                           |
   |<-- 201 initiated ---------|                           |
   |                           |                           |
   |-- POST /present --------->|                           |
   |<-- 201 stored ------------|                           |
   |                           |                           |
   |                           |<-- POST /present ---------|
   |                           |-- 201 stored ------------>|
   |                           |                           |
   |-- POST /verify ---------->|                           |
   |<-- 200 outcome -----------|                           |
   |                           |                           |
   |-- POST /trust/gate ------>|                           |
   |<-- 200 deny + reasons ----|                           |
   |    or allow + commit_ref  |                           |
   |                           |                           |
   |========= ACT ONLY ON ALLOW (with commit_ref) =========|
```

---

## What Comes Next

- **Submit a receipt** after the action completes: `POST /api/receipts/submit`
- **Revoke a handshake** that you have not used yet: `POST /api/handshake/{id}/revoke`
- **File a dispute** if the counterparty misbehaves: `POST /api/disputes/file`
- **Check your trust profile** with an API key: `GET /api/trust/profile/{entityId}`

---

## Quick Reference

| Step | Endpoint | Method | Auth |
|------|----------|--------|------|
| Browse policies | `/api/policies` | GET | Only for thresholds |
| List handshake policies | `/api/handshake-policies` | GET | Yes |
| Start a handshake | `/api/handshake` | POST | Yes |
| Present credentials | `/api/handshake/{id}/present` | POST | Yes |
| Verify the handshake | `/api/handshake/{id}/verify` | POST | Yes |
| Gate the action | `/api/trust/gate` | POST | Yes |
| Get your trust profile | `/api/trust/profile/{entityId}` | GET | Yes |
| Check public capability | `/api/trust/profile/{entityId}?view=capability` | GET | No |
