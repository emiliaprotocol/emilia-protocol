# EMILIA Protocol -- Command Reference

All 17 command types flow through `protocolWrite()` in `lib/protocol-write.js`. Each command produces a `protocol_events` entry and delegates to a canonical handler.

## Command Structure

Every command has this shape:

```js
{
  type: string,       // One of COMMAND_TYPES (see below)
  input: object,      // Type-specific input data
  actor: string|object, // Entity ID or entity object from auth middleware
  requestMeta: {      // Optional
    role: string,     // Operator role (default: 'entity')
    source: string,   // Request source (default: 'api')
  }
}
```

## Receipt Commands

### `submit_receipt`

Submit a trust-bearing receipt for an interaction.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.entity_id` | string | Yes | The entity this receipt is about |
| `actor` | string | Yes | The submitting entity |

**Aggregate type**: `receipt`
**Handler**: `canonicalSubmitReceipt(input, actor)`
**Success response**: `{ receipt: { receipt_id, entity_id, ... } }`
**Error codes**: `VALIDATION_ERROR` (400), `ABUSE_DETECTED` (429)

---

### `submit_auto_receipt`

Submit one receipt of a batch sent to `/api/receipts/auto-submit`. Same rules as `submit_receipt`: the submitter is the entity that owns the API key, and it cannot submit receipts for itself. Always stored as `self_attested`.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.entity_id` | string | Yes | The entity this receipt is about |
| `actor` | string | Yes | The submitting system identity |

**Aggregate type**: `receipt`
**Handler**: `canonicalSubmitAutoReceipt(input, actor)`
**Success response**: `{ receipt: { receipt_id, entity_id, ... } }`
**Error codes**: `VALIDATION_ERROR` (400)

---

### `confirm_receipt`

Bilateral confirmation of a receipt by the counterparty.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.receipt_id` | string | Yes | Receipt to confirm |
| `input.confirming_entity_id` | string | Yes | Entity confirming the receipt |
| `input.confirm` | boolean | Yes | `true` to confirm, `false` to reject |

**Aggregate type**: `receipt`
**Handler**: `canonicalBilateralConfirm(receipt_id, confirming_entity_id, confirm)`
**Success response**: Confirmation result object
**Error codes**: `VALIDATION_ERROR` (400)

## Commit Commands

### `issue_commit`

Issue a verifiable, revocable trust commitment from one entity.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.entity_id` | string | Yes | Issuing entity |
| `input.action_type` | string | Yes | Type of action being committed to |

**Aggregate type**: `commit`
**Handler**: `issueCommit(input)`
**Success response**: `{ commit_id, ... }`
**Error codes**: `VALIDATION_ERROR` (400)

---

### `verify_commit`

Verify an issued commit's cryptographic signature and status.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.commit_id` | string | Yes | Commit to verify |

**Aggregate type**: `commit`
**Handler**: `verifyCommit(commit_id)`
**Success response**: Verification result with signature validity
**Error codes**: `VALIDATION_ERROR` (400)

---

### `revoke_commit`

Revoke a previously issued commit.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.commit_id` | string | Yes | Commit to revoke |
| `input.reason` | string | Yes | Reason for revocation |

**Aggregate type**: `commit`
**Handler**: `revokeCommit(commit_id, reason)`
**Success response**: Revocation result. It is given only when this call changed the commit
**Error codes**: `VALIDATION_ERROR` (400), `NOT_FOUND` (404), `INVALID_STATE_TRANSITION` (409), `GATE_ALREADY_CONSUMED` (409)

## Dispute Commands

### `file_dispute`

File a formal dispute against a receipt.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.receipt_id` | string | Yes | Receipt being disputed |
| `input.reason` | string | Yes | Reason for the dispute |
| `actor` | string | Yes | Filing entity |

**Aggregate type**: `dispute`
**Handler**: `canonicalFileDispute(input, actor)`
**Success response**: `{ dispute_id, ... }`
**Error codes**: `VALIDATION_ERROR` (400), `ABUSE_DETECTED` (429)
**Abuse checks**: The eleventh dispute of one entity within 24 hours is refused. Retaliatory filing is accepted and logged for the operator
**Effect on trust**: While it is open, a dispute lowers what the receipt counts only when a party to the receipt filed it and the submitter of the receipt was established. Any other dispute has its effect when an operator resolves it

---

### `respond_dispute`

Submit a response to an open dispute.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.dispute_id` | string | Yes | Dispute to respond to |
| `input.responder_id` | string | Yes | Responding entity |
| `input.response` | string | Yes | Response text |
| `input.evidence` | object | No | Supporting evidence |

**Aggregate type**: `dispute`
**Handler**: `canonicalRespondDispute(dispute_id, responder_id, response, evidence)`
**Success response**: Response result
**Error codes**: `VALIDATION_ERROR` (400)

---

### `resolve_dispute`

Resolve a dispute (operator action).

| Field | Type | Required | Description |
|---|---|---|---|
| `input.dispute_id` | string | Yes | Dispute to resolve |
| `input.resolution` | string | Yes | Resolution outcome (`upheld`, `reversed`, `dismissed`) |
| `input.rationale` | string | Yes | Operator's reasoning |
| `input.operator_id` | string | Yes | Resolving operator |

**Aggregate type**: `dispute`
**Handler**: `canonicalResolveDispute(dispute_id, resolution, rationale, operator_id)`
**Success response**: Resolution result
**Error codes**: `VALIDATION_ERROR` (400)
**State machine**: Transitions dispute from `under_review` to `upheld`, `reversed`, or `dismissed`

---

### `appeal_dispute`

Appeal a dispute resolution.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.dispute_id` | string | Yes | Dispute to appeal |
| `input.reason` | string | Yes | Appeal reason (minimum 10 characters) |
| `input.appealer_id` | string | No | Appealing entity (defaults to `actor`) |
| `input.evidence` | object | No | Supporting evidence |

**Aggregate type**: `dispute`
**Handler**: `canonicalAppealDispute(dispute_id, { id: appealer_id }, reason, evidence)`
**Success response**: Appeal result
**Error codes**: `VALIDATION_ERROR` (400)
**State machine**: Transitions dispute from `upheld`, `reversed`, or `dismissed` to `appealed`

---

### `resolve_appeal`

Resolve an appeal (senior operator action).

| Field | Type | Required | Description |
|---|---|---|---|
| `input.dispute_id` | string | Yes | Dispute whose appeal is being resolved |
| `input.resolution` | string | Yes | Appeal resolution (`appeal_upheld`, `appeal_reversed`, `appeal_dismissed`) |
| `input.rationale` | string | Yes | Operator's reasoning |
| `input.operator_id` | string | Yes | Resolving operator |

**Aggregate type**: `dispute`
**Handler**: `canonicalResolveAppeal(dispute_id, resolution, rationale, operator_id)`
**Success response**: Appeal resolution result
**Error codes**: `VALIDATION_ERROR` (400)
**State machine**: Transitions dispute from `appealed` to terminal state (`appeal_upheld`, `appeal_reversed`, `appeal_dismissed`)

---

### `withdraw_dispute`

Withdraw a dispute (filing party action).

| Field | Type | Required | Description |
|---|---|---|---|
| `input.dispute_id` | string | Yes | Dispute to withdraw |
| `input.withdrawer_id` | string | No | Withdrawing entity (defaults to `actor`) |

**Aggregate type**: `dispute`
**Handler**: `canonicalWithdrawDispute(dispute_id, { id: withdrawer_id })`
**Success response**: Withdrawal result
**Error codes**: `VALIDATION_ERROR` (400)
**State machine**: Transitions dispute from `open` to `withdrawn` (terminal)

## Report Commands

### `file_report`

File a trust report against an entity (abuse, fraud, etc.).

| Field | Type | Required | Description |
|---|---|---|---|
| `input.entity_id` | string | Yes | Entity being reported |
| `input.report_type` | string | Yes | Type of report |
| `input.description` | string | Yes | Description of the issue |

**Aggregate type**: `report`
**Handler**: `canonicalFileReport(input)`
**Success response**: `{ report_id, ... }`
**Error codes**: `VALIDATION_ERROR` (400), `ABUSE_DETECTED` (429)
**Abuse checks**: From one IP, the sixth report of the same type about the same entity and the eleventh report overall within 24 hours are refused. Brigading is accepted and logged for the operator

## Handshake Commands

### `initiate_handshake`

Initiate a pre-action trust handshake.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.mode` | string | Yes | Handshake mode |
| `input.policy_id` | string | Yes | Policy governing this handshake |
| `input.parties` | array | Yes | Non-empty array of party definitions (with roles: initiator, responder, verifier, delegate) |

**Aggregate type**: `handshake`
**Handler**: `_handleInitiateHandshake(command)` (lazy-loaded from `lib/handshake/create.js`)
**Success response**: Handshake record with binding details
**Error codes**: `VALIDATION_ERROR` (400)

---

### `add_presentation`

Add a presentation (identity claims) to an active handshake.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.handshake_id` | string | Yes | Target handshake |
| `input.party_role` | string | Yes | Role of the presenting party |
| `input.presentation_hash` | string | Yes | Hash of the presentation content |

**Aggregate type**: `handshake`
**Handler**: `_handleAddPresentation(command)` (lazy-loaded from `lib/handshake/present.js`)
**Success response**: Presentation result
**Error codes**: `VALIDATION_ERROR` (400)

---

### `verify_handshake`

Verify a handshake and consume its binding (one-time use).

| Field | Type | Required | Description |
|---|---|---|---|
| `input.handshake_id` | string | Yes | Handshake to verify |
| `input.nonce` | string | Yes | Nonce of the binding |
| `input.action_hash` | string | Yes | Hash of the action the handshake is about |
| `input.policy_hash` | string | Yes | Hash of the policy at initiation |
| `input.payload` | object | Yes | Payload the handshake was started with. It is hashed here, never taken as a hash |

**Aggregate type**: `handshake`
**Handler**: `_handleVerifyHandshake(command)` (lazy-loaded from `lib/handshake/verify.js`)
**Success response**: Verification result with consumed binding
**Error codes**: `VALIDATION_ERROR` (400)
**Once**: Every outcome closes the handshake. A missing or wrong value leads to `rejected`.
**Replay prevention**: Sets `consumed_at` on the binding. The `consumed_at IS NULL` filter prevents double consumption.
**Policy enforcement**: Re-loads and re-hashes the policy at verification time. Rejects if hash differs from initiation (`policy_hash_mismatch`).

---

### `revoke_handshake`

Revoke an active handshake.

| Field | Type | Required | Description |
|---|---|---|---|
| `input.handshake_id` | string | Yes | Handshake to revoke |
| `input.reason` | string | Yes | Reason for revocation |

**Aggregate type**: `handshake`
**Handler**: `_handleRevokeHandshake(command)` (lazy-loaded from `lib/handshake/finalize.js`)
**Success response**: Revocation result
**Error codes**: `VALIDATION_ERROR` (400)

## Pipeline Stages (All Commands)

Every command passes through these stages in `protocolWrite()`:

1. `assertInvariants(command)` -- verify command has a known type and valid structure
2. `VALIDATORS[command.type](command)` -- type-specific input validation
3. `resolveAuthority(command)` -- normalize actor identity to `{ id, role, source }`
4. `checkAbuse()` -- abuse detection (for `file_dispute` and `file_report` only)
5. `computeIdempotencyKey()` -- for a command that may be cached (see [Idempotency](#idempotency)): SHA-256 of `type:actor:JSON(input)`, checked against a 10-minute TTL cache
6. `HANDLERS[command.type](command)` -- delegate to canonical function
7. `buildProtocolEvent()` -- construct append-only event record
8. `appendProtocolEvent()` -- persist to `protocol_events`. If this fails, the command fails, and the error says whether the change may have been made (see [Event Persistence Failures](ERRORS.md#event-persistence-failures)). For `issue_commit`, steps 7 and 8 run inside step 6, before the commit is stored. For `initiate_handshake`, `add_presentation` and `verify_handshake`, the database function of step 6 writes the event with the change
9. `setIdempotencyCache()` -- cache result for dedup, for the same commands as step 5
10. `emitTelemetry()` -- structured observability log (fire-and-forget)
11. Return result projection

## Idempotency

Idempotency key: `SHA-256(command.type + ":" + actor + ":" + JSON.stringify(input))`

`IDEMPOTENT_COMMANDS` in `lib/protocol-write.ts` lists the commands that may be cached. If one of them is submitted to the same server again within 10 minutes, the cached result is returned with `_idempotent: true` appended. No duplicate event is created.

Every other command runs on every call, because its answer depends on the current state:

- `verify_commit` and `verify_handshake`: a commit or handshake may have been revoked, used or expired since the last check.
- `issue_commit`: every request is evaluated again and gets its own commit, also through `/api/trust/gate`. A commit that nobody uses ends by itself, within 15 minutes.
- `signoff_consume` and `consume_handshake_binding`: a repeated one-time use must be refused.
- `submit_receipt`, `submit_auto_receipt`, and `initiate_handshake` with an `idempotency_key`: the database keeps the key of the first request. A repeat finds what that request made and returns it, on any server and at any time. It does not count against the daily limit of receipts. Without an `idempotency_key`, every request opens a handshake of its own.
- `add_presentation`, `file_dispute`, `signoff_challenge_issue` and `signoff_attest`: while the result of the first request stands, a repeat is answered with 409. Once a dispute was withdrawn, the same request opens a new one. Once a signoff was denied, the action needs a new handshake.

A new command is not cached until it is added to the list.

## What Is Recorded

Every write is recorded as its own event, with a random UUID as its `idempotency_key`. An identical command therefore also works on another server and after 10 minutes. Decimal amounts are recorded as they are. An input that has no canonical form (see `canonicalizeFinite()` in `lib/canonical-json.ts`) could not be recorded, so it is refused with 400 before anything changes.

`verify_commit`, `verify_handshake` and `signoff_challenge_view` are checks. They are answered live on every call, and the log keeps one event for each answer and hour:

- The `idempotency_key` is SHA-256 over the command, the actor, the aggregate, the answer and the UTC hour. The database ignores a second event with the same key. A changed answer, another actor or a new hour is a new event.
- The event holds the answer: the status or outcome and the reasons. It never holds what the caller sent along, such as the payload and the nonce of a handshake check.
- If the event log cannot be written, the check is not answered.

Three kinds of run record nothing: a check of an unknown commit, a repeated request that finds the earlier receipt or handshake, and a scheduled run that finds nothing to change.
