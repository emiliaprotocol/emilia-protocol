# EMILIA Protocol -- Error Reference

## Standard Error Format

All EP API errors use RFC 7807 Problem Details, produced by `epProblem()` in `lib/errors.js`.

```json
{
  "type": "https://emiliaprotocol.ai/errors/{code}",
  "title": "Human Readable Code",
  "status": 400,
  "detail": "Specific description of what went wrong"
}
```

| Field | Type | Description |
|---|---|---|
| `type` | string | URI identifying the error type. Pattern: `https://emiliaprotocol.ai/errors/{code}` |
| `title` | string | Human-readable error code (auto-generated from `code` by replacing underscores and capitalizing) |
| `status` | number | HTTP status code |
| `detail` | string | Specific description of this error instance |

Additional fields may be present in the `extras` object (e.g., `details` for conflict errors).

## Error Codes by Category

### Authentication Errors (401)

| Code | Detail | Cause |
|---|---|---|
| `unauthorized` | Missing or invalid API key. Use: Authorization: Bearer ep_live_... | No `Authorization` header, or header does not start with `Bearer ep_` |
| `missing_key` | Missing or invalid API key | Same as above (returned by `authenticateRequest`) |
| `key_not_found` | API key not found | The SHA-256 hash of the provided key does not match any record in `api_keys` |

### Authorization Errors (403)

| Code | Detail | Cause |
|---|---|---|
| `forbidden` | {reason} | The authenticated entity lacks permission for the requested action |
| `key_revoked` | API key revoked | The API key exists but has `revoked_at` set. The entity must obtain a new key |
| `entity_inactive` | Entity is inactive or suspended | The entity linked to the API key has `status` other than `active` |

### Validation Errors (400)

| Code | Detail | Cause |
|---|---|---|
| `bad_request` | {reason} | Generic validation failure. The `detail` field describes what is wrong |
| `VALIDATION_ERROR` | {field} is required | A required field is missing from the command input. Thrown by command-specific validators in `protocolWrite()` |
| `INVARIANT_VIOLATION` | command.type is required / command.input must be an object | Protocol-level structural invariant violated |
| `UNKNOWN_COMMAND_TYPE` | Unknown command type: "{type}" | The `command.type` is not one of the 17 valid COMMAND_TYPES |

### Not Found Errors (404)

| Code | Detail | Cause |
|---|---|---|
| `not_found` | {what} not found | The requested entity, receipt, dispute, commit, or handshake does not exist |

### Conflict Errors (409)

| Code | Detail | Cause |
|---|---|---|
| `conflict` | {reason} | The operation conflicts with existing state (e.g., duplicate entity registration, receipt already confirmed) |

### Rate Limiting Errors (429)

| Code | Detail | Cause |
|---|---|---|
| `rate_limited` | Rate limit exceeded. Try again later. | The entity or IP has exceeded the rate limit for this endpoint category |
| `ABUSE_DETECTED` | Action blocked by abuse detection: {pattern} | The abuse detection layer in `protocolWrite()` blocked the action. Patterns: `repeated_identical_reports`, `ip_report_flooding`, `dispute_flooding`. Each limits what the filer itself sent within a day |

Rate limit responses include headers:
```
X-RateLimit-Limit: {max requests in window}
X-RateLimit-Remaining: 0
X-RateLimit-Reset: {seconds until window resets}
Retry-After: {seconds until window resets}
```

### Gone Errors (410)

| Code | Detail | Cause |
|---|---|---|
| `gone` | {reason} | The resource existed but has been permanently removed or expired |

### Internal Errors (500)

| Code | Detail | Cause |
|---|---|---|
| `internal_error` | Internal server error | Unhandled server error. No details exposed to prevent information leakage |
| `malformed_key_record` | Internal error during authentication | The API key record in the database is missing or has an invalid `entity_id` |

### Service Unavailable (503)

| Code | Detail | Cause |
|---|---|---|
| `auth_service_unavailable` | Authentication service unavailable | Database error during API key lookup or entity lookup. Returned by every endpoint that checks an API key, Cloud keys included, instead of masquerading as "invalid key" |
| `rate_limit_unavailable` | Service temporarily unavailable -- rate limiting backend offline | The store that counts requests (Upstash Redis, or Postgres with `EP_RATE_LIMIT_BACKEND=postgres`) is unreachable, and this endpoint's rate limit category in `middleware.ts` is fail-closed (`FAIL_CLOSED_CATEGORIES` in `lib/rate-limit.ts`; this covers almost every write route). The response body is `{"error":"Service temporarily unavailable — rate limiting backend offline","retry_after":60}` and does not contain this code. If production has no such store, the response is `429` instead |
| `trust_evaluation_unavailable` | Trust evaluation is temporarily unavailable. Try again later. | Database error while reading an entity, its receipts, disputes or history. Returned by the trust, commit issuance, needs claim and badge (JSON) endpoints instead of masquerading as "entity not found" |
| `need_lookup_failed`, `need_claim_failed` | The request could not be completed due to a server-side error. | Database error while reading or claiming a need. Returned instead of masquerading as "need not found" or "already claimed" |
| `receipt_lookup_failed`, `anchor_lookup_failed`, `issuer_lookup_failed`, `entity_lookup_failed`, `dispute_lookup_failed`, `commit_lookup_failed`, `rating_lookup_failed`, `handshake_party_lookup_failed`, `handshake_lookup_failed`, `signoff_dashboard_query_failed`, `delegation_lookup_failed`, `principal_lookup_failed`, `lineage_lookup_failed`, `keys_lookup_failed` | Says that the record could not be looked up, without database detail | Database error while reading the named record. Returned instead of masquerading as "not found", "not a party" or an empty result. The dispute, appeal and report endpoints answer `503` under their own code (`dispute_filing_failed`, `appeal_failed`, `report_failed`, `resolution_failed`, `appeal_resolution_failed`), and reading or listing handshakes answers `503` with `EP-9002`. Responding to, resolving and withdrawing a dispute and resolving an appeal also answer `503` when the database does not confirm the change. An id that the database refuses as malformed is answered as "not found" or `400`, never `503` |
| `tenant_membership_unavailable` | Tenant membership could not be verified | Database error while reading the caller's role in a tenant. Returned instead of masquerading as "not an admin" |
| `not_ready` | `{"status":"not_ready"}` | `/api/health` could not prove every production readiness dependency. The response intentionally omits dependency details. |

## Protocol Write Errors

These errors are thrown (not returned as HTTP responses) by `protocolWrite()` and its pipeline. Route handlers catch them and convert to HTTP responses.

### ProtocolWriteError (from `lib/protocol-write.js`)

| Code | Status | Cause |
|---|---|---|
| `VALIDATION_ERROR` | 400 | Command input fails type-specific validation, or contains a value that cannot be recorded exactly, such as a whole number above 2^53. The message names the field |
| `INVARIANT_VIOLATION` | 400 | Protocol-level structural invariant violated |
| `UNKNOWN_COMMAND_TYPE` | 400 | Command type is not in COMMAND_TYPES |
| `ABUSE_DETECTED` | 429 | Abuse detection blocked the action |
| `NO_HANDLER` | 500 | No handler registered for this command type (should never occur if invariant check passes) |
| `EVENT_PERSISTENCE_FAILED` | 500 | The event could not be written to `protocol_events`. The command fails. The change may have been made all the same (see [Event Persistence Failures](#event-persistence-failures)) |

### ProtocolWriteError (from `lib/errors.js`)

| Code | Status | Cause |
|---|---|---|
| `PROTOCOL_WRITE_FAILED` | 500 | Generic trust-bearing write failure. Covers receipt creation, commit storage, dispute filing/resolution |

### TrustEvaluationError (from `lib/errors.js`)

| Code | Status | Cause |
|---|---|---|
| `TRUST_EVALUATION_FAILED` | 500 | Trust evaluation failed in a context where it must not be skipped (commit issuance, policy gating) |
| `ENTITY_LOOKUP_FAILED`, `RECEIPTS_LOOKUP_FAILED`, `DISPUTES_LOOKUP_FAILED`, `ESTABLISHMENT_LOOKUP_FAILED`, `CONTINUITY_LOOKUP_FAILED`, `ADJUDICATION_LOOKUP_FAILED`, `PROOF_LOOKUP_FAILED` | 503 | A query the evaluation rests on failed. Routes answer `trust_evaluation_unavailable`; the log line carries the code and the reason |

## Write Discipline Violations

These are runtime errors thrown by the write guard (`lib/write-guard.js`). They indicate a code defect where a route handler attempted to directly mutate a trust table.

**Error message pattern**:
```
WRITE_DISCIPLINE_VIOLATION: Direct {operation}() on trust table "{table}" is forbidden.
All trust-bearing writes MUST go through protocolWrite().
This is a runtime enforcement -- not a convention.
```

**Operations blocked**: `insert`, `update`, `upsert`, `delete`

**Tables protected** (from `lib/write-guard.js`):
- `receipts`, `commits`, `disputes`, `trust_reports`
- `protocol_events`
- `handshakes`, `handshake_parties`, `handshake_presentations`
- `handshake_bindings`, `handshake_results`, `handshake_policies`
- `handshake_events`, `handshake_consumptions`

Any occurrence of this error in production logs is an **S1 incident**.

## Binding Invariant Violations

These errors occur during handshake operations when replay prevention or policy binding invariants are violated.

| Error | Cause |
|---|---|
| `binding_expired` | Binding TTL exceeded. TTL is clamped to [60s, 1800s]. Evaluated using the **DB server clock** (`now()`) inside the `verify_handshake_writes` RPC — immune to client clock skew |
| `binding_already_consumed` | Binding's `consumed_at` is already set. One-time use enforced via `SELECT ... FOR UPDATE` inside the verify RPC to prevent race conditions |
| `missing_binding` | No binding row found for the given handshake — binding was never created or was deleted |
| `nonce_required` | The binding has a stored nonce but none was provided at verification time. Prevents nonce-omission bypass: callers must always supply the nonce when the binding was issued with one |
| `nonce_mismatch` | A nonce was provided but does not match the stored binding nonce |
| `missing_nonce` | The binding itself has no nonce field — the binding was created without a nonce (distinct from `nonce_required`) |
| `payload_hash_required` | The binding has a stored `payload_hash` but none was provided at verification time. Symmetric with `nonce_required` |
| `payload_hash_mismatch` | A payload hash was provided but does not match the stored binding hash |
| `policy_hash_mismatch` | Policy rules hash at verification time differs from hash at initiation time. Policy changed during the handshake |
| `policy_version_pin_mismatch` | The policy version number recorded at handshake creation no longer matches the current live version. Distinct from `policy_hash_mismatch` — catches cases where version incremented but hash was not yet updated |
| `policy_not_found` | Policy referenced by `policy_id` does not exist |
| `policy_load_failed` | Database error while loading policy |

## Issuer Authority Errors

The application checks the issuer authority of a handshake presentation, and the database checks it again as it writes the presentation. What the database does not confirm is stored with `verified=false` and one of these values in `issuer_status`. No trust is granted.

| `issuer_status` | Cause | Alert Level |
|---|---|---|
| `authority_not_active_at_write` | The authority was revoked, expired, not yet valid, not active or not Ed25519 | **S2** |
| `authority_key_changed_at_write` | The authority's public key is not the one the application checked the proof with | **S2** |
| `authority_identity_mismatch_at_write` | No authority with that ID and key ID existed | **S2** |
| `issuer_proof_incomplete_at_write` | The application reported a verified issuer without a complete proof | **S2** |

The first three mean that the authority changed between the two checks, or that the two disagree about it. The last one is a defect in the application.

## EP-IX Continuity Errors

These errors occur during EP-IX identity continuity claim operations.

| Error | Cause |
|---|---|
| `challenge_rate_limit` | The claim already has the maximum number of open challenges (5). No new challenges can be opened until existing ones are resolved |
| `self_contest_not_allowed` | The challenger controls the entity that filed the continuity claim. Self-contest is blocked at the principal level and at the ownership graph level (entities table lookup) |
| `claim_frozen` | The claim is in `frozen_pending_dispute` state. Direct resolution is blocked until the dispute is adjudicated and the claim is unfrozen |
| `claim_already_terminal` | The claim is in a terminal state (`approved_full`, `approved_partial`, `rejected`, `expired`, `withdrawn`) — no further transitions are permitted |

## Event Persistence Failures

No command succeeds without its event. When `appendProtocolEvent()` fails, the error message follows this pattern:

```
EVENT_WRITE_REQUIRED: The event of {command_type} for {aggregate_type}/{aggregate_id}
could not be recorded. {what that means}
```

The last sentence says what became of the change:

- `The check was not answered.` Ask again.
- `Nothing was changed.` Send the request again.
- `The change may have been made. Look it up before you try again: GET /api/commit/{id}` (or the path of the receipt, dispute or handshake). Most commands store the change before its event, so the change may stand although the request failed.

## Dispute State Machine Errors

Invalid state transitions are rejected by `validateTransition()` in `lib/procedural-justice.js`.

**Valid dispute states and transitions**:

| Current State | Valid Transitions |
|---|---|
| `open` | `under_review`, `withdrawn` |
| `under_review` | `upheld`, `reversed`, `dismissed`, `appealed` |
| `upheld` | `appealed` |
| `reversed` | `appealed` |
| `dismissed` | `appealed` |
| `appealed` | `appeal_upheld`, `appeal_reversed`, `appeal_dismissed` |
| `appeal_upheld` | (terminal) |
| `appeal_reversed` | (terminal) |
| `appeal_dismissed` | (terminal) |
| `withdrawn` | (terminal) |

Invalid transition error: `Invalid transition: '{current}' -> '{target}'. Valid: {valid_transitions}`
Terminal state error: `State '{state}' is terminal -- no transitions allowed`
