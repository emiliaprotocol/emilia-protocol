# EMILIA Protocol -- Event Model

## Ordering Principle

**A state change must not exist without its event.** Two ways ensure that:

1. **One transaction.** Handshakes and sign-offs write the change and its event in one database function. Either both exist or neither does.
2. **Event first.** The event is written before the change, as `issue_commit` does. If it fails, nothing changes. If the change fails afterwards, the event log shows an attempt that can be retried. The event log is then a superset of the actual changes, never a subset.

**Where it is not ensured yet:** for receipts, revoked commits, disputes, reports and scheduled expirations, the canonical function stores the change first, and `protocolWrite()` appends the event afterwards. A revoked handshake and a sign-off get their row in `protocol_events` the same way, besides the one in `handshake_events` or `signoff_events`. If that fails, the request fails with `EVENT_PERSISTENCE_FAILED`, but the change stays without that event. The error says that the change may have been made and where to look it up. New code must use one of the two ways above.

## Two Event Systems

### `protocol_events` Table

Written by `appendProtocolEvent()` inside `protocolWrite()`. Covers all 17 command types across all aggregate types.

#### Fields

| Field | Type | Description |
|---|---|---|
| `event_id` | UUID | `crypto.randomUUID()` |
| `aggregate_type` | string | `receipt`, `commit`, `dispute`, `report`, `handshake`, `signoff`, `continuity`, or `eye` |
| `aggregate_id` | string | The entity's primary key for this aggregate |
| `command_type` | string | The command that produced this event (one of 17 COMMAND_TYPES) |
| `parent_event_hash` | string | Hash of previous event for this aggregate (reserved for event chaining) |
| `payload_hash` | string | `SHA-256(JSON.stringify(payload, sorted_keys))` |
| `actor_authority_id` | string | Resolved actor ID from command |
| `idempotency_key` | string | A random UUID for a write. For a check, SHA-256 over command, actor, aggregate, answer and UTC hour, so that the same answer is one event per hour (see [What Is Recorded](../api/COMMANDS.md#what-is-recorded)) |
| `created_at` | ISO 8601 string | Timestamp of event creation |

#### Persistence Guarantee

No command succeeds without its event. `appendProtocolEvent()` throws `ProtocolWriteError` with code `EVENT_PERSISTENCE_FAILED` if the insert fails. The error message:

```
EVENT_WRITE_REQUIRED: The event of {command_type} for {aggregate_type}/{aggregate_id}
could not be recorded. {what that means}
```

| The event is about | What that means |
|---|---|
| An answer: `verify_commit`, `verify_handshake`, `signoff_challenge_view` | `The check was not answered.` |
| A change to come: `issue_commit` | `Nothing was changed.` |
| A change that was made: every other command | `The change may have been made. Look it up before you try again: GET /api/commit/{id}`, or the path of the receipt, dispute or handshake |

The error of the database is in the server log and in `cause`, not in the message.

### `handshake_events` Table

Written by the database functions that change a handshake, in the same transaction. Provides a handshake-specific audit trail separate from the general protocol event log.

#### Fields

| Field | Type | Description |
|---|---|---|
| `event_id` | UUID | `crypto.randomUUID()` |
| `handshake_id` | UUID | The handshake this event belongs to |
| `event_type` | string | Lifecycle event type (see below) |
| `actor_entity_ref` | string | Resolved actor entity reference |
| `detail` | JSON | Event-specific metadata |
| `created_at` | ISO 8601 string | Timestamp |

#### Event Types

The database functions write these event_type values:

```
handshake_created      -- create_handshake_atomic
presentation_added     -- present_handshake_writes
status_changed         -- present_handshake_writes (initiated -> pending_verification)
handshake_verified     -- verify_handshake_writes (on accepted outcome)
handshake_rejected     -- verify_handshake_writes (on rejected or partial outcome)
handshake_expired      -- verify_handshake_writes (on expired outcome)
revoked                -- revoke_handshake_atomic
```

## Append-Only Enforcement

Both `protocol_events` and `handshake_events` tables are append-only. Database triggers prevent `UPDATE` and `DELETE` operations on these tables. Only `INSERT` is permitted.

This ensures:
- Events cannot be retroactively altered.
- The event log is an immutable history of the recorded state transitions.
- Any state can be reconstructed by replaying events in order.

## `recordHandshakeEvent()` (Legacy API)

The `recordHandshakeEvent()` function in `lib/handshake/events.js` is the original event recording API. It:

- Validates `event_type` against `HANDSHAKE_EVENT_TYPES`.
- Generates an idempotency key: `SHA-256(handshake_id + event_type + actor_id)`.
- Checks for existing events with the same idempotency key (dedup).
- Inserts if no duplicate exists.
- Throws `HandshakeEventError` on failure.

This function accepts a Supabase client as its first argument (dependency injection). No command uses it: a new state transition writes its event in the database function that makes the change.

## Reconstruction Principle

The event log is the source of truth. Given the complete event history for an aggregate, the current state can be reconstructed by replaying events in `created_at` order.

For protocol events, each event records the `command_type` and `payload_hash`, allowing full reconstruction of what command produced what state change.

For handshake events, the `detail` JSON captures the context of each transition (e.g., `{ from: 'initiated', to: 'pending_verification', trigger: 'presentation_added' }`), enabling precise state replay.

The `parent_event_hash` field in `protocol_events` is reserved for future event chaining, which will enable cryptographic verification of event ordering (currently set to `null`).
