# Changelog

## 0.4.0 (2026-12-31)

### Dependencies

- Require `emilia-verify>=2.10.0`, which refuses documents that earlier releases
  accepted. Publish it first.

### Breaking: `allow_with_signoff` needs its approval

This changes a default, so this release is 0.4.0. `emilia-smolagents` 0.1.1 depends
on `<0.4` and does not move to it on its own.

- The gate accepted a receipt that says `allow_with_signoff` on the issuer's word,
  even when the same signed payload recorded that the approval was open or
  refused. The payload must now record that the approval was given. Otherwise the
  receipt is refused as `approval_not_recorded`, `approval_not_granted`, or
  `assurance_decision_not_approved` for an embedded signoff.
- A receipt that records its approval as already used (`authorization.status` is
  `consumed`) is refused as `approval_already_consumed` at every level. No option
  waives that.
- This mirrors `verifyEmiliaReceipt` in `packages/require-receipt`, with one
  difference: at the `software` level the JavaScript gate also accepts an approval
  that its own assurance check proves. Here `verify_assurance` is asked only at
  `class_a` and `quorum`.
- `allow_unrecorded_approval=True` on `ReceiptGate`, `require_receipt` and
  `guard_crewai_tool` keeps accepting receipts that record no approval. It does not
  waive a recorded refusal. `GuardedTool` in `emilia-smolagents` does not take the
  option yet.
- Unchanged: a receipt that records nothing and says `allow`, or is judged above
  the software tier. There `verify_assurance` decides.

### Breaking: a receipt that names an audience counts only for that audience

- `ReceiptGate`, `require_receipt` and `guard_crewai_tool` take `audience`: the value, or a
  list of the values, that name you in receipts. One issuer key can sign for many
  customers. A receipt that says for whom it is, in its signed member `audience`, is
  accepted only when `audience` has exactly that value. Otherwise it is refused as
  `audience_mismatch`, or as `audience_unpinned` when none is set. A receipt that names
  nobody is accepted as before, until `audience` is set: then it is `audience_missing`.
  The rules and the answers are those of `@emilia-protocol/require-receipt`.
- **What to change if you trust the key of the EMILIA hosted service: pass `audience` with
  your own value, `ep:org:<organization id>:<environment>`.** Until you do, every receipt of
  the hosted service is refused as `audience_unpinned`.
- If your issuer signs only for you and its receipts name no audience, change nothing.
- An `audience` that names nobody raises `ValueError` when the gate is built
  (`audience_option_invalid`).

### Security

- `guard_crewai_tool` guards a tool on every way CrewAI starts it: `run`, `arun`,
  `invoke`, `ainvoke`, `_run`, `_arun` and the tool's function. It used to guard
  `_run` only. CrewAI starts a tool made with `@tool`, and a `CrewStructuredTool`,
  through its function, so such a tool ran without a receipt although it looked
  guarded. An `_arun` of its own was not guarded either.
- Each call needs one receipt, also when `_arun` hands its work to `_run`.
- `guard_crewai_tool` raises `TypeError` when a tool has a way to run that it cannot
  cover: its own `run`, `arun`, `invoke`, `ainvoke` or `to_structured_tool`, a
  generator, or a tool of another framework.
- An unknown `assurance_class` still raises `ValueError` when the gate is built; the
  message now names the reason `assurance_class_unknown`.
- `ReceiptGate` refuses a call when its `action` function returns no name
  (`action_not_named`).
- `max_age_sec=float("nan")` raises `ValueError` when the gate is built, like every
  other value that is no positive number. It switched the age limit off. `None` still
  means no limit.

### Added

- Asynchronous CrewAI tools can be guarded. `ReceiptGate.arun()` is the asynchronous
  form of `run()`: it verifies, reserves, awaits and commits, and a failed or
  cancelled call has consumed its receipt.

### What to change

- Update if you guard a tool made with `@tool` or a structured tool, and check that it
  is refused without a receipt.
- The receipt for such a tool binds the named arguments of its function, for example
  `{"to": ..., "amount": ...}`. If you minted receipts for the old `_run` guard of
  these tools, which bound `{"args": [...], "kwargs": {...}}`, mint them for the named
  arguments. Receipts for `BaseTool` subclasses do not change.
- Guard a structured tool before you turn it into a `Tool` or hand it to an agent.

## 0.3.5 (2026-09-05)

- Require `emilia-verify>=2.8.5,<3`, including its packaging correction and
  existing security fixes. Gate behavior is unchanged from 0.3.4.
- Use a fresh release version so the existing 0.3.4 source tag stays immutable.

## 0.3.4 (2026-09-05)

### Security

- Recheck receipt validity after blocking assurance and reservation work, before
  invoking the provider. Snapshot signed input so callbacks cannot replace it.
- Reject async and generator tools before reservation. Refuse lazy results from
  synchronous tools while keeping the attempted receipt consumed.
- Return a closed refusal for malformed nested receipt fields instead of raising
  an attribute-access error.
- Enforce a signed `expires_at` as an absolute validity boundary, mirroring
  `verifyEmiliaReceipt` in `packages/require-receipt`. It was never read, so a
  gate built with `max_age_sec=None` accepted a receipt that expired 30 days
  ago, and even under the default age policy a fresh `created_at` with a past
  `expires_at` ran. A present-but-unparseable `expires_at` fails closed.
- Require an explicit affirmative from `verify_assurance`. A bare string return
  was read as "ok, and here is the tier", so a verifier returning a diagnostic
  label, an error code, or an unproven tier passed the assurance check. Only
  `{"ok": True, "tier": ...}` or the literal `True` now authorizes.

### Changed

- Set the supported Python floor to 3.10 so package metadata matches the
  current reproducible build toolchain.
- Require `emilia-verify>=2.8.4,<3` so installation includes the verifier's
  malformed-receipt fixes.

## 0.3.3 (2026-08-02)

- Publish the CrewAI consequence guard with the current verifier dependency.
