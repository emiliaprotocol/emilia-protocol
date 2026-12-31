<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## 0.6.0 (2026-12-31)

Includes the change listed under 0.5.6, which was not published.

- Pin `@emilia-protocol/require-receipt` 0.10.0. Publish it first.
- The optional peer `@emilia-protocol/verify` may now be 9.x.

- `/receipt`: `requestSignoff` sends `approver_id`, the person who has to decide. The
  service has required it since 2026-06-23, and the function dropped it.
- `/receipt`: `approveSignoff` and `rejectSignoff` take `approved_action_hash`, the
  `action_hash` of the receipt, and throw without it. The service refused every
  decision that did not name it.
- Correct the README: the approver signs on their own device. The service does not take
  an API key in its place when a receipt requires Class A.

### Breaking: a receipt that names an audience counts only for that audience

Takes effect with `@emilia-protocol/require-receipt` 0.10.0, which this version
pins.

- `requireReceiptForOpenAITool` and `runToolCalls` take the option `audience`: the value, or a list of the values, that name
  you in receipts. A receipt that says for whom it is, in its signed member `audience`,
  runs a tool only when the option has exactly that value. Otherwise it is refused as
  `audience_mismatch`, or as `audience_unpinned` when the option is not set. A receipt that
  names nobody is accepted as before, until the option is set: then it is `audience_missing`.
- **What to change if you trust the key of the EMILIA hosted service: set `audience` to
  your own value, `ep:org:<organization id>:<environment>`.** Until you do, every receipt
  of the hosted service is refused as `audience_unpinned`.
- If your issuer signs only for you and its receipts name no audience, change nothing.
- An `audience` that names nobody, such as an empty string, throws before a call can arrive
  (`audience_option_invalid`).

### Breaking: `allow_with_signoff` needs its approval

This version needs `@emilia-protocol/require-receipt` 0.10.0, which it pins.

- `allow_with_signoff` says that a person has to sign off, not that they did. A
  receipt that says so runs the tool only when it records that the approval was given
  (`authorization.status` is `approved` or `approved_pending_consume`, or an
  embedded signoff's decision is `approved`), or carries a Class-A approval that
  verifies against your `approverKeys`. Otherwise it is refused as
  `approval_not_recorded`.
- At every level a receipt that records its approval as open or refused
  (`approval_not_granted`), or as already used (`approval_already_consumed`), is
  refused.
- What to change: have your issuer record the approval once it was given, as the
  hosted EMILIA issuer does. `allowUnrecordedApproval: true` keeps accepting
  receipts that record none.

### Security

- An assurance level must be spelled exactly. `requireReceiptForOpenAITool` throws when
  `assuranceClass` is given but is not `software`, `class_a` or `quorum`
  (`assurance_class_unknown`). Until now any other spelling, such as `Class-A`,
  was read as `software`, so a receipt that no person approved was accepted.
- `assurance_class`, the snake_case spelling of the option, was ignored here and
  is now honoured. Giving both with different levels throws
  (`assurance_class_conflict`).
- What to change: if your program now stops at start-up with one of these
  reasons, correct the option. Leaving it out still means `software`.
- `runToolCalls` rejects before it runs any tool when its options name an unknown
  level.

## 0.5.6 (unpublished)

- Refuse every redirect from the hosted gate and the `/receipt` endpoints.
  `guardAction` denies with reason `redirect_refused`, so `withGuard` does not run
  the tool. The `/receipt` functions throw, naming the host the redirect points
  to. Set `gateUrl` or `base` to the address that serves the API.

## 0.5.5

- Security: pin `@emilia-protocol/require-receipt` 0.9.2, which checks the type
  and encoding of unsigned receipt fields before it decodes them. A signature
  that is not canonical unpadded base64url is now refused. Publish
  require-receipt 0.9.2 first.

## 0.5.4

- Security: pin `@emilia-protocol/require-receipt` 0.9.1, which credits an
  embedded human approval only to the exact action it approved, only inside its
  signed validity window, and only once. Publish require-receipt 0.9.1 first.

## 0.5.3 (2026-10-06)

- Pin the 0.9.0 `@emilia-protocol/require-receipt` executor-action
  boundary so new installs cannot silently retain the obsolete `caid:`
  selector behavior while claiming current `canactid:` support.
- Retain optional offline receipt verification across Verify 3.21.x through
  Verify 8.x. This compatibility release does not reinterpret historical
  receipts or change the guard's configured enforcement boundary.

## 0.5.2 (2026-10-04)

- Expand the optional verifier peer to include 5.x, 6.x, and 7.x alongside
  the existing 3.21.x and 4.x lines, allowing installation with Gate 0.29.0
  and its Verify 7.0.0 dependency without bypassing peer checks.
- Exercise signed and tampered receipts, forged signatures, wrong trust keys,
  exact tool arguments, replay refusal, and duplicate JSON with the packed
  Verify 7.0.0 candidate installed in a blank consumer.
- The optional offline client calls the unchanged root `verifyReceipt()` API.
  This compatibility update does not reinterpret historical AEC replay records,
  add AEC evaluation to the guard, or widen its configured enforcement boundary.

## 0.5.1 (2026-09-13)

- Allow the optional verifier peer to use either 3.21.x or 4.x. Receipt
  verification remains compatible; this lets the guard install alongside
  Gate 0.25.0 without ignoring peer-dependency checks.
- Test valid and tampered signed receipts through the optional verifier API.

## 0.5.0 (2026-08-30)

### Security

- Bind the action to the tool name and the exact executing arguments
  unconditionally, matching the LangChain and OpenAI-Agents adapters. The
  documented simple form `action: 'payment.release'` was NOT argument-bound, so
  one receipt for that action authorized ANY arguments: a receipt approved for
  $100 to one account executed $9,999,999 to another. `actionFor` may now only
  refine the base action type; it cannot replace or disable the digest.
- Hash the arguments that actually execute. The guard previously hashed the
  snapshot including the `__ep` receipt envelope while executing the stripped
  arguments, so the digest covered something other than the effect.
- Accept an explicit `toolName` and bind the model-supplied tool name inside
  `runToolCalls`, so the digest does not move with a local (or minified)
  function identifier.

### Changed

- Advance the executor-action boundary to the current `require-receipt` line
  and publish the Node type-resolution metadata used by the verified build.
- Rebaseline the optional offline verifier peer on
  `@emilia-protocol/verify` `^3.21.0`.
