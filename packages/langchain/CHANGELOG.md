<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## 0.5.0 (2026-12-31)

Includes the change listed under 0.4.3, which was not published.

- Depend on `@emilia-protocol/require-receipt` `^0.10.0`. Publish it first.

### Breaking: a receipt that names an audience counts only for that audience

Takes effect with `@emilia-protocol/require-receipt` 0.10.0.

- `requireReceiptForLangChainTool` and `makeLangChainReceiptGate` take the option `audience`: the value, or a list of the values, that name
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

This version needs `@emilia-protocol/require-receipt` 0.10.0, and depends on it
(`^0.9.1` does not reach it).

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

- An assurance level must be spelled exactly. `requireReceiptForLangChainTool` throws when
  `assuranceClass` is given but is not `software`, `class_a` or `quorum`
  (`assurance_class_unknown`). Until now any other spelling, such as `Class-A`,
  was read as `software`, so a receipt that no person approved was accepted.
- `assurance_class`, the snake_case spelling of the option, was ignored here and
  is now honoured. Giving both with different levels throws
  (`assurance_class_conflict`).
- What to change: if your program now stops at start-up with one of these
  reasons, correct the option. Leaving it out still means `software`.
- Gate EVERY execution entry point, not only `.invoke()`. The Proxy previously
  bound every other function to the raw target, so langchain-core's `.call()`,
  `.batch()` and `.stream()` (which reach the effect through `this.invoke`)
  resolved to the ungated original and ran with no receipt at all. `.call`,
  `.batch`, `.stream`, `.func` and `._call` are now gated explicitly, and every
  other method is bound to the proxy so an internal `this.invoke(...)` also
  lands on the gate. Each entry point runs exactly once per authorized action.
  The legacy `withGuard` proxy refuses on the same entry points.
- Spread caller gate options FIRST so the derived exact action and the
  consumption store are not caller-overridable.

## 0.4.3 (unpublished)

- `guardAction` refuses every redirect from the hosted gate and denies with
  reason `redirect_refused`. Set `gateUrl` to the address that serves the API.

## 0.4.1 (2026-08-30)

- Rebaseline the executor-action boundary on
  `@emilia-protocol/require-receipt` `^0.8.1`.
