<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## 0.2.0 (2026-12-31)

- Depend on `@emilia-protocol/require-receipt` `^0.10.0`. Publish it first.

### Breaking: a receipt that names an audience counts only for that audience

Takes effect with `@emilia-protocol/require-receipt` 0.10.0.

- `createLangGraphApprovalAdapter` takes the option `audience`: the value, or a list of the values, that name
  you in receipts. A receipt that says for whom it is, in its signed member `audience`,
  resumes the graph only when the option has exactly that value. Otherwise it is refused as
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
  receipt that says so resumes the action only when it records that the approval was given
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

- An assurance level must be spelled exactly. `createLangGraphApprovalAdapter` throws when
  `assuranceClass` is given but is not `software`, `class_a` or `quorum`
  (`assurance_class_unknown`). Until now any other spelling, such as `Class-A`,
  was read as `software`, so a receipt that no person approved was accepted.
- `assurance_class`, the snake_case spelling of the option, was ignored here and
  is now honoured. Giving both with different levels throws
  (`assurance_class_conflict`).
- What to change: if your program now stops at start-up with one of these
  reasons, correct the option. Leaving it out still means `software`.

### Fixed

- The README example resumes the graph with `command: { resume: [...] }`. It used
  `input`, which starts the graph again instead of resuming it, after the receipt
  had been used up. If you copied the example, change that line.

## 0.1.4 (2026-12-24)

- Use `@emilia-protocol/require-receipt` 0.9.1 or a compatible patch to check approval against the exact action. The unpublished 0.1.3 candidate had the same change. Its release tag remains unchanged.

## 0.1.2 (2026-09-13)

- Prepare the first npm publication from the updated release source. The 0.1.1 bootstrap did not complete; its source tag remains unchanged. Adapter behavior is unchanged.

## 0.1.1 (2026-08-30)

- Reissue the first public LangGraph adapter candidate from current protected
  source after the immutable 0.1.0 tag failed registry authorization.
- Advance the exact-action receipt boundary to `require-receipt` 0.8.1.
