<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## Unreleased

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
