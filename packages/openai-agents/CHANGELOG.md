<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## Unreleased

### Security

- An assurance level must be spelled exactly. `requireReceiptForOpenAIAgent` throws when
  `assuranceClass` is given but is not `software`, `class_a` or `quorum`
  (`assurance_class_unknown`). Until now any other spelling, such as `Class-A`,
  was read as `software`, so a receipt that no person approved was accepted.
- `assurance_class`, the snake_case spelling of the option, was ignored here and
  is now honoured. Giving both with different levels throws
  (`assurance_class_conflict`).
- What to change: if your program now stops at start-up with one of these
  reasons, correct the option. Leaving it out still means `software`.
- A caller-supplied `opts.action` can no longer override the derived,
  argument-bound action. `action` was not destructured out of `opts` and the
  gate options were spread AFTER it, so one receipt for an arbitrary caller
  string approved every tool and every argument set while the returned decision
  still reported the derived action. `action` is now discarded and the gate
  options are spread first, matching `packages/langgraph`.

## 0.3.1 (2026-08-30)

- Publish the Node type-resolution metadata already used by the verified build
  and advance the receipt-boundary dependency floor.
