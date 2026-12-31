<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes to `@emilia-protocol/mcp-guard` are documented here.

## 0.8.0 (2026-12-31)

- The peer dependency `@emilia-protocol/require-receipt` is now `^0.10.0`. Publish
  it first, and install it when you update.

### A tool that failed is not reported as done

- MCP tools usually answer `isError: true` when they fail and do not throw.
  `withMcpReceiptGuard` took that for a success. With `observedAction` in `receiptParams`
  it reported the action as carried out as approved. Such an answer is no longer reported.
  The caller gets it unchanged.

### Breaking: `allow_with_signoff` needs its approval below Class A

This version needs `@emilia-protocol/require-receipt` 0.10.0, and its peer dependency
says so (`^0.9.1` does not reach it).

- `demandReceipt`, and a tool that sets its tier to `software`, refuse a receipt
  that says `allow_with_signoff` and records no approval
  (`approval_not_recorded`). `verifyOpts.allowUnrecordedApproval: true` keeps the
  old behavior. `withMcpGuard` requires Class A by default and needs no record: the
  approval itself is verified there.
- At every tier a receipt that records its approval as open or refused
  (`approval_not_granted`) or as already used (`approval_already_consumed`) runs no
  tool.

### Breaking: a receipt that names an audience counts only for that audience

Takes effect with `@emilia-protocol/require-receipt` 0.10.0.

- `verifyOpts` of `withMcpGuard` and `demandReceipt` takes the option `audience`: the value, or a list of the values, that name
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

### Security: a policy function's plain `false` no longer marks a tool harmless

- `policy: (name) => /^(release|delete)_/.test(name)`, the shape the README
  showed, answers `false` for every tool its author did not think of. That
  `false` beat `defaultIrreversible: true`, so exactly the unknown tools ran
  without a receipt. Now only the explicit answer `{ irreversible: false }`, or an
  annotation, marks a tool harmless. After a plain `false` the default decides.
- Only the literal `defaultIrreversible: false` lowers the default. `null`, `0`
  or an empty string keep it.
- The README example no longer contains a policy function.
- What to change: if harmless tools are now refused, mark each of them with
  `annotations: { tool_name: { irreversible: false } }`, or let your policy
  return `{ irreversible: false }` for them. If your policy function knows every
  tool your server has, set `defaultIrreversible: false` to keep the old result.

### Security: an assurance level must be spelled exactly

- `withMcpGuard` throws when `verifyOpts` or a tool annotation gives an
  `assuranceClass` (or `assurance_class`) that is not exactly `software`,
  `class_a` or `quorum` (`assurance_class_unknown`), or gives both spellings with
  different levels (`assurance_class_conflict`). Until now any other spelling,
  such as `Class-A`, was read as `software`, so a receipt that no person approved
  was accepted. `demandReceipt` refuses the call with the same reasons.
- What to change: if your server now stops at start-up with one of these
  reasons, correct the option. Leaving it out still means `class_a` for
  `withMcpGuard` and `software` for `demandReceipt`.

## 0.7.1 (2026-12-23)

- Require @emilia-protocol/require-receipt 0.9.1 or a compatible later patch for approval checks.

## 0.7.0 (2026-10-06)

### Added

- Let the credential-owning MCP server attach a recomputed `canactid:` value
  to successful `CallToolResult._meta` under
  `ai.emiliaprotocol/canactid`, without mutating the provider result.

### Security

- Accept only the current `canactid:` grammar from the server-side resolver.
  Legacy `caid:` values, malformed identifiers, conflicting metadata, and
  resolver failures refuse before the protected provider is entered; signed
  historical artifacts remain unchanged and outside this current-issuance API.
- Require the current 0.9.x receipt boundary so the Guard cannot be paired
  with a verifier that still accepts the obsolete `caid:` selector spelling.

## 0.6.1 (2026-10-04)

### Security

- Preserve prototype-named tools such as `__proto__` as own entries in the
  customer-owned gateway's protection map. A protected tool cannot also be
  configured read-only, and its exact receipt requirement remains enforced.
- Enforcement still covers only calls routed through the configured gateway;
  alternate execution paths remain outside this middleware's boundary.

## 0.6.0 (2026-08-30)

### Added

- Export the package runtime version so generated consumers can verify that the
  loaded module is the exact release they pinned.

### Security

- Keep the exact bound execution arguments private from consent, signoff,
  issuer, annotation, and receipt-client callbacks. Each callback receives a
  detached copy and cannot rewrite the object later passed to the tool handler.

## 0.5.0 (2026-08-05)

### Added

- Add a bounded, exact-call MCP loop breaker that returns a truthful local 429
  after the configured identical-call budget, without network or payload mutation.

### Security

- Reuse the shared executor-action binder so MCP, LangChain, CrewAI, and OpenAI
  adapters derive exact call identity from the same canonical contract.

## 0.4.4 (2026-08-02)

### Fixed

- Restore the published package's blank-consumer ESM import by shipping the
  generated runtime companions referenced by the package entry point.
- Exercise the packed package from an empty consumer during the repository
  export gate so a workspace fallback cannot mask a broken npm artifact.

## 0.4.3 (2026-08-01)

### Release

- Supersedes the unpublished `0.4.2` tag on the final protected-main release
  baseline. Package behavior is unchanged.

## 0.4.2 (2026-08-01)

### Added

- A durable, tenant-scoped PostgreSQL provenance-ledger store and packaged
  reference SQL with atomic compare-and-append semantics.

### Security

- Reuse the shared strict JSON canonicalizer so cycles, accessors, symbol
  members, sparse arrays, and non-JSON objects fail closed before digesting.
- Bound the per-process action-gate cache and retain one-time state in the
  shared consumption store, so unique hostile argument sets cannot grow memory
  without limit or erase replay protection through eviction.
- Keep ledger state private behind immutable snapshots, verify durable history
  on startup, and fail closed on malformed or conflicting storage results.
