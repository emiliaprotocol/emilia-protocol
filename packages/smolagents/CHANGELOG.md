# Changelog

## 0.2.0 (2026-12-31)

Requires `emilia-crewai` 0.4.x, which carries the same two rules, and
`emilia-verify>=2.10.0`. Publish both first.

### Breaking: `allow_with_signoff` needs its approval

- `allow_with_signoff` says that a person has to sign off, not that they did. A receipt that
  says so runs the tool only when its signed payload records that the approval was given:
  `authorization.status` is `approved` or `approved_pending_consume`, or the decision of an
  embedded signoff is `approved`. Otherwise it is refused as `approval_not_recorded`,
  `approval_not_granted`, or `assurance_decision_not_approved` for an embedded signoff.
- A receipt that records its approval as already used (`authorization.status` is `consumed`)
  is refused as `approval_already_consumed` at every level.
- **What to change: have your issuer record the approval once it was given.** The EMILIA
  hosted issuer does. `GuardedTool` and `guard_smolagents_tool` have no option for receipts
  that record none; `allow_unrecorded_approval` belongs to `emilia-crewai`.
- Unchanged: a receipt that says `allow` and asks for no approval. At `class_a` and `quorum`
  no record is needed, because `verify_assurance` decides. A recorded refusal counts there too.

### Breaking: a receipt that names an audience counts only for that audience

- `GuardedTool` and `guard_smolagents_tool` take `audience`: the value, or a list of the
  values, that name you in receipts. One issuer key can sign for many customers. A receipt
  that says for whom it is runs a tool only when `audience` has exactly that value
  (`audience_mismatch`, `audience_unpinned`), and once it is set a receipt that names nobody
  is refused (`audience_missing`).
- **What to change if you trust the key of the EMILIA hosted service: pass `audience` with
  your own value, `ep:org:<organization id>:<environment>`.** If your issuer names no
  audience, change nothing.

## 0.1.1 (2026-09-05)

- Require `emilia-crewai>=0.3.5,<0.4` and `emilia-verify>=2.8.5,<3` for the
  corrected Python release chain. Adapter behavior is unchanged from 0.1.0.
- Use a fresh release version; the existing 0.1.0 source tag stays immutable.

## 0.1.0 (2026-09-05)

- Add the exact-action receipt wrapper for synchronous smolagents tools,
  including a final freshness check after tool setup and a synthetic refund demo.
- Source tagged, but not uploaded to PyPI before the dependency packaging fix.
