# Changelog

## Unreleased

- `GuardedTool` and `guard_smolagents_tool` take `audience`: the value, or a list of the
  values, that name you in receipts. One issuer key can sign for many customers. A receipt
  that says for whom it is runs a tool only when `audience` has exactly that value
  (`audience_mismatch`, `audience_unpinned`), and once it is set a receipt that names nobody
  is refused (`audience_missing`).
- **What to change if you trust the key of the EMILIA hosted service: pass `audience` with
  your own value, `ep:org:<organization id>:<environment>`.** If your issuer names no
  audience, change nothing.
- Needs the `emilia-crewai` release that carries the same rule. Raise the dependency before
  you publish this one.

## 0.1.1 (2026-09-05)

- Require `emilia-crewai>=0.3.5,<0.4` and `emilia-verify>=2.8.5,<3` for the
  corrected Python release chain. Adapter behavior is unchanged from 0.1.0.
- Use a fresh release version; the existing 0.1.0 source tag stays immutable.

## 0.1.0 (2026-09-05)

- Add the exact-action receipt wrapper for synchronous smolagents tools,
  including a final freshness check after tool setup and a synthetic refund demo.
- Source tagged, but not uploaded to PyPI before the dependency packaging fix.
