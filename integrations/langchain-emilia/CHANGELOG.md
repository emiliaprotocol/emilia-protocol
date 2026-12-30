# Changelog

## Unreleased

- `EmiliaGateClient` takes `audience`, or `EP_RECEIPT_AUDIENCE`: the value, or a list of the
  values, that name you in receipts, `ep:org:<organization id>:<environment>`. When it is
  set, an API key that creates receipts for another organization or environment is refused
  (`audience_mismatch`), and so is a receipt that names nobody (`audience_missing`), before
  anybody is asked to approve.
- What to change: nothing. Without the setting the guard works as before.

## 0.2.2 (2026-09-13)

- Validate standard 2.5 package metadata with Twine 7. This supersedes the
  unpublished 0.2.1 release attempt; runtime behavior is unchanged.

## 0.2.1 (2026-08-30)

- Rebuild the unchanged LangChain guard with the repository's current,
  reproducible Python release toolchain. Runtime behavior is unchanged.

## 0.2.0 (2026-08-02)

- Initial public release of the LangChain consequence guard.
