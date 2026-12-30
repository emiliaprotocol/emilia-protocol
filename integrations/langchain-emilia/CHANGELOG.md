# Changelog

## Unreleased

- Name the approver in every signoff request: set `EP_APPROVER_ID`, or pass
  `approver_id` to `EmiliaGateClient`. The service has required it since
  2026-06-23, so the guard could not get a signoff. With no approver named, it
  holds the call, does not contact EMILIA, and says which setting is missing.
- Accept the receipt's `action_hash` as the service returns it, 64 hex digits
  without a `sha256:` prefix. The guard refused every call that was allowed.
- Leave `amount` out of the receipt request when the call has none. The service
  refuses `null`, so such a call did not get a receipt.
- Give the approver's link as soon as the signoff is open: in the new event
  `signoff_opened`, and as a warning of the Python logger `langchain_emilia`. It
  used to appear only once the time to decide was over. EMILIA does not send it.
- Stop telling the agent to repeat a call after a late approval. A repeated call
  opens a new signoff.

## 0.2.2 (2026-09-13)

- Validate standard 2.5 package metadata with Twine 7. This supersedes the
  unpublished 0.2.1 release attempt; runtime behavior is unchanged.

## 0.2.1 (2026-08-30)

- Rebuild the unchanged LangChain guard with the repository's current,
  reproducible Python release toolchain. Runtime behavior is unchanged.

## 0.2.0 (2026-08-02)

- Initial public release of the LangChain consequence guard.
