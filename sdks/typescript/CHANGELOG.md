<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## Unreleased

- **`requireReceipt()` reports an action that throws.** The service learns that nobody knows
  whether it ran, by the kind of error only, and your error is passed on as before. Throw
  the new `ActionNotExecuted` when your code knows that nothing ran. The service has to know
  these reports. With an older one you get a warning on the console, and nothing else changes.
- **`requireReceipt()` no longer loses the result when only the report fails.** It threw,
  although the action had run, which read as a failure. It now returns the result with
  `executionStatus: 'indeterminate'` and `executionError`, and in the same way
  `evidenceError` when only the evidence could not be fetched. When something else ran than
  was approved it still throws, and the `EPError` has the `result`.
- Add `reportOutcome()`, for a report that nothing ran or that nobody knows.
- Add `approverIds` to `requestSignoff()` and `requireReceipt()`: both people to
  ask when a receipt needs two (`signoff_tier: 'dual'`, payments of 1,000,000
  and above). The service refuses a request that names only one of them.
  `requireReceipt()` uses `approverIds` for such a receipt and `approverId`
  otherwise, so one call can carry both.
- Type the members the service added: `signoff_tier`, `approvals_required`,
  `approvals_counted`, `approval_refusal` and the list of approvals in the
  evidence packet. `receipt_status` is `approved_pending_consume` only when
  everyone who must approve has.
- Correct what the README and the method comment say about `health()`. It
  resolves with status `ready`, not `ok`, and throws an `EPError` with HTTP
  status 503 when the API is not ready. The code is unchanged.
- Type `audience` in the answer that creates a receipt and in its evidence: for
  whom the receipt is, `ep:org:<organization id>:<environment>`. Set the same value
  as `audience` in the verifier or gate that accepts your receipts.

## 0.11.2

- Default to `https://www.emiliaprotocol.ai`. The bare domain redirects there,
  and `fetch` drops the `Authorization` header when a redirect changes host, so
  authenticated calls arrived without the API key. If you set `baseUrl` or
  `EP_BASE_URL` to `https://emiliaprotocol.ai`, change it to the `www` address.

## 0.11.1 (2026-10-04)

- Remove trailing base URL slashes in linear time. Long interior slash runs
  no longer trigger regex backtracking, while interior paths and request URLs
  retain their existing meaning.
- Keep the emitted SDK version aligned with the package version. API route,
  receipt, and authorization contracts are unchanged.

## 0.11.0 (2026-08-30)

- Rebaseline supported client methods on current API route, verb, and request
  contracts and add a machine-checked SDK route inventory.
- Publish exact-action observation and execution-state types together with the
  v1 receipt, signoff, consume-once, execution-attestation, and evidence flow.
