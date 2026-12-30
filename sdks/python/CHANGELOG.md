# Changelog

## Unreleased

- `Party` takes `assurance_level` (`low`, `medium`, `substantial` or `high`), and
  `initiate_handshake` sends it. State the level that the handshake policy asks
  for each role: the check compares the two.
- `verify` takes `nonce`, `payload`, `action_hash` and `policy_hash` and sends them. The
  service compares them with what the handshake was opened for and rejects a handshake
  for good when one is missing. `Handshake` carries `action_hash` and `policy_hash`.
- Added `approver_ids` to `RequestSignoffParams` and `RequireReceiptParams`: both
  people to ask when a receipt needs two (`signoff_tier == "dual"`, payments of
  1,000,000 and above). The service refuses a request that names only one of
  them. `require_receipt` uses `approver_ids` for such a receipt and
  `approver_id` otherwise, so one call can carry both.
- Added `signoff_tier` to `TrustReceipt`, `approvals_required`,
  `approvals_counted` and `approval_refusal` to `TrustReceiptState`, and
  `approvals_required` to `SignoffRequest`. `receipt_status` is
  `approved_pending_consume` only when everyone who must approve has.
- Added `audience` to `TrustReceipt`: for whom the receipt is,
  `ep:org:<organization id>:<environment>`. Set the same value as `audience` in the
  verifier or gate that accepts your receipts.

## 0.11.2

- Default to `https://www.emiliaprotocol.ai`. The bare domain redirects there,
  and `urllib` refuses a redirected `POST`, so every write failed with
  `EP API error: 308`. If you set `base_url` or `EP_BASE_URL` to
  `https://emiliaprotocol.ai`, change it to the `www` address.
- Refuse every redirect, as the CLI and MCP server do. The call raises
  `EPError` with code `redirect_refused` and names the host the redirect
  points to. With `https://emiliaprotocol.ai` as the base URL, every request
  now fails, so the change above is required.
- Ignore an opener set with `urllib.request.install_opener`. Proxy
  environment variables still apply.

## 0.11.1 (2026-09-13)

- Use Twine 7 in the release pipeline to validate Hatchling's standard 2.5
  metadata. This supersedes the unpublished 0.11.0 release attempt.

## 0.11.0 (2026-08-30)

- Changed the canonical import namespace from `ep` to `emilia_protocol` to
  avoid colliding with the unrelated PyPI `ep` distribution.
- Replaced the asynchronous `httpx` preview client with the synchronous,
  standard-library implementation and removed all runtime dependencies.
- Rebased the public surface to runtime-backed handshake, trust-gate, and v1
  receipt/signoff/evidence routes.
- Added one-time receipt consumption, post-mutation execution attestation, and
  the fail-closed `require_receipt` orchestration helper, including quorum
  signoff fan-out.
- Removed unsupported Eye, handshake-consume, legacy signoff, cloud-preview,
  delegation, commit, and batch methods.
- Added installed-wheel metadata, namespace, route-contract, and negative
  lifecycle tests.
- Set the supported Python floor to 3.10, matching the pinned build toolchain
  and avoiding an unsupported Python 3.9 release line.

This is a breaking release. Replace `from ep import ...` with
`from emilia_protocol import ...` and remove `await` from client calls.
