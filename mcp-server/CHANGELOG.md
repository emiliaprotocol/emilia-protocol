<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## 2.2.0 (2026-12-31)

Includes the changes listed under 2.1.5, which was not published.

- `ep_create_delegation` refuses a `max_value_usd` that is not a finite number, such as
  `1e999`, and sends nothing. JSON writes such a number as `null`, which is no limit.
- `ep_create_delegation`, `ep_issue_commit` and `ep_trust_gate` send a value of 0 as 0.
  They sent it as no value, so a limit of 0 became no limit in the request.
- `ep_trust_gate` sends `EP_API_KEY`. The service asks for a key there, so every call
  was refused.
- New tool `ep_report_outcome`, advertised by default: after an approved action has
  run, the agent states the values that were really used. A value it leaves out reads
  "not stated" and is never taken from the approval. A value that differs is recorded
  as a difference, not as done. An approval takes one report, so a call can be repeated
  when no answer came. It is the reporter's own statement, compared with the approval
  and not checked further. The EMILIA service has to know this kind of report. An older
  one does not take it, and the tool says so.
- `ep_check_signoff` shows the whole picture once an action is approved: what was
  approved, by whom, when and by which system the approval was used, and what was
  reported. A used approval without a report reads "used, outcome not reported".
- New tool `ep_consume_approval`, only with `EP_ALLOW_AGENT_CONSUME=true` in the server
  config: the agent uses an approval up right before it acts. This is the weaker form,
  for actions that no executor guards.
- The handshake tools work with the service. `ep_verify_handshake` sent no values, so the
  service rejected every handshake for good, and the tool called that PARTIAL. It now
  takes `nonce`, `action_hash`, `policy_hash` and `payload`, and sends nothing while one is
  missing. It is no longer marked read-only: a handshake is verified once, and every
  answer closes it. `ep_initiate_handshake` shows the values to keep. When `policy_id` is
  not a UUID, it lists the active policies. `ep_add_presentation` takes `issuer_proof`.
  The tools show roles, IDs and error reasons that read "undefined" or "[object Object]".
- Automatic receipts are not available with an EMILIA API key, and the server now
  says so. `ep_configure_auto_receipt` reported them as on while the service refused
  every one, and only `EP_AUTO_RECEIPT_DEBUG` showed it. Turning them on now returns
  an error, and nothing is sent. `EP_API_KEY` is no longer used for them, and
  `EP_AUTO_RECEIPT_OPT_IN=true` writes the reason to stderr.
- With a receipt server of your own (`EP_AUTO_RECEIPT_URL`, `EP_AUTO_RECEIPT_KEY`),
  that server is asked before receipts go on. A receipt it does not confirm is
  reported on stderr, and a refused credential turns receipts off.
  `EP_AUTO_RECEIPT_DEBUG` is gone, because nothing is hidden any more.
  `AutoReceiptMiddleware.configure()` now returns a promise of the reason, or null.
- `ep_guard_action` names the approver in its signoff request. The service has
  required that since 2026-06-23, so the tool could not get a signoff. Set
  `EP_APPROVER_ID` in the server config, or let the agent pass `approver_id`; the
  setting wins. With neither, the tool holds the action and does not contact EMILIA.
- The answer of `ep_guard_action` names the approver and has the link where they
  decide, as `approve_at`.
- Errors pass on the reason the service gives. Most showed only the HTTP status.
- Documentation: use `https://www.emiliaprotocol.ai` as `EP_BASE_URL`. The host
  without `www.` redirects, and the server does not follow redirects.

## 2.1.5 (unpublished)

- Correct the `EP_BASE_URL` value in the README and SETUP examples. They set
  `https://emiliaprotocol.ai`, which redirects to
  `https://www.emiliaprotocol.ai`, and the server refuses redirects, so every
  tool call failed with "fetch failed". If your MCP configuration has that value,
  change it to the `www` address or remove it.
- Send automatic receipts to `https://www.emiliaprotocol.ai` by default. The
  redirect dropped them without an error. `AutoReceiptMiddleware` used on its own
  no longer falls back to `api.emiliaprotocol.com`, which does not exist. Which
  credentials the receipt endpoint accepts is unchanged.
- Bundle MCP SDK 1.32.2 and depend on `@emilia-protocol/verify` 8.x. The server
  uses only that package's strict JSON parser.

## 2.1.4 (2026-10-04)

- Publish the rebuilt bundle with fast-uri 3.1.8 port validation and IP-literal
  host checks, addressing GHSA-qw65-cvwx-89v3 and GHSA-58mr-gqgx-xq4g in the
  copy inlined by ajv. Dependency overrides alone do not update installed bundles.
- Rebuild with the current locked MCP SDK 1.30.1. Keep the package, runtime,
  and MCP Registry versions aligned.
- Retain the supported Verify 3.x dependency range. This release does not add
  AEC-08 evaluation or claim that every dependency advisory is exploitable
  through the MCP server's configured tools.

## 2.1.3 (2026-09-13)

- Correct the locked verifier integrity to the verified npm 3.21.0 release bytes.
- Keep package, runtime, and MCP Registry versions aligned. The unused 2.1.2 source tag remains unchanged.

## 2.1.2 (2026-08-30)

- Rebuild the MCP distribution against `@emilia-protocol/verify` 3.21.0 and
  keep the advertised implementation and Registry manifest versions aligned.
