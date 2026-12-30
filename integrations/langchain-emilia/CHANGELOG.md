# Changelog

## Unreleased

- A tool whose name says that it changes where money goes is gated by default: a bank
  account, an IBAN, a routing number, a wallet, a funding source, a payee, or the
  record of a vendor or supplier, such as `update_vendor` or `set_vendor_iban`. A verb
  that the list does not know is gated too. A name that says it only reads, such as
  `get_vendor`, is no reason to gate a tool. Your own `match` replaces all of this, as
  before.
- **A tool that changes rights, limits, keys or routing is held by default**, such as
  `add_approver`, `set_iam_policy`, `raise_credit_limit`, `create_api_key`,
  `reset_password`, `update_webhook_url` or `update_shipping_address`. The hosted policy
  has no action type for such a change and refuses one it does not know, so the guard
  does not contact EMILIA: the tool does not run, and its output says why. `add_user`,
  `update_contact` and `share_file` are routine and run as before.
- What to change: if your agent is meant to call such a tool, name an action type for it
  in `action_types` and it goes to the gate, or pass your own `match`.
- **Reading a bank account is no longer gated.** Until now every tool with
  "bank", "beneficiary" or "payee" in its name was, so `get_bank_balance` would
  wait for a person now that the hosted policy asks one for every change of a
  bank account. To keep the old behavior, pass a `match` that also returns true
  for these words.
- Such a call is reported as `vendor_bank_account_change`, and the request names
  the changed field, so that every version of the hosted policy asks a person.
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
- `EmiliaGateClient` takes `audience`, or `EP_RECEIPT_AUDIENCE`: the value, or a list of the
  values, that name you in receipts, `ep:org:<organization id>:<environment>`. When it is
  set, an API key that creates receipts for another organization or environment is refused
  (`audience_mismatch`), and so is a receipt that names nobody (`audience_missing`), before
  anybody is asked to approve.
- Report only what the guard saw after a tool ran: which tool, on which payload, and the
  amount in it. The report also repeated every other approved value, such as the policy, as
  if it had been observed.
- What to change: nothing. Without the setting the guard works as before.

## 0.2.2 (2026-09-13)

- Validate standard 2.5 package metadata with Twine 7. This supersedes the
  unpublished 0.2.1 release attempt; runtime behavior is unchanged.

## 0.2.1 (2026-08-30)

- Rebuild the unchanged LangChain guard with the repository's current,
  reproducible Python release toolchain. Runtime behavior is unchanged.

## 0.2.0 (2026-08-02)

- Initial public release of the LangChain consequence guard.
