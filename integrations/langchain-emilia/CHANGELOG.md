# Changelog

## 0.3.0 (2026-12-31)

- A tool whose name says that it changes where money goes or comes from is gated by
  default: a bank account, an IBAN, a routing number, a wallet, a payment card, a
  funding source, a payee, or the record of a vendor or supplier, such as
  `update_vendor` or `set_vendor_iban`. A verb that the list does not know is gated
  too. A name that says it only reads, such as `get_vendor`, is no reason to gate a
  tool. Your own `match` replaces all of this, as before.
- **A tool that spends money under another name is gated by default**, such as
  `buy_token`, `checkout`, `book_flight`, `deposit_funds`, `approve_loan` or
  `leave_tip`. Until now only a name with one of the default words was, such as "pay"
  or "transfer". `git_checkout`, `book_meeting` and `reorder_list` are harmless and
  run, although "order" is one of the default words.
- **A tool that makes a commitment, or changes rights, limits, keys or routing, is
  held by default**, such as `sign_contract`, `create_subscription`, `add_approver`,
  `set_iam_policy`, `raise_credit_limit`, `create_api_key`, `reset_password`,
  `update_webhook_url` or `update_shipping_address`. The hosted policy has no action
  type for such a change and refuses one it does not know, so the guard does not
  contact EMILIA: the tool does not run, and its output says why. `add_user`,
  `update_contact` and `share_file` are routine and run as before.
- What to change: if your agent is meant to call such a tool, name an action type for
  it in `action_types` and it goes to the gate, or pass your own `match`.
- **Reading is no longer gated.** Until now every tool with one of the default words
  in its name was, so `get_invoice`, `read_email` and `get_bank_balance` would wait
  for a person. Now a tool runs if its name says that it only reads: its first verb
  does, and nothing after that verb acts. `list_delete` is gated as before, and so is
  `validate_invoice`, because some systems post an invoice by validating it.
- What to change: nothing, if that suits you. To gate one tool that reads, name an
  action type for it in `action_types`. To gate them all again, pass a `match` that
  returns true for `DEFAULT_MATCH`, "bank", "beneficiary" and "payee", the words that
  decided until now.
- With the default `match`, a tool that you name in `action_types` always goes to the
  gate. Until now it ran without the gate if its name had none of the default words in
  it.
- A change of a bank account is reported as `vendor_bank_account_change`, and the
  request names the changed field, so that every version of the hosted policy asks a
  person.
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
