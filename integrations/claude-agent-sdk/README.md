# EMILIA Guard for the Claude Agent SDK (Python)

The counterpart of the [Claude Code plugin](../claude-code-plugin/), for
applications built on
[claude-agent-sdk](https://github.com/anthropics/claude-agent-sdk-python):
a `PreToolUse` hook that **holds money and external tool calls until a named
human approves on their own device** (Face ID / passkey), with an
offline-verifiable Trust Receipt. It answers `allow` only after that approval.

```python
from claude_agent_sdk import ClaudeSDKClient, ClaudeAgentOptions, HookMatcher
from guard_hook import emilia_pretooluse

options = ClaudeAgentOptions(
    hooks={"PreToolUse": [HookMatcher(
        matcher=None,
        hooks=[emilia_pretooluse],
        timeout=600,         # longer than the hook waits for a person
        on_failure="block",  # a check that crashes stops the call
    )]},
)
async with ClaudeSDKClient(options=options) as client:
    await client.query("Pay vendor 8841 the $82,000 we owe them")
    # → the payments MCP tool call is HELD; a named human signs on their
    #   device; the call proceeds only on a real signature.
```

Configuration (env): `EP_API_KEY`, `EP_ORG_ID`, `EP_APPROVER_ID` — without them the hook still
fails closed to `permissionDecision: "ask"` for risky calls (a free safety
net). `EP_SIGNOFF_TIMEOUT_S` (default 280, max 590) bounds the wait.

Keep `on_failure="block"`. Without it, a hook that crashes counts as "no opinion",
and a call that your permission rules or mode already allow goes ahead. A hook that
runs out of time blocks the call
[in any case](https://code.claude.com/docs/en/agent-sdk/hooks#hook-timeout). The SDK
gives it 600 seconds unless you set `timeout`, which has to be longer than
`EP_SIGNOFF_TIMEOUT_S`. `on_failure` needs a current claude-agent-sdk (checked with
0.2.205).

Behavior:

| Call | Decision |
|---|---|
| money/external `mcp__*` tool (pay, buy, book, wire, send, publish, delete, …) that does more than read | mint receipt → device signoff → `allow` only on a real signature; `deny` on rejection, if policy denies the call, or if the approval was already used; `ask` if policy requires no signoff, and on timeout/error (**fail-closed**) |
| `mcp__*` tool that makes a commitment, or changes who may do what, a limit, a key, pay or where something is sent (`sign_contract`, `add_approver`, `raise_credit_limit`, `create_api_key`, `update_webhook_url`, …) | `ask` (never sent to the policy engine, which has no action type for it) |
| destructive `Bash` (`rm -r`, `git push --force`, `terraform apply`, `kubectl delete`, `aws … delete`, …) | `ask` (never sent to the policy engine) |
| everything else | passes through untouched |

`ask` goes to your application's
[`can_use_tool`](https://code.claude.com/docs/en/agent-sdk/user-input) callback,
with the guard's reason in `context.decision_reason`. Put the question to a person
there: the callback's answer decides the call. If your application has neither a
callback nor a `permission_prompt_tool_name`, the SDK refuses the call, even in
`bypassPermissions` mode or with the tool in `allowed_tools` (checked with
claude-agent-sdk 0.2.205).

`EP_APPROVER_ID` names the person who has to approve. It is the ID their passkey is
enrolled under, such as `ep:approver:jchen-controller`: 3-128 letters, digits or
`: _ . @ -`. Someone whose API key may enroll approvers does that at
[/approvers/enroll](https://www.emiliaprotocol.ai/approvers/enroll), on the approver's
own device. The identity behind `EP_API_KEY` cannot be its own approver.
Once your organization has an approver, the page says "One more step" for every further
passkey: a passkey confirms the new one there, the approver's own, or another
approver's for somebody who never had one. Without that it counts after 72 hours. Until
then every signing page of that approver shows it, and any approver can take it away
with their passkey.

The approver decides at `https://www.emiliaprotocol.ai/signoff/<signoff_id>`. EMILIA
does not send them this link, so pass it on while the guard waits. The guard logs it as
soon as the signoff is open, as a warning of the Python logger `emilia`. That goes to
standard error unless your application configures logging, and a handler of your own can
send it to the approver. A repeated call opens a new signoff.

Compared with the plugin:

- It answers `allow` once a named human has approved. The plugin answers `ask`
  even then, and never `allow`.
- It asks about the same shell commands, listed under
  [What's gated](../claude-code-plugin/README.md#whats-gated), and also about
  `rm -f`, `git rm -r` and `pnpm rm -r`.
- It does not check the paths of `Write` and `Edit` calls (`.env`, `.ssh/`,
  `.github/workflows/`, …), does not hold `mcp__*` tools with `provision` in
  their name, and does not read `EP_GUARD_PATTERNS`. The plugin does all three.

Verify any receipt offline — no account, no network trust:
`npx @emilia-protocol/verify <receipt.json>`.

## Tools that change where money goes or comes from

Held as well is every `mcp__*` tool whose name says that it changes a bank account,
an IBAN, a routing number, a wallet, a payment card, a funding source, a payee, or
the record of a vendor or supplier, such as `update_vendor` or
`change_bank_details`. A tool whose name says that it only reads one, such as
`get_vendor`, passes. The guard goes by the name: a general tool such as
`update_record` does not say that it was handed bank details.

## Tools that make a commitment, or change rights, limits, keys or routing

The guard also asks about every `mcp__*` tool whose name says that it binds somebody
(`sign_contract`, `accept_quote`, `create_subscription`), or changes who may do what
(`add_authorized_signer`, `make_admin`, `set_iam_policy`), up to which amount
(`raise_credit_limit`, `change_approval_threshold`), with which key
(`create_api_key`, `reset_password`, `turn_off_mfa`), where something is sent
(`update_dns_record`, `create_forwarding_rule`, `update_shipping_address`), or what
somebody earns (`set_salary`). It needs such a word and a verb that changes
something, so `list_roles` and `get_api_key` pass. `add_user`, `update_contact` and
`share_file` pass too, because they are routine.

## Tools that spend money

Held as well is a tool that spends, lends or gives away money under a name without
"pay": `buy_token`, `checkout`, `book_flight`, `deposit_funds`, `approve_loan`,
`leave_tip`. Harmless twins of these words pass: `git_checkout`, `book_meeting`,
`reorder_list`, `review_checkout`.

## Tools that only read

A tool only reads if the first verb of its own name does, and nothing after that
verb acts. `get_invoice`, `list_orders`, `grid_get_orders` and
`mcp__postgres__list_tables` pass, although "invoice", "order" and "post" are words
the guard looks for. `list_delete` is held, and so is `validate_invoice`, because
some systems post an invoice by validating it.

Apache-2.0 · [emiliaprotocol.ai](https://www.emiliaprotocol.ai)
