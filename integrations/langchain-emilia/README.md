# langchain-emilia

**Before your LangChain agent does anything irreversible, a named human approves
that exact action on their own device.** Face ID / Touch ID / passkey. Fail-closed.
Every approval mints a Trust Receipt that verifies offline — years later, with no
account and no EMILIA server.

```bash
pip install langchain-emilia
export EP_API_KEY=ep_live_...  EP_ORG_ID=your-org
export EP_APPROVER_ID=ep:approver:jchen-controller   # who has to approve
```

```python
from langchain_emilia import EmiliaGuard, guard_tools

guard = EmiliaGuard()                                   # enforce mode
tools = guard_tools([transfer_funds, send_email, calculator], guard)
# hand `tools` to your agent exactly as before — nothing else changes
```

When the agent calls `transfer_funds(amount=82000, beneficiary="Northwind")`:

1. **Gate** — the call is held pre-execution; EP policy returns `allow`,
   `require_signoff`, or `deny`.
2. **Signoff** — on `require_signoff`, the person named in `EP_APPROVER_ID`
   approves on their own device. The approval is cryptographically bound to the
   exact action parameters — change one digit and it is invalid.
3. **Consume** — the exact receipt is atomically consumed before the tool body;
   an already-consumed receipt cannot authorize another executor.
4. **Attest** — after the tool returns, the adapter reports executor-observed
   invocation fields re-derived from the detached arguments actually handed to
   the tool; it does not reuse the approved plan as its own observation. This is
   attributable execution evidence, not proof of real-world effects. If the
   evidence write cannot be confirmed, the result is `INDETERMINATE` and the
   adapter says **DO NOT RETRY**.

Denials and pending holds are returned to the model as the tool's output
(`"EMILIA — BLOCKED … transfer_funds was NOT executed."`), so the agent loop
explains itself instead of crashing. The tool body **never runs** unless the
gate allows it.

## Name the approver

`EP_APPROVER_ID`, or `EmiliaGateClient(approver_id=...)`, is the ID the approver's
passkey is enrolled under, such as `ep:approver:jchen-controller`: 3-128 letters,
digits or `: _ . @ -`. Someone whose API key may enroll approvers does that at
[/approvers/enroll](https://www.emiliaprotocol.ai/approvers/enroll), on the
approver's own device. The identity behind `EP_API_KEY` cannot be its own approver.
Once your organization has an approver, the page says "One more step" for every further
passkey: a passkey confirms the new one there, the approver's own, or another
approver's for somebody who never had one. Without that it counts after 72 hours. Until
then every signing page of that approver shows it, and any approver can take it away
with their passkey.
The service consumes an approval only while the approver holds an active authority in
your organization's registry.

The approver decides at `https://www.emiliaprotocol.ai/signoff/<signoff_id>`. EMILIA
does not send them this link, so pass it on while the guard waits. The guard gives it as
soon as the signoff is open: to `on_event`, as `signoff_url` of the event
`signoff_opened`, and as a warning of the Python logger `langchain_emilia`, which goes to
standard error unless your application configures logging. With `wait_for_approval=False`
it is in the tool's output at once. A repeated call opens a new signoff, so only an
approval given while the guard waits lets the tool run.

## Why this is an executor-side precondition, not an "approval tool"

Approval tools the model calls have three failure modes: the model forgets to
call them, approves action A then executes action B, or barrels past an error.
`langchain-emilia` instead wraps the tool itself: the action digest is computed
from the **actual arguments at execution time** and the gate runs before the
tool body, unconditionally. The model-facing schema is unchanged; only the
executor gains the gate.

## Zero-setup dry run (observe mode)

No account, no network, nothing blocked — see what enforcement *would* cover:

```python
guard = EmiliaGuard(mode="observe")
tools = guard_tools(my_tools, guard)
# ... run your agent, then:
for r in guard.records:
    print(r["tool"], r["digest"][:16], r["note"])
```

## Configuration

| Option | Default | Meaning |
|---|---|---|
| `mode` | `"enforce"` | `"observe"` = log-only local dry run, keyless |
| `match` | names of money/external actions (pay, buy, book, checkout, send, delete, …), and names that change where money goes or comes from (bank account, IBAN, routing number, wallet, payment card, funding source, payee, vendor, supplier, …), both unless they only read, and names that make a commitment or change rights, limits, keys or routing | `Callable[[str], bool]` — which tool names are gated |
| `action_types` | auto | map tool name → EP `action_type` (see `ACTION_TYPES`). With the default `match`, a tool with an entry here always goes to the gate, even one that only reads or would be held without asking EMILIA |
| `wait_for_approval` | `True` | block (≤ timeout) while the human approves; `False` = hold the call at once and surface the signoff URL |
| `return_errors` | `True` | denials become tool output for the model; `False` = raise `EmiliaDenied` / `EmiliaApprovalPending` |
| `on_event` | `None` | callback for `observed/signoff_opened/allowed/executed/denied/pending/unreachable/indeterminate` events (SIEM hook) |

`EmiliaGateClient(api_key, org_id, base_url, signoff_timeout_s=280, poll_interval_s=3, approver_id=None)`
reads `EP_API_KEY` / `EP_ORG_ID` / `EP_BASE_URL` / `EP_APPROVER_ID` from the environment by default.

By default a tool runs without the gate if its name says that it only reads: its first
verb does, as in `get_invoice`, `list_orders`, `orders_list` or `grid_get_orders`, and
nothing after that verb acts. `list_delete` is gated. So are `validate_invoice`, because
some systems post an invoice by validating it, and `paypal_list_transactions`, because its
first word could just as well be a verb, as in `clear_list_items`. `git_checkout`,
`book_meeting` and `reorder_list` are harmless and run. Your own `match` decides about
such tools.

The word `provision` alone holds no tool: `provision_server` runs without the gate, while the
[Claude Code plugin](https://github.com/emiliaprotocol/emilia-protocol/blob/main/integrations/claude-code-plugin/README.md#whats-gated)
asks about every `mcp__*` tool with `provision` in its name. Give such a tool an entry in
`action_types` to hold it here too.

Every receipt of the hosted service names the organization and environment of the key that
created it (`audience`). This guard only uses receipts it creates itself, so it never meets
one for somebody else. Set `audience=` or `EP_RECEIPT_AUDIENCE` to your own value,
`ep:org:<organization id>:<environment>`, and a key of another organization or environment
is refused before anybody is asked to approve (`audience_mismatch`, `audience_missing`).
If you hand a receipt on to another system, that system
[sets its own audience](https://github.com/emiliaprotocol/emilia-protocol/blob/main/packages/require-receipt/README.md#only-receipts-that-are-for-you).

## Fail-closed semantics

| Situation | What happens |
|---|---|
| No approver is named | Tool **not executed**; EMILIA is not contacted, and the model is told which setting is missing |
| Policy denies | Tool **not executed**; model told why |
| Human rejects on device | Tool **not executed**; receipt records the rejection |
| Signoff window times out | Tool **not executed**; signoff URL surfaced, and a repeated call opens a new signoff |
| EMILIA unreachable / network error | Tool **not executed** — never fail open |
| Consume is not confirmed | Tool **not executed** — never fail open |
| Tool returns but execution attestation fails | Tool may have executed; `INDETERMINATE`, **do not retry** |
| Tool makes a commitment, or changes who may do what, a limit, a key, pay or where something is sent (`sign_contract`, `add_approver`, `raise_credit_limit`, `create_api_key`, `update_webhook_url`, …) | Tool **not executed**; EMILIA is not contacted, because its policy has no action type for it. Name one in `action_types`, or pass your own `match`, to decide otherwise |
| Tool name doesn't match `match` | Runs ungated (scope your `match` deliberately). A general tool such as `update_record` does not say that it was handed bank details |

## Verify the evidence

Every allowed action carries a `receipt_id`. Anyone can verify it with zero
trust in us or in you:

- In a browser (nothing uploads): **https://www.emiliaprotocol.ai/verify**
- Offline CLI: `npx @emilia-protocol/verify receipt.json`
- Spec: [draft-schrock-ep-authorization-receipts](https://datatracker.ietf.org/doc/draft-schrock-ep-authorization-receipts/) (IETF)

Try the human side yourself (no signup): **https://www.emiliaprotocol.ai/try**

## Development

```bash
cd integrations/langchain-emilia
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q
```

Apache-2.0. The digest layer is pinned byte-for-byte to the JS verifier by
cross-language vectors in `tests/test_digest.py`.

Building with **LangChain.js** instead? The JS sibling is
[`@emilia-protocol/langchain`](../../packages/langchain) — a thin gate Proxy
for `.invoke()`-style tools on npm.
