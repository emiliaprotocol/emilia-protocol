# EMILIA Guard — a Claude Code plugin

**A human confirmation safety net for common high-risk Claude Code actions.**

Anthropic's own data on ~1M production tool calls found that **0.8% of agent
actions are irreversible** — moving money, deleting data, modifying production,
communicating externally — and that those are exactly the actions that should
"require mandatory human approval before execution"
([Measuring agent autonomy](https://www.anthropic.com/news/measuring-agent-autonomy)).

Claude Code already lets you prompt for those. EMILIA Guard adds a conservative
classifier and can collect a named-human, offline-verifiable receipt for the
classifier's projected action. The hook is not the exact authorization boundary.
Encoded, split, or novel command shapes can evade a substring classifier, and
the hook does not independently bind every native provider argument.

The hook therefore never emits `allow`. A matched action returns `ask` or
`deny`, even after a remote approval. Exact command mapping, one-time admission,
and receipt enforcement belong in the credential-owning shell, MCP server, or
provider integration.

## Install

```
/plugin marketplace add emiliaprotocol/emilia-protocol
/plugin install emilia-guard@emilia-protocol
```

That's it. With no further config you're in **local mode**: any high-risk tool call
(destructive shell, writes to `.env`/secrets/CI, money/external MCP tools, MCP tools
that make a commitment or change rights, limits or keys) is held for an explicit
human prompt. Zero account required.

## Upgrade to signed receipts (EMILIA mode)

Set three env vars and high-risk financial/external actions get minted against
EMILIA's policy engine, then opened for a named approver to
sign on their own device:

```bash
export EP_API_KEY="ep_live_…"     # from emiliaprotocol.ai
export EP_ORG_ID="your-org-id"
export EP_APPROVER_ID="ep:approver:jchen-controller"   # who has to approve
```

`EP_APPROVER_ID` is the ID the approver's passkey is enrolled under: 3-128 letters,
digits or `: _ . @ -`. Someone whose API key may enroll approvers does that at
[/approvers/enroll](https://www.emiliaprotocol.ai/approvers/enroll), on the
approver's own device. The identity behind `EP_API_KEY` cannot be its own approver.
Once your organization has an approver, the page says "One more step" for every further
passkey: a passkey confirms the new one there, the approver's own, or another
approver's for somebody who never had one. Without that it counts after 72 hours. Until
then every signing page of that approver shows it, and any approver can take it away
with their passkey.
Without the setting, these calls are held for a local prompt and EMILIA is not
contacted.

Money/external MCP calls go to the policy engine; purely local risk (destructive
shell, secret files, a commitment, a change of rights, limits or keys) stays a
local human prompt — it never pollutes the financial audit trail. When Claude
(via an MCP tool, e.g. a payments or email server) tries to move money or send
something, the hook:

1. **mints** a pre-action Trust Receipt (server-side policy engine decides),
2. **opens a signoff** for the person named in `EP_APPROVER_ID`,
3. returns `ask` with the receipt reference and the approver's link,
   `https://www.emiliaprotocol.ai/signoff/<signoff_id>`. EMILIA does not send
   them this link, so pass it on. Confirm only once that page says the signoff has
   been approved, and review the exact native command before you do. Verify the
   receipt offline with `npx @emilia-protocol/verify`.

Claude Code shows a hook's message only when the hook has ended, so this one does
not wait for the approver before it asks you. Set `EP_SIGNOFF_TIMEOUT_S` to make it
wait up to that many seconds, at most 60: a rejection in that time returns `deny`,
but the link appears only once the wait is over. A repeated call opens a new signoff.

## Proven against production

This flow ran end-to-end against the live API on 2026-06-10, before the service
required a signoff request to name its approver, and with a hook that waited for
the decision: a simulated
`mcp__payments__create_wire_transfer` for **$82,000** was intercepted, a Trust
Receipt was minted by the policy engine, a real signoff
opened, the hook polled, no human approved, and it returned:

```json
{ "permissionDecision": "ask",
  "permissionDecisionReason": "EMILIA — signoff timed out after 35s. Approve at https://www.emiliaprotocol.ai/signoff/sig_…, or confirm manually. Failing closed." }
```

The same protocol's device signoff is accepted on real hardware — a Touch ID
approval of an $82,000 wire whose receipt verifies offline (all six checks,
forgery rejected, `key_class: A`, `time_to_sign_ms: 20532`):

| The hold | The signed approval |
|---|---|
| ![A named human must sign this exact action before it can proceed — $82,000 large payment release, every field bound](../../docs/media/signoff-hold-82k.png) | ![Signed and approved — key class A; the receipt now verifies offline, no EP server required](../../docs/media/signoff-approved-class-a.png) |

The approved screenshot's context hash (`b68e427d…`) is the same hash the
offline verifier reproduces from the receipt — screenshot, receipt, and math
agree on one event.

## Boundary and failure behavior

For every call the heuristic classifies, an error, timeout, denial, ambiguity,
or approval returns `ask` or `deny`, never `allow`. A call that the hook cannot
read is held too. Unmatched calls pass back to
Claude Code's normal permission flow. That pass-through is not a security
verdict. Deployments needing exact enforcement must integrate EMILIA at the
credential-owning execution boundary.

If the check itself cannot run, because Node.js is not installed, a file is
missing or the script crashes, the call is blocked. The plugin sets
`"onFailure": "block"` on its hook for that; without it Claude Code would go on as
if there were no guard. An older Claude Code that does not know the setting ignores
it, so keep Claude Code up to date. If every call is suddenly blocked, check that
`node` works in the shell that starts Claude Code.

## Tuning what counts as high-risk

The built-in classifier is conservative. Add your own triggers (plain
case-insensitive substrings, one per line — no regex needed):

```bash
export EP_GUARD_PATTERNS=$'wire\nproduction\nacme-corp\ninternal-prod-db'
```

## What's gated

| Tool | Trigger |
|---|---|
| `Bash` | `rm -r` with or without `-f`, `git push` with `--force`, `-f`, `+ref` or `--mirror`, `git reset --hard`, `DROP/TRUNCATE/DELETE FROM`, `dd`, `mkfs`, `shutdown/reboot/halt`, a fork bomb, `curl` or `wget` piped to `sh` or `bash`, `chmod -R 777`, `npm publish`, `terraform apply/destroy`, `kubectl delete`, `aws … delete/terminate/remove`, `aws s3 rm/rb`, `sudo`, reading `.env` |
| `Write`/`Edit` | paths under `.env`, `.ssh/`, `.aws/`, `*.pem`, `credentials`, `secrets`, `/etc/`, `.github/workflows/` |
| `mcp__*` | tool names implying money/external action (pay, buy, sell, purchase, checkout, book, deposit, approve a loan or an expense, transfer, wire, send, email, publish, deploy, delete, revoke, …), and tool names that change where money goes or comes from (bank account, IBAN, routing number, wallet, payment card, funding source, payee, vendor, supplier, …), both unless they only read |
| `mcp__*` | tool names that make a commitment, or change who may do what, up to which amount, with which key, where something is sent or what somebody earns: `sign_contract`, `create_subscription`, `add_approver`, `update_permissions`, `raise_credit_limit`, `create_api_key`, `reset_password`, `update_dns_record`, `update_webhook_url`, `update_shipping_address`, … Always a local prompt, because EMILIA's policy has no action type for them |
| anything | your `EP_GUARD_PATTERNS` substrings |

Everything else (Read, Grep, Glob, safe edits) passes through with zero overhead.

For `mcp__*` tools the guard goes by the name. A general tool such as
`update_record` does not say that it was handed bank details. `EP_GUARD_PATTERNS`
is compared with the name and the input, so add the field names your system uses,
such as `iban`.

A tool only reads if the first verb of its own name does, and nothing after that
verb acts: `get_invoice`, `list_orders`, `grid_get_orders` and
`mcp__postgres__list_tables` pass, `list_delete` is held. So is `validate_invoice`,
because some systems post an invoice by validating it. Harmless twins of the words
above pass as well: `git_checkout`, `book_meeting`, `reorder_list`,
`review_checkout`. To be asked about such tools too, add a word of those names to
`EP_GUARD_PATTERNS`.

---

Apache-2.0 · [emiliaprotocol.ai](https://www.emiliaprotocol.ai) ·
[draft-schrock-ep-authorization-receipts](https://datatracker.ietf.org/doc/draft-schrock-ep-authorization-receipts/)
