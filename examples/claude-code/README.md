<!-- SPDX-License-Identifier: Apache-2.0 -->
# The zero-friction wedge — Claude Code, in 20 minutes

The pitch this proves: **a dangerous command now waits for a signed approval
that anyone can verify, and nothing else changes.** Commands that match nothing
on the hook's list are untouched. Commands that match require a named-human
authorization receipt bound to the *exact* command and the directory it runs in
— signed by the approver's own key, verifiable by anyone's code, taking your
logs out of the evidentiary chain.

No account, no network, no Anthropic cooperation. Two files:
`receipt-hook.mjs` (the `PreToolUse` gate) and `mint-poc-receipt.mjs` (a
stand-in for a real signing surface).

## Run the loop

```sh
# 1. Approve one exact command, to be run in this directory (stand-in for the
#    device signing ceremony).
node examples/claude-code/mint-poc-receipt.mjs "rm -rf ./build"
#    → writes .emilia/receipt.json and prints the approver key to trust.

# 2. Tell the hook which approver key to trust (printed by step 1).
export EMILIA_TRUSTED_KEYS=<the printed value>

# 3. Wire the hook into Claude Code (see settings.snippet.json), then start
#    Claude Code from this directory and work.
```

What you will observe:

| Command Claude tries | Result |
|---|---|
| `ls`, `npm test`, anything the list does not match | passes through, untouched |
| `rm -rf ./build` (the approved one) | allowed once, then consumed |
| the same command again | **blocked** — replay refused |
| the same receipt again, with its unsigned parts edited | **blocked** — replay refused |
| the same command after `cd packages/app` | **blocked** — not approved for that directory |
| `git push --force …` (not approved) | **blocked** — action mismatch |

A command that is blocked for want of an approval gets a short JSON challenge on
stderr, which becomes Claude's feedback — so the agent is *told* exactly what to
bring, not just stopped. The challenge carries the `AE-CHALLENGE-v1` label and
its evidence list, but not the identifiers, nonce and expiry that format
requires, so it is not a conforming challenge.

## Fail-closed, by construction

No trusted key, no receipt, wrong command, wrong directory, stale (>15 min),
reused, or tampered — all block. So does an error inside the hook, such as input
it cannot parse or an `EMILIA_HOOK_PATTERNS` that is not a valid expression.

- **Exact command.** The action id is `claude-code.bash:` followed by the
  full SHA-256 of the command, and the signed claim restates the command
  itself. The hook compares both with the command about to run.
- **Exact directory.** `rm -rf ./build` is a different action in another
  directory, so the signed claim names the directory too, and the hook compares
  it with the one Claude Code is about to run the command in. The receipt is
  read, and its use recorded, in that same directory, so a copy taken anywhere
  else is refused. To approve a command for another directory without leaving
  this one, add `--cwd packages/app` before the command in step 1.
- **One use.** A receipt is identified by its signed `receipt_id` and by
  nothing outside the signed payload. Editing the unsigned parts of the file
  (the case of the algorithm label, an extra member, the order of the keys)
  does not turn a spent receipt into a new one. A receipt with no
  `receipt_id` is refused.
- **Recorded first.** The hook creates a marker file for the `receipt_id` in
  `.emilia/consumed/` *before* it answers "allow". Creating it fails if it is
  already there, so of several runs at the same moment exactly one is allowed.
  If the marker cannot be created, the command is blocked.
- **A plain approval.** A receipt whose outcome is `allow_with_signoff` is
  refused. That outcome leaves a human signoff still to be verified, and this
  hook does not verify one.
- **For you.** A pinned key can sign for others too. A receipt that names an
  audience counts only when `EMILIA_AUDIENCE` has exactly that value (several
  separated by commas). Once it is set, a receipt that names nobody is refused.
- **Wired to the project.** Claude Code runs a hook in the session's current
  directory, and by default lets the command through when a hook cannot start.
  So `settings.snippet.json` names the hook by `${CLAUDE_PROJECT_DIR}`, which
  keeps it running after Claude changes directory, and sets
  `"onFailure": "block"`, which blocks the command if the hook crashes or
  times out. `onFailure` needs Claude Code 2.1.295 or later; earlier versions
  ignore it.

What the hook does not see:

- The list is a heuristic over the command text. It misses a command hidden in
  a script or an encoded string, plain commands that are not on the list, such
  as `find . -delete` or `git push --delete`, and unusual spellings. It holds a
  harmless command whose text matches, such as `cat docs/payout-create.md`. It
  catches slips. It does not stop an agent that looks for a way around it.
- An approval covers the command text and the directory, not the files there or
  the other options of the call. An approved `terraform apply` applies whatever
  the configuration says by the time it runs.
- It gates the Bash tool, and from Claude Code 2.1.314 also commands started
  with the Monitor tool. It does not see the PowerShell tool, which Claude Code
  offers on Windows, or a change made through any other tool.
- Claude Code reads `.claude/settings.json` from the directory a session starts
  in. A session started in a subdirectory runs without this hook.

What the ledger does not protect against:

- It is an ordinary directory inside the working directory. Anything that can
  write there, including the agent this hook gates, can delete it, and a missing
  ledger looks the same as a first run. A receipt spent before that is then
  accepted again until it goes stale, 15 minutes after its `created_at`.

Setting `EMILIA_CONSUMED_LEDGER` to the absolute path of a directory that the
agent's tools cannot write answers that. The alternative is to keep consumption
where the action executes: `makeReceiptGate`, exported by the same
`emilia-gate.mjs` the hook imports, takes a `store` (`reserve` / `commit` /
`release`) whose `reserve` must be an atomic insert-if-absent.

The hook can only refuse while it runs. `"onFailure": "block"` in
`settings.snippet.json` covers the rest: if Node.js or the file is missing, or the
hook crashes, Claude Code blocks the command instead of running it. Keep that line,
and try it once: rename the hook file for a moment, and a command must be refused.

## What this is not

A production signing surface — `mint-poc-receipt.mjs` holds a local key for
convenience, in `.emilia/poc-key.json` in the directory you run it from.
Whatever can read that file, the agent included, can sign its own receipts, so
the POC shows the flow; it is not a boundary against the agent it gates.

With a passkey or another platform authenticator the approver signs on their own
device and the private key never leaves it. That is a different receipt, and
this example does not exercise it: the issuer signs the receipt, the approver's
WebAuthn assertion travels inside it, and the outcome is `allow_with_signoff`.
The hook refuses it, because accepting it means checking that assertion against
a pinned approver key. `makeReceiptGate` does that check when it is given
`assuranceClass: 'class_a'` with `approverKeys`, `rpId` and `allowedOrigins`.
