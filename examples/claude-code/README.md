<!-- SPDX-License-Identifier: Apache-2.0 -->
# The zero-friction wedge — Claude Code, in 20 minutes

The pitch this proves: **your existing approve step now emits court-grade,
vendor-neutral evidence, and nothing else changes.** Safe commands are
untouched. Dangerous commands require a named-human authorization receipt
bound to the *exact* command — signed by the approver's own key, verifiable
by anyone's code, taking your logs out of the evidentiary chain.

No account, no network, no Anthropic cooperation. Two files:
`receipt-hook.mjs` (the `PreToolUse` gate) and `mint-poc-receipt.mjs` (a
stand-in for the real passkey / Face ID signing surface).

## Run the loop

```sh
# 1. Approve one exact command (stand-in for the device signing ceremony).
node examples/claude-code/mint-poc-receipt.mjs "rm -rf ./build"
#    → writes .emilia/receipt.json and prints the approver key to trust.

# 2. Tell the hook which approver key to trust (printed by step 1).
export EMILIA_TRUSTED_KEYS=<the printed value>

# 3. Wire the hook into Claude Code (see settings.snippet.json), then work.
```

What you will observe:

| Command Claude tries | Result |
|---|---|
| `ls`, `cat`, safe reads/writes | pass through, untouched |
| `rm -rf ./build` (the approved one) | allowed once, then consumed |
| the same command again | **blocked** — replay refused |
| the same receipt again, with its unsigned parts edited | **blocked** — replay refused |
| `git push --force …` (not approved) | **blocked** — action mismatch |

Every block writes a machine-readable `AE-CHALLENGE-v1` to stderr, which
becomes Claude's feedback — so the agent is *told* exactly what to bring,
not just stopped.

## Fail-closed, by construction

No trusted key, no receipt, wrong command, stale (>15 min), reused, or
tampered — all block.

- **Exact command.** The action id is `claude-code.bash:` followed by the
  full SHA-256 of the command, and the signed claim restates the command
  itself. The hook compares both with the command about to run.
- **One use.** A receipt is identified by its signed `receipt_id` and by
  nothing outside the signed payload. Editing the unsigned parts of the file
  (the case of the algorithm label, an extra member, the order of the keys)
  does not turn a spent receipt into a new one. A receipt with no
  `receipt_id` is refused.
- **Recorded first.** The `receipt_id` is written to `.emilia/consumed.json`
  *before* the hook answers "allow". If that write fails, or the ledger
  exists but cannot be read, the command is blocked.
- **Wired to the project.** Claude Code runs a hook in the session's current
  directory, and by default lets the command through when a hook cannot start.
  So `settings.snippet.json` names the hook by `${CLAUDE_PROJECT_DIR}`, which
  keeps it running after Claude changes directory, and sets
  `"onFailure": "block"`, which blocks the command if the hook crashes or
  times out. `onFailure` needs Claude Code 2.1.295 or later.

What the ledger does not protect against:

- It is an ordinary file in the working directory. Anything that can write
  there, including the agent this hook gates, can delete or edit it, and a
  missing ledger looks the same as a first run. A receipt spent before that
  is then accepted again until it goes stale, 15 minutes after its
  `created_at`.
- Its default path is relative to the directory the hook runs in. Run from
  another directory, the hook reads another ledger, and a copy of a spent
  receipt placed there is accepted again.
- It is not locked. Two runs of the hook that read it at the same moment can
  both pass.

Setting `EMILIA_CONSUMED_LEDGER` to an absolute path that the agent's tools
cannot write answers the first two. The alternative is to keep consumption
where the action executes: `makeReceiptGate`, exported by the same
`emilia-gate.mjs` the hook imports, takes a `store` (`reserve` / `commit` /
`release`) whose `reserve` must be an atomic insert-if-absent.

## What this is not

A POC signing surface — `mint-poc-receipt.mjs` holds a local key for
convenience, in `.emilia/poc-key.json` in the working directory. Whatever can
read that file, the agent included, can sign its own receipts, so the POC
shows the flow; it is not a boundary against the agent it gates. The
production surface is a passkey / platform authenticator
(Face ID, security key, or an enterprise IdP like Okta/Entra): the approver
signs on their own device, the private key never leaves it, and the receipt
is byte-identical to what this POC emits. Swapping the surface changes
nothing downstream — the hook and the gate are the same.
