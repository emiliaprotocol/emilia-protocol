# EMILIA Agent Gate

**One file that puts an AI agent's irreversible actions behind EMILIA's real
policy engine — locally, with no network and no API key.**

`scripts/emilia-gate.mjs` runs `lib/guard-policies.js` (the same decision logic
as behind GovGuard/FinGuard) in-process and answers one question
about any action: **allow / allow-with-signoff / deny.** Every decision is a
signed, offline-verifiable receipt.

We dogfood it on the highest-stakes agent we have: the one that operates this
company. **EMILIA governs the agent that builds EMILIA.**

> **Productized:** the deployable, framework-agnostic firewall is
> `@emilia-protocol/gate` (the *Consequence Firewall*) — deny-by-default
> `check` / `middleware` / `guard` with assurance-tier enforcement, one-time
> consumption (replay defense), and a tamper-evident evidence log, composing
> `@emilia-protocol/require-receipt`. See `docs/EMILIA-GATE-PRODUCT-BRIEF.md`.

---

## Three ways to use it

**1. Direct / in a script**
```bash
node scripts/emilia-gate.mjs --command "stripe payouts create --amount 5000000 sk_live_…"
#   ✋ HOLD — human signoff required  (engine: guard-policies)
#   exit 2
```

**2. In CI — block a dangerous step**
```yaml
- run: node scripts/emilia-gate.mjs --command "${{ inputs.deploy_cmd }}"
  # exit 2 fails the job until a human approves
```

**3. As an agent harness hook (Claude Code shown; the pattern is universal)**

Add to `.claude/settings.json` in your repo:
```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [
        {
          "type": "command",
          "command": "node --no-warnings \"$CLAUDE_PROJECT_DIR/scripts/emilia-gate.mjs\" --hook",
          "onFailure": "block"
        }
      ] }
    ]
  }
}
```
Now a live-payment command, a force-delete of a protected path, a force-push,
destructive SQL, or any other command that is not on the read-only list is held
for a human signed-yes.

`"onFailure": "block"` matters. Without it, Claude Code runs the command when the
check itself cannot run: Node.js is not installed, the file is missing, or the
script crashes. A Claude Code version that does not know the setting ignores it, so
try it once: rename the script for a moment, and a command must be refused.

> **Switching it off:** remove the hook. `EMILIA_GATE=off` does not open the gate;
> it holds every command.

---

## What it gates

| Pattern | Decision | Decided by |
|---|---|---|
| Live Stripe key / payment mutation | `allow_with_signoff` | **guard-policies engine** (the real one) |
| `--action` with a hard-deny risk flag (impossible travel, compromised device) | `deny` | **guard-policies engine** |
| `--action` with an action type the engine does not know, a misspelled one included | refused, exit 2, with the known types | agent-gate |
| `rm -rf` of `/`, `~`, `*`, `.git`; force-push; `DROP TABLE`; destructive Supabase | `allow_with_signoff` | agent-gate high-risk rule |
| A command on the read-only list (`ls`, `cat`, `git status`, …) | `allow` | agent-gate |
| Any other command | `allow_with_signoff` | agent-gate (not recognized) |

**Honesty note:** money/benefit decisions come from the policy engine
(`evaluateGuardPolicy`). Irreversible-infrastructure decisions come from the
gate's own clearly-labeled rule. Both are tested; neither is covered by the formal
proofs, which describe the protocol around them. The receipt records which engine
decided.

## The receipt
Every decision emits an `EP-RECEIPT-v1`, Ed25519-signed by a stable local
agent-gate key, with the public key inline — verifiable offline with
[`@emilia-protocol/verify`](https://www.npmjs.com/package/@emilia-protocol/verify).
That's the point of the whole protocol: the decision isn't just made, it's
**provable after the fact**.

## Hosted vs. local
This file uses the engine **in-process** (no key, no network) — ideal for hooks
and CI. To gate against the **hosted** network policy (centrally managed
policies, audit, multi-tenant), call `POST /api/trust/gate` with an API key of your
organization instead ([ask for a pilot](https://www.emiliaprotocol.ai/pilot)). Same
decision vocabulary. The test key from
[/signup](https://www.emiliaprotocol.ai/signup) only watches; it cannot call this route.

---
Apache-2.0 · part of [EMILIA Protocol](https://www.emiliaprotocol.ai)
