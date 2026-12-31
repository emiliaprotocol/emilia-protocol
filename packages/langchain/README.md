# @emilia-protocol/langchain

Guard [LangChain.js](https://js.langchain.com) tools with the **EMILIA Protocol** —
require an **offline-verifiable authorization receipt** (EP-RECEIPT-v1) before an
irreversible tool runs.

```
missing receipt  -> refused
valid receipt    -> runs
replayed receipt -> refused   (one-time consumption)
forged receipt   -> refused
```

Verification is offline Ed25519 over canonical JSON via
[`@emilia-protocol/require-receipt`](https://www.npmjs.com/package/@emilia-protocol/require-receipt)'s
canonical `makeReceiptGate` — **zero network, no vendor in the loop.** The receipt
becomes portable evidence an auditor can check without trusting the runtime.
*Necessary, not sufficient*: it composes with — never replaces — the tool's own checks.

> The base gate proves an accepted issuer signed the exact action. To claim a
> named human was present, also require `class_a` and verify a WebAuthn ceremony
> against your pinned approver directory, RP ID, and origin allowlist.

## Install

```bash
npm install @emilia-protocol/langchain   # brings in @emilia-protocol/require-receipt
```

## Recommended: offline receipt gate

```js
import { requireReceiptForLangChainTool } from '@emilia-protocol/langchain';

const guarded = requireReceiptForLangChainTool(wireTransferTool, {
  action: 'payment.release',           // semantic base action
  trustedKeys: [ISSUER_SPKI_B64URL],   // pin the issuer keys you trust
  audience: MY_AUDIENCE,               // names you in receipts, e.g. 'ep:org:acme:production'
  assuranceClass: 'class_a',
  approverKeys: ENROLLED_APPROVER_KEYS,
  rpId: 'approvals.example.com',
  allowedOrigins: ['https://approvals.example.com'],
  store: durableAtomicReceiptStore,    // { reserve, commit, release }
});

// The human-approved receipt travels as out-of-band call metadata:
await guarded.invoke(
  { to: 'acct_1', amount: 100 },
  { configurable: { emiliaReceipt: receipt } },
);
// missing/invalid/replayed/forged -> throws; valid + action-bound -> runs.
```

`assuranceClass` must be exactly `software` (the default), `class_a` or `quorum`.
Any other spelling, such as `Class-A`, throws when the guarded tool is built. `assurance_class`
is an accepted alias.

`audience` is the value that names you in receipts. Set it when your issuer serves others
with the same key, as the EMILIA hosted service does: the tool runs only on a receipt for
exactly that value. A receipt for somebody else is refused as `audience_mismatch`, and
without the option every receipt that names an audience is refused as
`audience_unpinned`. See [your value and where you find it](../require-receipt/README.md#only-receipts-that-are-for-you).

**Which receipts open this guard.** Only one that your issuer signed for this tool call: its
action ends in a digest of the tool name and the input. A payment approval of the EMILIA
hosted service is for `payment.release` and not for this tool call with its arguments, so it
is refused as `action_mismatch`. To run a payment on such an approval, use
[`makeReceiptGate`](../require-receipt/README.md#run-a-payment-on-a-hosted-approval)
instead: without `target`, with the five fields of the approval as `requiredFields` and the
whole action as `observedAction`.

A receipt whose outcome is `allow_with_signoff` counts only with its approval: recorded
by the issuer in `authorization.status`, or carried as a Class-A signoff that verifies
against `approverKeys`. See the
[`@emilia-protocol/require-receipt` README](https://github.com/emiliaprotocol/emilia-protocol/tree/main/packages/require-receipt#readme)
for the states that count and for `allowUnrecordedApproval`.

Per-call binding is automatic: the wrapper hashes the tool name and complete actual
input into the final action, so a receipt minted for one call cannot drive a different
one. `actionFor` may choose a semantic base action but cannot disable the exact binding.
An agent runtime (`createAgent`, LangGraph's `ToolNode`) hands the tool the whole tool
call as its input: `{ name, args, id, type: 'tool_call' }`. Bind the receipt to that object.
Once the underlying tool is invoked, an exception is an indeterminate
effect: the approval is consumed and automatic retry with the same receipt is refused.
Only release a reservation when you can prove the external effect never began.

The default store is process-local. Production fleets must provide a shared,
ownership-fenced store whose `reserve` is an atomic insert-if-absent and whose
`commit`/`release` can be called only by the reservation owner.

## Legacy: hosted policy gate

`guardAction` calls a hosted gate for a precheck-only allow/deny/signoff decision.
`withGuard` is retained for compatibility but now always refuses execution: neither
a hosted boolean nor an application callback is portable exact-action authority.
Use `requireReceiptForLangChainTool` for execution.

## What it is / isn't

- **Is:** an offline gate for exact-action issuer evidence, with optional pinned
  Class-A or quorum verification for named-human authorization.
- **Isn't:** authentication, access control, or a hosted runtime. It composes on top.

Apache-2.0. Reference implementation, experimental. Part of the
[EMILIA Protocol](https://github.com/emiliaprotocol/emilia-protocol) — an open
IETF-track authorization-receipt standard (`draft-schrock-ep-authorization-receipts`).
