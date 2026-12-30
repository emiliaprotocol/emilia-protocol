# @emilia-protocol/langgraph

Bind LangGraph and Agent Inbox human responses to exact, one-time EMILIA
authority.

Agent Inbox is a useful delivery and review surface. Its `accept`, `edit`,
`response`, and `ignore` values are application messages, not cryptographic
execution authority. This adapter enforces four boundaries:

```text
accept   + exact fresh receipt -> consume, then resume the frozen action
edit     + old/no receipt      -> require fresh authority for the edited action
response or ignore             -> pass as non-authorizing control flow
replay, forgery, drift         -> refuse
```

The exact action binding includes the action name, complete finite-JSON
arguments, and trusted LangGraph `threadId` plus `interruptId`. An edited field
therefore changes the receipt action. The adapter never treats a UI click or a
generic policy decision as authority.

## Install

```bash
npm install @emilia-protocol/langgraph
```

## Use

```js
import {
  bindLangGraphAction,
  createLangGraphApprovalAdapter,
} from '@emilia-protocol/langgraph';

const occurrence = {
  threadId: langGraphThread.thread_id,
  interruptId: langGraphInterrupt.id,
};

// Show this exact value to the approval service when requesting a receipt.
const action = bindLangGraphAction(interrupt.value.action_request, occurrence);

const adapter = createLangGraphApprovalAdapter({
  trustedKeys: [ISSUER_SPKI_B64URL],
  audience: MY_AUDIENCE, // names you in receipts, e.g. 'ep:org:acme:production'
  assuranceClass: 'class_a',
  approverKeys: ENROLLED_APPROVER_KEYS,
  rpId: 'approvals.example.com',
  allowedOrigins: ['https://approvals.example.com'],
  store: durableAtomicReceiptStore,
});

const decision = await adapter.resolve(
  interrupt.value,
  inboxResponse,
  receipt,
  occurrence,
);

if (decision.decision === 'resume') {
  // Resume only with the adapter's sanitized response. On accept this carries
  // the frozen interrupt action, never client-supplied replacement arguments.
  await client.runs.wait(langGraphThread.thread_id, assistantId, {
    command: { resume: [decision.response] },
  });
}
```

Resume through `command`. LangGraph takes `input` as a new start: it asks again, and
the receipt is already used up. Only a resume that goes through this code is guarded.
Agent Inbox can also resume a thread directly, so do not give it that access where an
action needs authority.

`assuranceClass` must be exactly `software` (the default), `class_a` or `quorum`.
Any other spelling, such as `Class-A`, throws when the adapter is built. `assurance_class`
is an accepted alias.

`audience` is the value that names you in receipts. Set it when your issuer serves others
with the same key, as the EMILIA hosted service does: the graph resumes only on a receipt for
exactly that value. A receipt for somebody else is refused as `audience_mismatch`, and
without the option every receipt that names an audience is refused as
`audience_unpinned`. See [your value and where you find it](../require-receipt/README.md#only-receipts-that-are-for-you).

**Which receipts resume the graph.** Only one that your issuer signed for this interrupt: its
action ends in a digest of the action name, its arguments, the thread and the interrupt. A
payment approval of the EMILIA hosted service is for `payment.release` and not for this tool
call with its arguments, so it is refused as `action_mismatch`. To run a payment on such an
approval, use
[`makeReceiptGate`](../require-receipt/README.md#run-a-payment-on-a-hosted-approval)
instead: without `target`, with the five fields of the approval as `requiredFields` and the
whole action as `observedAction`.

A receipt whose outcome is `allow_with_signoff` counts only with its approval: recorded
by the issuer in `authorization.status`, or carried as a Class-A signoff that verifies
against `approverKeys`. See the
[`@emilia-protocol/require-receipt` README](https://github.com/emiliaprotocol/emilia-protocol/tree/main/packages/require-receipt#readme)
for the states that count and for `allowUnrecordedApproval`.

For `decision: "reauthorize"`, request a new receipt for `decision.action` and
present the edit again. Never reuse the receipt for the pre-edit action.

The default consumption store is process-local. Production fleets must provide
a shared, atomic, ownership-fenced store. A receipt proves a pinned issuer signed
the exact action. It does not prove the UI was honest, the action executed, or
the real-world outcome. Execution and outcome evidence remain separate.

Apache-2.0. Reference implementation, experimental.
