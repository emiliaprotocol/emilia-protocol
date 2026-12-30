# @emilia-protocol/openai-guard

**Guard OpenAI-compatible tool calls with EMILIA Protocol.** Works with any
OpenAI-style tool-calling API — OpenAI, **xAI Grok**, Together, Fireworks, Groq.
The production path verifies a pinned, exact-action authorization receipt
offline and consumes it before the tool runs. Missing, forged, wrong-action, or
replayed evidence is refused.

```bash
npm install @emilia-protocol/openai-guard
```

## Production: offline receipt gate

```js
import { requireReceiptForOpenAITool } from '@emilia-protocol/openai-guard';

const releasePayment = requireReceiptForOpenAITool(bank.wire, {
  toolName: 'wire',
  action: 'payment.release',
  trustedKeys: [ISSUER_SPKI_B64URL],
  audience: MY_AUDIENCE, // names you in receipts, e.g. 'ep:org:acme:production'
  assuranceClass: 'class_a',
  approverKeys: ENROLLED_APPROVER_KEYS,
  rpId: 'approvals.example.com',
  allowedOrigins: ['https://approvals.example.com'],
  store: durableAtomicReceiptStore,
});

await releasePayment({
  destination: 'acct_9f12',
  amount: 82000,
  __ep: { receipt },
});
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
action ends in a digest of the tool name and the arguments (below). A payment approval of the
EMILIA hosted service is for `payment.release` and not for this tool call with its arguments,
so it is refused as `action_mismatch`. To run a payment on such an approval, use
[`makeReceiptGate`](../require-receipt/README.md#run-a-payment-on-a-hosted-approval)
instead: without `target`, with the five fields of the approval as `requiredFields` and the
whole action as `observedAction`.

A receipt whose outcome is `allow_with_signoff` counts only with its approval: recorded
by the issuer in `authorization.status`, or carried as a Class-A signoff that verifies
against `approverKeys`. See the
[`@emilia-protocol/require-receipt` README](https://github.com/emiliaprotocol/emilia-protocol/tree/main/packages/require-receipt#readme)
for the states that count and for `allowUnrecordedApproval`.

The action is ALWAYS argument-bound. Whatever base action you give, the wrapper
appends a digest of the tool name and the exact arguments that will execute:

```
payment.release:sha256:<digest of {tool, args}>
```

Mint the receipt against that bound action (`bindToolAction` from
`@emilia-protocol/require-receipt` computes it). A receipt for the bare string
`payment.release` authorizes nothing, and a receipt bound to one set of
arguments cannot be spent on another. `actionFor(args, call)` only refines the
base action type; it cannot replace or disable the digest.

Pass `toolName` explicitly when the wrapped function is anonymous or the bundle
is minified, so the binding does not move with a local identifier. The default
replay store is process-local; production fleets must provide a shared,
ownership-fenced `{ reserve, commit, release }` store.

## Try it offline (~5s)

```bash
node packages/openai-guard/example.mjs
# 1) no receipt -> refused   2) bound receipt -> released
# 3) same action, other args -> refused   4) replay -> refused
```

## Legacy hosted policy client

```js
import { guard } from '@emilia-protocol/openai-guard';

const result = await guard({
  action: 'payment.release',
  actor: 'ep:entity:agent-7',
  context: { value_usd: 82000, resource_ref: 'acct_9f12' },
}, { apiKey: process.env.EP_API_KEY });
```

This path accepts only a successful `allow` carrying a durable `commit_ref`.
Network errors, non-2xx responses, unknown verdicts, and malformed bodies deny.
It is still the operator's online decision, not portable authorization evidence;
use the receipt gate above for irreversible work.

## Guard a whole tool-calling loop (Grok / OpenAI)

```js
import OpenAI from 'openai';
import { runToolCalls } from '@emilia-protocol/openai-guard';

const client = new OpenAI({ apiKey: process.env.XAI_API_KEY, baseURL: 'https://api.x.ai/v1' }); // Grok
const res = await client.chat.completions.create({ model: 'grok-4', messages, tools });
const msg = res.choices[0].message;

const toolResults = await runToolCalls(msg.tool_calls, {
  lookup_invoice: { fn: lookupInvoice, readOnly: true },       // explicitly read-only
  release_payment: {                                          // irreversible → gated
    actionFor: (a) => `payment.release:${a.destination}:${a.amount}`,
    fn: releasePaymentImpl,
  },
}, {
  receipts: { [toolCallId]: receipt },
  trustedKeys: [ISSUER_SPKI_B64URL],
  audience: MY_AUDIENCE, // names you in receipts, e.g. 'ep:org:acme:production'
  assuranceClass: 'class_a',
  approverKeys: ENROLLED_APPROVER_KEYS,
  rpId: 'approvals.example.com',
  allowedOrigins: ['https://approvals.example.com'],
  store: durableAtomicReceiptStore,
});

// feed `toolResults` (role:"tool" messages) back to the model and continue the loop.
```

Point it at OpenAI, Together, Fireworks, etc. by swapping the `baseURL` — the
guard layer is identical.

## Legacy hosted signoff flow (`/receipt`)

This submodule maps 1:1 to the hosted API-key endpoints. The approver decides on
their own device, outside this package.

```js
import { mintReceipt, requestSignoff, verifyReceipt } from '@emilia-protocol/openai-guard/receipt';

const apiKey = process.env.EP_API_KEY;

// 1. Mint a pre-action receipt — the server runs EMILIA's verified policy engine.
const receipt = await mintReceipt({
  apiKey,
  organization_id: 'org_123',
  action_type: 'large_payment_release',   // a GUARD_ACTION_TYPES value
  target_resource_id: 'invoice_4421',
  amount: 84000,
});

if (receipt.signoff_required) {
  // 2. Request signoff on that receipt from a named approver.
  const { signoff_id } = await requestSignoff({
    apiKey,
    receipt_id: receipt.receipt_id,
    approver_id: 'ep:approver:jchen-controller',
  });

  // 3. Send the approver this link. EMILIA does not.
  console.log(`https://www.emiliaprotocol.ai/signoff/${signoff_id}`);
}

// 4. Offline-verify a signed EP-RECEIPT-v1 (install @emilia-protocol/verify).
// const v = await verifyReceipt(signedReceiptDoc, issuerPublicKey);
```

`approver_id` is the ID the approver's passkey is enrolled under: 3-128 letters, digits
or `: _ . @ -`. Someone whose API key may enroll approvers does that at
[/approvers/enroll](https://www.emiliaprotocol.ai/approvers/enroll), on the approver's
own device. The identity behind the API key cannot be its own approver.
Once your organization has an approver, the page says "One more step" for every further
passkey: a passkey confirms the new one there, the approver's own, or another
approver's for somebody who never had one. Without that it counts after 72 hours. Until
then every signing page of that approver shows it, and any approver can take it away
with their passkey.
Leave `approver_id` out only for a receipt minted with a `quorum_policy`, which names its
own approvers. Once the approver has signed,
`GET /api/v1/trust-receipts/{receipt_id}` answers with `receipt_status`
`approved_pending_consume`.

`approveSignoff({ apiKey, signoff_id, approved_action_hash })` and `rejectSignoff` decide
with the approver's own API key instead of their device. `approved_action_hash` is the
`action_hash` of the receipt. This enforces separation of duty; it does **not** establish
human presence, user verification, or a passkey ceremony, and a dashboard or Slack UX
does not upgrade it. The service refuses it (`insufficient_assurance`) for a receipt that
requires Class A, and its policy requires Class A for every signoff it demands today.

Endpoints: `/api/v1/trust-receipts`, `/api/v1/signoffs/request`,
`/api/v1/signoffs/{id}/approve`, `/api/v1/signoffs/{id}/reject`.

## Scope

This package enforces receipt verification, exact-action binding, and one-time
consumption at the tool boundary. It does not prove business correctness or what
a person perceived, and it does not replace the resource owner's authorization,
fraud, safety, or legal controls. Apache-2.0.

End-to-end runnable Grok demo: [`examples/grok-guard.mjs`](../../examples/grok-guard.mjs).
