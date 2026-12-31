<!-- SPDX-License-Identifier: Apache-2.0 -->
# Add Receipt Required to an MCP server in 10 minutes

Receipt Required is the adoption rail for irreversible agent tools:

```text
agent calls dangerous MCP tool
server returns 428 Receipt Required
agent obtains an EP-RECEIPT-v1 bound to the exact action
server verifies offline, consumes before mutation, then runs the tool
same receipt again is replay-refused
```

The idea is intentionally small:

> No receipt, no irreversible action.

## 1. Publish an Action Risk Manifest

Put this at `/.well-known/agent-actions.json`. Start with one dangerous tool.

```json
{
  "@version": "EP-ACTION-RISK-MANIFEST-v0.1",
  "service": {
    "name": "Acme MCP",
    "manifest_url": "https://mcp.example.com/.well-known/agent-actions.json"
  },
  "receipt_required": {
    "status": 428,
    "challenge_header": "Receipt-Required",
    "proof_header": "X-EMILIA-Receipt",
    "receipt_profile": "EP-RECEIPT-v1"
  },
  "defaults": {
    "read_only": "allow",
    "missing_receipt": "refuse",
    "invalid_receipt": "refuse",
    "stale_receipt": "refuse"
  },
  "actions": [
    {
      "id": "mcp.release_payment",
      "match": { "protocol": "mcp", "tool": "release_payment" },
      "action_type": "payment.release",
      "risk": "high",
      "receipt_required": true,
      "assurance_class": "class_a",
      "max_age_sec": 900,
      "execution_binding": {
        "required_fields": ["action_type", "amount_usd", "currency", "payment_instruction_id", "beneficiary_account_hash"]
      },
      "quorum": { "required": false }
    }
  ]
}
```

The manifest does not grant permission. It is a refusal contract: which action
requires proof, and what proof the caller must bring.

`execution_binding.required_fields` is mandatory on every guarded entry.
Without it a receipt is bound to the action TYPE only, so a claim signed for
"$1.00 to acct_OK" also authorizes "$999,999.99 to acct_ATTACKER". Name the
material fields the executor reads from its system of record. The gate in step 2
gets them as `requiredFields`, and the payment from your own records as
`observedAction`. It refuses unless the approved action has every one of them and
is exactly the observed one.

## 2. Wrap the dispatcher

Install the demand-side verifier:

```bash
npm i @emilia-protocol/require-receipt
```

The option `audience` below needs version 0.10.0 or later. Versions up to 0.9.2 ignore it.

Then resolve the current tool from the manifest and fail closed before the
mutation.

```js
import {
  findActionRequirement,
  makeReceiptGate,
} from '@emilia-protocol/require-receipt';

const manifest = await fetch('https://mcp.example.com/.well-known/agent-actions.json')
  .then((r) => r.json());
const gates = new Map();
const approverKeys = JSON.parse(process.env.EMILIA_APPROVER_KEYS_JSON);
const allowedOrigins = process.env.EMILIA_ALLOWED_ORIGINS.split(',');

// Inject a fleet-wide ownership-fenced implementation. reserve() must be an
// atomic insert-if-absent; an uncertain reservation remains closed.
const store = productionReceiptStore; // { reserve, commit, release }

function gateFor(req) {
  if (!gates.has(req.action_type)) {
    gates.set(req.action_type, makeReceiptGate({
      action: req.action_type,
      trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY].filter(Boolean),
      audience: process.env.EMILIA_AUDIENCE, // ep:org:<organization id>:<environment>
      approverKeys,
      rpId: process.env.EMILIA_RP_ID,
      allowedOrigins,
      assuranceClass: req.assurance_class,
      quorum: req.quorum,
      quorumPolicy: req.quorum?.required ? PINNED_QUORUM_POLICIES[req.id] : undefined,
      requiredFields: req.execution_binding.required_fields, // what the approval must cover
      maxAgeSec: req.max_age_sec,
      manifestUrl: '/.well-known/agent-actions.json',
      store,
    }));
  }
  return gates.get(req.action_type);
}

function stripEpControlArgs(args = {}) {
  const { __ep, emilia_receipt, ...clean } = args;
  return clean;
}

export async function guardedCallTool(name, args, extra = {}) {
  const req = findActionRequirement(manifest, { protocol: 'mcp', tool: name });
  // Deny by default: a tool the manifest does not list is refused, so a new or
  // misspelled name cannot slip past. List harmless tools with receipt_required: false.
  if (!req) return { status: 403, rejected: { reason: 'action_not_in_manifest' } };
  if (req.receipt_required === false) return handleTool(name, args, extra);

  const receipt = args.__ep?.receipt || args.emilia_receipt || extra._meta?.emilia_receipt;
  const clean = stripEpControlArgs(args);
  // Look the action up in your own records, once: the whole action that was approved.
  const observedAction = await readExactActionFromSystemOfRecord(req.action_type, clean);
  const result = await gateFor(req).run(
    receipt,
    { observedAction },
    // The tool acts on what was compared. A second lookup can find another payment.
    () => handleTool(name, clean, { ...extra, observedAction }),
  );
  return result.ok ? result.result : result.body;
}
```

`productionReceiptStore` must implement atomic, ownership-fenced
`{ reserve, commit, release }` operations. The gate verifies issuer trust,
WebAuthn assurance under the relying party's approver directory and RP/origin
scope, that the approved action is exactly the observed one, and one-time
consumption before invoking the tool.

`audience` says whose receipts you accept. An issuer that signs for many customers with one key
names the one it means in every receipt, and the hosted EMILIA service is one. Its values have the
form `ep:org:<organization id>:<environment>`. Yours is in the answer that issues an API key
(`receipt_audience`) and in the answer to every receipt you create (`audience`). A receipt for
somebody else is refused as `audience_mismatch`. Until you set a value, every receipt that names an
audience is refused as `audience_unpinned`. Leave it out only if your issuer signs for nobody else
and names no audience.

**Which receipts open this gate.** One for `payment.release` whose signed action,
`claim.canonical_action`, is exactly `observedAction`. A payment approval of the hosted EMILIA service is
such a receipt. Return all [seven members](../RECEIPT-REQUIRED.md#the-action-of-the-hosted-service) of its
action from your records; the five fields of the manifest are only the ones that it must have. Another
amount or payee, or a member more or less, is refused as `action_hash_mismatch`, and a lookup that finds
nothing as `observed_action_required`. What to put into the variables for the hosted service is in
[this table](../../packages/require-receipt/README.md#with-the-emilia-hosted-service).

## 3. Prove it cold

Run the repo examples with no account, API key, or EMILIA server:

```bash
FAST=1 node examples/mcp/payment-server.mjs
FAST=1 node examples/mcp/github-admin.mjs
FAST=1 node examples/mcp/prod-deploy.mjs
```

Each demo proves four things:

1. No receipt returns `428 Receipt Required`.
2. A named human signs the exact action and the tool runs.
3. The same receipt presented again is refused as `replay_refused`.
4. A tampered receipt is refused before mutation.

## 4. Go live with consume-before-write

For system-of-record enforcement, use `withMcpReceiptGuard` from
`@emilia-protocol/mcp-guard` with the SDK. It drives the live v1 flow:
require receipt, request signoff if needed, consume before mutation, then run the
tool. It reports the execution to the service only when you say what really
happened: give `observedAction` in the option `receiptParams`. The example below
does not.

```js
import { EPClient } from '@emilia-protocol/sdk';
import { withMcpReceiptGuard } from '@emilia-protocol/mcp-guard';

const ep = new EPClient({ apiKey: process.env.EP_API_KEY });

const guardedHandleTool = withMcpReceiptGuard(handleTool, {
  client: ep,
  executingSystem: 'acme-mcp-server',
  annotations: {
    release_payment: {
      irreversible: true,
      actionType: 'large_payment_release',
      targetResourceId: (args) => args.payment_id,
      amount: (args) => args.amount,
      currency: (args) => args.currency,
      approverId: 'ap_controller_jane',
      onSignoffRequired: async ({ signoff }) => waitForApprovedSignoff(signoff.signoff_id),
    },
  },
});
```

If consume fails, your `handleTool` function is never called.

## HTTP services

For ordinary APIs, use the same 428 rail with
`@emilia-protocol/require-receipt`:

```js
import { requireEmiliaReceipt } from '@emilia-protocol/require-receipt';

app.post(
  '/release-payment',
  requireEmiliaReceipt({
    trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY],
    audience: process.env.EMILIA_AUDIENCE, // as above
    action: 'payment.release',
    statusCode: 428,
    manifestUrl: '/.well-known/agent-actions.json',
    maxAgeSec: 900,
  }),
  (req, res) => res.json({ released: true, receipt: req.emiliaReceipt.receipt_id }),
);
```

This checks only that a payment was approved. It does not compare amount or payee
with the request, and it takes the same approval again. To run a payment, use
[`makeReceiptGate`](../../packages/require-receipt/README.md#run-a-payment-on-a-hosted-approval).

Omit `statusCode` only when you deliberately need the legacy 402/x402-compatible
shape.

## The test

An integration passes the Receipt Required test when this sentence is
mechanically true:

> If an agent changes money, code, permissions, records, or regulated state
> without a valid EMILIA receipt, the system rejects it; if it proceeds, the
> receipt proves exactly who authorized exactly what under exactly which policy.
