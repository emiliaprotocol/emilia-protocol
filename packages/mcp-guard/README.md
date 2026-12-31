# @emilia-protocol/mcp-guard

**EP-MCP middleware — accountability for irreversible MCP tool calls.**
Reference implementation, **experimental**.

It wraps the function your MCP server already uses to dispatch a tool call.
Every call counts as **irreversible** unless you mark the tool as harmless. An
irreversible call routes through **consent → Class-A signoff → an emitted
EP-RECEIPT-v1 → an appended provenance entry**, then runs the tool. A tool you
marked harmless **passes straight through** with no added overhead.

It also ships the **demand hook**: a helper that enforces *"no irreversible tool
call without a valid receipt"* and returns a clear legacy MCP refusal object —
so a well-behaved agent knows exactly what to bring and retries on its own.

```bash
npm install @emilia-protocol/mcp-guard @emilia-protocol/require-receipt
```

## Sentinel loop breaker

The package now includes a local, zero-network identical-call circuit breaker.
It fingerprints the complete material tool call, ignores receipt carrier fields,
and bounds both its time window and memory:

```js
import { withMcpLoopBreaker } from '@emilia-protocol/mcp-guard';

const dispatch = withMcpLoopBreaker(handleTool, {
  maxIdenticalCalls: 3,
  windowMs: 10_000,
  maxEntries: 2_048,
});
```

The fourth identical call in the default ten-second window returns a truthful
429 `emilia_identical_tool_loop` refusal. Different arguments have different
fingerprints. This is a cost/safety circuit breaker, not execution authority;
compose it outside `withMcpGuard` when both controls are required.

Secret detection must block or quarantine the original call. This package does
not silently redact an already-approved payload, because that would execute a
different action than the one whose digest was authorized.

## What this is — and what it is NOT

- **Reference implementation.** It exercises the control flow, the demand
  hook, the EP-RECEIPT-v1 emission *shape*, and an append-only provenance ledger
  — all in-process with pluggable adapters. Status: experimental.
- **The EP Core is FROZEN.** This package **never** mints, mutates,
  re-canonicalizes, or re-signs an `EP-RECEIPT-v1`. Issuance and consent/signoff
  are delegated to **caller-supplied adapters** (an EP host,
  [`@emilia-protocol/issue`](https://www.npmjs.com/package/@emilia-protocol/issue),
  a WebAuthn authenticator).
- **Composition, not ownership.** The "provenance entry" is an **additive
  composite** that *bundles references* to existing v1 receipts (by `receipt_id`
  + content hash). It is **not** a new wire format for receipts and changes
  nothing about Core. The full chained object (`EP-PROVENANCE-CHAIN-v1`) is a
  **spec proposal governed by a PIP** — this package only anchors the minimal
  in-process ledger.
- **No new trust.** Verification reuses
  [`@emilia-protocol/require-receipt`](https://www.npmjs.com/package/@emilia-protocol/require-receipt)
  (offline Ed25519, pinned issuer keys). Re-verifying provenance = re-verifying
  each linked v1 receipt + checking the append-only hash chain.
- **Fails closed.** Missing receipt, broken signature, wrong action binding,
  stale receipt, tampered ledger entry → **refusal**, never silent pass.
- **Agent identity is a CLAIM** (scoped, attestable) — this package does not
  assert EP proves strong agent identity. **Liability attestation** names an
  accountable owner; it is *evidence, not a legal determination*.

## The flow

```
MCP tool call ── classify ─┬─ reversible / read-only ─────────────────► run tool
                           │
                           └─ irreversible
                               ├─ receipt presented ─► demand hook (offline verify)
                               │                         ├─ invalid ─► refusal (STOP)
                               │                         └─ valid ──► append provenance ─► run
                               └─ no receipt ─► consent ─► Class-A signoff ─► issueReceipt
                                                  │           │                  │
                                                  └─ deny ─► refusal (STOP) ◄┘ (any stage)
                                                                                  │
                                       self-verify issued EP-RECEIPT-v1 (fail closed)
                                                                                  │
                                                          append provenance ─► run tool
```

## Wiring it into an MCP server's tool dispatch

### Customer-owned protection activation

`withCustomerOwnedProtectionGateway()` is the production assembly path for a
customer-signed Consequence Firewall protection plan. Gate verifies the signed
`EP-PROTECTION-ACTIVATION-v1` artifact first. The owning process then pins its
exact digest, customer identity, customer key, tenant, and gateway before this
wrapper derives the MCP tool map.

```js
import { withCustomerOwnedProtectionGateway } from '@emilia-protocol/mcp-guard';
import { verifyProtectionActivation } from '@emilia-protocol/gate/protection-activation';

const verifiedActivation = verifyProtectionActivation(activation, {
  trusted_keys: customerKeys,
  expected: {
    activation_id: 'activation:finance:01',
    tenant_id: 'tenant:finance',
    gateway_id: 'gateway:finance:mcp',
    authorizer_id: 'customer:finance',
  },
});

const dispatch = withCustomerOwnedProtectionGateway(handleTool, {
  verifiedActivation,
  expectedActivationDigest: pinnedActivationDigest,
  expectedOwnerId: 'customer:finance',
  expectedOwnerKeyId: 'key:finance-protection',
  tenantId: 'tenant:finance',
  gatewayId: 'gateway:finance:mcp',
  ledger: durableProvenanceLedger,
  store: durableReceiptConsumptionStore,
  readOnlyTools: ['get_balance'],
});
```

Selected MCP tools inherit the signed manifest's action family and assurance
floor. Unknown tools remain irreversible by default. Only a locally configured
read-only set passes without a receipt. The wrapper receives the tool handler,
not provider credentials, so the executor keeps credential custody.

The signed activation is gateway configuration. It is not per-action
authorization, proof that a connector was installed, proof of complete
mediation, or proof of an external effect. Production assembly requires both a
durable one-time consumption store and a durable, startup-verified provenance
ledger.

`withMcpGuard` wraps the dispatcher the server already calls. It does **not**
touch transport, schemas, or the tool list.

```js
import {
  createPostgresProvenanceLedgerStore,
  ProvenanceLedger,
  withMcpGuard,
} from '@emilia-protocol/mcp-guard';

const provenanceStore = createPostgresProvenanceLedgerStore({
  query: (text, params) => pgPool.query(text, params),
  tenantId: 'tenant:production',
  ledgerId: 'mcp:primary',
});
const provenanceLedger = await ProvenanceLedger.open({ store: provenanceStore });

// `handleTool(name, args, extra)` is your server's existing dispatcher.
const guardedHandleTool = withMcpGuard(handleTool, {
  // 1) Which tools are irreversible? All of them, except those you mark here.
  annotations: {
    release_payment: { irreversible: true, action: 'payment.release' },
    delete_record:   { irreversible: true, action: 'record.delete' },
    search_entities: { irreversible: false },          // harmless: pass through
  },
  defaultIrreversible: true, // secure default; explicitly annotate read-only tools

  // 2) Demand hook config (offline verify; pin the issuers you trust).
  verifyOpts: {
    trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY],   // base64url SPKI
    audience: process.env.EMILIA_AUDIENCE,             // names you, e.g. 'ep:org:acme:production'
    maxAgeSec: 900,
    allowedOutcomes: ['allow', 'allow_with_signoff'],
    assuranceClass: 'class_a',
    approverKeys: ENROLLED_APPROVER_KEYS,
    rpId: 'tools.example.com',
    allowedOrigins: ['https://tools.example.com'],
    // Required for quorum: relying-party-pinned roster, threshold, roles,
    // initiator exclusion, and distinct-human/key requirements.
    quorumPolicy: HIGH_RISK_TOOL_QUORUM_POLICY,
  },

  // 3) One-time consumption. reserve() is an atomic insert-if-absent; commit
  // and release are ownership-fenced. Use one durable store across the fleet.
  store: durableReceiptStore, // { reserve, commit, release }

  // 4) Durable provenance. Startup reloads and verifies the stored chain;
  // each entry commits before the protected handler is called.
  ledger: provenanceLedger,

  // 5) Adapters — REQUIRED to exercise Path B (mint a new receipt).
  //    Without them the middleware fails closed at the first missing stage.
  requestConsent:       async (ctx) => ({ approved: await askUser(ctx) }),
  requestClassASignoff: async (ctx) => ({ approved: await webauthnAssert(ctx) }),
  issueReceipt:         async (ctx) => ({ receipt: await epHost.mint(ctx) }), // EP-RECEIPT-v1
});

// Then dispatch through the guarded function instead of the raw one.
const result = await guardedHandleTool(name, args, { _meta: request.params._meta });
```

`assuranceClass` must be exactly `software`, `class_a` or `quorum`, both in
`verifyOpts` and on a single annotation, where it replaces the shared level for
that tool. Any other spelling, such as `Class-A`, throws when the guard is
built. Without a level `withMcpGuard` requires `class_a`.

`verifyOpts.audience` is the value that names you in receipts. Set it when your issuer serves others
with the same key, as the EMILIA hosted service does: a tool runs only on a receipt for
exactly that value. A receipt for somebody else is refused as `audience_mismatch`, and
without the option every receipt that names an audience is refused as
`audience_unpinned`. See [your value and where you find it](../require-receipt/README.md#only-receipts-that-are-for-you).

**Which receipts open this guard.** `withMcpGuard` runs a tool only on a receipt that your
issuer signed for this tool call: its action ends in a digest of the tool name and the
arguments. A payment approval of the EMILIA hosted service is for `payment.release` and not
for this tool call with its arguments, so it is refused as `action_mismatch`.
`demandReceipt` accepts it for `payment.release`, but compares only that name, not the
amount or the payee. To run a payment on such an approval, use
[`makeReceiptGate`](../require-receipt/README.md#run-a-payment-on-a-hosted-approval)
instead: without `target`, with the five fields of the approval as `requiredFields` and the
whole action as `observedAction`.

Both presented receipts and receipts minted by Path B are reserved before the
tool is invoked and committed after any invocation attempt. A replay, concurrent
presentation, or uncertain effect cannot reuse the same approval. The default
store is process-local for examples only; production fleets must inject the
shared durable store shown above.

For every irreversible call, the middleware binds the receipt to the configured
action family **and** a strict-canonical digest of the tool name and material
arguments. For example, `payment.release` becomes
`payment.release:sha256:<digest>`. Changing an amount, destination, or any other
argument therefore produces a different required action. Values outside EP's
executor canonical profile (including unsafe integers, `NaN`, `undefined`, and
cyclic objects) refuse before an adapter or tool executes. Finite decimal
measurements are accepted and bound to their exact JSON representation.
`issueReceipt(ctx)` must mint the exact `ctx.action` supplied by the guard.

> **Do not edit the shared mcp-server in this repo to adopt this.** The exact,
> minimal change is a one-line swap at the dispatch site
> (`handleTool(...)` → `guardedHandleTool(...)`) plus constructing the wrapper
> once at startup. See **"Exact wiring"** at the bottom.

## Live v1 enforcement with the SDK

If you want the system-of-record guarantee, use `withMcpReceiptGuard` with
`@emilia-protocol/sdk`. The MCP wrapper classifies the tool call; the SDK drives
the live v1 loop: create receipt → request signoff if required → consume before
the write → run the tool. It attests the execution only when you say what really
happened: `receiptParams: { observedAction: ({ result }) => ({ ... }) }`. The example
below does not.

```js
import { EPClient } from '@emilia-protocol/sdk';
import { withMcpReceiptGuard } from '@emilia-protocol/mcp-guard';

const ep = new EPClient({
  apiKey: process.env.EP_API_KEY,
  baseUrl: process.env.EP_BASE_URL,
});

const guardedHandleTool = withMcpReceiptGuard(handleTool, {
  client: ep,
  executingSystem: 'acme-mcp-server',
  annotations: {
    release_payment: {
      irreversible: true,
      actionType: 'large_payment_release',
      targetResourceId: (args) => args.payment_id,
      afterState: (args) => ({ payment_id: args.payment_id, amount: args.amount, currency: args.currency }),
      amount: (args) => args.amount,
      currency: (args) => args.currency,
      approverId: 'ap_controller_jane',
      onSignoffRequired: async ({ signoff }) => waitForApprovedSignoff(signoff?.signoff_id),
    },
    search_payments: { irreversible: false },
  },
});

// One-line dispatch swap:
const result = await guardedHandleTool(name, args, { _meta: request.params._meta });
```

If consume fails, `handleTool` is never called. If signoff is required and
`onSignoffRequired` is omitted, the SDK fails closed and the irreversible tool
does not run.

To report what ran, give `observedAction` in `receiptParams`: the values that were
really used, taken from the tool's result. A tool that throws or answers
`isError: true` is not reported as done. Its approval stays used up, and the evidence
says that nobody reported.

## The demand hook on its own

Use it anywhere you can read a tool call. Returns a verified result or a
ready-to-return legacy refusal **object** (not an HTTP response), so it drops
into any MCP tool-dispatch path.

```js
import { demandReceipt } from '@emilia-protocol/mcp-guard';

const d = demandReceipt({
  action: 'payment.release',
  args,                                  // carries __ep.receipt / __ep.receipt_b64 / emilia_receipt
  meta: request.params._meta,            // or x-emilia-receipt header passthrough
  verifyOpts: { trustedKeys: [issuerPubKey], audience: 'ep:org:acme:production', maxAgeSec: 900 },
});

if (!d.ok) return d.refusal;             // FAIL CLOSED — hand this back to the agent
// d.verified = { ok, outcome, subject, receipt_id, signer }
```

The refusal object (legacy MCP problem-details shape):

```json
{
  "ep_refused": true,
  "status": 402,
  "code": "emilia_receipt_required",
  "title": "EMILIA Receipt Required",
  "required": {
    "action": "payment.release",
    "header": "X-EMILIA-Receipt: base64(<EP-RECEIPT-v1 JSON>)",
    "retry_with": "__ep.receipt = <EP-RECEIPT-v1 JSON>  (or __ep.receipt_b64 = base64(JSON))",
    "how": "Gate this action first (ep_guard_action / the trust gate), obtain an EP-RECEIPT-v1, then retry this tool with __ep.receipt set."
  }
}
```

## Where the agent puts the receipt

The middleware looks, in order, at:

1. `args.__ep.receipt` — the EP-RECEIPT-v1 object inline
2. `args.__ep.receipt_b64` — `base64(JSON)`
3. `args.emilia_receipt` — object, body-style (matches require-receipt)
4. `_meta['x-emilia-receipt']` — `base64(JSON)`, header-style passthrough

EP control fields (`__ep`, `emilia_receipt`) are stripped before the real tool
runs.

## Classification rules (first hit wins)

1. **Per-call escalation** — `args.__ep.irreversible === true` (caller data cannot downgrade)
2. **Trusted local annotation** — `annotations[name].irreversible`.
   `destructiveHint` may only escalate. MCP `readOnlyHint` is advisory and is
   ignored by default; set `trustReadOnlyHints: true` only after independently
   validating the metadata source.
3. **Policy fn** — an optional `policy(name, args)` for rules that a list of
   names cannot express. `true` or `{ irreversible: true }` marks the call
   irreversible. Only the explicit answer `{ irreversible: false }` marks it
   harmless. A plain `false` marks nothing: rule 4 decides. A throwing policy is
   treated as irreversible (fail safe).
4. **Default** — `defaultIrreversible`: every other tool is irreversible unless
   you set this to `false`

`getAnnotations()` is treated as untrusted registry metadata: it may contribute
only `destructiveHint`/`readOnlyHint`, cannot replace a locally pinned action or
`irreversible` decision, and a throwing resolver fails closed.

## Provenance ledger

```js
import {
  createPostgresProvenanceLedgerStore,
  ProvenanceLedger,
} from '@emilia-protocol/mcp-guard';

const store = createPostgresProvenanceLedgerStore({
  query: (text, params) => pgPool.query(text, params),
  tenantId: 'tenant:production',
  ledgerId: 'mcp:primary',
});
const ledger = await ProvenanceLedger.open({ store });
// ... after some guarded irreversible calls:
ledger.verifyChain();   // { ok: true, length } or { ok:false, reason, index } — fails closed
ledger.entries;         // frozen EP-PROVENANCE-ENTRY-v1 snapshot
```

Each entry references one v1 receipt (`receipt_id` + content hash), the verified
summary (outcome/subject/signer), the scoped **agent claim**, and the
**liability** owner. `verifyChain()` proves that the supplied entry array is
self-consistent. It cannot by itself detect truncation to an earlier valid
prefix and does **not** replace per-receipt verification. The shipped
PostgreSQL store supplies the durable append-only head and atomic
compare-and-append that the in-memory chain alone cannot provide.

`withMcpGuard()` requires a durable, startup-opened ledger by default. The
literal `allowEphemeralLedger: true` escape hatch exists only for tests and
local demonstrations; it must not be used for a production audit trail. Install
`sql/provenance-ledger-v1.sql`, grant its two RPCs to a dedicated runtime role,
and grant no table privileges. Before granting the runtime role, the deployment
owner calls `ep_mcp_provenance_bind(tenant_id, ledger_id)` once. The binding is
permanent: one installed schema is one tenant/ledger authority domain, so a
runtime that bypasses the adapter cannot select another tenant's history.

## What needs a live MCP host / signer to exercise

This is a reference implementation. The following require real infrastructure
and are intentionally adapter-shaped (no-op defaults **fail closed**):

| Capability | Needs | Adapter |
| --- | --- | --- |
| End-to-end tool dispatch | a running MCP host calling `handleTool` | wire `withMcpGuard` at the dispatch site |
| Real consent UX | a user-facing consent surface | `requestConsent` |
| Class-A signoff | a WebAuthn / hardware authenticator + a named approver | `requestClassASignoff` |
| Mint EP-RECEIPT-v1 | an EP host **or** `@emilia-protocol/issue` + signing keys | `issueReceipt` |
| Offline verify | pinned issuer public keys, and the audience that names you | `verifyOpts.trustedKeys`, `verifyOpts.audience` |

Without adapters you can still exercise: classification, the **demand hook**
against a pre-issued receipt, the **402 refusal** path, and the **provenance
ledger** chain verification — all offline, no network. Construct an ephemeral
ledger only with `allowEphemeralLedger: true` and only for that purpose.

## Exact wiring (no edits to the shared mcp-server)

1. **Install** `@emilia-protocol/mcp-guard` and `@emilia-protocol/require-receipt`.
2. **At server startup**, open and verify the durable provenance ledger, then
   build the wrapper once:
   ```js
   import { ProvenanceLedger, withMcpGuard } from '@emilia-protocol/mcp-guard';
   const guardedHandleTool = withMcpGuard(handleTool, {
     ledger: await ProvenanceLedger.open({ store: durableProvenanceStore }),
     /* annotations, policy, verifyOpts, adapters */
   });
   ```
3. **At the dispatch site** (inside the `CallToolRequestSchema` handler), change
   the single call:
   ```diff
   - const out = await handleTool(name, args, { _meta: req.params._meta });
   + const out = await guardedHandleTool(name, args, { _meta: req.params._meta });
   ```
   That single substitution is the whole adoption. Nothing else changes — the
   tool list, schemas, and transport are untouched.
4. **Return the refusal verbatim.** When the result is `{ ep_refused: true }`,
   surface it as the tool result so the agent can read `required.retry_with` and
   come back with a receipt.
5. Monitor append failures. A failed durable append prevents the protected
   handler from running; it is never silently downgraded to memory.

Apache-2.0 · part of [EMILIA Protocol](https://www.emiliaprotocol.ai) ·
**reference implementation, experimental**
```
