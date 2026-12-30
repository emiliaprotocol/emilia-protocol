# @emilia-protocol/require-receipt

**The demand side of the EMILIA network.** One line that lets any service refuse
an irreversible agent action unless it arrives with a verifiable Trust Receipt —
proof that a named human accountably authorized *this exact action*.

This is **not auth** ("who are you") and **not permissions** ("are you allowed
here"). It's *portable accountability evidence the service keeps for its own
liability* — and the thing that makes agents adopt EMILIA on their own.

> **Scope of what this enforces.** `require-receipt` verifies the receipt's
> signature, freshness, assurance tier, and action binding. Exact parameter
> binding is available only when the relying service supplies its real
> system-of-record action, action hash, required fields, and CAID selector. A
> middleware configured with only `action` proves only that the trusted issuer
> signed that action type. Use `@emilia-protocol/gate` or the edge handler below
> for the full reserve-before-effect and one-use consequence boundary.
> A receipt that says `allow_with_signoff` must also carry its approval; see
> [What `allow_with_signoff` needs](#what-allow_with_signoff-needs).
> Pinning an issuer key does not say for whom that issuer signed. With the key of
> the EMILIA hosted service, set `audience` as well; see
> [Only receipts that are for you](#only-receipts-that-are-for-you).

```bash
npm install @emilia-protocol/require-receipt
```

> The option `audience` needs version 0.10.0 or later. Versions up to 0.9.2 ignore it.

## Require a receipt (Express / Connect / Next route handler)

```js
import { requireEmiliaReceipt } from '@emilia-protocol/require-receipt';

app.post(
  '/release-payment',
  requireEmiliaReceipt({
    trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY], // base64url SPKI you trust
    audience: process.env.EMILIA_AUDIENCE, // your own value, e.g. 'ep:org:acme:production'
    action: 'payment.release',
    statusCode: 428, // new Receipt Required rail; omit for legacy 402 compatibility
    manifestUrl: '/.well-known/agent-action-control.json',
    authorization: {
      authorization_endpoint: 'https://approve.example.com/api/v1/approvals',
      flow: 'EP-APPROVAL-v1',
    },
    // What an approval of the EMILIA hosted service covers. Its route takes exactly this list.
    requiredFields: [
      'action_type', 'amount_usd', 'currency', 'payment_instruction_id', 'beneficiary_account_hash',
    ],
    caidSelector: { field: 'action_caid' },
    maxAgeSec: 900,
  }),
  (req, res) => {
    // Only reached if a fresh, untampered receipt from a trusted issuer, bound
    // to this action_type, was presented. req.emiliaReceipt holds the verified
    // claim. Parameter-level binding (amount/beneficiary/…) is the Gate's job —
    // see the scope note above.
    res.json({ released: true, receipt: req.emiliaReceipt.receipt_id });
  },
);
```

### With the EMILIA hosted service

What to put into the examples when the EMILIA hosted service gives the approvals:

| In the examples | Value |
|---|---|
| `EMILIA_ISSUER_PUBKEY` | The service's signing key: the `public_key` of `ep-signing-key-1` at `https://www.emiliaprotocol.ai/.well-known/ep-keys.json`. Copy it into your configuration once. |
| `EMILIA_AUDIENCE` | `ep:org:<organization id>:<environment>`. [Where yours is](#only-receipts-that-are-for-you). |
| `authorization_endpoint` | `https://www.emiliaprotocol.ai/api/v1/approvals`, both where you ask for receipts and in the agent's own configuration. |
| `EMILIA_API_KEY` | The agent's Cloud key, `ept_live_...`, [issued](https://github.com/emiliaprotocol/emilia-protocol/blob/main/docs/api/ROUTES.md#post-apicloudtenantstenantidapi-keys) with the permission `approval_request`. An `ep_live_...` key is answered with 401, a Cloud key without the permission with 403. |
| `approver_id` | Somebody who has enrolled a passkey at `https://www.emiliaprotocol.ai/approvers/enroll`. The service takes the request for anybody, but only an enrolled person can approve it. |
| `approverKeys`, `rpId`, `allowedOrigins` for [`class_a`](#how-strong-must-the-approval-be) | The entry that the enrollment page shows, named by its `credential_id`; `'emiliaprotocol.ai'`; `['https://www.emiliaprotocol.ai']`. |

### Only receipts that are for you

A signature says who issued a receipt. It does not say for whom. The EMILIA hosted
service signs the receipts of all its customers with one key, so it names the customer
in every receipt, in the signed member `audience`. Set `audience` to your own value, or
to a list of the values you accept:

```js
requireEmiliaReceipt({
  trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY],
  audience: 'ep:org:acme:production',
  action: 'payment.release',
});
```

| The receipt | `audience` is set | `audience` is not set |
|---|---|---|
| names exactly a value you set | accepted, if everything else holds | |
| names another value | `audience_mismatch` | `audience_unpinned` |
| names nobody | `audience_missing` | accepted, if everything else holds |

`verifyEmiliaReceipt`, `requireEmiliaReceipt`, `makeReceiptGate`, the edge handler and
the single-file gate all take the option. Values are compared whole: there is no wildcard,
and upper and lower case differ. An empty value stops the program when the guard is built
(`audience_option_invalid`).

**Where your value is.** The hosted service writes it as
`ep:org:<organization id>:<environment>`. It is in the answer that issues an API key
(`receipt_audience`), and in the answer to every receipt you create (`audience`). An
`ep_live_` key belongs to the environment `production`. Read it there. Do not copy it from
a receipt that somebody presents to you: that one says for whom *it* is.

An issuer whose key signs only for you can leave the member out, and then there is nothing
to set. If you run an issuer for several parties, name the audience in what you sign.

### How strong must the approval be?

`assuranceClass` names the level a receipt must prove:

| Level | A receipt must show |
|---|---|
| `software` | a signature by an issuer you trust. This is the default when you leave the option out. It does not prove that a person was present. |
| `class_a` | also the approval of a named person, signed with a key you enrolled |
| `quorum` | also the approvals of several different people, as your `quorumPolicy` demands |

```js
requireEmiliaReceipt({
  trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY],
  audience: process.env.EMILIA_AUDIENCE,
  action: 'payment.release',
  assuranceClass: 'class_a',
  approverKeys: ENROLLED_APPROVER_KEYS, // { keyName: { approver_id, key_class: 'A', public_key } }
  rpId: 'pay.example.com',
  allowedOrigins: ['https://pay.example.com'],
});
```

These values fit an issuer of your own, whose approvers use their passkey at `pay.example.com`.
[Those of the hosted service](#with-the-emilia-hosted-service) are in the table above.

Write the level exactly as in the table. Any other spelling (`Class-A`,
`Quorum`, an empty string, `null`) stops the program when the guard is built,
with the reason `assurance_class_unknown`. `evaluateReceiptAssurance` answers
`ok: false` with the same reason. The alias `assurance_class` follows the same
rule.

A receipt selects an approver key by its name in `approverKeys`. Only names you
put there yourself count, and an empty name never does.

## What `allow_with_signoff` needs

`claim.outcome` is the issuer's policy decision. `allow_with_signoff` says that
the action is allowed once a named human signs off. It does not say that the
human did. `verifyEmiliaReceipt`, `requireEmiliaReceipt` and `makeReceiptGate`
therefore accept it only together with the approval, in one of two forms:

- **Recorded.** The signed payload says that the approval was given:
  `authorization.status` is `approved` or `approved_pending_consume`, or an
  embedded `signoff` has the signed decision `approved`. A record with no `status`
  needs both `approver_id` and `approved_at`.
- **Verified.** The receipt carries evidence of the approval, and it verifies
  against the `approverKeys` you pinned. Two formats count here: an
  `assurance_proof` (`EP-ASSURANCE-PROOF-v1`, for one person or a quorum;
  [how one is made](https://github.com/emiliaprotocol/emilia-protocol/blob/main/examples/mcp/_kit.mts))
  and an embedded Class-A `signoff`. This package does not read a quorum document
  (`EP-QUORUM-v1`); `@emilia-protocol/gate` does.

```js
// The payload an issuer signs once the person has approved
{
  receipt_id: 'rcpt_...',
  created_at: '2026-06-04T00:00:30Z',
  claim: { action_type: 'payment.release', outcome: 'allow_with_signoff', approver: 'ep:approver:cfo' },
  authorization: { status: 'approved', signoff_required: true, approver_id: 'ep:approver:cfo', approved_at: '2026-06-04T00:00:20Z' },
}
```

| The signed payload | Refused as |
|---|---|
| says `allow_with_signoff` and records no approval | `approval_not_recorded` |
| sets `authorization.signoff_required` and does not record that it was given | `approval_not_recorded` |
| records the approval as open, refused or lapsed: `pending`, `pending_signoff`, `challenge_issued`, `challenge_viewed`, `denied`, `rejected`, `refused`, `declined`, `amended`, `expired`, `revoked`, `cancelled`, `canceled`, `withdrawn`, `superseded`, `indeterminate`, `observed` | `approval_not_granted` |
| embeds a `signoff` whose signed `context.decision` is anything but `approved` | `assurance_decision_not_approved` |
| records the approval as already used: `consumed` | `approval_already_consumed` |

All but the first apply to `allow` as well, and `allowedOutcomes` waives none of them.
A `status` that is not in the table counts as no record.

**A used approval runs nothing.** `consumed` says that the approval was given and
that some system has already acted on it. Everything here that runs an action
refuses such a receipt. A tool that only reads receipts, such as an audit, passes
`allowConsumedApproval: true` to `verifyEmiliaReceipt`.

**A recorded approval is the issuer's statement.** To require the person's own
signature over the exact action, set `assuranceClass: 'class_a'` or `'quorum'` in
`makeReceiptGate` or `requireEmiliaReceipt`, with pinned `approverKeys`, `rpId`
and `allowedOrigins` (and a `quorumPolicy` for `'quorum'`).

**Upgrading from 0.9.** Until 0.10.0, a receipt that recorded nothing was accepted
on the issuer's word. Have your issuer add the record. If it cannot yet,
`allowUnrecordedApproval: true` restores the old behavior. Set it only for an
issuer that signs after the person has approved, never before. It does not waive
a recorded refusal.

The [edge handler](#zero-code-change-edge-enforcement) applies these rules itself. A
custom verifier that runs without it calls `recordedApprovalRefusal(payload)` and
`receiptAudienceRefusal(payload, audience)` after it has checked the signature.

## Receipt Required loop (why agents self-adopt)

No receipt? The service answers **`428 Precondition Required`** with a
`Receipt-Required` challenge telling the agent exactly what to bring. An
already-provisioned client holding the separately issued requester credential
can obtain one and retry without a support ticket. Credential provisioning is
outside EP-APPROVAL-v1. Existing callers may omit `statusCode` to keep the
original 402/x402-compatible shape.

```
→ POST /release-payment            (no receipt)
← 428 EMILIA Receipt Required
  Receipt-Required: action="payment.release", proof="X-EMILIA-Receipt",
                    manifest="/.well-known/agent-action-control.json",
                    authorization_endpoint="https://approve.example.com/api/v1/approvals",
                    flow="EP-APPROVAL-v1", profile="EP-RECEIPT-v1"

→ POST the exact challenged action to the pinned authorization endpoint
← 201 { request_id, approval_url, poll_token, status: "pending", expires_at }

→ GET /api/v1/approvals/{request_id}   Authorization: EP-Approval {poll_token}
← 200 { request_id, status: "approved", receipt: { ... } }

→ POST /release-payment            X-EMILIA-Receipt: base64(<receipt>)
← 200 { released: true }
```

`428` is the clean HTTP precondition rail for "bring an authorization receipt
before mutation." `402` remains useful when deliberately composing with x402/AP2
agent-commerce flows.

The endpoint named by a challenge is **discovery, not a trust root**. An agent
must match it against an endpoint obtained out of band before sending action
data or polling. `beginReceiptApproval` and `pollReceiptApproval` enforce that
pin and never follow redirects.

The EMILIA-hosted reference server currently advertises acquisition only for
the closed `payment.release` Class-A profile (across its MCP and HTTP
descriptors). Other receipt-required actions remain challenge-only. Services
must not publish an `authorization` descriptor until their server has a real
profile and terminal evidence path for that action.

```js
import { beginReceiptApproval, pollReceiptApproval } from '@emilia-protocol/require-receipt';

// From your own configuration, never from the answer.
const configuredApprovalEndpoint = {
  authorization_endpoint: 'https://approve.example.com/api/v1/approvals',
  flow: 'EP-APPROVAL-v1',
};

// `challenge` is the body of the 428 answer.
const pending = await beginReceiptApproval({
  authorization: challenge.required.authorization,
  trustedAuthorization: configuredApprovalEndpoint,
  challenge: challenge.required, // as it came
  action: exactSystemOfRecordAction, // the whole action, see below
  approver_id: 'approver@example.com',
  idempotency_key: crypto.randomUUID(),
  // Injected from the requester's own secret store. It is never accepted from
  // the challenge or manifest.
  requesterAuthorization: () => `Bearer ${process.env.EMILIA_API_KEY}`,
});

// The approver decides at pending.approval_url. Ask again while the status is 'pending'.
const result = await pollReceiptApproval({
  authorization: challenge.required.authorization,
  trustedAuthorization: configuredApprovalEndpoint,
  request_id: pending.request_id,
  poll_token: pending.poll_token,
});
// 'approved' comes with result.receipt. Send it with the retry.
```

`beginReceiptApproval` takes `action`, `action_hash`, `required_fields` and
`caid_selector` from `required` and sends nothing else from it. It computes the digest of
your action. If the answer names a digest that does not fit your action, nothing is sent
(`action_hash_mismatch`). A member under a name that no answer has is refused
(`challenge_not_closed`). When the service refuses, the error has its status and its own code,
for example `approval_request_failed:403:approval_request_permission_required`.

The EMILIA hosted service takes an action with exactly these seven members, and the
approver's signature covers all of them:

```js
const exactSystemOfRecordAction = {
  action_type: 'payment.release',
  amount_usd: 200, // a whole number below 1000000
  currency: 'USD',
  payment_instruction_id: 'payment:bike:0001',
  beneficiary_account_hash: 'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  counterparty_name: 'Bicycle Shop',
  action_caid: 'canactid:1:payment.release.1:jcs-sha256:J7BwetU_RhuPKTeH4lScDFOwF7i0gkQ9LxC1mvcE6e8',
};
```

`action_caid` is one identifier for the same payment.
[How to compute it](https://github.com/emiliaprotocol/emilia-protocol/blob/main/docs/RECEIPT-REQUIRED.md#the-action-of-the-hosted-service).

### Run a payment on a hosted approval

The middleware above asks for the approved fields. It does not compare them with the payment
you make. `makeReceiptGate` does, and it runs each approval once:

```js
import { makeReceiptGate } from '@emilia-protocol/require-receipt';

const gate = makeReceiptGate({
  action: 'payment.release',
  trustedKeys: [process.env.EMILIA_ISSUER_PUBKEY],
  audience: process.env.EMILIA_AUDIENCE, // your own value
  requiredFields: [
    'action_type', 'amount_usd', 'currency', 'payment_instruction_id', 'beneficiary_account_hash',
  ],
  store: durableReceiptStore, // { reserve, commit, release }, one for all your instances
});

// observedAction is the payment you are about to make, from your own system of record:
// the whole action, with all seven members.
const run = await gate.run(receipt, { observedAction }, () => releasePayment(observedAction));
if (!run.ok) throw new Error(`payment refused: ${run.body.detail}`);
```

Give no `target`. It becomes part of the action name, and a hosted approval is for
`payment.release` alone (`action_mismatch`). Another amount or payee is refused as
`action_hash_mismatch`, and a second payment on the same approval as `replay_refused`. To
demand the approver's own signature as well, add
[`assuranceClass: 'class_a'`](#how-strong-must-the-approval-be) with
[the three values for it](#with-the-emilia-hosted-service). An approval then counts until five
minutes after the person began to approve (`assurance_approval_expired`).

## Action Control Manifest v0.2

Services publish the current machine-readable contract at
`/.well-known/agent-action-control.json`. The legacy Action Risk v0.1 manifest
remains readable for compatibility but does not carry acquisition metadata.

An excerpt, with the parts that say what has to be approved and where to ask for it:

```json
{
  "@version": "EP-ACTION-CONTROL-MANIFEST-v0.2",
  "actions": [
    {
      "id": "mcp.release_payment",
      "match": { "protocol": "mcp", "tool": "release_payment" },
      "action_type": "payment.release",
      "risk": "high",
      "receipt_required": true,
      "assurance_class": "class_a",
      "control": {
        "execution_binding": {
          "required": true,
          "source": "system_of_record",
          "required_fields": ["action_type", "amount_usd", "currency", "payment_instruction_id", "beneficiary_account_hash"],
          "caid_selector": { "field": "action_caid" }
        },
        "authorization": {
          "authorization_endpoint": "https://approve.example.com/api/v1/approvals",
          "flow": "EP-APPROVAL-v1"
        }
      }
    }
  ]
}
```

`@emilia-protocol/gate` takes only a complete manifest, such as the one in the
[guide](https://www.emiliaprotocol.ai/guides/require-receipt) or
`https://www.emiliaprotocol.ai/.well-known/agent-action-control.json`. Validate and
resolve Action Control entries with that package. The
older `validateActionRiskManifest` and `findActionRequirement` helpers remain
available for v0.1 consumers.

## Zero-code-change edge enforcement

```js
import { createReceiptRequiredEdgeHandler } from '@emilia-protocol/require-receipt/edge';
```

The runtime-neutral edge handler produces strict RFC 7807 challenges, strips
the receipt before forwarding, and can atomically consume one-use receipt IDs.
Deployable Cloudflare Worker, Envoy, nginx, Node, and PostgreSQL reference
configurations live in `examples/receipt-required-gateways`. For irreversible
effects, `consume` must be a durable atomic insert-if-absent; verification-only
mode is not a one-use consequence boundary.

After your `verifyReceipt` accepts a receipt, the handler reads the receipt's payload
and applies the [approval rules](#what-allow_with_signoff-needs) and the
[audience](#only-receipts-that-are-for-you) itself, so upgrading also protects a
verifier you wrote or copied. Set `audience` on the handler. A verifier that calls
`verifyEmiliaReceipt` passes on the same value from `context.audience`. Set
`allowUnrecordedApproval: true` when your verifier verifies the approval itself (Class A
or quorum). If your proof header
carries something other than the base64 receipt, return the signed payload you
verified as `payload`; without one the handler answers `malformed_receipt`.

## Just verify (no framework)

```js
import { verifyEmiliaReceipt } from '@emilia-protocol/require-receipt';

const v = verifyEmiliaReceipt(receiptDoc, {
  trustedKeys: [issuerPubKey],
  audience: 'ep:org:acme:production', // yours; needed when the issuer serves others too
  action: 'payment.release',
  maxAgeSec: 900,
});
// { ok, reason?, detail?, outcome?, subject?, receipt_id?, signer? }
```

`ok: true` with `outcome: 'allow_with_signoff'` means that the issuer recorded the
approval, or that evidence of it verified. See
[What `allow_with_signoff` needs](#what-allow_with_signoff-needs).

Offline Ed25519 over canonical JSON — same shape as
[`@emilia-protocol/verify`](https://www.npmjs.com/package/@emilia-protocol/verify).
No network. You pin the issuers you trust, and the audience that names you.

## Why this is the moat, not the gate
A guardrail blocks *your* agent (a cost). A required receipt makes *every*
counterparty demand portable proof — and the more that demand it, the less choice
any agent has but to issue one. EMILIA becomes the issuer and verifier of record
for accountable agent action. See [/agent-guard](https://www.emiliaprotocol.ai/agent-guard).

Apache-2.0 · part of [EMILIA Protocol](https://www.emiliaprotocol.ai)
