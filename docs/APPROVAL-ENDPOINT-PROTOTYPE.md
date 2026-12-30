# Connected approval endpoint prototype

Status: **experimental pre-standard connected prototype**.

This surface is not a production API, is not a certification program, and is
not an interoperability claim. It connects existing EMILIA receipt, Class-A
signoff, one-time consumption, and evidence code into one deliberately bounded
workflow for evaluation.

## Contract boundary

The prototype exposes exactly these routes:

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/api/cloud/approvals` | List the authenticated tenant's connected approval queue |
| `POST` | `/api/cloud/approvals` | Create one fixed `large_payment_release` approval request |
| `POST` | `/api/cloud/approvals/{receiptId}/consume` | Consume an approved receipt exactly once |
| `GET` | `/api/cloud/approvals/{receiptId}/evidence` | Export the receipt's JSON evidence packet |

All four operations require:

```http
Authorization: Bearer <tenant Cloud API key>
```

The key must be active, tenant-bound, and carry either the named
`approval_request` capability or `admin`. `read` and `write` alone do not grant
this capability. Queue, consume, and evidence reads remain scoped to receipts
created for the authenticated tenant through this connected flow.

## Fixed action and CAID

The caller does not select an action type. `POST /api/cloud/approvals` always
creates the Guard action `large_payment_release` in enforce mode.

The server also computes `action_caid` using the registered CAID action type
`payment.release.1` and the `jcs-sha256` suite. Its shape is:

```text
canactid:1:payment.release.1:jcs-sha256:<43-character unpadded base64url digest>
```

For the CAID typed content, the server maps:

| Prototype input | `payment.release.1` material field |
| --- | --- |
| Canonical decimal representation of `amount` | `amount` |
| `currency` | `currency` |
| `payment_destination_hash` | `beneficiary_account` |
| `payment_reference` | `payment_instruction_id` |
| Trimmed `counterparty_name` | optional `memo` |

CAID identifies exact canonical typed action content. It does not establish
identity, authority, approval, authorization, execution, safety, or business
wisdom. The Guard `action_hash`, Class-A signoff, policy evaluation, and
one-time consume checks remain separate controls.

## Create an approval

`POST /api/cloud/approvals` requires:

```json
{
  "amount": 82000,
  "currency": "USD",
  "counterparty_name": "Acme Medical Supply",
  "payment_destination_hash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "payment_reference": "payment:invoice-1842",
  "approver_id": "approver:cfo@example.com"
}
```

An optional `comment` is truncated to 500 characters. Input constraints are:

- `amount`: positive finite JSON number, no greater than
  `1,000,000,000,000`.
- `currency`: exactly three uppercase letters.
- `counterparty_name`: 1–160 printable characters.
- `payment_destination_hash`: `sha256:` followed by exactly 64 lowercase
  hexadecimal characters.
- `payment_reference`: 3–200 safe identifier characters, starting with an
  alphanumeric character; `..` is forbidden.
- `approver_id`: 3–128 characters from `[A-Za-z0-9:_.@-]`.
- `second_approver_id`: the same form; only for amounts that need two people,
  see below.

### Amounts that need two people

The policy puts payments of 1,000,000 and above in the two-person tier. For
these amounts `second_approver_id` is required and must name a different person
than `approver_id`. Both are asked, and both must approve.

These requests are refused before anything is created:

| Refusal | Reason |
| --- | --- |
| `422 second_approver_required` | The amount needs two people and only one is named |
| `422 approvers_not_distinct` | Both names are the same person; upper and lower case count as the same |
| `422 second_approver_not_applicable` | The amount takes one approver, so a second would never be asked |

`EP-APPROVAL-v1` (`POST /api/v1/approvals`) names one approver. It refuses these
amounts with `second_approver_required`; request them here.

### Response

The route creates a one-hour receipt and signoff window. It fails rather than
continue if the receipt does not require Class-A assurance.

A successful `201` response has this shape:

```json
{
  "receipt_id": "tr_<32-lowercase-hex>",
  "action_hash": "<64-lowercase-hex>",
  "action_caid": "canactid:1:payment.release.1:jcs-sha256:<43-character-base64url>",
  "expires_at": "2026-07-20T00:00:00.000Z",
  "signoff_id": "sig_<32-lowercase-hex>",
  "approver_id": "approver:cfo@example.com",
  "required_assurance": "A",
  "status": "pending",
  "review_path": "/signoff/sig_<32-lowercase-hex>",
  "approvals_required": 1,
  "approvals_counted": 0,
  "reviews": [
    {
      "approver_id": "approver:cfo@example.com",
      "signoff_id": "sig_<32-lowercase-hex>",
      "review_path": "/signoff/sig_<32-lowercase-hex>"
    }
  ],
  "implementation_status": "prototype"
}
```

`reviews` has one entry for each person who was asked. Send each of them their
own `review_path`. `signoff_id`, `approver_id` and `review_path` at the top level
are those of the first person.

## Class-A review

The returned `review_path` opens the existing WebAuthn/WYSIWYS review
experience. The named approver uses an enrolled device credential to decide the
exact action context. The connected create route checks that
`required_assurance` is `A` before returning the request.

The plain bearer-key routes
`POST /api/v1/signoffs/{signoffId}/approve` and
`POST /api/v1/signoffs/{signoffId}/reject` are not substitutes. They accept
`approved_action_hash` and create service-recorded Class-C decisions. They
refuse receipts requiring Class-A WebAuthn evidence.

## Queue states

`GET /api/cloud/approvals` returns at most the tenant-scoped connected queue,
plus counts for:

- `pending`
- `approved`
- `rejected`
- `expired`
- `consumed`

`approved` means that everyone who must approve has. A payment that needs two
people and has one approval is `pending`, with `approvals_counted: 1` of
`approvals_required: 2`. An approval counts only while the consume step would
accept it; `approval_refusal` names what is missing. `reviews` lists everyone who
was asked and what they decided; `approver_id`, `signoff_id` and `review_path`
are those of the person still to decide, or of the decision. When the approver
registry cannot be read the queue is unavailable (`503`).

Each queue item exposes `action_caid`, the fixed
`action_type: "large_payment_release"`, the action hash, payment summary
fields including `payment_destination_hash`, approver and signoff identifiers,
review path, and consumption time when present. `action_caid` remains a
typed-content identifier, not an authorization result.

## One-time consume

After everyone who must approve has done so with a Class-A signoff, call:

```http
POST /api/cloud/approvals/{receiptId}/consume
Content-Type: application/json
Authorization: Bearer <tenant Cloud API key>

{"action_hash":"<the exact 64-lowercase-hex action_hash returned at creation>"}
```

The route delegates to the receipt consume gate with a fixed
`executing_system` value of `emilia_cloud_approval_endpoint`. The action hash
must match issuance, the receipt must be unexpired and approved, and an already
consumed receipt returns a conflict instead of becoming reusable.

Consume records one-time use of the authorization. This prototype route does
not itself move money or prove that an external payment executed.

## Evidence export

`GET /api/cloud/approvals/{receiptId}/evidence` returns the canonical JSON
evidence projection for the tenant-owned receipt. It includes the audit
timeline, Guard action hash, policy result, recorded signoff state, consume
state, and signed EP receipt fields when the underlying evidence route can
honestly produce them. In a signed packet, the server-computed CAID is bound at
`document.payload.claim.canonical_action.action_caid`. The create response and
queue expose `action_caid` directly.

A pending, rejected, expired, or incomplete receipt may have `signed: false`
and null signed-document fields. A receipt that needs two people is signed only
after both approved; the signed `authorization` then states
`approvals_required` and lists both in `approvals`. Evidence export does not turn a prototype into
production, certify a deployment, or establish interoperability.

## Explicit non-claims

- The prototype does not provide a generic receipt-minting API.
- It does not let the caller choose an action type or executing system.
- It does not execute a payment.
- A CAID does not establish authorization.
- A recorded approval does not prove that an action is legal, safe, wise, or
  successfully executed.
- Offline receipt verification and one-time online consumption are distinct
  properties.
