# EP-RECEIPT-v1 — Trust Receipt Format

A **Trust Receipt** is a signed, offline-verifiable record that a specific action was
authorized — by whom, under what policy, with what outcome. Anyone with the signer's
public key can verify one with no EP account, no API, no network. This document specifies
the format precisely enough to implement a verifier in any language.

> Status: implementable reference spec (two interoperating implementations exist —
> `@emilia-protocol/verify` (JS) and `emilia-verify` (Python)). Intended as the basis for a
> future IETF informational draft. Adoption first; standardization follows what people verify.

## 1. Document
```json
{
  "@version": "EP-RECEIPT-v1",
  "payload": { "...": "the signed claim (see §2)" },
  "signature": { "algorithm": "Ed25519", "value": "<base64url>" },
  "anchor": {
    "alg": "EP-MERKLE-v2",
    "leaf_hash": "<hex sha-256>",
    "merkle_proof": [ { "hash": "<hex>", "position": "left|right" } ],
    "merkle_root": "<hex>"
  }
}
```
`anchor` is OPTIONAL. `@version`, `payload`, and `signature` are REQUIRED.
A receipt without an anchor is complete, and `"anchor": null` means the same. An anchor that is
present needs all of `leaf_hash`, `merkle_proof` and `merkle_root` (§5): if a member is missing, empty
or of the wrong type, the receipt is invalid. A verifier MUST NOT skip an incomplete anchor and report
the receipt as if it had none.

## 2. Payload
The payload is application-defined; the signature covers it whole. A receipt that is
presented to authorize an action uses these member names, because the relying party's
verifier reads them:
```json
{
  "receipt_id": "ep_...",
  "audience": "ep:org:acme:production",
  "created_at": "2026-06-04T00:00:00Z",
  "expires_at": "2026-06-04T00:15:00Z",
  "claim": {
    "action_type": "payment.release",
    "outcome": "allow | allow_with_signoff | deny",
    "approver": "operator:<named human>",
    "canonical_action": { "action_type": "payment.release", "amount": 50000, "destination": "acct_9f12", "currency": "USD" },
    "action_hash": "sha256:<hex sha-256 of canonicalize(canonical_action)>"
  },
  "authorization": {
    "status": "approved",
    "signoff_required": true,
    "approver_id": "operator:<named human>",
    "approved_at": "2026-06-04T00:00:00Z"
  }
}
```

| Member | What `@emilia-protocol/require-receipt` does with it |
|---|---|
| `receipt_id` | Identifies the receipt for one-time use. A consuming gate refuses a receipt without it. |
| `audience` | Optional. For whom the receipt is (§2.1). When present, the relying party must have set exactly this value. When absent, a relying party that has set one refuses the receipt. |
| `created_at` | Freshness. Refused when missing, unparseable, in the future, or older than the relying party's limit (900 s by default). |
| `expires_at` | Optional. When present, the receipt is refused from that instant on, whatever the age limit. |
| `claim.action_type` | Must equal the action the relying party is about to run. |
| `claim.outcome` | Must be an outcome the relying party accepts: `allow` and `allow_with_signoff` by default. `allow_with_signoff` says that a person has to sign off, not that they did, so it also needs the approval in `authorization`. |
| `claim.approver` | Optional. When a Class-A approval is required, it must name the pinned approver who signed. |
| `claim.canonical_action`, `claim.action_hash` | The exact action and its digest. Required when the relying party binds parameters as well as the action type. |
| `authorization` | The issuer's record of the approval. `status` is `approved` or `approved_pending_consume` once it was given. The states listed under the table are refused. A receipt that asks for an approval (`allow_with_signoff`, or `signoff_required`) and records none is refused too, unless it carries evidence of the approval that the relying party verifies: an `assurance_proof` or an embedded Class-A `signoff`. |

An open, refused or lapsed approval is refused as `approval_not_granted`: `pending`,
`pending_signoff`, `challenge_issued`, `challenge_viewed`, `denied`, `rejected`, `refused`,
`declined`, `amended`, `expired`, `revoked`, `cancelled`, `canceled`, `withdrawn`,
`superseded`, `indeterminate` and `observed`. `consumed` says that the approval was given
and already used: everything that runs an action refuses it as `approval_already_consumed`,
and a tool that only reads receipts may accept it. Any other word counts as no record.

`subject` is passed through to the caller, and Class-A or quorum evidence adds members of
its own (`approver_key_id`, `signoff`, `assurance_proof`, `quorum`). Anything else is covered
by the signature and has no effect on acceptance.

Earlier versions of this page showed `issued_at`, `claim.action` and `claim.context` in the
example. The signature on such a receipt still verifies (§6), but `require-receipt` refuses
it, because it finds no `created_at`. `issued_at` has one use left: a federated receipt
checked against a *retired* operator key must also sign an `issued_at` no later than the
key's `retired_at`.

### 2.1 For whom a receipt is
A signature says who issued a receipt. It does not say for whom. One issuer can sign for many
relying parties with one key. Each of them trusts that key, so without more, a receipt that one
of them obtained would count at all of them. Such an issuer names the party it means in the
signed member `audience`. An issuer that signs for one party only may leave it out.

The hosted EMILIA service signs for all its customers with one operator key. Every receipt it
signs with that key names the customer:

```
ep:org:<organization id>:<environment>
```

- `<organization id>` is the organization, or tenant, of the account that created the receipt.
  It may contain colons. The environment is what follows the last one.
- `<environment>` is `production`, `staging` or `development`: the environment of the Cloud API
  key that created the receipt. An entity key (`ep_live_...`) has none of its own and counts as
  `production`. The public demos write `demo`, which no account has.
- Both come from the authenticated account, never from the request. When the service cannot tell
  the account, it signs nothing.
- `POST /api/receipt` signs with the key of the calling account, not with the operator key. It
  names the organization when the account has one.

The relying party sets its own value, or a list of the values it accepts, as the option
`audience` of its verifier or gate. Values are compared whole and exactly:

| The receipt names | `audience` is set | `audience` is not set |
|---|---|---|
| the value, or one of the values, that is set | goes on | – |
| anything else, also something that is not a string | refused: `audience_mismatch` | refused: `audience_unpinned` |
| nobody (no member `audience`) | refused: `audience_missing` | goes on |

Take the value from your own account: the answer that issues an API key has it as
`receipt_audience`, and the answer to every receipt you create has it as `audience`. Do not copy
it from a receipt that somebody presents to you.

If you accept receipts that another organization obtains, list the value of that organization too.

## 3. Canonicalization (the exact bytes that get signed)
Recursive, depth-first key sort at every level:
- **object** → `{` + keys sorted by UTF-16 code unit, each rendered as `json(key) ":" canon(value)`, joined by `,` + `}`
- **array** → `[` + `canon(element)` for each, joined by `,` + `]`
- **scalar** → JSON encoding (UTF-8, non-ASCII NOT escaped; matches `JSON.stringify`)
- **numbers** → safe integers only. Write any other quantity as a string; verifiers refuse a payload with a fraction.

This is byte-identical on signer and verifier for any nesting depth. (A shallow sort is **not**
sufficient — nested keys must be ordered too.)

## 4. Signature
- Algorithm: **Ed25519**. Write `signature.algorithm` as `Ed25519`. The reference verifiers ignore its case, because this
  page used to show `ed25519`, and refuse any other name.
- Signed material: `canonicalize(payload)` as UTF-8 bytes.
- Public key: unpadded **base64url** of the **SPKI DER** encoding.
- `signature.value`: unpadded **base64url** of the 64-byte signature.

## 5. Merkle anchor (optional)
- `alg`: `EP-MERKLE-v2`. An anchor without it is the legacy form (sorted pairs, not bound to the payload), which
  verifiers refuse unless the caller opts in.
- `leaf_hash`: hex `SHA-256(0x00 || canonicalize(payload))`. It binds the anchor to this receipt.
- Each proof step folds the running hash with a sibling: hex `SHA-256(0x01 || left || right)`, where `left` and `right`
  are the hex strings themselves, 64 lowercase characters each as UTF-8, not decoded bytes. (RFC 6962 and RFC 9162 write
  the same formula for the 32 raw bytes, which gives another root.) `position: "left"` means the sibling is on the left;
  the pair is never sorted. The vector `accept_v2_anchor_with_two_steps_in_position_order` shows both rules.
- The reconstructed value MUST equal `merkle_root`. Proof length is bounded (≤ 20); an empty proof is a tree of one leaf.

## 6. Verification algorithm
1. `@version` ∈ {`EP-RECEIPT-v1`}, `signature.algorithm` names Ed25519, and the payload satisfies §3, else invalid.
2. Ed25519-verify `signature.value` over `canonicalize(payload)` with the signer's public key.
3. If `anchor` is present, `leaf_hash` MUST equal the leaf recomputed from the payload, and the root reconstructed from
   `leaf_hash` + `merkle_proof` MUST equal `merkle_root`.
4. **Valid** iff version holds, signature verifies, and (anchor absent OR anchor reconstructs).

A malformed receipt MUST verify as invalid — never raise.

**Valid is not accepted.** These steps show that the holder of a key signed these bytes. Before acting, a relying party
also checks that the key is one it pinned, that the receipt is for it (§2.1), and that the §2 members match the action
in front of it. An authentic receipt for somebody else is still authentic.

## 7. Reference implementations
| Language | Package | Crypto |
|---|---|---|
| JavaScript / Node | `@emilia-protocol/verify` | Node built-in `crypto` |
| Python | `emilia-verify` | `cryptography` |

Interop is tested: a receipt signed by the JS side verifies under the Python implementation
(`packages/python-verify/tests/test_verify.py`) and vice versa.

Apache-2.0.
