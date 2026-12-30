# EP Federation Registry

**Status:** Convention (PIP-006 acceptance gate #2)
**Applies to:** EP-RECEIPT-v1, EP-CORE-v1.0
**Last updated:** 2026-12-30

This document defines how EP operators are *discovered* so that a receipt issued
by one operator can be verified by any other. It is a **published convention**,
not a service owned by EMILIA — exactly as RFC 7517 (JWKS) is a convention, not
an endpoint Google runs. Any operator can implement it; no operator is
privileged.

> Federation enables **receipt portability**. It does not enable trust
> laundering. Discovery tells you *which key* an operator advertises; it never
> tells you to *trust* that operator. Trust remains each relying party's local
> policy. — PIP-006

---

## 1. What an operator publishes

Every conformant EP operator MUST serve three surfaces over HTTPS. These are the
entire federation contract; nothing else is required to verify a foreign
receipt.

| Surface | Path | Purpose |
|---|---|---|
| Operator self-claim | `GET /.well-known/ep-trust.json` | capabilities, protocol versions, supported extensions |
| Key discovery | `GET /.well-known/ep-keys.json` | current + historical Ed25519 verification keys |
| Verifier-of-record | `GET /api/verify/{receipt_id}` | well-formedness + signed-by-advertised-key + revocation status |

### 1.1 `ep-keys.json` shape

```jsonc
{
  "version": "1.1",
  "operator_id": "ep_operator_emilia_primary",
  "protocol_version": "EP-CORE-v1.0",
  "cache_ttl_seconds": 60,
  "verify_url_template": "https://www.emiliaprotocol.ai/api/verify/{receipt_id}",
  "keys": {
    "<entity_id>": { "public_key": "<base64url SPKI DER>", "algorithm": "Ed25519" }
  },
  "historical_keys": {
    "<entity_id>": [
      { "public_key": "<base64url SPKI DER>", "algorithm": "Ed25519", "retired_at": "<ISO-8601>" }
    ]
  }
}
```

- **`keys`** — currently-valid signing keys, by `entity_id`.
- **`historical_keys`** — retired keys. A key that was simply rotated still
  verifies receipts issued up to its `retired_at` (rotation safety). A key that
  was stolen verifies nothing; see §1.2. Empty until the operator's first
  signing-key rotation.
- **`operator_signing_keys`** — where present, the keys the operator itself signs
  receipts with, by the label that such a receipt carries in `signature.key_id`.
  Keys that the operator keeps for a rotation are listed next to the current one.
  §1.2 applies to them as well.
- **`cache_ttl_seconds`** — how long a relying party MAY cache this document. A
  rotation propagates within this window.
- **`verify_url_template`** — where to confirm revocation for a given receipt.

When the operator cannot read its keys, the endpoint answers `503` with
`Cache-Control: no-store`, never a document without keys. A relying party keeps
the copy it has until that copy expires.

The reference server implementation is `app/api/discovery/keys/route.js`, backed
by `entity_signing_key_history` (migration 094) for the historical set.

### 1.2 What a key entry can say about its key

| Member | Meaning for a verifier |
|---|---|
| `retired_at` | The key was rotated. It verifies only receipts whose signed `issued_at` is no later than this date. Required for every historical key that is to stay usable: without it the key verifies nothing. |
| `compromised_at`, `revoked_at` | The key was stolen, may have been, or was withdrawn. It verifies **nothing**, whatever date a receipt claims. |
| `status` | `active`, `current` and `valid` say nothing against the key. `retired`, `rotated`, `superseded`, `historical`, `expired` and `inactive` mean the same as a retirement and need `retired_at`. `compromised` and `revoked` have the effect of the two dates above. |

Rules a verifier applies:

- **Compromise is terminal and retroactive.** Whoever holds a stolen key also
  chooses the `issued_at` that is signed with it. No date in a receipt, and no
  date in the marker, limits the effect.
- **A marker that cannot be understood counts as compromised**: a date that is
  not RFC 3339, a `status` that is not in the table, a value of the wrong type.
  `null` means that the marker is not set.
- `compromised: true`, `revoked: true` and a `retire_reason` that names a
  compromise are read as the same marker. New documents use the table.
- **A marker is about the key, not about the entry.** It covers every copy of
  the same public key in the document, in any list and under any entity.
- An entry in `keys` that carries `retired_at` or a retired `status` is treated
  as a historical key.

---

## 2. How a receipt points back to its operator

Every EP-RECEIPT-v1 MUST carry, in its `signature` block:

```jsonc
"signature": {
  "signer": "ep_operator_a",                                  // issuing operator entity_id
  "key_discovery": "https://op-a.example/.well-known/ep-keys.json",
  "algorithm": "Ed25519",
  "value": "<base64url signature over canonical payload>"
}
```

`signer` identifies the issuing operator. `key_discovery` is a portability hint
for demos and offline exchange, not a relying-party trust root. A production
verifier MUST pin or allowlist the discovery origin it is willing to dereference;
otherwise a malicious receipt can choose where the verifier sends network
traffic.

---

## 3. How a relying party verifies (Operator B)

This is implemented, tested, and published as
`@emilia-protocol/verify` → `verifyFederatedReceipt` (online) /
`verifyFederatedReceiptOffline` (air-gapped). **Requires version 1.3.0 or
later** (`npm install @emilia-protocol/verify`); earlier releases do not carry
the federation exports. The algorithm:

1. Read `signature.signer` from the receipt and select the pinned discovery URL
   for that operator. Treat `signature.key_discovery` as a hint unless an
   explicit unsafe/demo opt-in is enabled.
2. Fetch (or use a cached, un-expired copy of) the operator's `ep-keys.json`
   from that pinned HTTPS URL.
3. Resolve candidate keys for `signer`: **current first, then historical**.
4. Verify the Ed25519 signature over the canonical payload against each
   candidate; the first that validates wins. A tampered payload or an
   unadvertised key matches none. A key that §1.2 rules out verifies nothing:
   the result is `verified: false` with an error that begins
   `operator_key_compromised`.
5. Consult the operator's `verify_url_template` for revocation. A receipt the
   operator has revoked is **verified but not accepted**.
6. Apply **local** trust policy. `accepted = verified && !revoked` is the
   default verdict; a relying party is free to be stricter.

```js
// requires @emilia-protocol/verify >= 1.3.0
import { verifyFederatedReceipt } from '@emilia-protocol/verify';

const verdict = await verifyFederatedReceipt(receipt, {
  keyDiscoveryUrl: 'https://op-a.example/.well-known/ep-keys.json',
});
// { accepted, verified, revoked, signer, keyMatched: 'current'|'historical', checks }
```

**A match against a historical key is reported as such.** `keyMatched` is
`historical`, and `historical_key` carries `retired_at`, the `issued_at` the
signer claims, and `time_basis: 'signer_claim'`: the date is the signer's own
statement. It does not show when the receipt was really signed. A relying party
that needs more asks for an RFC 3161 timestamp over
`federatedReceiptTimestampDigest(receipt)` (SHA-256 of the signature bytes) from
a time-stamping authority it pins:

```js
const verdict = verifyFederatedReceiptOffline(receipt, discoveryDoc, {
  trustedIssuers,
  requireHistoricalKeyTimestamp: true,
  historicalKeyTimestamp: { token, pinnedTsaKeys },
});
// verdict.historical_key.time_basis === 'independent_timestamp'
```

The token must hold and must not be later than `retired_at`; otherwise the
receipt is refused with `historical_key_time_unproven`. The option concerns
retired keys only. It never clears a compromised key.

The safety properties of this path are formally modeled in
`formal/ep_federation.als` (7 assertions, no counterexample under the Alloy
model checker; run in CI on every change to `formal/*.als`).

---

## 4. Registering an operator

There is no central registrar. An operator joins the federation by:

1. Standing up the three surfaces in §1 at a stable HTTPS origin.
2. Passing the cross-operator conformance harness against the primary:
   `node conformance/federation.mjs https://<your-operator-origin>`.
3. (Optional, recommended) opening a PR to the operator list below so relying
   parties can pin a known origin. Pinning is required for production online
   verification; a receipt's `key_discovery` URL is never authoritative by
   itself.

### Known operators

| Operator ID | Origin | Status |
|---|---|---|
| `ep_operator_emilia_primary` | `https://www.emiliaprotocol.ai` | primary |
| _your operator here_ | — | open a PR |

> **Acceptance status (PIP-006):** the cross-operator verification path is
> implemented and verified against a **self-hosted** second operator (the
> conformance harness). Full acceptance additionally requires an **independent
> third-party** operator to stand up the three surfaces and pass the harness
> end-to-end. That is an invitation, not a blocker: the contract above is
> everything such an operator needs.

---

## 5. Security notes

- **Key rotation** — rotate by moving the old key from `keys` to
  `historical_keys` with its `retired_at`, and publishing the new key in `keys`.
  Never delete a historical key while receipts signed under it may still be
  presented.
- **When a key was stolen, or may have been** — publish it at once as
  compromised:
  1. Put a new key in `keys`.
  2. Move the old key to `historical_keys` with `status: "compromised"` and
     `compromised_at` or `revoked_at`. Do not delete the entry: it is what tells
     relying parties why its receipts no longer verify.
  3. Leave `retired_at` out of that entry. A verifier that does not know these
     markers then refuses the key as well, because a historical key without a
     retirement date verifies nothing.
  4. Issue new receipts for the past approvals that must stay verifiable. Every
     receipt under the stolen key stops verifying, the genuine ones included;
     nobody can tell them apart by their dates.

  ```jsonc
  "historical_keys": {
    "<entity_id>": [
      { "public_key": "<base64url SPKI DER>", "algorithm": "Ed25519",
        "status": "compromised", "revoked_at": "2026-07-01T00:00:00Z" }
    ]
  }
  ```

  On the reference server, retire the key with `retire_reason = 'compromise'` in
  `entity_signing_key_history`. The key document then publishes exactly this
  entry, with `revoked_at` taken from `retired_at`.
- **Revocation** — operators honor *their own* revocation lists only. A
  revocation that arrives after an action executed is a *dispute*, not a
  verification failure.
- **Time skew** — receipt-expiry checks tolerate NTP-bounded skew; an operator
  that drifts >30s from UTC SHOULD stop issuing receipts.
- **No transitive trust** — accepting Operator A's receipt does not import A's
  policy decisions, trust scores, or audit log. Evidence travels; authority does
  not.
