<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes to `@emilia-protocol/require-receipt` are documented here.

## Unreleased

### Breaking: `allow_with_signoff` needs its approval

This changes a default, so the next release is 0.10.0. Packages that depend on
`^0.9.1` do not move to it on their own.

- `verifyEmiliaReceipt`, `requireEmiliaReceipt` and `makeReceiptGate` accepted a
  receipt that says `allow_with_signoff` on the issuer's word, even when the same
  signed payload recorded that the approval was open or refused. They now accept
  it only when the payload records that the approval was given
  (`authorization.status`, or an embedded signoff whose decision is `approved`),
  or when evidence in the receipt verifies against the pinned `approverKeys`: an
  `assurance_proof`, or an embedded Class-A `signoff`. This package does not read a
  quorum document (`EP-QUORUM-v1`); `@emilia-protocol/gate` does.
- New refusal reasons. `approval_not_recorded`: an approval is asked for, and
  none is recorded or proven. `approval_not_granted`: the approval is recorded as
  open, refused or lapsed. `assurance_decision_not_approved`, now also at the
  software tier: an embedded signoff's decision is anything but `approved`.
  `approval_already_consumed`: the approval is recorded as used
  (`authorization.status` is `consumed`), so nothing that runs an action accepts
  it. All of them apply to `allow` as well. `allowedOutcomes` waives none of them,
  and a caller that asks for `deny` or `observe` receipts can still read them.
- A tool that only reads receipts, such as an audit, passes
  `allowConsumedApproval: true` to `verifyEmiliaReceipt` to read a used approval.
  `makeReceiptGate`, `requireEmiliaReceipt` and the edge handler ignore the option.
- Migration: have the issuer sign `authorization: { status: 'approved', ... }`
  once everyone who must approve has. The hosted EMILIA issuer does.
  `allowUnrecordedApproval: true` keeps accepting receipts that record no
  approval. It does not waive a recorded refusal or a used approval.
- Unchanged: a receipt that asks for no approval and says `allow`. At Class A and
  quorum no record is needed, because the approval itself is verified there.
- The `./edge` handler applies the rule itself after your `verifyReceipt` has
  accepted a receipt, so upgrading also protects a verifier you wrote or copied.
  What to change there: if your verifier verifies the approval itself (Class A or
  quorum), set `allowUnrecordedApproval: true` on the handler. If your proof header
  carries something other than the base64 receipt, return the signed payload you
  verified as `payload`; without one the answer is `malformed_receipt`.
- The single-file gate (`dist/emilia-gate.mjs`) carries the same rule. Projects that
  copy the file from `main` get it with their next download, before a new version is
  published; the header of the file says so.
- Adds `recordedApprovalRefusal`, the shared check, for custom verifiers. It is
  also exported from `./edge`.

### Breaking: a receipt that names an audience counts only for that audience

- One issuer key can sign for many relying parties. A receipt can now say for whom it
  is, in the signed member `audience` (`docs/trust-receipt-spec.md`, section 2.1), and
  the EMILIA hosted service says so in every receipt it signs for a customer.
- `verifyEmiliaReceipt`, `requireEmiliaReceipt`, `makeReceiptGate`, the `./edge` handler
  and the single-file gate take the option `audience`: a string, or a list of strings. A
  receipt that names an audience is accepted only when the option has exactly that value.
  Otherwise it is refused as `audience_mismatch`, or as `audience_unpinned` when the option
  is not set. A receipt that names nobody is accepted as before, until the option is set:
  then it is refused as `audience_missing`.
- **What to change if you trust the key of the EMILIA hosted service: set `audience` to
  your own value, `ep:org:<organization id>:<environment>`.** Until you do, every receipt
  of the hosted service is refused as `audience_unpinned`. The README says where your value
  is.
- If your issuer signs only for you and its receipts name no audience, change nothing.
- An `audience` that names nobody, such as an empty string or an empty list, stops the
  program when the guard is built (`audience_option_invalid`).
- The `./edge` handler applies the rule itself after your `verifyReceipt` has accepted a
  receipt, and passes the option on to it as `context.audience`.
- Adds `receiptAudienceRefusal`, the shared check, for custom verifiers. It is also exported
  from `./edge`. `pinnedAudience(options, caller)` is exported for packages that pass the
  option on.

### Security: an assurance level must be spelled exactly

- `makeReceiptGate` and `requireEmiliaReceipt` throw when `assuranceClass` is
  given but is not exactly `software`, `class_a` or `quorum`
  (`assurance_class_unknown`). Until now any other spelling, such as `Class-A` or
  `Quorum`, was read as `software`, so a receipt that no person approved was
  accepted.
- `evaluateReceiptAssurance` answers `ok: false` with the reason
  `assurance_class_unknown` for such a level.
- `makeReceiptGate` also reads the alias `assurance_class`, which it ignored.
  `requireEmiliaReceipt` already did. Giving both with different levels throws
  (`assurance_class_conflict`).
- `requiredAssuranceClass(options, caller)` is exported for packages that pass
  the level on.
- What to change: if your program now stops at start-up with one of these
  reasons, correct the option. Leaving it out still means `software`.

### Security: an age limit that cannot be read admits nothing

- `maxAgeSec` is a number of seconds, and `0` switches the limit off. A value that is
  no number, such as `NaN` from `Number(process.env.MAX_AGE)` when the variable is not
  set, switched it off as well, so receipts of any age were accepted. Every gate and
  verifier here now refuses with `receipt_expired`, and `detail` names the option.
- What to change: if every receipt is now refused as expired, correct the option.
  Numbers, numbers written as text, `0`, `null` and `false` work as before.

### Security: a call without an action name is refused

- `makeReceiptGate` and `requireEmiliaReceipt` take `action` as text or as a
  function. A function that returns no name refuses the call
  (`action_not_named`). A receipt for any other action opened such a call before.
- What to change: nothing if your function names every action. If a route now
  answers `action_not_named`, add its action to the function.

### Security: an approver key counts only as a named entry of your directory

- A receipt names the approver key that signed it. `evaluateReceiptAssurance`,
  `receiptAssuranceTier`, `makeReceiptGate` and `requireEmiliaReceipt` now match
  that name only against the entries of `approverKeys` itself. An empty or blank
  name identifies nobody, and a member that the directory object merely inherits
  is not a pinned key. Neither earns an assurance level.
- What to change: give every entry in `approverKeys` a non-empty name. Plain
  objects and parsed JSON work as before.

### `beginReceiptApproval` takes the answer 428 as it came

- Pass `required` from the answer as `challenge`, as the README shows. The function takes
  `action`, `action_hash`, `required_fields` and `caid_selector` from it and sends nothing
  else from it. The README's example was refused with `challenge_not_closed` before.
- The digest is now always sent, because the EMILIA hosted service asks for it. It is
  computed from your action. When the answer names one that does not fit your action,
  nothing is sent (`action_hash_mismatch`), as before.
- Refused before anything is sent: a member under a name that no answer has
  (`challenge_not_closed`), and an answer that names another approval endpoint than the one
  you pinned (`authorization_endpoint_not_pinned`).
- When the service refuses, the error has the service's own code after the status:
  `approval_request_failed:403:approval_request_permission_required`. The same holds for
  `approval_poll_failed`. An answer without a plain code gives the status alone, as before.
- What to change: nothing if you pass the answer on. If you pick the four members yourself, that
  works as before. If your program compares the whole message of such an error, compare its
  beginning.

### `makeReceiptGate` compares the observed action again right before it runs

- `run()` compares `observedAction` a second time, right before it calls your function. If the
  object was edited in place while the store answered, the call is refused as
  `observed_action_changed`, and the receipt can be used again.

### README: the examples ask for what a hosted approval covers

- The first example and the manifest example asked for `amount`. An approval of the EMILIA
  hosted service has no such member, so it opened neither. They now ask for the five fields
  that it covers: `action_type`, `amount_usd`, `currency`, `payment_instruction_id` and
  `beneficiary_account_hash`. `action_caid` is named by `caidSelector` only.
- A table says what to put into the examples for the hosted service: the address, the keys, who
  can approve, and the three values for `class_a`.
- What to change if you copied the old list and use the hosted service: take the new one.

## 0.9.2

### Security: unsigned receipt fields are validated before they are decoded

- `verifyEmiliaReceipt` checks the type and encoding of `signature.value`, and
  of the inline `public_key` when `allowInlineKey` is set, before it
  canonicalizes the payload, decodes a key or verifies a signature.
- `signature.value` must be the canonical unpadded base64url encoding of a
  64-byte Ed25519 signature, as `@emilia-protocol/verify` already requires.
  Anything else is refused as `bad_signature_encoding`. Compatibility note:
  padded, standard-base64 and other non-canonical spellings were accepted here
  before and are now refused. `@emilia-protocol/issue` emits the canonical form.
- With `allowInlineKey`, a `public_key` that is not a string, or is longer than
  an Ed25519 key, is refused as `malformed_receipt`. Inline keys are no longer
  kept in the parsed-key cache; pinned keys still are.
- A signed `created_at`, `expires_at`, `claim.action_type` or `claim.outcome`,
  or the `approver_key_id` of an attached assurance proof, that is not a string
  is refused with a reason instead of raising an exception.
- `canonicalizeStrictJson`, `canonicalizeFiniteJson` and `isStrictCanonicalJson`
  charge a container's members to `maxNodes` before enumerating them, so an
  oversized or deeply nested value is refused early. The same values are
  accepted, with the same canonical bytes; when a value breaks several rules at
  once the error may name the node count instead.
- The generated zero-dependency drop-in carries the same checks.

## 0.9.1

### Security: an embedded human approval must approve this action, now

- `evaluateReceiptAssurance`, `receiptAssuranceTier` and `makeReceiptGate`
  accepted an embedded Class-A signoff for a different action, or one that had
  expired, when the issuer-signed claim named that signoff's digest in
  `source_receipt_action_hash`. Exploiting it needs an issuer key the relying
  party trusts, which is the party Class-A assurance is meant to check.
- A signoff now counts only when its signed context says `approved`, the
  trusted clock is inside its signed `issued_at` / `expires_at` window, and its
  `action_hash` recomputes from the action in the claim. New refusal reasons:
  `assurance_action_mismatch`, `assurance_approval_expired`,
  `assurance_approval_not_yet_valid`, `assurance_approval_window_invalid`.
- `source_receipt_action_hash` alone no longer links two actions. The claim
  must carry `source_receipt_action`, which is hashed and compared field by
  field with the exact action. EP-APPROVAL-v1 receipts issued before this
  change lack it and are refused; poll the approval again for a new receipt.
- One approval is spent once. `makeReceiptGate` keyed one-time use only on the
  issuer-chosen `receipt_id`, so the same approval re-wrapped in a second
  receipt ran twice. It now also reserves the digest the approver signed, under
  the store key `approval:sha256:<digest>`, and commits or releases both.
- Adds `verifyApprovalBinding`, the shared check, for custom verifiers.

## 0.9.0 (2026-10-06)

### Breaking: current CAID selectors

- Action-risk-manifest `caid_field` selectors, approval-acquisition responses,
  receipt verification, and the edge handler now accept only the current
  `canactid:1:<action-type>:<suite>:<digest>` spelling. The scheme is
  provisionally registered by IANA; provisional registration is not IETF
  endorsement.
- The obsolete `caid:` spelling is refused instead of being silently accepted,
  translated, or rebound. Immutable historical signed evidence belongs behind
  Verify's explicitly selected CAID-04 legacy profile; this package's current
  enforcement path does not provide a dual-scheme compatibility mode.
- The generated zero-dependency drop-in carries the same current-only selector
  behavior.

## 0.8.2 (2026-10-04)

### Added

- `strictJsonGate(text, { refuseNoncharacters: true })` also refuses a
  string or member name that holds a Unicode noncharacter after unescaping,
  which I-JSON (RFC 7493) excludes. It is opt-in: without the option the
  gate behaves as before. The option is available through the package helper
  and generated drop-in; this release does not enable it for every JSON
  caller or change receipt and authorization semantics.

## 0.8.1 (2026-08-30)

### Security

- `validateActionRiskManifest` now requires a non-empty
  `execution_binding.required_fields` on every entry with
  `receipt_required: true`, the same author-time floor already applied to
  `assurance_class`. Without it the enforcement point binds a receipt to the
  action TYPE alone (an empty field list makes execution binding a no-op), so a
  claim signed for one payload authorizes any other under the same type.
  Compatibility note: an existing guarded manifest that declares no
  `execution_binding` is now invalid and must name the material fields the
  executor observes from its system of record.

- Refuse contradictory selector identities instead of falling through to a
  legacy first-match classification.
- Bind executor-observed action material to the actual invocation arguments so
  an approved observation cannot authorize a different execution.
- Preserve detached argument custody across callbacks and fail closed on
  selector or action-binding ambiguity.

## 0.8.0 (2026-08-05)

### Security

- Add one shared executor-action binder over the complete canonical tool input,
  with receipt transport fields excluded and optional occurrence identity.
- Reject accessors, executable or non-JSON structures, malformed action names,
  and ambiguous occurrence identifiers before deriving authority.

## 0.7.2 (2026-08-01)

### Packaging

- Make a clean package build regenerate the drop-in runtime after `dist/` is
  removed, and remove the redundant tracked `dist/README.md`, so the
  reproducibility oracle no longer depends on stale build assets.

## 0.7.1 (2026-08-01)

### Security

- Apply one strict JSON domain to receipt, approval-action, and JWS
  canonicalization. Cycles, sparse arrays, accessors, symbol members, non-plain
  objects, malformed UTF-16, unsafe numbers, and values outside JSON fail
  closed before hashing or verification.
- Inspect approval fields through data-property descriptors so getters cannot
  change signed action meaning during verification.
- Normalize receipt identifiers before consumption and refuse whitespace-only
  identifiers rather than admitting ambiguous store keys.

### Packaging

- Rebuild the drop-in Gate and declarations from the hardened TypeScript
  sources.
