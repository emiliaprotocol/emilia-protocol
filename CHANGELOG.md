# Changelog

All notable changes to EMILIA Protocol are documented here.

Repository snapshots, protocol/profile versions, and independently published
packages have separate identities. See [`RELEASE-PROCESS.md`](RELEASE-PROCESS.md).
Historical entries below retain the labels used when they were written.

## [Unreleased] — source baseline 2026-08-26 (`5d474fd240bc764fa41951c05c39130e38afa7ff`)

### The approval page says what EMILIA has not checked

- `Risk signals` holds what the request sent. The page now says so before the words, and that an
  empty line does not mean there is no risk. A policy that the request named is marked as well.
- The page says at the top that EMILIA checked which account sent the request and not whether its
  details are true, and above the complete action that what the request states was not checked.
- `POST /api/v1/trust-receipts` ignores `action_caid`, `caid_digest` and `caid_action` from a caller.
  EMILIA computes them itself where there are any.
- Nothing that is signed changes: the rendering, its labels and `display_hash` are as before.
  Approvals requested before the update keep an unmarked policy and identifier until they expire,
  within a day.

### Breaking: the value limit of a delegation applies

- A delegation's `max_value_usd` was stored and not applied. The trust gate and
  `POST /api/commit/issue` now refuse a request under a limited delegation that states a
  higher value, or none.
- **What to change if you act under a limited delegation:** send `value_usd` to the gate and
  `max_value_usd` to commit issuance, `0` for an action of no value.
- A limit of `0` was stored as no limit, and delegations made with one before this change
  still have none: revoke them and create them again. `POST /api/delegations/create` now
  refuses a limit that is not a number of 0 or more.

### A commit names only a delegation that its asker acts under

- `POST /api/commit/issue` with a `delegation_id` requires the caller to be the delegate of
  that delegation, also when `entity_id` is the caller itself. A supplied `principal_id` has
  to be the delegation's principal. Both are answered `403 not_authorized`.

### An entity ID is not a UUID

- `POST /api/entities/register` refuses an `entity_id` in the form of a UUID: some lookups
  read that form as the row ID of another entity. A key whose entity ID is another entity's
  row ID no longer authenticates.
- The database refuses such an entity ID too (migration `20261230120000`).
- A delegation whose `principal_id` has the form of a UUID is no longer valid, also one
  stored before: its verification endpoint, the trust gate and commit issuance refuse it.
  `POST /api/delegations/create` answers `400` for such a principal ID. An account with such an entity ID needs a new registration to delegate.

### Breaking: a check answers what is true now, and a handshake needs its levels

- A commit and a handshake are checked against what is stored at that moment, every time.
  The event log keeps one event per answer and hour for a check, and no event of a check
  holds the payload or the nonce that the caller sent.
- Every request for a commit is evaluated and gets a commit of its own.
  `POST /api/commit/verify` takes only commit ids (`epc_` and 32 hex digits) and answers
  `400 invalid_commit_id` for anything else.
- A second presentation of the same type, a dispute while the same one is active, and a
  repeated signoff, denial or revocation are answered with `409`. Revoking a gate decision
  that was already used answers `409` and names the commit to revoke.
- A handshake is accepted only if the issuer of each presentation is still valid when it is
  checked, and every claim the policy requires is true or has a value. A revoked issuer
  gives `rejected`, an expired one `partial`.
- State an `assurance_level` for each party that the handshake policy gives a minimum. A
  party without one counts as `low`. The initiator states the level; nothing proves it yet
  (`docs/architecture/HANDSHAKE.md`).
- The `idempotency_key` of a handshake belongs to its caller. A repeat by the same caller
  returns the same handshake with `action_hash`, `policy_hash` and `policy_version_number`.
- A receipt counts for a person who delegated the work only if a valid delegation names
  that person and the submitting entity (`docs/architecture/DELEGATION.md`). A repeated
  receipt no longer counts against the daily limit.
- If an event cannot be recorded after a change was made, the error says what became of
  the change and where to look it up.
- A receipt, dispute, report, handshake or commit whose recorded input holds the character
  U+0000 is refused, because the event log could not hold it. `POST /api/commit/issue` refuses a
  `max_value_usd` that is not a number, also a number written as text, with
  `400 invalid_max_value_usd`, and stores no `gate_ref` that the caller put into `context`.
- **What to change:** state the levels in your handshakes, as the quick start does. Do not
  rely on a repeated check returning the earlier answer: after `accepted`, a second check
  answers `rejected` with `binding_already_consumed`. Treat `409` on a repeat as "already
  done", not as a failure to retry.

### Breaking: a hosted receipt says for whom it is, and is accepted only there

- The hosted service signs for all its customers with one operator key. Every receipt it
  signs with that key names the customer in the signed member `audience`:
  `ep:org:<organization id>:<environment>` (`docs/trust-receipt-spec.md`, section 2.1). The
  value comes from the authenticated account, never from the request. When the account is
  not known, nothing is signed. The public demos name `ep:org:<demo organization>:demo`.
- Everything that accepts a receipt takes your own value, or a list of values, as
  `audience`: `@emilia-protocol/require-receipt`, `@emilia-protocol/gate`, the tool,
  gateway, gRPC and pull request guards, `emilia-crewai`, `emilia-smolagents`,
  `examples/executor_approval_gate.py` and `POST /api/v1/guarded`. A receipt that names
  somebody is accepted only where exactly that value is set. Otherwise it is refused as
  `audience_mismatch`, or as `audience_unpinned` when none is set. Once a value is set, a
  receipt that names nobody is `audience_missing`.
- New members in answers: `audience` when a receipt is created and with its evidence,
  `receipt_audience` when an API key is issued.
- The GitHub and consequence-control Gate services take `audience` in their trust settings
  (`EMILIA_GATE_TRUST_JSON`, `EMILIA_CONSEQUENCE_GATE_TRUST_JSON`). The `verify-receipt`
  GitHub Action has an optional input `audience`: with it only a receipt for that value
  passes, without it the log says whom the receipt is for.
- **What to change if you accept receipts of the hosted service: set `audience` to your own
  value where you pin the key.** In the packages this is the option `audience`; for
  `/api/v1/guarded` and `examples/executor_approval_gate.py` it is the variable
  `EP_RECEIPT_AUDIENCE`. Until you do, every hosted receipt is refused there.
- If you check EP-APPROVAL-v1 receipts against the closed schema in `openapi.yaml`, take
  the new schema: `audience` is a required member now.
- If your issuer signs only for you and its receipts name no audience, change nothing.

### Breaking: an approval counts up to the approver's own limit

- A grant in the authority registry can carry a limit (`max_amount_usd`, in `currency`). It
  applies to every person who approves an action, as it does to whoever starts it: up to and
  including the limit, in its currency. An approval above it does not count at consume, alone,
  as one of two people or in a quorum, and the refusal names the reason
  (`docs/EP-AUTHORITY-REGISTRY-SPEC.md`).
- An approver whose limit does not cover the action is told so before signing
  (`403 authority_invalid`) and can still reject it.
- A grant with a limit covers only actions that state an amount and a currency. Grants
  without a limit work as before, and so does everything already consumed.
- **What to change if you set limits for approvers:** check that each limit is at least what
  that person is meant to approve, in the currency of your actions. For actions without an
  amount, such as a policy rollout, give a grant without a limit.

### Breaking: the finance and government prechecks ask what the main endpoint asks

- `/api/v1/adapters/fin/*/precheck` and `/api/v1/adapters/gov/*/precheck` run the checks of
  `POST /api/v1/trust-receipts` through the same function and give the same answers: the
  authority registry decides about the caller (`403 not_admissible:authority_*`), the
  organization's quorum template and the amount about a supplied `quorum_policy` (`422`,
  `503`), and `actor_id` may only repeat the caller (`403 actor_id_mismatch`). The receipt
  binds the authority and records the quorum, and consume demands that quorum.
- They also name the same reason for a request they cannot take: a key without the
  permission gets `403 insufficient_permissions` and an outage of the key service
  `503 auth_service_unavailable`, both `401` before, and a body that is not a JSON object
  gets `400 invalid_body`.
- An ordinary key needs an authority entry, even in observe mode. A guided pilot starts on a
  pilot key: a key from `/api/pilot/sandbox/provision` observes without an entry, and its
  receipts say that there is none.
- A `quorum_policy` that nobody could ever meet is refused with `422 invalid_quorum_policy`,
  at the prechecks and at the main endpoint.
- An observe receipt can be neither sent for approval nor approved
  (`409 observe_receipt_not_authority`), as it can be neither consumed, attested nor signed.
- **What to change if you call a precheck with an ordinary key:** have the operator add an
  entry for the entity id of that key to the authority registry
  (`docs/EP-AUTHORITY-REGISTRY-SPEC.md`), for the action types and amounts it starts.

### Breaking: a new passkey of an approver is confirmed by a passkey, or waits

- The first passkey of an organization counts at once. After that an approver
  confirms a further passkey with one they have, and somebody who never had one is
  confirmed by another approver who holds an authority, whatever its limit.
  `POST /api/v1/approvers/webauthn/register-verify` answers
  `409 passkey_needs_confirmation` with what has to be signed, and takes it as
  `confirmation`. The page `/approvers/enroll` does all of this: it says "One more
  step", and the passkey that confirms signs there. One that is on a phone can sign
  through a code the browser shows.
- Nobody is refused a passkey. With `wait: true` it is enrolled without a
  confirmation, and approves nothing, confirms nobody and pairs no phone until 72
  hours have passed (`counts_from`). A passkey that was taken away still counts as
  one the approver had.
- Until it counts, the approver sees such a passkey on every signing page, with the
  day from which it counts, and can take it away with a passkey:
  `POST /api/v1/signoffs/{signoffId}/remove-passkey`. `webauthn-options` lists them
  in `waiting`, and answers `409 passkey_counts_later` when the only passkey waits.
- Connecting a directory still ends the passkeys from before it. One that counted
  until then can confirm its owner's next one, and the first one after the change,
  while its owner still holds a grant that they held then.
- What stood behind a passkey is recorded before it is stored
  (`approver.passkey.vouched`), and so is who took one away
  (`approver.passkey.removed`).
- A device keeps its older passkey when it makes a new one, so the older one is there
  to confirm it. Only a passkey of Class A can sign an approval.
- The migration `20261230130000_passkey_confirmation` holds these rules in the
  database as well, for approvers and for the exchange. The service holds them
  without the migration too.
- **What to change if you enroll approvers:** have a passkey at hand that can confirm
  the new one. For a further passkey of somebody who has one, that is their own. For
  a new approver in an organization that has approvers, another approver confirms it
  on the new approver's page. Without one, enroll it anyway: it counts after 72 hours.
- If your own program calls `register-verify`, handle `409 passkey_needs_confirmation`:
  have one of `confirm.credential_ids` sign `confirm.challenge` and send the result as
  `confirmation`, or send `wait: true`. A test that enrolls several approvers of one
  organization lets the first one's passkey confirm the others, as
  `e2e/multi-party-quorum.spec.ts` does.
- Nothing changes for agents, for keys, or for the first approver of an organization.

### An approval asked for through `POST /api/v1/approvals` reaches its approver

- The route that asks the approver compared the tenant of the request with the id of the
  Cloud key instead of the tenant of that key. No request passed, so every EP-APPROVAL-v1
  request ended as `indeterminate`. It compares tenant with tenant now. The key's
  environment, the receipt and the request have to match as before.
- What to change: nothing.

### A report or a dispute is refused only for what its filer did

- Refused with `429` within 24 hours: the sixth report of one type about one entity from
  one address, the eleventh report from one address, and the eleventh dispute of one entity.
- Many reports about one entity (`brigading`) and a dispute that answers a dispute
  (`retaliatory_filing`) are accepted and logged for the operator. As reasons to refuse,
  they would have let an entity silence reports about itself and disputes against it.
- When the address of a reporter is unknown, no daily limit applies, so that reporters do
  not limit each other. What to change on a self-hosted installation: set
  `EP_TRUSTED_CLIENT_IP_HEADER`. Without it all callers still share the hourly limits.

### Reports and disputes are accepted

- `POST /api/disputes/report`, `POST /api/disputes/file` and
  `POST /api/commit/{commitId}/dispute` answered every request with `500`. The abuse check
  compared the public id of an entity, or none, with internal ids, and the database refused
  that. It looks the internal ids up now.
- A request that the abuse check refuses gets `429` with the name of the rule.
- What to change: nothing.

### An open dispute lowers what a receipt counts

- A receipt under an open dispute counts 30 percent. It counted in full: the scoring compared
  the public id of a receipt with the internal one, and the stored profile of an entity left
  disputes out.
- This holds when a party to the receipt filed the dispute and the submitter of the receipt was
  established. Every other dispute is stored and shown, and has its effect when an operator
  resolves it. Otherwise a few accounts could lower the standing of any entity.
- `max_active_disputes` in a software policy counts by the same rule. It counted every open
  dispute, whoever filed it.
- The profile is stored again when a dispute is filed, withdrawn or resolved, so the trust
  gate and `/api/trust/evaluate` see the change at once.
- When the disputes of an entity cannot be read, its profile is not stored, and an evaluation
  answers `503` like every other failed lookup.
- What to change: nothing. An entity whose receipts are disputed by a party can fall below a
  threshold that it met before.

### An entity can confirm a receipt about it

- `POST /api/receipts/confirm` answered every request with `503` where the database answers
  through a PostgREST before 14.4, as in the air-gapped bundle (12.2.3) and on a hosted
  Supabase with such a version. PostgREST applied the condition on the deadline to the
  updated row as well and did not find the column there. The condition is written so that
  every version understands it.
- A receipt that does not exist gets `404` instead of `503`.
- What to change: nothing.

### An air-gapped install in which a person can approve

- `deploy/airgap/README.md` leads from the tarball to an action that a named person has
  approved with a passkey and that was used once. `authority.sh` in the bundle writes what
  that needs into the database: what an agent may ask for, what a person may approve, and an
  administrator's key that can enroll passkeys and nothing else. CI takes the commands out of
  that page and runs them.
- `.env.airgap` takes the address people open in their browser (`WEBAUTHN_ORIGIN`,
  `WEBAUTHN_RP_ID`, `EP_PUBLIC_BASE_URL`, `NEXT_PUBLIC_APP_URL`). Until now the app asked
  for passkeys of `emiliaprotocol.ai`, which a browser refuses on any other domain.
- `/.well-known/ep-keys.json` names `EP_PUBLIC_BASE_URL`, without a `/` at its end, as the
  place to check a receipt. Unset, and on the hosted service, it names
  `https://www.emiliaprotocol.ai` as before.
- `EP_SECRET_KEY` and `CRON_SECRET` are part of the install. Without the first, nothing that
  has to be sealed could be stored; without the second, no scheduled job could run.
  `/api/pilot/sandbox/provision` stays closed there together with registration.
- The secrets are made, and the tokens renewed, on the isolated host: `airgap-keys.mjs` is in
  the bundle and needs only Node.js. `install.sh` makes `.env.airgap` readable by its owner
  alone, and a new `POSTGRES_PASSWORD` takes effect.
- `verify-offline.sh` works inside the bundle, and compares each result with the expected
  one. `verify.sh` also asks Docker whether every network of the containers is internal: on a
  host that is itself cut off, a failed connection alone proves nothing.
- `install.sh` refuses a `.env.airgap` that sets a secret twice, an address for browsers
  that does not start with `https://`, and three addresses that are not the same.
- `authority.sh` refuses an option with an empty value, such as `--limit ""`, and a list of
  actions with a space in it.
- `authority.sh agent-key AGENT` ends the API keys of an agent and prints a new one.
  `authority.sh end AGENT PERSON` ends what that person has with that agent, and now names
  the other agents that still hold the person.
- **What to change if you have an air-gapped install:** before you run the new `install.sh`,
  add `EP_SECRET_KEY` and `CRON_SECRET` to `.env.airgap` with the command under **Upgrade**
  in `deploy/airgap/README.md`. It adds only the secrets that your file does not have.

### No failed database request behind every receipt

- After each receipt, dispute and report the service tried to store a second event with
  columns that `protocol_events` does not have. The database refused it, nobody saw the
  error, and nothing was ever stored. These attempts are gone. The events of
  `protocolWrite()` are unchanged.
- `docs/architecture/EVENT_MODEL.md` says for which changes the event is written in the same
  transaction, and for which it is written afterwards.

### Requests may contain decimal numbers

- A receipt rated 92.5, a commit with `max_value_usd` 49.99 and a gate request for 49.99
  got `500`. They are accepted now, as `openapi.yaml` describes them. The keys and hashes
  of requests with whole numbers stay the same.
- A whole number above 2^53 has already lost digits when it arrives. It gets
  `400 validation_error` with the name of the field. Send such a number as a string.
- A receipt that claims `identified_signed` and contains decimals is stored as
  `self_attested` with a warning. What a signature covers has whole numbers only, so that
  every language computes the same bytes. For the same reason a claim with a decimal in a
  handshake presentation gets `400` with the name of the field.
- The receipt and dispute routes answer a refused request with its documented status
  (`docs/api/ERRORS.md`) instead of `500`.
- What to change: nothing.

### `/api/v1/guarded` knows the guard actions, and says so when it does not know one

- What an action demands there follows from its exact name. The action types of the
  guard policy (`vendor_bank_account_change`, `large_payment_release`, the `gov.*` types
  and the others in `lib/guard-policies.ts`) need the approver's own proof (Class A), as
  `payment.release` does. A signed "allow" alone gets `428`.
- A name that is not in the table, for example a misspelled one, is refused with
  `400 action_not_listed`, with or without a receipt.
- What to change: if you run this endpoint for an action of your own, pin a quorum policy
  for exactly that name in `EP_QUORUM_POLICIES`.

### Automatic receipts are not available, and every place says so

- With an ordinary API key, the MCP server's `ep_configure_auto_receipt` reported automatic
  receipts as on while the service refused every one. It returns an error now and nothing
  is sent (`mcp-server/CHANGELOG.md`). Such a receipt is an entity's report about itself,
  and an entity still cannot submit receipts for itself.
- `POST /api/receipts/auto-submit` takes an API key, for receipts about other entities. The
  server's own secret in `x-ep-auto-key` gets `403 automatic_receipts_unavailable`. It could
  not store a receipt before either, but the reason read `Receipt deduplication service
  unavailable`. You can remove `EP_AUTO_SUBMIT_SECRET`.
- `POST /api/entities/{entityId}/auto-receipt` refuses `enabled: true` with the same code.
  It used to store the setting, which nothing reads.

### What an approved action did can be reported, and is shown

- `POST /api/v1/trust-receipts/{receiptId}/execution` takes a report from a caller that does
  not hold the complete canonical action, such as an agent: leave `executed_action` out and
  send the values that were used as `observed_action`. Each is compared with the approved
  value. A value that is left out is answered and recorded as `not_stated`, never as a match,
  and `binding_status` is then `partly_stated`. Another value than the approved one is
  refused with `409 execution_binding_mismatch` and recorded as a difference.
- Reports with `executed_action` work as before. Their answer and record also say which
  values were stated, as `as_approved` and `not_stated`.
- `GET /api/v1/trust-receipts/{receiptId}/evidence` shows the approved values as
  `action.approved_values`, and the report as `execution`. That is `null` while nobody has
  reported.
- A receipt takes one report, also when two arrive at the same moment. A second difference
  sent at once could be recorded before.
- A report is the statement of whoever makes it. The service compares it with the approval
  and does not check that the action happened. It does not affect any trust score.
- The MCP server has the tool `ep_report_outcome` for this, and `ep_check_signoff` shows
  what was approved, by whom, when it was used and what was reported
  (`mcp-server/CHANGELOG.md`).

### Handshakes are described as the service handles them

- A handshake is verified once: every outcome closes it, and a value that is missing or
  wrong rejects it for good. `openapi.yaml` and the guides said nothing about the values and
  showed an empty body. They now name `nonce`, `action_hash`, `policy_hash` and `payload`,
  the answer's `outcome` instead of `result`, the real states of a handshake, and policies by
  their UUID from `GET /api/handshake-policies`. The service itself is unchanged.
- The MCP tool `ep_verify_handshake` sent such an empty body. It works now
  (`mcp-server/CHANGELOG.md`).

### `POST /api/trust/install-preflight`: one decision for every check

- `decision` is `allow` only if the trust policy and every software check pass, otherwise
  `deny`. `trust_pass` stands for the trust policy alone.
- What to change: act on `decision`.

### A database outage does not make an API key invalid

- When an API key cannot be looked up, every endpoint that asks for one answers
  `503 auth_service_unavailable`, as `docs/api/ERRORS.md` says. 86 operations, all of the
  Cloud API among them, answered `401`, as if the key were invalid. A key that really is
  invalid still gets `401`.
- What to change: do not replace a key because of a `503`.

### A database outage is not a missing entity

- When the entity, its receipts, its disputes or its history cannot be read, the trust,
  commit issuance and needs claim endpoints and the JSON badge answer
  `503 trust_evaluation_unavailable`. Until now they answered `404` "Entity not found",
  `POST /api/trust/gate` answered `deny` with that reason, and the badge said that there is
  no receipt. A failed look at the disputes counted as "no disputes". The SVG badge says
  "temporarily unavailable" and is not cached then.
- An entity that does not exist is answered as before.
- The open disputes of a predecessor are counted. They were looked up by the wrong id.
- What to change: treat a `503` as "not decided", never as "allow". The SDKs already raise
  an error for it.

### The first examples work with an approval of the hosted service

- `beginReceiptApproval` of `@emilia-protocol/require-receipt` takes `required` from the
  answer 428 as it came, which is how its README shows it.
- The READMEs, pages and settings that name the `EP-APPROVAL-v1` flow ask for the five fields
  that a hosted approval covers: `action_type`, `amount_usd`, `currency`,
  `payment_instruction_id` and `beneficiary_account_hash`. `action_caid` is named as the CAID
  selector only. `docs/RECEIPT-REQUIRED.md` describes the whole action and how to compute its
  `action_caid`.
- The README of every tool guard says which receipts open it. A hosted payment approval is for
  `payment.release` and not for one tool call, so it opens none of them. The README of
  `require-receipt` shows the gate that takes it.
- The live guard examples in the two guides name `large_payment_release`, an action type that
  the hosted service knows. The texts say when an execution is reported: only when you give
  `observedAction`.
- The dispatcher in the MCP guide compares the whole payment with the approval, not only its ID,
  and a hosted approval opens it. In both guides the tool gets the action that was compared and
  acts on it, instead of looking it up once more.
- The approval example in the guide on the site sends the approver the address to decide at and
  asks until they have answered.
- Beside `requireEmiliaReceipt` the pages and the MCP guide say what it does not do: it compares
  no amount or payee, and it takes the same approval again.
- `docs/RECEIPT-REQUIRED.md` names the limits of a hosted payment: a whole number below 1,000,000,
  and a payee name without a space at either end. It also lists the files that compute
  `action_caid` without a checkout.
- What to change: if you copied one of these examples, take the new one.

### The enrollment gives out the approver's public key

- A gate that checks the approver's own signature pins the approver's public key. The answer of
  `POST /api/v1/approvers/webauthn/register-verify` has it now as `public_key`, and
  `/approvers/enroll` shows the finished entry for `approverKeys`.
- For people who enrolled earlier, `GET /api/v1/approvers/webauthn/credentials?approver_id=...`
  returns the active passkeys of an approver of your organization, with a key that may enroll
  approvers. The page has a button for it.

### Three example gates refuse more

- `examples/executor_approval_gate.py` reads the signed outcome first and refuses anything but
  `allow` and `allow_with_signoff` (`outcome_not_accepted`). It refuses a receipt whose
  embedded signoff does not say `approved` (`assurance_decision_not_approved`).
- The two COSA examples refuse a receipt that names an audience, one that asks for an approval
  and does not record it as given, and one whose embedded signoff does not say `approved`.
- What to change: if you copied one of the three, copy it again.

### grpc-guard, gateway-authz and the PR kit need the audience rule

- They do not start beside a `@emilia-protocol/require-receipt` from before the rule
  (`does not provide an export named 'pinnedAudience'`).
- What to change: if you use them from this repository, take `require-receipt` from it as well
  until its next release.

### A failed lookup is not a missing record

- When the record cannot be read, these answer `503` and log the reason: the public receipt
  check, the dispute, need, delegation and principal endpoints, reading, listing and revoking
  a handshake, filing a report or a dispute about a commit, and checking a commitment proof.
  The codes are in `docs/api/ERRORS.md`. Until now they answered `404` "not found", `403`,
  `500`, or `200` with an empty or negative result. `GET /api/verify/{receiptId}`, which needs
  no key, said "Receipt not found" about a genuine receipt. A record that is not there is
  answered as before. Some other endpoints still answer `500` in this case, among them
  handshake verification and `GET /api/commit/{commitId}`.
- `GET /.well-known/ep-keys.json` answers `503` with `Cache-Control: no-store` when the keys
  cannot be read. It answered `200` with no keys.
- The pages `/r/{receiptId}` and `/signoff/{signoffId}` say that the record cannot be loaded
  right now. They said that it does not exist.
- Dispute adjudication stores no recommendation when the shared history cannot be read; it
  stored "inconclusive".
- Issuing a commitment proof, and verifying one that has expired or whose entity is active,
  still answer `500` also with a healthy database, because the proof cannot be saved. This
  has not changed.
- `GET /api/trust/domain-score/{entityId}` returns data. It looked receipts up by the wrong
  id and answered with an empty result.
- `GET /api/identity/lineage/{entityId}` no longer needs the database to declare a reference
  between claims and decisions. Where that was missing, it answered with empty lists.
- The Cloud signoff dashboard counts the statuses that a challenge can have: issued and
  viewed as `pending`, approved and consumed as `completed`. It counted two that no challenge
  can have, so both stayed at zero. A challenge that the service issues today records no
  tenant, so the dashboard does not count it. A count that cannot be read is answered with
  `503`, not reported as zero.
- What to change: treat a `503` as "ask again later", never as an answer about the record.
  Keep a cached key directory when the fetch fails.

### A dispute change that was not saved is not reported as done

- `POST /api/disputes/respond`, `/resolve`, `/withdraw` and `/appeal/resolve` answer `503`
  when the database does not confirm the change to the dispute. They answered success.
- What to change: on a `503`, look up the dispute before you send the request again.

### `POST /api/disputes/respond` accepts a response without evidence

- A response without `evidence` was refused, although `evidence` is optional.
- What to change: nothing.

### The official vectors notice a missing safety rule

- `trust-receipt.exec.v1.json` grows from 16 to 49 vectors, `receipts.v1.json`
  from 14 to 22 and `quorum.v1.json` from 24 to 39; the corpus now has 397
  vectors in the same 21 suites. Before, a verifier could leave out expiry, the
  named approver, the validity of a key, the approved action or policy,
  self-approval, the number of approvals, or user presence and still pass. Now
  each of these rules has a vector in which nothing else is wrong. The vectors
  published earlier are unchanged, byte for byte.
- `CONFORMANCE.md` says what passing a vector file shows and what it does not.
  The former claim "EP-RECEIPT-v1 conformant — vectors v1.0.0" is replaced by one
  that names the file, the number of vectors and the SHA-256 of the file.
- What to change: run your verifier against the three files again. A claim made
  over the earlier files still holds for those files only. The
  verifiers in this repository passed the new §6.2 and quorum vectors unchanged;
  the three vectors with an incomplete anchor need their next release.

### How a Merkle branch is hashed, and what `in_bounds` means

- The documents now say wherever they define `EP-MERKLE-v2` that a branch is
  SHA-256 over `0x01` and the two children as 64 lowercase hex characters each,
  and not over their raw bytes. The rule and the verifiers are unchanged.
- Two new accepted vectors show it, one for an anchor (`receipts.v1.json`) and one
  for the log of a §6.2 Trust Receipt (`trust-receipt.exec.v1.json`). In both, the
  order by position differs from the sorted order. Until now a verifier that sorts
  each pair passed both files.
- An Outcome Binding result of `in_bounds` means that every prediction held. It
  does not say that nothing else happened: an observed effect that no prediction
  names changes nothing. This is intended and unchanged; `CONFORMANCE.md` and the
  README of `packages/verify` now say it, and a vector in
  `outcome-binding.v1.json` pins it.
- What to change: if you read `in_bounds` as "nothing else happened", name every
  effect you rule out with the predicate `absent`. If you maintain a verifier, run
  it against the three files again.
- The author of an independent checker for EP-RECEIPT-v1 brought these points up
  (issue 965).

### An incomplete anchor makes a receipt invalid

- `docs/trust-receipt-spec.md` and `/spec/trust-receipt` say that an anchor needs
  `leaf_hash`, `merkle_proof` and `merkle_root`, that a receipt with an incomplete
  one is invalid, and that `null` means no anchor. All verifiers follow the rule;
  see the changelogs of `packages/verify`, `packages/python-verify` and
  `packages/go-verify`.

### A failed blockchain anchor is tried again

- When the on-chain step of the anchor job failed, its receipts stayed assigned to a batch
  that nothing published later. The next run now publishes that batch again, with the same
  root, before it takes new receipts.
- A batch counts as anchored only when its own transaction is mined and successful. A
  reverted or replaced transaction does not count.
- A batch is published only when it holds all its receipts, so no receipt ends up in two
  confirmed batches.
- `GET /api/verify/{receiptId}` gives `anchored_at` only once the batch has a transaction,
  as the time the anchor was confirmed.

### The commit signing key can be replaced

- `EP_COMMIT_SIGNING_KEY_ID` is the label (`kid`) of the current `EP_COMMIT_SIGNING_KEY`.
  Commits, evidence receipts, EP-APPROVAL-v1 receipts, `/api/commit/keys` and
  `/.well-known/ep-keys.json` use it. Agent Records use it too, unless
  `EP_AGENT_RECORD_SIGNING_KEY_ID` gives them a label of their own. Unset, it is
  `ep-signing-key-1` as before, and nothing changes.
- Until now every key signed under the label `ep-signing-key-1`. After a replacement,
  either the new commits or the unexpired old ones were refused, and once the old label was
  revoked, the new key was refused with it. Valid commits were refused; no invalid one was
  accepted.
- A label names one key. When `EP_COMMIT_SIGNING_KEYS` lists another key under the current
  label, nothing is signed under it, and what the listed key signed still verifies.
- `/.well-known/ep-keys.json` lists the keys kept in `EP_COMMIT_SIGNING_KEYS` next to the
  current one, so a receipt exported before a rotation still finds its key. A key whose
  label is revoked is marked as compromised there.
- Nothing is signed under a revoked label any more. Until the key is replaced, issuing a new
  commit answers `503 commit_signing_key_revoked`, `/api/trust/gate` denies, evidence is
  unsigned, and no approval receipt or Agent Record is made.
- `GET /api/commit/keys` reports such a key as `revoked`. Until now it called every listed
  key `active`, and told readers to keep the list for an hour; now it says a minute. While it
  cannot be read which keys are revoked, it answers `503` and lists none. Its
  `revocation_mechanism`, also in `ep-trust.json` and `ep-protocol.json`, said that what a
  revoked key signed stays verifiable. It now says to accept none of it.
- `GET /api/health` answers `503` while `EP_COMMIT_SIGNING_KEYS` cannot be read, has an
  entry that is not a public key, or lists another key under a current label. Before, it
  said ready in all three cases.
- If you check EP-APPROVAL-v1 receipts against the closed schema in `openapi.yaml`, take the
  new schema: `signature.key_id` is any label, not only `ep-signing-key-1`.
- **To replace the key, follow the corrected steps in `docs/operations/KEY_MANAGEMENT.md`.**
  The steps that were printed there did not work.

### A failed webhook delivery is sent again

- The first attempt planned a retry, but nothing ever sent it. The new scheduled job
  `/api/cron/webhook-retry` does, up to five times within about 15 hours, and then marks the
  delivery `failed` (`docs/api/WEBHOOKS.md`, Retry Policy).
- Every attempt carries the same `X-EP-Delivery` value. Runs that overlap do not send an
  attempt twice, and when a run dies the delivery is sent again later.
- A request ends after 15 seconds in all. A receiver that kept sending, broke off, or
  answered with more than 8 KB held it up without end. Once a status has arrived, it decides.
- An endpoint was disabled after 10 failed attempts in a row. With retries, three waiting
  deliveries would have reached that within 40 minutes and lost their remaining attempts.
  An endpoint is now disabled only when it stays down: an event has not arrived for more
  than 24 hours, at least 10 attempts in a row have failed, and a delivery has run out of
  retries (`docs/api/WEBHOOKS.md`, Failure Handling).
- What to change: run the job every five minutes, with `CRON_SECRET` set. A database whose
  webhook tables have the older column names (`attempt_count`) needs migration
  `20261230080000` first; without it, no webhook is sent at all. Deliveries that are more
  than 24 hours old at the first run are marked `failed` and not sent.

### A stolen operator key verifies nothing

- The federation verifier honours `compromised_at`, `revoked_at` and `status` in
  an operator's key document; see `packages/verify/CHANGELOG.md`.
- `/.well-known/ep-keys.json` publishes `retired_at` for a key retired by
  rotation, so receipts from before a rotation verify again. A key retired for
  any other reason is published with `status: "compromised"` and `revoked_at`,
  and without `retired_at`.
- The `verify-receipt` GitHub Action applies the same rules to the key set it
  fetches: a key marked as compromised or revoked verifies nothing, and a
  retired key verifies only receipts with an `issued_at` up to its `retired_at`.
  A workflow that pins `public-key` is not affected.
- `fetch_well_known_signer_keys` in `examples/executor_approval_gate.py` leaves
  out keys that the document marks as compromised, revoked or retired.
- `conformance/federation.mjs`, the check an operator runs to join, gives its
  pre-rotation receipt the `issued_at` that the retirement rule needs, and checks
  the compromised case.
- What to change: operators follow `docs/FEDERATION-REGISTRY.md` sections 1.2
  and 5 for keys that were stolen or retired.

### Every member of a quorum must be an approval

- The quorum verifiers in JavaScript, the browser, Python and Go read the decision
  each member signed. One member that did not approve, or that names another
  ceremony or audience than the rest, makes the whole document invalid; see the
  changelogs of `packages/verify`, `packages/python-verify`, `packages/go-verify`
  and `packages/gate`.
- The hosted signing trail turns such a signer away before the signature is
  stored, and the consume gate reads the signed answer as well as the record it
  stands in.
- `quorum.v1.json` has nine new vectors for these rules, two of them quorums that
  must be accepted. The vectors published earlier are unchanged, byte for byte.
- What to change: keep a signed denial as separate evidence, not as a member of a
  quorum. If your contexts name an `authorization_instance` or an `audience`, give
  every member of one quorum the same one.

### Dates are read by one rule, and an unreadable date closes its window

- `conformance/vectors/time-text.v1.json` lists which time texts are readable and
  which millisecond each one means. The JavaScript, Python and Go verifiers and
  the browser quorum check are tested against it.
- `EP-REVOCATION-v1` no longer refuses a `revoked_at` with more than nine fraction
  digits. The vector that said so keeps its signed bytes and is now called
  `accept_timestamp_with_more_than_nine_fractional_digits`. The JSON Schemas of
  revocations, outcome bindings and authority joins allow the same.
- What to change: an implementation of `EP-REVOCATION-v1` must honor such a
  statement. A key directory writes its dates in RFC 3339 form, with a time and an
  offset, or leaves them out.

### A malformed delegation chain is refused

- `docs/EP-PROVENANCE-RECEIPT-SPEC.md` says when a `delegation_chain` is malformed,
  how a value cap is written, and that a delegation without a `delegatee` cannot be
  continued. The three verifiers and `lib/provenance` give the same answers.

### Agent hooks stop the call when their check cannot run

- The Claude Code plugin, the hook in `examples/claude-code` and the one in
  `docs/AGENT-GATE.md` set `"onFailure": "block"`. Without it Claude Code ran the
  tool call when the check could not start: Node.js or the file missing, or a crash.
- The Claude Agent SDK example sets `on_failure="block"` and a `timeout` longer than
  its wait for a person, because a hook that ran out of time let the call go ahead.
- The plugin's guard asks a human about a tool call it cannot read. It let such a
  call pass before.
- What to change: update the plugin, or add the setting to a hook you copied. It
  needs a Claude Code or SDK version that knows it, so test it once by renaming the
  script: the next command must be refused.

### Guard policy: a request cannot talk its way out of a signoff

- A vendor bank-account change (`vendor_bank_account_change`) always waits for
  a named person with a passkey, whatever the request says about the change, on
  `POST /api/v1/trust-receipts` and on every FinGuard and GovGuard adapter.
- A benefit address change (`benefit_address_change`) passes without a person
  only when the request names at least one changed field, every field it names
  is cosmetic (today that is `display_name`), and neither the before/after
  states nor a routing field in the same request shows another change. A
  request that names no field, or a field the policy does not know, waits for
  a person.
- The dual-authorization tier (≥ $1M) depends on the action type and the
  amount only. A release that also names a money-destination field keeps it.
- The policy engine needs a named person for an action type it has no rule for,
  a misspelled one included. The hosted routes refuse such a type before that,
  with `400 invalid_action_type`. So does `scripts/emilia-gate.mjs --action`,
  with exit 2 and the list of the types it knows.
- A request that carries both `target_changed_fields` and its older name
  `changed_fields` with different contents is refused with
  `400 ambiguous_changed_fields`.
- The hashed policy content is now `EP-GUARD-POLICY-v3`, so `policy_hash`
  changes for every policy id. Receipts issued earlier keep the terms they
  were issued with until they expire, at most 24 hours later.
- What to change: handle `pending_signoff` for these two actions if your
  integration treated them as automatic. If an authority registry entry pins a
  `policy_hash`, pin the new value; until then its requests are refused as a
  policy mismatch. Leave bookkeeping members such as `updated_at` out of the
  two states if a cosmetic benefit change should keep passing on its own.

### Changes of a bank account or an order wait for a person in the exchange, and the agent guards hold tools that change where money goes

- The exchange clears `supplier.bank_account.change` and `order.change` only after
  the person behind the agent has approved that exact request with a passkey,
  whatever rule either company chose. `GET /api/v1/exchange/terms` and the company
  page say so. These are the requests that an agent cannot sign with a company's own
  key either. For every other kind the rule stays the choice of the two companies.
- Where a company chose a limit, a person approves an order or an accepted quote
  with a total of 0, as one without a total. A return or a cancellation may say 0.
- The Claude Code plugin, the Agent SDK guard and `langchain-emilia` hold every
  tool whose name says that it changes where money goes: a bank account, an IBAN,
  a routing number, a payee, or the record of a vendor or supplier. A tool whose
  name says that it only reads one is not held for that. The guards report such a
  call as `vendor_bank_account_change` and name the changed field.
- What to change: an agent that changes orders or bank accounts through the
  exchange asks its person when the answer is `person_must_approve`, as
  `examples/agent-exchange/agent.mjs` does, and that person needs a passkey. Give
  the real total of an order or a quote. In the guards, expect a question before
  tools such as `update_vendor`.

### The trust gate accepts a verified handshake, once

- `POST /api/trust/gate` denied every request with a handshake, also with an accepted one,
  as "Handshake binding already consumed". It took the mark that verification leaves on an
  accepted handshake for a use of it. Now it asks the record of uses: an accepted handshake
  gives one `allow`, and a second request with it is denied, also at the same moment.
- The handshake must have been initiated by the `entity_id` of the request, and a
  `counterparty_entity_id` must be its responder. The new reasons are `Handshake was
  initiated by another entity` and `Handshake does not include the counterparty`.
- The five steps of the quick start (`docs/guides/QUICK_START_INTEGRATION.md` and
  `/quickstart.html`) work as written and show what a new account gets. CI runs them. The
  Copy buttons of the page work, and copy no prompt.

### A commit is fulfilled only by a receipt that exists and is about its entity

- `POST /api/commit/{commitId}/receipt` took any text as `receipt_id` and marked the commit
  as fulfilled for good. It now looks the receipt up. A receipt that does not exist gets
  `404` (`receipt_not_found`). A receipt about another entity gets `409`
  (`receipt_entity_mismatch`): it has to be about the entity of the commit, or about the
  agent that acted for that entity under the delegation of the commit. A refused receipt
  leaves the commit active.
- A server error of this endpoint no longer shows the message of the database.

### The handshake endpoints name the caller's mistake

- These mistakes used to be answered with `500`, a malformed ID in part with `403`:
  - `404` (`EP-5001`): `policy_id` is not the ID of a handshake policy. The answer says
    where to find the IDs.
  - `409` (`EP-3003`, for `revoke` the type `invalid_state`): to present to, verify or
    revoke a handshake that is closed.
  - `400` (`EP-2001`, for `revoke` the type `bad_request`): the handshake ID is not a UUID,
    or the parties of a new handshake do not fit its `mode`.
- An entity that has two roles in a handshake can read and revoke it. It used to get `403`.
- `openapi.yaml`, `docs/api/ROUTES.md` and examples 1 to 3 in `docs/api/EXAMPLES.md` describe
  the handshake endpoints, `GET /api/handshake-policies` and the trust gate as they work. CI
  compares them with the answers of a real install.

### The sign-up page hands out a key that works

- `/signup` gives out a pilot key: it watches and reports, and it can approve or stop
  nothing. The page shows the first action and the report as two commands. It used to ask
  for an entity registration, which the hosted service keeps closed.
- The link that an approver gets opens the sign-off again. The page behind it said
  "Signoff not found" for every link.

### A new passkey in the exchange is confirmed by a passkey, or in the company's domain

- The passkey a person has confirms their next one. Somebody who never had one is
  confirmed by a colleague who has one, is active in the company's directory and may
  approve something. In every case a TXT record in the company's domain can do it
  instead. It names the person and the new passkey, and can be deleted afterwards.
- Only the very first passkey of a company needs no confirmation, on the day the
  company opened its account. A passkey that was ended still counts as one, so
  ending one never makes the next one easier.
- `POST /api/v1/exchange/passkeys/invite` and `/show` say in `confirm` who has to do
  it. `/register` answers `409 passkey_needs_confirmation` with what has to be signed,
  and takes it as `confirmation`. The page `/company/passkey` does all of this.
- A clearing, a signed record and the page of an order sent as a link say since when
  the person has the passkey they approved with, what stood behind it, and which
  colleague confirmed it.
- The company page lists every passkey with its date and origin, and can end one:
  `POST /api/v1/exchange/passkeys/end`. What an ended passkey approved no longer
  counts (`409 approval_ended`), unless its owner replaced it with it. The agent then
  signs a new instruction. Work that was already cleared stays cleared.
- What to change: nothing in your agents. Have the old passkey at hand when you
  replace one. If your own program makes passkeys, handle the new answer. If your
  system acts on clearings, treat `approval_ended` like any other stop.

### Approval page: payee, destination, and hidden characters

- The approval page prints payee and destination as labelled lines next to
  amount and currency. An action that pays money or changes where it goes, but
  leaves one of them out, says "not stated in this request".
- A request is refused with `400 hostile_display_codepoints` when the payee
  name or another payment field holds a hidden or direction-changing character:
  bidirectional controls, zero-width characters, or control characters. The
  same check now also sees the target an adapter takes from its own field, such
  as `vendor_id` or `case_id`, and the two states of a policy rollout.
  `POST /api/cloud/approvals` and `EP-APPROVAL-v1` requests refuse such a payee
  name before anything is created.
- The text a phone shows follows the same rule:
  `POST /api/v1/mobile/actions/{actionReference}/supersede` refuses a
  `presentation` that holds such a character. Actions already waiting on a
  phone are not affected.
- Whatever else the page prints from the signed action shows such a character
  as `<U+202E>` instead of applying it.
- The signed rendering (`EP-WYSIWYS-RENDER-v1`) and its display hash are
  unchanged, so approvals requested earlier stay valid.
- What to change: remove such characters from names and references before you
  send them. They often come along when text is copied from documents or web
  pages. Names in any script are fine without them; the zero-width joiners some
  scripts use inside a word count as hidden characters here.

### Trust Desk: one questionnaire file cannot hold up the service

- An `.xlsx` file is unpacked under hard limits before the spreadsheet library
  sees it: at most 2,048 entries, 16 MB for one entry, 64 MB in total, and 200
  times the compressed size. This is the check `.docx` files already had, now
  one shared function. In `.xlsx` files it also accepts sizes stored behind the
  data, which LibreOffice and Java programs write, when they repeat the
  directory exactly.
- A file must be what its name says: `.xlsx` a workbook in a ZIP container,
  `.xls` an Excel 97-2003 file or older compound file. Web pages, text,
  OpenDocument, and other files under these names are no longer parsed.
- `.xlsx`, `.xls`, `.pdf`, and `.docx` files are read in a short-lived process
  of their own, one after the other. It may take 10 seconds and 384 MB of
  memory and return 8 million characters, and it receives no secrets.
- Pasted text and `.csv`, `.tsv`, `.json`, `.md`, and `.txt` files are read in the
  server itself. They may hold 100,000 rows, lines, or list items with text,
  4,096 fields in a row, and 8 million characters. Blank rows and lines do not
  count.
- Whatever goes over a limit or cannot be read gets the existing answer: a
  reviewer looks at it (`extraction_unsupported:<format>`), and
  `POST /api/trust-desk/triage` returns 415. A file that a parser rejected used
  to end as a failed engagement.
- What to change: save an export that is really a web page or text, but carries
  the name `.xls`, as a real workbook or as `.csv`. If you host the service
  yourself, it must be allowed to start a Node process from the application
  root; without that, these four formats go to a reviewer.

### Single sign-on: an unverified e-mail address does not say who you are

- With OpenID Connect, a login belongs to the directory user whose `externalId`
  or `userName` is the token's `sub`. The `email` claim counts only when the
  token also says `"email_verified": true`; `validateIdToken` returns no
  `email` otherwise, and the session does not carry the address.
- With SAML, a login belongs to the directory user whose `externalId` or
  `userName` is the `NameID`. The e-mail attribute no longer plays a part.
- Exactly one active user must match. A login that matches nobody, or whose
  `sub` and verified address belong to two users, gets the existing
  `403 sso_identity_not_provisioned`.
- What to change: if your OpenID provider does not send `email_verified`,
  provision its `sub` as `externalId`. Microsoft Entra ID sends neither a
  verified address nor a `sub` you can provision, so connect it through SAML.
  If your SAML `NameID` is neither the `userName` nor the `externalId` you
  provision, change it to one of them. See
  [`docs/SSO.md`](docs/SSO.md#whose-login-it-is).

### Approvals that need more than one person (hosted service)

- A receipt that needs two people (`signoff_tier: dual`, payments of 1,000,000
  and above) or a quorum is signed by `GET /api/v1/trust-receipts/{id}/evidence`
  only when everyone who must approve has. This holds with
  `EP_TIER_QUORUM_ENFORCE=false` too: that switch only decides what consume
  accepts and whether one person may be asked.
- Every place that states an approval now uses the decision consume uses
  (`lib/guard-approvals.ts`): the receipt status, the Cloud approval list, the
  Authority Inbox, the receipts dashboard and the receipt page. Until everyone
  has approved they say pending, and `approvals_counted` of
  `approvals_required`. `approval_refusal` names what is missing.
- The signed `authorization` additionally states `approvals_required`, every
  counted approval in `approvals` (who, when, key class) and the
  `quorum_policy` if there is one. `approver_id`, `approved_at` and
  `approver_key_class` still describe the first approval.
- The text each approver's device signs states how many people the receipt
  requires (`required_approvals`) and which of those asked the signer is
  (`approver_index`). For a receipt that needs one person it is unchanged.
- A `dual` receipt can get its second approval: `POST /api/v1/signoffs/request`
  takes both people in `approver_ids` and records both requests together.
  `POST /api/cloud/approvals` takes the second person in `second_approver_id`
  and returns a review address for each of them in `reviews`. The create answer
  states `signoff_tier`.

What you have to change:

- For payments and disbursements of 1,000,000 and above, name two different
  people. Requests that name one are refused before anything is created or asked:
  `two_approvers_required` at `/api/v1/signoffs/request`,
  `second_approver_required` at `/api/cloud/approvals` and at
  `POST /api/v1/approvals`, whose EP-APPROVAL-v1 request has room for one
  approver only. A receipt that already asked one person has to be created
  again.
- A `quorum_policy` may not ask for fewer people than the amount requires
  (`quorum_policy_below_tier`), and for these amounts its roster may not name one
  person, or the creator, in two spellings (`approvers_not_distinct`).
- A receipt signed before this change does not say how many people were
  required. For amounts that need two people, and for quorums, fetch the
  evidence again: it is unsigned if somebody is missing.
- With `EP_TIER_QUORUM_ENFORCE=false`, a payment that needs two people and was
  approved by one can still be consumed, but has no signed receipt.
- The approver of a one-person receipt, too, must hold a valid authority and
  key before the receipt is called approved or signed, as consume has always
  required. Enrolling a passkey does not grant an authority; check that every
  approver has one.
- While the approver registry cannot be read, the status is pending with
  `approver_registry_unavailable`, the evidence is unsigned, and the Cloud
  lists answer with an error.
- In a supplied `quorum_policy`, two spellings of one name are one person for every amount
  (`approvers_not_distinct`), one person never fills two places, and an approver id that
  cannot open a sign-off is refused when the receipt is created (`invalid_quorum_policy`).
- `risk_flags` that are not a list of names answer 400 `invalid_risk_flags`.

### Action-bearing request bodies (CAID -04 Section 2.4)

- The hospice-claim precheck, execute and reconcile routes read their bodies
  with `readLimitedJson(request, max, { strictJsonText: true })`, which
  refuses, as 400 `invalid_json`, a body that begins with a byte order mark,
  carries anything but the four JSON whitespace characters around the value,
  or holds a Unicode noncharacter in a string or member name. Every other
  route that reads its body through `readLimitedJson` reads it as before:
  a leading byte order mark is dropped and surrounding Unicode spaces are
  trimmed.
- The consequence control and consequence actuator services, whose JSON
  bodies are proposals carrying action objects, refuse a byte order mark and
  a noncharacter in any JSON body as `json_invalid`.

### Amounts with cents

- `POST /api/v1/trust-receipts` and `POST /api/cloud/approvals` take an amount
  that is not whole, such as 129.99, with at most 15 digits and 6 decimals.
  Before, they answered 500. The adapter prechecks did create a receipt, but
  the approver's passkey step then failed.
- The canonical action carries such an `amount` or `benefit_amount` as a
  decimal string, `"129.99"`. The authority record and the registry head do the
  same with amounts and ceilings, and then say `EP-AUTHORITY-REGISTRY-v2`. The
  form and the hashes of whole amounts do not change.
- An amount that a JSON number may not hold exactly, such as one above
  2^53 - 1, is refused as 400 `invalid_amount` or `invalid_benefit_amount`.
- A grant can have a ceiling with cents. Before, one such grant made the
  registry of its whole organization unavailable, and all of its requests were
  refused.
- `POST /api/v1/approvals` refuses an `amount_usd` that is not whole as 400
  `invalid_action_material`. An EP-APPROVAL-v1 receipt signs it as a JSON
  number, so it cannot carry cents. Before, the request ended `indeterminate`.
- A whole number above 2^53 - 1 inside `before_state` or `after_state` is
  refused as 400 `invalid_before_state` or `invalid_after_state`, with its
  place. Before, the request answered 500. The two states may hold any decimal:
  the receipt binds them by their hashes.

### Policy rollouts: decimals, and immediate rollouts

- The rules, the metadata and the replaced rollouts of a policy rollout may hold
  decimals, such as a minimum score of 0.85. Before, the receipt was created, but
  the approver's page failed, so nobody could approve it.
- The signed action states each decimal as a string, `"0.85"`, like an amount with
  cents. The two state hashes still cover the values themselves, and those are what
  is activated. What a rollout without decimals puts into these fields does not
  change.
- An immediate rollout can be activated. Its signed action left out the empty
  `rollout_canary_pct`, and activation refused every one of them as 403
  `rollout_authorization_action_mismatch`. The action now states it as `null`.
- A number that JSON may not hold exactly is refused when the receipt is created, as
  400 `invalid_rollout_policy_rules`, `invalid_rollout_metadata`,
  `invalid_before_state` or `invalid_after_state`, with its place.
- **If you run your own database:** apply migration `20261230113000`. Until then a
  rollout with decimals is refused at activation. All others work without it.

### Approver page

- `/signoff/<id>` opens. It answered "Signoff not found" to every link, because
  it did not load the type of the event that it checked.

### CAID conformance corpora and fuzz for draft -04

- The core conformance corpus moves to version 5 (616 vectors). Every compute
  and verify input is now exact JSON text (a string, base64 octets, or a
  repeat form for the 32 MiB and 16 MiB limits), and runners also check that
  the native entry point gives the same result on the decoded value. A
  native lane carries host values no conforming decoder produces: lone
  surrogates, NaN and the infinities, `-0.0`, cyclic and opaque values,
  nesting past 64, and arrays of 2^24 or more elements. New vectors cover
  the JSON text rules, the size limits, number rounding, every pair of
  compute phases, verification details and
  `definition_mismatch`, malformed and conflicting definitions,
  `definition_sha256` and expected pins of every type, host definitions,
  the length limits of identifiers, action types and code systems, the
  value count (at exactly 33,554,432 values and one more, which stops at the
  nesting limit, counts a reference back to an enclosing object or array as
  one value, and which a host definition, profile or source fails with the
  reason of the step that reads it), all
  nine named code formats with a 1 MiB adversarial string
  per format under a time budget, timestamps, parse cases including
  `unknown_suite` at parse, and one vector per registry v5 type.
- Six vectors and cases apply only where the OPTIONAL cbor-sha256 suite is,
  or is not, implemented (`applies_when`, decided with the corpus's
  `suite_probe`): four pin `unknown_suite` where it is not implemented, and
  two, the Appendix C.1 object, apply only where it is. Each runner skips a
  vector whose condition does not hold and reports it as skipped, never as
  passed; no port here implements the suite, so each runs 614 of the 616
  core vectors, and `caid:conformance` prints what each runner ran.
- Version 4 carries forward: the version 4 corpus is kept byte for byte under
  `caid/conformance/history/`, every version 4 vector keeps its id, and all
  22 version 4 CAIDs are expected unchanged (`caid/conformance/check-v4.mjs`).
  Six results change by named -04 rules: three unpaired-surrogate vectors are
  `malformed_json` from JSON text, and the three unregistered-suite vectors
  are `unknown_suite` at parse.
- A grammar boundary corpus (1,966 cases) drives parse and compute with
  one-field definitions in JavaScript, Python and Go, so it tests the ports'
  entry points rather than their generated regular expressions. It includes
  astral, lone-surrogate, invalid-UTF-8, noncharacter and long cases.
- The mapping corpus moves to version 2 (86 vectors): every expectation is an
  exact reason list in the -04 stage order, and new vectors cover the
  profile extension, UTF-8 octet limits, field-name targets, profile
  strings outside the data model and source paths. A vector may
  carry its own suite, which pins that an empty suite is refused and never
  defaulted (review D10).
- Mapping stage B in the JavaScript port now reads `source_format` and
  `loss_policy` from a host profile that is outside the data model, as the
  Python and Go ports do, so such a profile is `invalid_mapping_profile`
  and `mapping_profile_unpinned` with no spurious `source_format_mismatch`,
  and a declared loss is still reported; `profile-deep-member-*`, and the
  `*-declared-loss-abstains` vectors for a profile past the value count,
  cyclic, or holding a host value of no JSON kind, pin it. The three mapping
  runners gain a `host` mutation (`cyclic` or `opaque`) to express the last
  two, and a `fill` mutation for an array of 2^24 elements.
- The JavaScript port reads a host array of 2^24 or more elements, and an
  object with more than 2^24 members named by array indices, instead of
  refusing it. V8 cannot list more than 2^24 own keys at once
  (`Reflect.ownKeys` and `Object.getOwnPropertyDescriptors` throw a
  `RangeError`), and the port treated that error as a value outside the
  data model, although such a value is within the value count and the
  Python and Go ports read it. It now lists such a container through
  `Object.keys` and `Object.getOwnPropertySymbols`, and stops reading an
  inner one past the value count. The `native-array-16777216-*` core
  vectors, their `16777215` twins and four mapping vectors pin it, and the
  vendored Verify copy follows.
- The Go port counts a reference back to an enclosing map or slice as one
  value and visits nothing beyond it, as the JavaScript and Python ports and
  the spec oracle do. It used to follow a cycle down to the nesting limit,
  so two such references beside a fractional number passed the value count
  and gave `unsupported_value` alone where the other ports give
  `unsupported_number` and `unsupported_value`; the
  `native-cyclic-*-with-fraction` vectors pin the rule.
- One core-corpus runner per language lives beside the corpus
  (`caid/conformance/runners`); the per-port version 4 runners are removed.
- Expectations come from a spec oracle built on the generated `caid/spec`
  constants, and every refusal is also stated by hand; the builders fail on
  any disagreement and the corpora are checked against their builders in CI.
- The differential fuzz moves into `caid/fuzz` and compares the JavaScript,
  vendored Verify, Python and Go implementations with the same oracle on
  about 88,000 seeded cases, with an empty allow list. It runs in the CI
  conformance job with the grammar proof and `npm run caid:conformance`,
  whose steps now run concurrently.
  All three ports and the vendored Verify copy pass it with no divergence
  class; run against the pre-04 ports it reports the known defect classes.

### CAID Go port API (`caid/impl/go`)

- `MapActionOptions.Suite` and `CompareOptions.Suite` are now `*string`:
  nil means the default suite `jcs-sha256`, and any other value, the empty
  string included, is used as given. `CompareMappedActions` and
  `CompareMappedActionsWithEnumSnapshots` pass their `suite` argument as
  given, so an empty suite refuses on both sides instead of defaulting.
  `MapActionResult` carries `definition_sha256`. The module path is `caid`,
  so only code in this repository imports it.

### CAID identifier parsing

- The CAID parsers in JavaScript (and the vendored Verify copy), Python, and
  Go now follow the draft's Identifier Syntax and Parsing sections, whose
  rules are unchanged since -00. They refuse a suite that is not in the suite
  registry, where they accepted any suite matching
  `[a-z0-9]+(-[a-z0-9]+)*` and left the refusal to `verifyCaid`. Under -04
  (see the corpora entry above) the parse reason for a grammatical suite
  outside the registry is `unknown_suite`; a suite beginning with a digit,
  which the suite ABNF excludes, is `malformed_caid`. They decode the digest and refuse one that is not
  exactly the suite's digest length or whose final character sets an unused
  bit; they had checked only the 43-character length, so a digest ending in
  `Z` where the canonical encoding ends in `Y` parsed and then reported
  `digest_mismatch`. A registered suite a port does not implement
  (`cbor-sha256`) still parses; compute and verify report `unknown_suite`.
  `computeCaid` output is unchanged.
- DESIGN.md sections 2 and 4 and the staged CAID -04 draft define an unknown
  suite as one outside the suite registry and name `unknown_suite` as the
  verification reason for a registered suite the verifier does not
  implement. The -04 draft also lists the 16 final digest characters whose
  unused bits are zero.
- The core conformance corpus moves to version 4 (96 vectors) and records
  the version 3 corpus by digest. Six of the eight new vectors fail on the
  version 3 parsers in all three languages; the other two (a `cbor-sha256`
  CAID that parses and a 44-character digest) guard the boundary.

### CAID whole-string grammar checks

- The Python CAID port now matches every grammar against the whole string.
  It used `re.match` with `^...$`, and in Python `$` also matches before a
  final line feed, so it accepted an amount such as `"96.12\n"`, a digest
  field, timestamp, or action type ending in a line feed, and a CAID string
  with a line feed in its type, after its suite, or after a 42-character
  digest, all of which the JavaScript and Go ports refuse. It could emit a
  CAID containing a line feed. Its mapping profile checks likewise accepted a
  JSON Pointer array index or a target field name ending in a line feed.
- The integer field type follows the value-based number rule in all three
  ports: `12.0` and `1.2e1` are the integer 12, which the Python port
  refused as `mistyped_field`. A finite integer beyond 2^53-1 refuses once,
  as `unsupported_number`, as in the JavaScript reference; the Go port also
  reported `mistyped_field`. A literal that overflows to infinity refuses as
  both in every port. DESIGN.md section 3 states both rules.
- The core conformance corpus moves to version 3 (88 vectors) and records the
  version 2 corpus by digest; the mapping corpus gains 2 vectors (25). The
  JavaScript reference is unchanged. No port emits different CAID bytes for
  an object it already computed; objects the Python port wrongly accepted now
  refuse, and an integral-float integer field now computes the same CAID in
  Python as in JavaScript and Go.

### CAID registry v4 enum pinning

- Advance the CAID action-type registry from v3 to v4. Every currency field
  now references a `2026-09-17` SIX ISO 4217 List One snapshot
  (`caid/registry/value-sets/`) by `values_ref`, `values_snapshot`, and
  `values_sha256`, and the registry also pins the whole snapshot file by
  `snapshot_sha256`, which binds its provenance members. The `rx.dispense.1`
  `daw_code` field, previously the bare label "NCPDP Dispense As Written codes
  0-9", is pinned in place to the inline list `0` through `9`.
- The JavaScript, Python, and Go implementations refuse, with
  `mistyped_field:<field>` and without a network fetch, a present enum field
  that is open, bare, unresolved, digest-mismatched, or out of set, including
  a value outside a compact `inline:` list, which the v3-era implementations
  accepted. They agree on the enum definition forms: a member written as
  `null` is malformed, inline members are trimmed of U+0020 only, and an
  embedded `values` array must verify on its own. Field presence means an own
  member of the object. A string or member name containing an unpaired
  surrogate refuses as `unsupported_value` (RFC 8785 section 3.2.2.2). CAID
  bytes are unchanged for actions both versions accept.
- Eleven active types cannot produce or verify any CAID under v4 because a
  required field references an external code set with no pinned snapshot:
  `payment.refund.1`, `ach.debit.originate.1`, `key.create.1`,
  `key.rotate.1`, `dns.record.delete.1`, `firewall.rule.open.1`,
  `pii.export.1`, `rx.dispense.1`, `prior.auth.approve.1`, `phi.disclose.1`,
  and `vendor.onboard.1`. The registry lists their fields in
  `unresolved_external_enums`, and `npm run caid:conformance` fails if the
  list drifts.
- Historical registry v3 decisions remain v3 decisions. Replaying one needs
  the v3 registry and the pre-v4 implementations together, for example from
  commit `f46328afc`; the v4 code refuses v3's bare references.
- Server payment approvals (`POST /api/v1/trust-receipts` and the
  EP-APPROVAL-v1 contract) derive the `payment.release.1` CAID with the
  registry snapshots from `lib/caid-registry.ts`, which refuses to load when
  its snapshot differs from the registry pins. A well-formed currency the
  snapshot does not list, for example `ZZZ`, `BGN`, or `HRK`, is now refused
  (`invalid_caid_action` on the trust-receipt route, `invalid_action_caid` in
  the approval contract) where the previous code accepted any three uppercase
  letters. A malformed currency such as `usd` keeps its existing
  `invalid_currency` error.
- `caid/registry/enum-snapshots.mjs` loads exactly the snapshots the registry
  pins for in-repository tooling and refuses a file whose labels, values, or
  whole-file digest differ from its registry entry. The checkout-evidence
  package takes its currency pin from it. The CAID conformance corpus moves
  to version 2 (73 core vectors) and now runs in CI. The WIMSE CAID scope
  companion profile moves to `WIMSE-CAID-SCOPE-01` for registry v4. The
  Internet-Draft revision describing registry v4, CAID-03, was posted on
  2026-09-26 through Datatracker submission 169526, and CAID-04, which
  describes registry v5, was posted on 2026-09-28 through submission 169585.
  Both are individual Internet-Drafts, not adopted.

### Consequence admission

- Define AEB as the residual control boundary after a native authorization
  decision: bind the final operation when needed, derive stable replay
  identity, reserve before provider entry, and keep an uncertain outcome locked
  until authenticated reconciliation.
- Add a synthetic 26-case composition corpus covering AuthZEN/COAZ-MCP, AP2,
  OAuth Transaction Token, and a pinned local mandate. The corpus runner is a
  standalone lifecycle model that does not execute the shipped Verify or Gate
  code. It tests the shared lifecycle without claiming native-protocol
  conformance or making a second authorization decision.
- Add stable `@emilia-protocol/verify/aeb` and
  `@emilia-protocol/gate/aeb` package entry points.
- Add the signed direct-native authorization handoff for AuthZEN, COAZ, AP2,
  OAuth, and local systems, and for deployments that follow the AIMS profile of
  existing standards. Gate resolves current status through an
  operator-controlled callback, applies local admission, atomically fences the
  native replay identity, and never requires CAID or AEC when no join or
  multi-leg composition is needed.

### Native boundary repairs after PR #788

- Both Gate consequence boundaries, the direct native boundary and the
  composed CAID/AEC boundary, hold a durable same-action fence keyed by
  relying party, provider coordinates as configured, and canonical action
  digest. Fresh authority with a fresh operation ID no longer reaches the
  provider a second time while the first attempt is uncertain, and an
  executed action stays closed. Only a FAILED result the boundary accepts
  (verified for the attempt by the operator's provider-outcome verifier,
  which both boundaries now require) or a pre-entry stop proven by the
  explicit not-entered marker in the boundary's own durable attempt record
  reopens it.
- An attempt that stopped before provider entry can be released through a
  separate pre-entry recovery mode of an authorized `reconcile()`, but only
  when recovery's own atomic move of the attempt record from `RESERVED` to
  `RELEASED`, which writes an explicit not-entered marker, succeeds (or the
  record already carries that marker). A `RELEASED` record without the
  marker is never read as "not entered".
  That move is the linearization point: the original run can no longer call
  the provider. A recovery that loses the move to a live run returns
  `INDETERMINATE` (`recovery_lost_to_live_attempt`), releases nothing, and
  never treats its pre-entry lookup as a terminal outcome. A run that has
  sent a write that could record its attempt as not entered, even one
  whose acknowledgement was lost, never calls the provider afterwards;
  when its start cannot be confirmed it holds everything as
  `INDETERMINATE` without sending such a write. Reservations are
  released or committed only after the attempt's terminal or not-entered
  transition is confirmed, a store answer counts as success only when it is
  exactly `true` or a durable read confirms the write, and a lost
  acknowledgement never releases anything on its own. The native boundary
  writes the attempt record before any reservation and keys every
  reservation by its `boundary_id` and attempt ID, so a failed reserve can
  no longer delete another attempt's reservation. The composed boundary closes its
  evaluation reservation, which successive attempts can share, only for the
  attempt that still owns it. One recovery credential, bound to exactly one
  attempt (its boundary kind, its boundary's required `boundary_id`, and its
  attempt ID) and never to a shared operation key, covers all of that
  attempt's reservations, and a claim for a row outside that attempt is
  refused, so two boundaries that share one store cannot claim each other's
  rows even with identical attempt IDs.
- The fence compares the canonical action digest and the configured provider
  coordinates exactly. Gate implements no material-field equivalence; callers
  must canonicalize amounts, case, whitespace, and Unicode normalization.
- Gate's native replay fence now holds a label-free replay identity derived
  locally from the pinned authority namespace (the issuer unless the pin
  declares one) and the native authorization ID, so one grant relabelled
  under a second pinned profile is spent once. Verify reports it as
  `native_replay_identity` and `replay_identity_key`; `native_replay_unit` and
  `replay_key` keep their verify 4.1.0 values, and Gate fences that 4.1.0 key
  beside the new one for every label and issuer spelling pinned under the
  grant's namespace, so a grant consumed by gate 0.26.0 under one label is
  refused under any other label still pinned there. The
  provider idempotency key is derived from the identity. One issuer has
  exactly one namespace in a pin set: spellings of one issuer must declare one
  shared namespace, and two declared namespaces for one issuer are refused.
  The signed `AEB-NATIVE-AUTHORIZATION-HANDOFF-v1` wire is unchanged: handoffs
  issued by verify 4.1.0 verify here, and handoffs issued here verify under
  4.1.0.
- Release order: publish `@emilia-protocol/verify` 5.0.0 (a major release
  by choice: it refuses some lifecycle indexes that 4.1.0 verified and
  changes some results, although `docs/api/COMPATIBILITY.md`, which never
  treats a security patch as breaking, would permit a minor version)
  first, then bump Gate's exact `@emilia-protocol/verify` dependency
  from `4.1.0` to `5.0.0`, then publish `@emilia-protocol/gate` 0.27.0
  (breaking under 0.x). Gate imports a pin-validation function
  and replay-identity fields that verify 4.1.0 does not provide, so a Gate
  published against 4.1.0 fails to load its root entry and every subpath
  that imports `@emilia-protocol/verify/aeb`.
- Upgrade note: do not run gate 0.26.0 and the new Gate against one
  consumption store. A 0.26.0 boundary has no same-action fence and does not
  reserve the label-free identity key, so in a mixed fleet an action in
  flight on either version can execute again through a fresh permit on the
  other; a rolling upgrade across the two versions is unsafe. First stop
  every 0.26.0 boundary and drain or reconcile its in-flight attempts on
  0.26.0 with the provider-outcome verifier it already uses (0.26.0 counts
  only a verifier answer of exactly `true`); only then deploy the new
  verifier, the upgraded attempt stores, and the new Gate together, and
  never deploy the new verifier while 0.26.0 serves. The executed-action
  fence is not retroactive: an action that 0.26.0 executed has no fence
  row, so the new Gate admits fresh authority for it.
- Recovery claims on the PostgreSQL store require a scope that names the
  boundary kind, the boundary ID, and the attempt, and a claim without one
  is refused before the authorizer runs. A provider-outcome verifier's
  answer counts only when it restates the purpose, attempt, and provider
  idempotency key it checked. Both boundaries require that verifier and
  close an entered attempt only on its affirmation, including the result
  of the run's own provider call, so an adapter's unverified FAILED never
  reopens the action. Evidence presented to reconciliation carries its
  kind, and a pre-entry lookup is refused in terminal mode before the
  verifier runs, so a correctly labelled "not found" lookup can no longer
  close a live attempt. A mislabelled lookup, together with a verifier that
  affirms a purpose it did not evaluate, still can; Gate cannot detect
  that.
- The PostgreSQL AEB consumption store gains the durable `state()` read the
  native boundary requires, and native reconciliation after a restart claims
  its reservations through the store's recovery path. The new function is in
  `supabase/migrations/20260925010000_aeb_operation_state.sql`, recorded as a
  forward-pending migration; this change does not apply it to any database.
- Terminal reconciliation leaves attempts that never entered the provider to
  pre-entry recovery and refuses outcomes that conflict with a terminal
  record. A refusal that may have left the evaluation reservation or a
  consumption reservation held is no longer a clean refusal: Gate reports it
  as `INDETERMINATE` and verify's `authorizeAebExecutionDurable()` as
  `RECONCILIATION_REQUIRED`, each with a reason. Hostile in-process inputs
  (Proxies, accessors, sparse arrays, own `__proto__` members) are refused
  with a reason instead of throwing.
- Crossing Record and lifecycle-index verifiers can join the cited evaluation
  when it is supplied and report `evaluation_binding`; the v1 upgrade no
  longer reports an unchecked evaluation reference as `COMPLETE`.
- The synthetic consequence-admission corpus adds three cases: fresh
  authority while the first attempt is uncertain, fresh authority after the
  action executed, and one grant relabelled under a second pinned label. Its
  model now derives the replay unit without the profile label and holds an
  exact-action fence. It remains a standalone model, not a run of the shipped
  packages.
- AEB-06 is recorded as posted (individual Internet-Draft, not adopted), and
  a -07 candidate that specifies the same-action fence and its pre-entry
  recovery (with its linearization point, an explicit not-entered marker,
  release ordering, and recovery authorization bound to one attempt and
  refused without one), purpose-bound verification of terminal provider
  evidence, one native replay identity with one namespace per issuer, and
  the native authorization handoff is retained in
  `standards/staged/NEXT-AEB-07/`. That revision was posted on 2026-09-25
  through Datatracker submission 169495 as an individual Internet-Draft, not
  adopted, and the packet is now its publication provenance.
- The `verify-receipt` action installs the verifier into an isolated
  temporary directory, so the caller's repository dependencies no longer
  affect the install.

### September 5 security review repairs

- Require the embedded Class-A decision to be `approved`; a valid signature on
  a denial cannot supply approval assurance to the demand verifier.
- Enforce the EP-RECEIPT-v1 Ed25519 algorithm and issuer-key profile in the demand
  verifier, matching the core verifier.
- Recheck receipt validity at provider entry after asynchronous or blocking
  work in the JavaScript Gate and synchronous Python adapter. Preserve consumed
  authority after ambiguous entry or response loss.
- Reject unsupported async and lazy Python tool execution, and return closed
  verification results for malformed nested receipt fields.
- Make the legacy Python examples fail closed on unknown policy responses.
  Acquiring signoff evidence no longer substitutes for separately configured,
  exact-action verification. The production recommendation remains ReceiptGate.

### Authority operations

- **Evidence-derived Authority Inbox** — the connected Cloud prototype now
  projects human decision, one-time authority, provider entry, execution, and
  reconciliation as separate states. Receipt consumption without independently
  authenticated consequence evidence is displayed as `INDETERMINATE`, never as
  admission or execution.
- **Non-authorizing policy preview** — operators can preview whether the pinned
  example policy would require authority without minting a receipt, reserving or
  consuming authority, admitting an effect, or contacting a provider.
- **Delivery-neutral notifications** — lifecycle notification objects are
  generated with `delivery_state=NOT_ATTEMPTED` and `authorizes=false`; message
  transport is deliberately outside the prototype.

### Authority evidence resolution boundary

- **No synthetic revocation freshness** — authority-proof issuance no longer
  turns an omitted revocation observation into `not_revoked` at the issuance
  time. An unobserved status is signed as `null`; an observed status must carry
  its actual source-observation time, so re-signing cannot launder stale source
  data into a fresh authority claim.
- **Authority Introduction -03 published** — the active individual
  Internet-Draft revision distinguishes effective,
  observation, issuance, and evaluation times and requires relying parties to
  refuse authority evidence whose source resolution or age cannot satisfy the
  local acceptance rule.

### Receipt release hardening

- **Closed canonical signing domain** — Verify, Issue, Require Receipt, Gate,
  Mobile, and the drop-in runtime share one strict JSON implementation. Values
  that can disappear, execute code, or collapse to ambiguous bytes are refused
  before signing or verification.
- **MCP memory boundary** — MCP Guard no longer retains one gate per
  attacker-controlled action. Lightweight gates are created per invocation;
  only the shared atomic consumption store retains authority state.
- **Current evidence and WebAuthn signals** — Trust Receipt verification can
  enforce current key windows, revocation statements, transition auditing,
  trusted timestamps for high-value financial actions, and state-aware
  WebAuthn signature-counter policy while keeping authenticity separate from
  admission and replay prevention.

### Activation pass — closing the pure-code loose ends
- **SSO sessions** — a successful SAML ACS / OIDC callback now mints a signed EP
  session (`ep_session` cookie); `GET/DELETE /api/sso/session`. SSO *logs you in*,
  not just *verifies you*.
- **SSO secret at rest** — `oidc_client_secret` is sealed with AES-256-GCM
  (`lib/crypto/secret-box`, versioned `epenc:v1:`), decrypted only at token
  exchange.
- **SCIM → signing authority** — a provisioned human becomes passkey-enrollment
  eligible; deprovision (`active=false` / `DELETE`) revokes their approver
  credentials in the same write. Offboarding removes signing authority in the
  same sync.
- **AML history** — `aml_history` (migration 097) records each financial precheck;
  structuring/velocity now fire from EP's own per-counterparty window instead of
  trusting caller-supplied `recent_amounts`.
- **§6.2 Trust Receipt issuer** — `lib/trust-receipt/issuer.js` emits the
  Internet-Draft §6.2 Trust Receipt (action hash, contexts, Class-A/B signoffs,
  Merkle log + signed checkpoint) that `@emilia-protocol/verify`'s
  `verifyTrustReceipt` accepts 7/7 — the issuer half of the §6.3 verifier.

### Highlights — the enterprise/protocol build
- **PIP-006 same-operator federation mechanism complete** — Operator-B cross-operator client in `@emilia-protocol/verify` 1.3.0 (`verifyFederatedReceipt` / `verifyFederatedReceiptOffline`); `ep-keys.json` advertises `historical_keys` (rotation safety, migration 094), `cache_ttl_seconds`, `verify_url_template`; two-operator conformance harness (`conformance/federation.mjs`) passes against production; Federation Registry convention (`docs/FEDERATION-REGISTRY.md`); formal model `formal/ep_federation.als` — 7 safety assertions, 0 counterexamples, in CI. Independent third-party operator acceptance remains pending.
- **Enterprise SSO** — SAML 2.0 Service Provider + OIDC Relying Party (`app/api/sso/*`, `lib/sso/`, migration 096, `docs/SSO.md`); signature validation via `@node-saml/node-saml` (xml-crypto) and `jose`; fixture-tested including a real signed-SAML-assertion round-trip. Supports connecting a live IdP tenant (none connected; no production deployments).
- **SCIM 2.0 provisioning** — RFC 7643/7644 server (`app/api/scim/v2/*`, `lib/scim/`, migration 095, `docs/SCIM.md`): Users, Groups, filtering, PATCH (both Azure deprovision shapes), per-tenant `ep_scim_` bearer tokens.
- **AML screening** — sanctions/PEP/embargo fail-closed deny; structuring/velocity/near-threshold escalate to accountable signoff; `aml_signals` surfaced on decisions, responses, and audit records (`lib/aml/`, `docs/AML.md`). Supports live OFAC/EU/UN feeds (none connected; no production deployments).
- **Air-gapped installer** — self-contained offline bundle (`deploy/airgap/`): no-egress `internal: true` compose, offline install + migrations, verify scripts proving health + zero-egress + offline receipt verification; CI `airgap-audit` job.
- **Secure App boundary correction** — the Expo/React Native shell (`apps/secure-app/`)
  now identifies its P-256 key as exportable software, never self-assigns Class A,
  sets no synthetic WebAuthn UP/UV flags, and refuses hardware-provenance policy.
  `EXPO_PUBLIC` bearer-token configuration and live software-key submission were
  removed in favor of a server-minted one-time pairing/session path. Production
  approval still requires server-verified native enrollment, final signed app
  identities, and physical-device evidence.
- **Self-serve observe-mode pilot** — `/pilot/sandbox`: provision a scoped key, run your own actions through the live adapters in observe mode, pull an automated would-have-been-held report.
- **Amount-tiered escalation** — ≥ $50K single accountable signoff, ≥ $1M dual authorization (`lib/guard-policies.js`).

## [@emilia-protocol/verify 1.5.0] — 2026-06-21

The offline verifier grows from receipts/signoffs/quorum to the full EP artifact
surface — and, critically, every artifact type now verifies identically across
**three cross-language reference verifiers (JavaScript, Python, Go)** over a
shared conformance suite (8 suites, 58 vectors, all green in CI). This is the
interoperability bar for a real standard, and a consistency check rather than a
clean-room independent-implementation claim.

### Added (all offline, asymmetric, fail-closed)
- **Multi-party quorum hardening** — `distinct_keys` (no single device key fills
  two slots) and a **strong cryptographic ordering chain** (`ordered_chain` /
  `prev_context_hash`): in ordered quorums the sequence is proven by the
  signatures, not by operator-asserted timestamps.
- **Portable revocation** (`verifyRevocation`, `isRevoked`) + a
  `verify revocation` CLI subcommand — checks a signed EP-REVOCATION-v1 statement
  offline, fail-closed, honest about the absence-of-statement boundary.
- **Trusted-time attestation** (`verifyTimeAttestation`, EP-TIME-ATTESTATION-v1) —
  an independent, key-pinned proof of *when*.
- **Provenance chain** (`verifyProvenanceOffline`, EP-PROVENANCE-CHAIN-v1) —
  human-authority root → delegation chain → action, with scope containment AND
  **monotonic constraint narrowing** (a child delegation cannot relax a parent's
  constraint).
- **Long-term evidence record** (`verifyEvidenceRecord`, EP-EVIDENCE-RECORD-v1) —
  RFC 4998-style renewal chain so a receipt's non-repudiation survives algorithm
  aging (re-timestamp under a stronger hash before the old one weakens).
- CLI auto-detects provenance chains; `--delegation-keys` / `--revocations` options.

### Security
- **No-symmetric-key invariant**, enforced in CI: no HMAC / shared-secret /
  symmetric primitive appears anywhere on the verification trust path — the
  property that distinguishes an EP receipt from a forgeable HMAC-chained log.

### Fixed
- **Packaging** — the published `files` list now includes `quorum.js`,
  `revocation.js`, `provenance.js`, `time-attestation.js`, and
  `evidence-record.js`, which `index.js` re-exports. (Prior packaging omitted
  `quorum.js`; installing and importing the package now resolves cleanly.)

## [1.1.0] — 2026-04-04

### Highlights
- **3,277 tests** across 125 files — 100/100 audit score (all 10 categories at maximum)
- **EP-IX Identity Continuity** — full state machine: pending → under_challenge → frozen_pending_dispute → terminal; freeze/unfreeze/withdraw operations; rate-limit guard (max 5 open challenges); self-contest guard via ownership graph
- **Protocol Hardening v2** — 9 Supabase migrations (065–073) closing all L99/L90/L75 findings: binding FOR UPDATE, policy version pin, DB-clock expiry, tenant isolation, issuer authority TOCTOU
- **Formal verification extended** — 20 TLA+ properties verified by TLC 2.19 (T1–T20); 6 new EP-IX properties specified (T21–T26); `Claims` constant added to model
- **Audit provenance** — `docs/security/AUDIT_METHODOLOGY.md` documents scope, methodology, 10-category rubric, and reproduction steps
- **API Compatibility Policy** — `docs/api/COMPATIBILITY.md` defines `1.x` stability guarantees, breaking-change policy, and support lifecycle

### Security (migrations 065–073)
- **065**: Unique constraint + trigger on `handshake_bindings` closes TOCTOU double-consumption race
- **066**: `policy_version_number INTEGER` column on `handshakes` enables version pinning
- **067**: `withdrawn` and `frozen_pending_dispute` states added to `continuity_claims` CHECK constraint
- **068**: `policy_rollouts` table for auditable policy deployment history
- **069**: `verify_handshake_writes` RPC — `SELECT ... FOR UPDATE` on binding; returns `already_consumed` signal on race loss
- **070**: `create_handshake_atomic` RPC — `p_policy_version_number` written atomically in same INSERT as handshake row
- **071**: `verify_handshake_writes` RPC — expiry check moved inside FOR UPDATE block using DB `now()` (authoritative clock)
- **072**: `tenant_id UUID` added to `signoff_challenges`, `signoff_attestations`, `handshake_policies`, `policy_versions`
- **073**: `present_handshake_writes` RPC — issuer authority re-checked under `SELECT ... FOR UPDATE`; overrides `verified=false` if race detected

### Protocol
- `checkBinding()` — symmetric `nonce_required` guard: binding nonce presence requires caller to supply nonce (closes nonce-omission bypass)
- `verify.js` — `policy_version_pin_mismatch` check added after policy hash check
- `ep-ix.js` — `freezeContinuityOnDispute()`, `unfreezeResolvedContinuity()`, `withdrawContinuityClaim()` operations; `resolveContinuity()` blocks frozen and withdrawn states; `expireContinuityClaims()` excludes frozen
- `scoring-v2.js` — named constants exported: `DAMPENING_THRESHOLD`, `ESTABLISHMENT_EVIDENCE_GATE`, `ESTABLISHMENT_MIN_SUBMITTERS`, `MAX_UNESTABLISHED_AGGREGATE_CONTRIBUTION`, `MAX_SINGLE_SUBMITTER_CONTRIBUTION`
- `dispute-adjudication.js` — sort uses `CONFIDENCE_WEIGHT_INT` integer comparison (eliminates float non-determinism)
- `constants.js` — `CONTINUITY_STATUS` extended with `FROZEN_PENDING_DISPUTE` and `WITHDRAWN`

### Testing
- **3,277 tests** across 125 files (up from 3,251)
- New test files: `protocol-hardening-v2.test.js` (26 tests covering scoring constants, nonce omission, CONTINUITY_STATUS completeness)
- Load test: `load-tests/binding-lock-contention.js` — 3-scenario k6 test for FOR UPDATE contention benchmarking

### Operational
- `docs/security/AUDIT_METHODOLOGY.md` — full audit scope, methodology, 10-category rubric, findings summary, reproduction steps
- `docs/api/COMPATIBILITY.md` — `1.x` stability guarantees and breaking-change policy
- `docs/api/ERRORS.md` — 12 new/clarified error codes including `nonce_required`, `authority_revoked_at_write`, `policy_version_pin_mismatch`
- `docs/operations/OBSERVABILITY.md` — §10–12: new security check rate metrics, FOR UPDATE contention signal, EP-IX monitoring
- `docs/operations/MIGRATION_RUNBOOK_065_073.md` — ordered rollout guide for migrations 065–073 with verify queries and rollback procedures
- `formal/PROOF_STATUS.md` — updated to reflect 26 total TLA+ properties (20 verified, 6 EP-IX specified)

---

## [1.0.0] — 2026-03-18

### Highlights
- **29 MCP tools**, 4 resources, 3 prompts (up from 24 tools)
- **670 tests** across 28 files — all passing
- **OpenAPI** 50/50 route coverage (every route documented)
- **RFC 7807** canonical error envelope on all API surfaces
- **Canonical TrustDecision** object returned by every evaluation path
- **6-job CI pipeline**: tests, build, lint, SDK builds, conformance, integration
- **TypeScript SDK** (25 methods) + **Python SDK** (21 methods) — published on npm / PyPI
- **EP Commit** — signed pre-action authorization tokens proving policy evaluation before proceeding (5 new tools: ep_issue_commit, ep_verify_commit, ep_get_commit_status, ep_revoke_commit, ep_bind_receipt_to_commit)
- **Commitment proofs**, auto-receipts, delegation chains, attribution tracking, domain scoring
- **Protocol Standard v1.0** — 17 sections, complete specification

### MCP Server (v1.0.0)
- 29 tools: trust evaluation, receipt submission, entity lookup, dispute lifecycle, policy management, identity continuity, software trust, commitment proofs, delegation, attribution, domain scoring, EP Commit, and more
- 4 resources: trust-profile, entity-history, policy-config, system-health
- 3 prompts: evaluate-trust, submit-receipt, investigate-entity
- RFC 7807 error responses on all tool failures
- Auto-receipt generation on trust-changing operations

### SDKs
- TypeScript SDK: 25 methods, full MCP tool coverage, published on npm
- Python SDK: 21 methods, full MCP tool coverage, published on PyPI

### Testing
- 670 tests across 28 test files
- Conformance suite, integration tests, SDK tests, MCP tool tests
- Cross-language hash verification (JS + Python)

---

## [0.9.0] — 2026-03-15 (pre-release)

### Core
- Canonical evaluator — single read brain across all trust surfaces
- Canonical writer — single write brain for all trust-changing operations
- Four-factor receipt weighting: submitter × time × graph × provenance
- Effective-evidence dampening with Sybil quality gate
- Trust profile materialization (snapshot on write, freshness on read)
- Anomaly detection (trust velocity)

### Trust Policies
- 8 policies: strict, standard, permissive, discovery + 4 software-specific
- Policy registry API (GET /api/policies)

### Software Trust (EP-SX)
- Pre-action enforcement (experimental): allow/review/deny for software entities
- Host adapters: GitHub Apps, npm packages, MCP servers, Chrome extensions

### Identity Continuity (EP-IX)
- Spec complete (v0.2)
- Runtime skeleton: migration, lib, 7 API routes
- Continuity-aware evaluator: lineage, inherited disputes, whitewashing flags

### Procedural Justice (Layer 3)
- Dispute lifecycle: 10-state formal state machine
- Human appeal (POST /api/disputes/report, no auth required)
- 7 operator roles with explicit permissions
- Evidence visibility tiers: public, redacted, restricted, operator-only
- Abuse detection: repeated reports, brigading, retaliatory filing, flooding
- Operator audit trail: append-only, before/after state, queryable API
- Reversal propagation: graph_weight → 0, score recomputed

### Evidence Layer
- Receipt pipeline with SHA-256 chain-linked hashing
- Provenance tiers (6 levels, 0.3x–1.0x weight)
- Bilateral attestations (confirm/dispute, 48h window)
- Graph analysis: closed-loop, thin-graph, cluster detection
- DB immutability triggers

### Distribution
- MCP server: 15 tools (initial release; see 1.0.0 for current count)
- Reference SDKs: TypeScript + Python (initial release)
- Conformance suite: 152 automated checks across 7 suites (initial release)
- Cross-language hash verification (JS + Python)
- CI pipeline: tests, build, lint, SDK builds, conformance

### Infrastructure
- Blockchain anchoring: Merkle roots on Base L2
- Deadline enforcement: bilateral 48h, disputes 7d, continuity 30d
- Health endpoint with subsystem checks
