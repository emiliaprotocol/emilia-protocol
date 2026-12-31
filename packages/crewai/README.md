# emilia-crewai

Guard [CrewAI](https://crewai.com) tools with the **EMILIA Protocol** — require an
**offline-verifiable authorization receipt** (EP-RECEIPT-v1) before an irreversible
tool runs.

```
missing receipt  -> refused
valid receipt    -> runs
replayed receipt -> refused   (one-time consumption)
forged receipt   -> refused
```

Verification is offline Ed25519 over canonical JSON via
[`emilia-verify`](https://pypi.org/project/emilia-verify/) — **zero network, no
vendor in the loop.** The approval becomes portable evidence an auditor can check
without trusting the operator. It is *necessary, not sufficient*: it composes with —
never replaces — your tool's own checks.

> The base gate proves a pinned issuer signed an action-bound authorization claim.
> For a human-presence claim, require `assurance_class="class_a"` and supply an
> independent assurance verifier pinned to the relying party's keys, RP, and origins.
> `verify_assurance` must return an EXPLICIT affirmative: `{"ok": True, "tier": ...}`
> or the literal `True`. Anything else, a bare tier string included, is refused.

`allow_with_signoff` says that a person has to sign off, not that they did. The gate
therefore accepts it only when the signed payload records that the approval was
given: `authorization.status` is `approved` or `approved_pending_consume`, or an
embedded signoff's decision is `approved`. A receipt that asks for an approval and
records none is refused as `approval_not_recorded`, one that records an open or
refused approval as `approval_not_granted` (or `assurance_decision_not_approved` for
an embedded signoff), and one that records its approval as already used (`consumed`)
as `approval_already_consumed`. `allow_unrecorded_approval=True` takes the issuer's
word for a receipt that records no approval. The record is the issuer's statement:
use `assurance_class="class_a"` to require the approval itself.

The JavaScript gate gives the same answers with one exception. At the `software`
level it also asks its own assurance check about a receipt that records no approval,
and accepts the receipt when that check proves one. This gate calls
`verify_assurance` only at `class_a` and `quorum`, so set the level when your
receipts carry the proof instead of the record.

A signed `expires_at` on the receipt payload is an absolute validity boundary.
It is enforced independently of `max_age_sec`, so setting `max_age_sec=None`
does not revive a receipt past its own expiry, and an unparseable `expires_at`
fails closed.
The gate checks time again after assurance verification and reservation, just
before calling the tool. A slow verifier or store does not extend the receipt's
validity. If it expires before entry, the gate refuses the call and releases only
its unused reservation. A failed release remains a closed, uncertain state.

## Install

```bash
pip install emilia-crewai          # brings in emilia-verify
```

CrewAI remains a duck-typed optional peer and is not installed transitively.
Install the CrewAI version selected by your application after auditing its own
dependency graph. This avoids making EMILIA an installation path for CrewAI's
currently unpatched optional ChromaDB dependency chain.

## Quick start

Gate a CrewAI tool. It then needs a receipt on every way CrewAI starts it:

```python
from emilia_crewai import guard_crewai_tool, using_receipt

guard_crewai_tool(
    my_wire_tool,
    action="payment.release",
    trusted_keys=[ISSUER_SPKI_B64URL],     # pin the issuer keys you trust
    audience=MY_AUDIENCE,              # names you in receipts, e.g. "ep:org:acme:production"
    target_for=lambda to, amount: to,  # optional semantic selector
    assurance_class="class_a",
    verify_assurance=verify_pinned_class_a_evidence,
)

# Bind the human-approved receipt for the agent step, then run as normal:
with using_receipt(receipt):
    crew.kickoff()        # my_wire_tool runs only with a valid, action-bound receipt
```

The high-level wrappers always bind the tool name and complete bound arguments;
`target_for` can add context but cannot weaken that binding. Use
`bind_call_action()` when minting the exact receipt action, with the named arguments
of the function that does the work:

```python
bind_call_action("payment.release", my_wire_tool.name, {"to": "acct_1", "amount": 50})
```

### Only receipts that are for you

A pinned key says who issued a receipt, not for whom. The EMILIA hosted service signs for
all its customers with one key and names the customer in every receipt, in the signed
member `audience`. Set `audience` to your own value, `ep:org:<organization id>:<environment>`,
or to a list of the values you accept. The answer that issues an API key has your value
as `receipt_audience`, and the answer to every receipt you create as `audience`; [more on
it](https://github.com/emiliaprotocol/emilia-protocol/blob/main/packages/require-receipt/README.md#only-receipts-that-are-for-you).

A receipt for somebody else is refused as `audience_mismatch`. While `audience` is not set,
every receipt that names one is refused as `audience_unpinned`. Once it is set, a receipt
that names nobody is refused as `audience_missing`. If your issuer signs only for you and
names no audience, leave the setting out. An empty value raises `ValueError` when the gate
is built.

### Which receipts open a guarded tool

Only one that your issuer signed for this tool call: its action ends in a digest of the tool
name and the arguments. A payment approval of the EMILIA hosted service is for
`payment.release` and not for this tool call with its arguments, so it is refused as
`action_mismatch`. `ReceiptGate("payment.release")` without a `target` accepts it, but
compares only that name, not the amount or the payee. To run a payment on such an approval,
use `makeReceiptGate` of the npm package `@emilia-protocol/require-receipt` instead: without
`target`, with the five fields of the approval as `requiredFields` and the whole action as
`observedAction` ([example](https://github.com/emiliaprotocol/emilia-protocol/blob/main/packages/require-receipt/README.md#run-a-payment-on-a-hosted-approval)).

### What the guard covers

`guard_crewai_tool` works with a tool made with `@tool`, a `BaseTool` subclass and a
`CrewStructuredTool`, synchronous or asynchronous. Each call is guarded once, whether
CrewAI starts it through `run`, `arun`, `invoke`, `ainvoke`, `_run` or the tool's
function. Checked against CrewAI 1.15.56.

- It raises `TypeError` when the tool could run past the guard: a tool class with its
  own `run`, `arun`, `invoke`, `ainvoke` or `to_structured_tool`, another framework's
  tool, or a generator. Put the work in `_run`, or in a function made a tool with `@tool`.
- Guard the tool before you convert it or hand it to an agent. CrewAI copies the
  function out of a structured tool, and a copy made earlier has no guard.
- The guard belongs to the tool object. A `BaseTool` subclass that CrewAI rebuilds from
  a checkpoint is a new object: guard it again. A function tool restored that way
  refuses to run until you set it again.

Or decorate a plain tool function:

```python
from emilia_crewai import require_receipt, using_receipt

@require_receipt("payment.release", trusted_keys=[ISSUER_SPKI_B64URL], audience=MY_AUDIENCE)
def send_payment(to: str, amount: int) -> str:
    return do_transfer(to, amount)
```

Lower-level gate (verify -> reserve -> execute -> commit yourself):

```python
from emilia_crewai import ReceiptGate
gate = ReceiptGate("payment.release", trusted_keys=[ISSUER_SPKI_B64URL], audience=MY_AUDIENCE)
result = gate.run(receipt, lambda: do_transfer(to, amount), target=to)
```

`run()` consumes the receipt after any execution attempt, including an exception:
the external effect may have happened before its response was lost. Production
fleets must pass an atomic, ownership-fenced `{reserve, commit, release}` store;
the default is process-local. Call `release()` only when you can prove execution
never began.

`run()` and `require_receipt` take synchronous, non-generator functions and reject
known async or generator functions before reserving authority. If a synchronous
function returns an awaitable or iterator, `run()` raises `TypeError` and keeps the
receipt consumed: it cannot safely hand delayed execution back to the caller. For
asynchronous work use `await gate.arun(receipt, fn)`, which keeps the same rules; a
cancelled call has consumed its receipt too. `guard_crewai_tool` picks the right one
for each tool.

`assurance_class` must be exactly `software`, `class_a` or `quorum`. Any other value
raises `ValueError` (`assurance_class_unknown`) when the gate is built. Leaving it out
means `software`.

## Multi-agent / quorum

For collective decisions (M-of-N agents or humans approving one action), EMILIA's
quorum produces a single composite, offline-verifiable receipt. See the
`emilia_verify.verify_quorum` primitive and `draft-schrock-ep-quorum`.

## What it is / isn't

- **Is:** an offline gate for an action-bound issuer receipt, with an explicit
  Class-A/quorum verifier hook for independently established human ceremony.
- **Isn't:** authentication ("who is the agent"), access control, or a hosted runtime.
  It composes on top of whatever runtime you use.

Apache-2.0. Reference implementation, experimental. Part of the
[EMILIA Protocol](https://github.com/emiliaprotocol/emilia-protocol) — an open
IETF-track authorization-receipt standard (`draft-schrock-ep-authorization-receipts`).
