<!-- SPDX-License-Identifier: Apache-2.0 -->
# Supplier bank change

On Friday Dana, a supplier's controller, signs off on a new bank account with a
passkey. Over the weekend Dana is dismissed. On Monday the buyer is about to
start paying the new account. The signature is still valid. Should the buyer
make the change?

This example refuses it. The buyer checks two things:

1. **Did Dana agree to exactly this change?** Dana signs one of two random
   challenges, one that means yes and one that means no. The buyer and the
   approval service both wrote down what each one means before Dana was asked.
2. **Can Dana still act for the supplier right now?** The buyer asks when it is
   about to act. If an AI agent made the request, it asks about the agent too.
   The agent's authority ends when Dana's does.

If the buyer cannot get an answer, the change waits. It is never a yes.

## Run it

From the repository root:

```sh
node --import ./scripts/ts-loader/register.mjs examples/supplier-bank-change/demo.mjs
node --import ./scripts/ts-loader/register.mjs --test examples/supplier-bank-change/supplier-bank-change.test.mjs
node examples/supplier-bank-change/browser-check.mjs   # optional, needs Chrome
```

## Files

| File | What it is |
| --- | --- |
| `approvals.mjs` | The approval service: challenges, the page's steps, WebAuthn checks |
| `buyer.mjs` | The paying company: what it records, checks and does once |
| `http.mjs` | The two JSON requests between them |
| `../../lib/authority/standing.ts` | The question "can they still act?" and its signed answer (RFC 7662, RFC 9701) |
| `../../supabase/migrations/20261222200000_directory_shutoff_ends_authority.sql` | Ends a person's authority when their account is turned off, deleted or renamed |
| `vectors.json` | One complete run with fixed values, for checking another implementation |

## What is real and what is not

- The account messages are the ones Okta and Microsoft Entra document. They go
  through EMILIA's real SCIM parser here, and through the real route and
  database in `tests/directory-shutoff-authority-postgres.integration.test.ts`.
  Nothing here has been connected to a live Okta or Microsoft tenant.
- The live look-up in the supplier's directory is an interface
  (`CompanyDirectory`). A connector for a real directory is not included.
- The passkeys are software keys. The buyer, the supplier and the approval page
  keep their state in memory, in one process. A real buyer needs a shared
  database for the "once only" step.
- The approval page decides what Dana sees. A dishonest page could show one
  change and collect a signature for another.
- An attacker who controls Dana's own device while Dana still works there gets
  two good answers. A second approver or a waiting period covers that case.
