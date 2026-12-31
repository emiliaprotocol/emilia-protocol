# One agent, one job, once

Northwind's AI agents buy from two sellers, Acme and Borealis. Neither seller
controls those agents. Before a seller writes an order it asks EMILIA one
question and gets the answer to five:

| | What the seller learns |
|---|---|
| Who sent it | Northwind, proved by its web domain, and the person the agent acts for |
| What exactly | The signed details and the most they may cost. Anything missing, extra, renamed or changed is refused |
| Does it still hold | Northwind's own Okta or Microsoft directory, read at that moment |
| Was it already done | Whether any of Northwind's agents took this job number before, at any seller |
| Who answers for it | A signed record that both companies can fetch, with the outcome |

- `agent.mjs` is Northwind's side: sign the instruction, bring it to the seller,
  ask a person when one has to approve.
- `seller.mjs` is an order desk: one call before it writes the order, one after.

The library both sides use is `lib/exchange/instruction.ts`. It has no database
and works with any order system. `tests/company-exchange-postgres.integration.test.ts`
runs this example against the real service.

## Set up

1. Both companies open an account at `/company` and prove their web domain.
2. The seller says what it accepts from agents, and gives its order system the
   settings and a system key from that page.
3. The buyer connects its directory and adds each agent with the public half of
   the agent's own key. The agent makes the pair:

   ```sh
   node -e "const {publicKey:p,privateKey:k}=crypto.generateKeyPairSync('ed25519');console.log('public ',JSON.stringify(p.export({format:'jwk'})));console.log('private',JSON.stringify(k.export({format:'jwk'})))"
   ```

## The rules that matter

- The seller names the buyer from its own customer records, never from the
  message.
- An agent never changes an order, or the bank account a company is paid into, on
  its own. Its person approves every `order.change` and every
  `supplier.bank_account.change` with a passkey, whatever the terms of either
  company say.
- Say what an order or a quote costs. Where there is a limit, a person approves
  one without a `total`, or with a total of 0.
- Anything other than a clear yes means do not write the order. When EMILIA
  cannot find out, it says so, and nothing is taken.
- A clearing is for one job, once, within five minutes. If the answer gets lost,
  the seller asks again and is told that the job was already cleared for it, with
  the id to look up in its own order book. If nothing is there ten minutes later,
  it gives the job number back.
- `not_done` gives the job number back. Report it only when you are sure.
- When a number is given back, by you or by the buyer, every instruction signed
  before that ends. If the job is still wanted, the agent signs a new one. Run
  `order` again with the same job number.
- Report `done` until the exchange has it. The buyer sees no answer before that,
  and can free the number after ten minutes. If your order was written after all,
  you are asked to settle that one before you can take the job again.
- Never charge more than `total`. The buyer's limit and the approval were about
  that sum.
- When a person approved, `passkey` says since when they have the passkey they
  used, and what stood behind it when it was made: `own_passkey` (the one they had
  before), `colleague` (with the name in `confirmedBy`), `domain`, or only
  `company_key`. Before you pay into another bank account because of a passkey
  that is new, or that only the company key stands behind, call the company on a
  number you already have. `not_recorded` means that it is older than this rule.
- `approval_ended` means that the company ended the passkey after the person had
  approved with it, for example because it was stolen. Do not act. Its agent has
  to sign a new instruction.
- Keep the details together in your own records. A form can have a field called
  `customer`, and it must not replace the customer you identified.
- `sender_account_changed` means the buyer's domain is now proved by another
  account than the one you dealt with before. The domain may have a new owner. Ask
  the buyer another way, then put the new account in `acceptedAccounts`.

## A supplier with no account

The agent can send such a supplier an order as a link, with `createOrderLinks` in
`agent.mjs`. The supplier opens it, types the buyer's web address from its own
records, sees the order and accepts it in the browser.

- The page says nothing about the sender until that address is typed, and it has
  to match. A company with a name that looks alike does not get past this.
- Accepting asks the buyer's directory at that moment, and takes the order
  number. Offer one order to several suppliers and the first to accept has it.
- Whoever holds the link can accept, once. Send it to one address at the
  supplier, and look at who accepted. The name is what they typed.
- An accepted order is final here. A change is a new order with a new number.
  Before that, a new offer by the same account to the same supplier for the same
  number ends the earlier one at once. The one signed last counts, whichever
  arrives last.
- What the supplier typed comes back under `typed`. It is a stranger's text: do
  not let your agent act on it.
- A supplier that takes orders from agents with its own system does not get a
  link. Use `createBuyingAgent` there. A link it got before it published its
  terms still works until it runs out.
- `POST /api/v1/exchange/record` with `{ "order": "PO-7" }` and a system key gives
  the signed record of whoever confirmed that order. Ask before you pay the
  invoice. Two records mean that two companies say they did it: call them first.

The buyer can make this the rule with one TXT record at `_emilia.<its domain>`:

| Value | What it says |
|---|---|
| `emilia-orders=agents` | Orders from this company's AI agents count only when signed with its own key or confirmed at EMILIA |
| `emilia-orders=all` | Every order in this company's name does |

Anyone can read that record, so a supplier or its order system can turn away an
order that has neither, without an account and without asking EMILIA. How a
company signs with its own key is in [signed orders](../signed-orders/). The
record is a notice and not a contract. Whether it limits what a company owes is
a question for its lawyer, and belongs in its supplier terms.

What it does not do: it does not prove who opened the link. The record keeps the
name they typed, and says that it came through the link. It cannot stop a fake
website that looks like EMILIA, so suppliers should type the address themselves.

## What it does not do

- Orders and accepted quotes share their job numbers. Changes, cancellations and
  returns each have their own.
- It cannot know that two different job numbers are the same work. If the same
  company brought the same seller the same details in the last 30 days, the
  answer lists those jobs under `similar`.
- It does not make a seller ask. A seller that writes orders without asking gets
  none of this.
- It does not check that the seller told the truth about the outcome. The record
  says who reported what, and when.
- Whoever holds a company key can add agents. Keep it like the password to your
  directory. It cannot approve in anybody's name: a person's new passkey is
  confirmed with the one they have, or by a colleague if they never had one, or by
  a record in the company's web domain. Only the very first passkey of a company
  needs none of that, and only on the day it opened its account. A key that is
  stolen on that day can still set up that first passkey, so set up yours at once.
- That protects a company against a stolen key, not against its own administrator.
  Somebody with the key and a passkey of their own can name a colleague and
  confirm a passkey for them. So every clearing, every record and the company's own
  page say who confirmed a passkey, and when. Ask when you do not expect it.
- A person is known by the id the company's directory has for them. When that id
  changes, as it does for everybody with a second directory, their passkey stops
  working. A colleague whose id is the same as before, or the web domain, confirms
  the new one. So a change of directory can lock people out for a while, and lets
  nobody in.
