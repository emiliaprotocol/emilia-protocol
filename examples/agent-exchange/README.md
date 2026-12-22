# One agent, one job, once

Northwind's AI agents buy from two sellers, Acme and Borealis. Neither seller
controls those agents. Before a seller writes an order it asks EMILIA one
question and gets the answer to five:

| | What the seller learns |
|---|---|
| Who sent it | Northwind, proved by its web domain, and the person the agent acts for |
| What exactly | The signed details. Anything missing, extra or changed is refused |
| Does it still hold | Northwind's own Okta or Microsoft directory, read at that moment |
| Was it already done | No, by any of Northwind's agents, at any seller |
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
- Anything other than a clear yes means do not write the order. When EMILIA
  cannot find out, it says so, and nothing is taken.
- A clearing is for one job, once, within five minutes. If the answer gets lost,
  the seller asks again and is told that the job was already cleared for it, with
  the id to look up in its own order book. If nothing is there ten minutes later,
  it gives the job number back.
- `not_done` gives the job number back. Report it only when you are sure.

## What it does not do

- It cannot know that two different job numbers are the same work. If the same
  company brought the same seller the same details in the last 30 days, the
  answer lists those jobs under `similar`.
- It does not make a seller ask. A seller that writes orders without asking gets
  none of this.
- It does not check that the seller told the truth about the outcome. The record
  says who reported what, and when.
- Whoever holds a company key can add agents and make passkey links for that
  company. Keep it like the password to your directory.
