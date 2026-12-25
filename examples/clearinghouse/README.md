# Clearinghouse from the command line

If it's really from us, it clears. If it doesn't clear, don't act on it.

One file does the work: `public/emilia-clearinghouse.mjs`, also at
`https://www.emiliaprotocol.ai/emilia-clearinghouse.mjs`. It needs Node 20 or
newer and nothing else.

The developer page is at `/docs/clearinghouse`. It has the exact formats, for
anyone who wants to write their own checker.

The companies here (Northwind, Arden Parts, Harbor Fasteners, Mill Road
Packaging) are made up.

## Start

```sh
node emilia-clearinghouse.mjs key northwind.example
# add the line it shows to your web domain
node emilia-clearinghouse.mjs put orders.csv --key northwind.example-key.json
node emilia-clearinghouse.mjs check northwind.example 1042 18400.00 USD 02138
```

## Every night

```cron
30 1 * * * cd /srv/clearinghouse && EMILIA_KEY_PASSPHRASE="$(cat passphrase.txt)" node emilia-clearinghouse.mjs put /srv/exports/open-orders.csv --key northwind.example-key.json --take-back-missing >> clearinghouse.log 2>&1
```

Keep `passphrase.txt` and the key file readable by that one user only
(`chmod 600`). Whoever has both can sign in your name.

It is safe to run again. It skips orders that still hold for 30 days or more,
renews the others, and puts in the new ones.

`--take-back-missing` takes back orders that are no longer in the file. It does
nothing if a row was refused. It stops if it would take back more than half,
unless you add `--yes`. Orders that your AI agents put in are left alone. Give
it every file of open orders at once: an order that is in none of them is taken
back.

An order that was taken back or replaced stays out, even if the file still lists
it that way. Add `--again` to put it back.

A file holds at most 5,000 rows. For more, give several files.

| Exit code | Meaning for `put` | Meaning for `check` |
|---|---|---|
| 0 | Done | Clears |
| 1 | Done, but some rows were refused or left out | Does not clear |
| 2 | Not done | Could not find out, or not sure yet. Do not act yet |

`check` is not sure yet when an order would clear but the company joined, or its
key or bank account came in, less than 14 days ago; the web address is less than
90 days old; another address looks like it; the address is made to pass for
another; or the order was signed without a ZIP. `--allow-new` passes what is only
new, for a company that you confirmed another way. Take the web address from your
own records: anyone can join with an address of their own, even a thief.

It is also not sure when the address is a name under another (such as
`harvard.us.com`), or when this computer's clock is more than a day off.
`--allow-new` does not pass those.

`put` says when an order number is already in with another total or ZIP:
`--replace` takes the old version back, and `--take-back-missing` does so by
itself. Orders canceled or replaced before are named and left out unless you add
`--again`. It cannot read which orders a colleague put in with another key. When
something in the file is left out, it does not take those back, because one of
them may be the current version, and it ends with 1.
`take-back` ends with 2 when other rows with the same number still clear.

`check` does not take our word for an answer. We could still hide an entry or a
take-back from it, but we could not make an entry up.

## AI agents

Give agents their own key with a limit for each order. `agent.mjs` shows how to hand them one
tool, `place_order`, while your program keeps the key.

```sh
node emilia-clearinghouse.mjs key northwind.example --agents --limit "5000 USD" --key northwind.example-key.json
```

The limit is per order. An agent within it can still place many orders, to any
address. So keep the limit low and look at your desk. `--key` names your own key
file, so that you can read what the agents put in.

## Your files

The order file stays on your computer. The clearinghouse gets a fingerprint of
each order, your signature, and a note that only your key can open. A
fingerprint hides the order but is not a secret code: somebody who guesses the
order number, total and ZIP exactly can tell that it is the same order.

After a change in `lib/clearing/`, run `node scripts/build-clearinghouse.mjs`.

## Before you pay a supplier

`public/emilia-pay-check.mjs`, also at
`https://www.emiliaprotocol.ai/emilia-pay-check.mjs`, asks whether the supplier
itself signed that a bank account is its own. Put it in your payment code:

```js
import { checkPayee } from './emilia-pay-check.mjs';

const answer = await checkPayee('ardenparts.example', { account: '000123456789', bank: '021000021' });
if (answer.pay) await sendTheMoney();
else await holdForAPerson(answer.why, answer.look);
```

`checkAirwallex(company, body)` reads the account out of a request that adds an
Airwallex beneficiary. Anything in the request that it does not know is a no. It is written from their public documentation and not yet
tried with a live Airwallex account.
