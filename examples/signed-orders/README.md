# Signed orders

A company signs its orders itself, with its own key. The supplier checks an
order against the buyer's own web domain. Neither needs an account, and neither
needs EMILIA: the check works when this service is down, and would work if it
were gone.

It is for orders from people as much as for orders from AI agents. A company can
also sign a change, a cancellation, a return, new bank details for its customers,
or its agreement to a document.

No code? Sign at `emiliaprotocol.ai/sign` and check at `emiliaprotocol.ai/order`.
Both do the work in your browser.

## The buyer

```sh
node sign.mjs key acme.com --for people --max 5000USD
```

This writes `acme.com-key-people.json` and prints one TXT record for your domain:

```
_emilia.acme.com  TXT  "emilia-key=<43 characters>;by=people;max=5000USD"
```

| Part | What it says to whoever checks |
|---|---|
| `emilia-key=` | The public half of the key. More than one line means more than one key |
| `by=people` or `by=agents` | Who may use this key. An order from an AI agent that is signed with a key for people is refused, and the other way round |
| `max=5000USD` | The most that one request signed with it may cost. Every value of the type `money` has to be within it. Text and plain numbers are not looked at. It does not limit how many requests there are. A key with a limit cannot sign anything without a price, such as a cancellation or new bank details |

A supplier refuses a line that says anything else, because it may be a limit it
does not know. Show 20 keys at most.

Delete the line when a key is lost or stolen. DNS answers are kept for a while,
often an hour and sometimes a day, so it takes that long until everybody refuses
the key. What was accepted before still counts, and so does a proof that somebody
saved before. If the key was used to take your order numbers at EMILIA, free them
on your company page once the line is gone. The account has to be a day old.

Then sign an order. `rules.json` says who may order and up to how much, as in
`createSigner` in `signer.mjs`.

```sh
node sign.mjs request order.json --by dana@acme.com
```

This command believes the name after `--by`. Whoever has the key file and its
passphrase can type any name there.

`signer.mjs` is the part to run where your orders are made. It holds the key, so
your agent does not. It has your own rules in it: who may order, up to how much,
when a person has to approve, and that one number is used once. It keeps the
numbers in one folder, so do not run two of them with two folders. An agent asks
it, and it signs or says no. Your own system has to check who is asking and who
approved before it calls the signer.

## The supplier

```sh
node check.mjs PO-7-acme.com.txt --from acme.com --me borealis.com
```

- `--from` is the company you believe you deal with, **from your own records and
  never from the message**. That is what stops a name that looks alike.
- It ends with 0 only for a clear yes. 1 is a no. 2 means it could not find out,
  and that is not a yes.
- Act only on what the answer shows. A message around it can say anything.
- **The same file gets the same yes every time.** Keep a list of the numbers you
  have filled, or accept at EMILIA. There a number is taken until the buyer frees
  it, which it can do once the key that signed is out of its domain. If you
  accepted the number before, you are asked before you can take it again.
- `check()` in `check.mjs` does the same for an order system.
- `public/check-signed-order.html` is one page that does it in a browser, from
  your own disk. It asks two public DNS services, and both have to agree.

Accept before the time in the order. For an order that is the time until which
the buyer said it would not take it back, 60 days at most.

## What the buyer signs

One line of text: three parts with dots between them, a JWS (RFC 7515) signed with
Ed25519. The type is `emilia-commitment+jwt`.

| Name | |
|---|---|
| `iss`, `aud` | The web domains of the two companies |
| `iat`, `exp` | Signed at, and held until |
| `jti` | A random id |
| `action` | `order.place`, `order.change`, `order.cancel`, `quote.accept`, `return.request`, `supplier.bank_account.change` or `terms.agree` |
| `job` | The company's own number for this |
| `of` | For a change or a cancellation: the number of the order it is about |
| `fields`, `details` | What exactly, with a label for each value |
| `total` | The most it may cost, above zero. Always there when the request spends money, and never otherwise |
| `by` | The `person`, and the `agent` when an AI agent placed it for them |
| `approved_by` | Who approved it, if somebody did |
| `says` | All of that in one sentence, as the company says it |

An AI agent cannot sign a change to an order, new bank details or an agreement.
It can cancel any order, if its key has no limit.

A reader refuses anything it does not know, an amount like `999.000` USD that can
be read in two ways, a sentence that does not fit the rest, and any other way to
write the same thing.

## When the key has been replaced

A signature alone does not prove much once its key has left the domain: anyone
who has the old key could sign with it today. So accept the order while the key
is there. If you accept it at EMILIA you get a record with our word that we saw
the key at that time, and what the domain said about it. While the number is
taken, nobody else can accept it there. For bank details and agreements,
`emiliaprotocol.ai/order` gives a proof that we make from a fingerprint, without
seeing the text. Both can be checked without us, with the public key of ours that
you kept:

```sh
node check.mjs PO-7-acme.com-accepted.txt --from acme.com --record --emilia-key <key>
```

## What it does not do

- It does not say that the buyer can pay, or will.
- It does not protect against somebody who took over the buyer's web domain, or
  got its key file and the passphrase. A limit in the domain holds for each
  request, not for all of them together.
- It cannot tell that another supplier has accepted the same number, unless both
  accept at EMILIA. `signer.mjs` signs a number once for each folder of used
  numbers. The page at `emiliaprotocol.ai/sign` keeps no list at all. Each order
  names one supplier.
- The names in `by` and `approved_by`, and everything in `details`, are what the
  signing company wrote. They are that company's word.
- The name on an acceptance is what somebody typed. Nobody checked who that was,
  or whether they work for the supplier.
- It is not a contract by itself. In the United States a signed offer to buy goods
  that says it will be held open binds a merchant for up to three months (UCC
  2-205). For services, and in other countries, agree on it first: have both
  companies sign the same terms with `terms.agree`. Ask a lawyer.

After a change in `lib/exchange/commitment.ts` or `check-page.ts`, run
`node scripts/build-signed-orders.mjs`.
