# Did the buyer approve this delivery address?

A university approves $18,400 of laptops for Dock 1 at 10 College Road. The supplier receives an order for 90 College Road. The postal code, order number and amount all match. Can the supplier catch the change before acknowledging the order?

This experiment accompanies [UCP discussion 947](https://github.com/Universal-Commerce-Protocol/ucp/issues/947#issuecomment-8078402546). It uses EMILIA’s existing order signature and withdrawal logic. It has no UCP dependency or endorsement.

## Run locally

From the repository root with Node 24 and npm dependencies installed, run

```sh
node --import tsx examples/po-destination/demo.ts
npx --no-install vitest run tests/clearing-destination.test.ts
```

[The expected results](vector.json) include the fictional order, test key record, time and fingerprint. The demo generates the signature and signed withdrawal locally. Anyone can sign with these public test credentials. Never enroll them.

| Supplier receives | Result |
| --- | --- |
| The order as approved | clears |
| $18,400.01 | does_not_clear |
| Original order with a signed withdrawal | taken_back |
| 90 College Road in the original ZIP | does_not_clear |

## What to implement

The buyer signs the final PO revision. Both parties hash the UTF-8 bytes of the compact JSON array below with SHA-256 and encode the result as unpadded base64url. The [field rules](../../lib/clearing/destination.ts) require exact strings, including amount formatting, leading zeros, postal extensions and the unit. Use an empty unit only when none applies.

```json
["emilia-order-destination-v1","northwind.example","PO-001042","2","computers.example","18400.00","USD","Central Receiving","10 College Road","Dock 1","Cambridge","MA","02138-1234","US"]
```

Before acknowledgment the supplier passes the received order to [checkDestination](../../lib/clearing/check-destination.ts). Get the expected buyer, order number, current revision, supplier identity and trusted buyer keys independently of the incoming order. Use a fresh clearing response. Never retry with a weaker check if the destination check fails. A ZIP-only signature cannot satisfy it.

Publish a new revision for every change and withdraw the old fingerprint. A signature alone cannot tell the supplier about a later cancellation. A stale response could hide a withdrawal. The demo supplies the current revision, keys and status locally. It does not fetch them or prevent duplicate shipments.

The fixture covers one destination. Address formatting differences require review. A match says nothing about the goods or payment. The public web form and CLI still accept their existing inputs. Integrators must opt into this profile at both ends.
