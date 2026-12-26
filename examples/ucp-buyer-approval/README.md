# Should the supplier ship the laptops?

A university orders 20 laptops for $18,400. Its purchasing system sends two signed copies of PO-001042, both marked revision 2. One says 10 College Road. The other says 90 College Road. Which address did the university approve?

In this example the university keeps a separate record of the terms it approved. The supplier checks the order against that record. Only 10 College Road matches. If the university withdraws approval, even the original order no longer clears on a fresh check.

## Try it offline

From this directory, run the following command with Node.js 22 or later. It needs no account, network connection or extra packages.

    node --test buyer-approval.test.mjs

| What the supplier sees | Result |
| --- | --- |
| Signed order matches the current buyer record | `approved` |
| Another valid signature, same revision, different street | `mismatch` |
| Right revision number but the status belongs to another PO | `status_unknown` |
| Buyer moved to revision 3 | `superseded` |
| Buyer withdrew revision 2 | `withdrawn` |
| Buyer record is unavailable or too old | `status_unknown` |

## Where trust comes from

Start with the supplier's own customer file. Look up the buyer's authorized keys and obtain an authenticated status from the buyer independently of the incoming order. The tests supply fictional records and generate fresh keys. The example performs no lookups.

The status names the buyer, supplier, PO, current revision and withdrawn revisions. Its `terms_digest` covers the complete approved terms, including dates. Compute it from the buyer's saved approval. Computing it from the incoming order would defeat the comparison. Here the buyer's `as_of` timestamp must be less than 60 seconds old. That window is illustrative. A withdrawal can still happen between a check and shipment.

A platform holding a buyer-authorized key can sign for the buyer. If it also controls the status record, both checks depend on that platform. The result cannot establish that a person reviewed the order, guarantee payment or prevent duplicate shipments.

This is an independent experiment using ES256, JWK and JCS with a simplified order shape. It covers one address and lines with an ID, item and quantity. It rejects extra order fields. It has no live UCP integration or UCP endorsement.
