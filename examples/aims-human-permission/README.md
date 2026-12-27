# What evidence does the supplier need?

A buyer orders 50 laptops for Desk 1. The supplier has a valid transaction-specific token. Does it also need to retain a buyer-signed record? That depends on the supplier’s policy. The example tries both policies.

## Run locally

From the repository root with Node 24 or newer, run

```sh
npm ci --ignore-scripts
node examples/aims-human-permission/lab.mjs
npx vitest run tests/aims-human-permission.test.ts
```

Compare the output with [the expected results](results.txt). No account, API key or network is needed after dependency installation.

## How the pieces fit

1. [AIMS §10.8](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-01#section-10.8) keeps the grant decision with the authorization server. An MCP confirmation alone cannot authorize an order. [§10.4](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-01#section-10.4) allows the receiving service to consider additional local evidence. These are architecture choices. There is no AIMS endpoint to call.
2. The MCP client discovers and calls submit_order. The supplier constructs the operation from the order fields. The agent cannot choose the trust keys or the supplier’s policy. Two example.org metadata keys on tool results carry the signed challenge and the evidence request separately. These are experimental conventions. A real host would handle them outside model-visible text.
3. [OAuth Transaction Authorization Challenge -01](https://datatracker.ietf.org/doc/html/draft-rosomakho-oauth-txn-challenge-01) supplies the native path. A local issuer checks the signed challenge and issues a transaction-specific signed access token for the exact order after simulated approval. A quantity or desk change already fails that check. When the issuer’s decision suffices, stop there.
4. Only if the supplier also requires buyer evidence does [AE-CHALLENGE -08](https://datatracker.ietf.org/doc/html/draft-schrock-ae-challenge-08) enter the example. The EMILIA helper generates and parses a 403 Problem Details object requesting an authorization receipt. It grants nothing. This lab uses its own verifier for the reply.
5. The [human authorization binding proposal](https://datatracker.ietf.org/doc/draft-schrock-human-authorization-binding/) lets a supplier record which evidence it reviewed. Here the supplier signs a reference to the exact compact JWS bytes. The separate simulated buyer signature binds the order, recipient, transaction, evidence challenge ID and nonce. The recipient verifies them and consults a simulated current authority flag. The unique transaction and nonce are application rules. The generic binding alone does not prevent reuse.

## What another implementer can test

Keep the order fields identical. Issue a second valid grant with a new transaction ID. Present the first transaction’s signed approval alongside it. Can the recipient identify the mismatch using existing records? If the issuer already provides the necessary buyer evidence, reuse it. A second prompt or service should be unnecessary. Compare that result with a genuinely renewed approval and with a policy that requires only the OAuth grant.

## Reproduction and limits

The lab imports the repository’s evidence challenge helper directly. It advertises a local presentation method, `example-jws-v1`. No standard registration is implied.

The SDK client and server exchange real messages in memory. Local functions simulate token exchange, approval and service state. ES256 signatures use ephemeral keys. The fixture assumes a single client and transaction context at a time. Only the parallel retry check runs simultaneous calls within that context. No actual buyer, external issuer, HTTP transport, client authentication, deferred token response, durable replay store, directory or shipping system was tested. No interoperability or full draft compliance claim. A deployment must correlate sessions independently and validate current authority at execution. No implementation of what a human saw on screen is assumed.
