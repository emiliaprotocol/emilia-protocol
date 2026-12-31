<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## 0.5.3 (2026-12-31)

- The suggested fix sets `audience` next to `trustedKeys`: an issuer key can sign for many
  customers, and the audience says which receipts are for you.

## 0.5.2 (2026-08-30)

- Refresh the static declaration classifier and registry corpus for current
  protected-action discovery without claiming runtime enforcement.
- Remove the discontinued Haunt record from the shipped corpus.
- Rebaseline offline verification on `@emilia-protocol/verify` `^3.21.0`.
