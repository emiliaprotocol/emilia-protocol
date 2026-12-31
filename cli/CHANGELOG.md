<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## 0.2.9 (2026-12-31)

- Default to `https://www.emiliaprotocol.ai`. The bare domain redirects there,
  and the CLI refuses redirects, so hosted commands failed with "API request
  failed: fetch failed". If you exported `EP_BASE_URL=https://emiliaprotocol.ai`
  from the earlier README, unset it or change it to the `www` address.

## 0.2.8 (2026-09-13)

- Correct the locked verifier integrity to the verified npm 3.21.0 release bytes.
- Supersedes the unsuccessful 0.2.7 release attempt without moving its source tag.

## 0.2.7 (2026-08-30)

- Advance the offline CLI to the current 3.21.0 verifier release.
