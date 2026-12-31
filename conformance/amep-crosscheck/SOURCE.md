# Where ep.mjs comes from

`ep.mjs` is a verbatim copy of AMEP's EP-RECEIPT-v1 checker, unmodified:

- Repository: https://github.com/stafordtituss/amep
- Commit: `4c22ae4c17b512e44d30cb3ace6ef4f3f7ac4afb` (AMEP #307)
- Path: `packages/conformance/src/profiles/ep.mjs`
- SHA-256: `87b874fc1f8c0006fc1c6238783b97ed48eb672e6db1b75790b426aca20abf7a`
- License: Apache-2.0 (`LICENSE` here), with AMEP's `NOTICE` kept beside it as section 4(d) asks.

It was written from EMILIA's vectors and verifier README, without using EMILIA's code. The workflow checks the file against the SHA-256 above before running it, so an edited copy fails the job.

To bump it: copy the file from the new AMEP commit, then update the commit and SHA-256 here and in `.github/workflows/amep-ep-crosscheck.yml`.
