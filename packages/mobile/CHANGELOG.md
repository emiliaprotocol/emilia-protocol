<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes to `@emilia-protocol/mobile` are documented here.

## 0.4.2 (2026-12-31)

- Pin `@emilia-protocol/verify` 9.0.0. Publish it first. It refuses documents that
  8.0.1 accepted: read "What to change" in its changelog. The code of this package
  is unchanged.

## 0.4.1 (2026-12-30)

### Security

- Pin `@emilia-protocol/verify` 8.0.1, which carries the same checks. Publish it
  first.
- `verifyMobileCeremony` refuses WebAuthn client data that is not a string
  without decoding it. The verdict stays `refuse_origin`.
- `canonicalizeStrictJson`, `canonicalizeFiniteJson` and `isStrictCanonicalJson`
  charge a container's members to `maxNodes` before enumerating them, so an
  oversized or deeply nested value is refused early. The same values are
  accepted, with the same canonical bytes; when a value breaks several rules at
  once the error may name the node count instead.

## 0.4.0 (2026-10-06)

### Changed

- Issue new mobile action identities with the IANA-registered `canactid:` URI
  scheme. Current identity parsing and verification fail closed on legacy
  `caid:` values; signed historical artifacts remain unchanged and require an
  explicitly selected legacy verifier.
- Advance the package's verifier dependency to `@emilia-protocol/verify` 8.x,
  keeping mobile issuance and verification on the same current identity
  boundary.

## 0.3.1 (2026-10-04)

### Added

- `strictJsonGate(text, { refuseNoncharacters: true })` also refuses a
  string or member name that holds a Unicode noncharacter after unescaping,
  which I-JSON (RFC 7493) excludes. It is opt-in: without the option the
  gate behaves as before. Existing mobile HTTP and receipt parsing callers
  retain their default behavior; this helper synchronization does not change
  the mobile approval ceremony or platform verification policy.

## 0.3.0 (2026-08-30)

### Added

- Add relying-party WebAuthn verification mode and transport-neutral mobile
  authorization bundles for exact-action ceremonies.

### Security

- Apply bounded strict-JSON validation and preserve relying-party trust pins
  across enrollment, presentation, and verification paths.

## 0.2.4 (2026-08-01)

### Release

- Supersedes the unpublished `0.2.3` tag after protected `main` advanced for a
  standards-only idnits correction before registry publication. Package
  behavior is unchanged.

## 0.2.3 (2026-08-01)

### Security

- Reject malformed or oversized iOS enrollment attestation tokens before CBOR
  inspection, matching the bounded package enrollment path.

## 0.2.2 (2026-08-01)

### Release

- Supersedes the unpublished `0.2.1` tag on the final protected-main release
  baseline. Package behavior is unchanged.

## 0.2.1 (2026-08-01)

### Security

- Harden signed mobile and enrollment JSON canonicalization against cycles,
  sparse arrays, accessors, symbol members, non-plain objects, malformed UTF-16,
  resource exhaustion, and values outside the closed protocol domain.
- Resolve verifier behavior through the declared
  `@emilia-protocol/verify` dependency rather than a repository-relative path,
  preserving runtime behavior in a blank installed consumer.
