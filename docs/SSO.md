# Enterprise SSO (SAML 2.0 + OIDC)

EP supports enterprise Single Sign-On so the humans who configure policy and own
signoff authenticate through your identity provider — SAML 2.0 (Okta, Entra ID,
Ping, ADFS) or OIDC (Okta, Google, Auth0, Keycloak). SSO pairs with
[SCIM provisioning](./SCIM.md): SSO authenticates the human; SCIM keeps the set
of valid humans in sync with your directory. Which protocol fits your provider
depends on how it names people; see [Whose login it is](#whose-login-it-is).

All signature verification uses vetted libraries — `@node-saml/node-saml`
(`xml-crypto`) for SAML XML-DSig, `jose` for OIDC JWKS/JWT — never hand-rolled
crypto.

## Configure (per tenant, with your EP API key)

```bash
# SAML
curl -s https://www.emiliaprotocol.ai/api/sso/connections \
  -H "authorization: Bearer ep_live_..." -H "content-type: application/json" \
  -d '{"protocol":"saml","saml_idp_entry_point":"https://YOUR_OKTA_DOMAIN/app/.../sso/saml","saml_idp_cert":"MIID...="}'

# OIDC
curl -s https://www.emiliaprotocol.ai/api/sso/connections \
  -H "authorization: Bearer ep_live_..." -H "content-type: application/json" \
  -d '{"protocol":"oidc","oidc_issuer":"https://YOUR_OKTA_DOMAIN","oidc_client_id":"0oa...","oidc_client_secret":"..."}'
```

## SAML 2.0 (EP is the Service Provider)

| Endpoint | Purpose |
|---|---|
| `GET /api/sso/saml/metadata` | SP metadata XML for your IdP admin (entityID, ACS, POST binding) |
| `GET /api/sso/saml/login?tenant=<id>` | SP-initiated login → AuthnRequest redirect (tenant carried in RelayState) |
| `POST /api/sso/saml/acs` | Assertion Consumer Service — validates the signed Response |

The ACS requires both a signed SAML Response envelope and a signed Assertion. It
also requires the signed Response `Destination` and the single bearer
`SubjectConfirmationData Recipient` to equal the service's configured ACS URL.
An unsigned message, assertion-only IdP mode, wrong-key signature, stale
`Conditions` window, wrong audience, or wrong endpoint target is **rejected**
(401). Configure the IdP to sign both the Response and Assertion. On success EP
looks for the asserted `NameID` in the SCIM directory; see
[Whose login it is](#whose-login-it-is).

## OIDC (EP is the Relying Party)

| Endpoint | Purpose |
|---|---|
| `GET /api/sso/oidc/login?tenant=<id>` | Authorization Code + PKCE; state/nonce/verifier in a signed httpOnly cookie |
| `GET /api/sso/oidc/callback` | Exchanges the code, validates the ID token against the provider JWKS |

The callback verifies the signed state cookie matches the returned `state` (CSRF),
exchanges the code (PKCE), and validates the ID token's signature, `iss`, `aud`,
`exp`, and `nonce`. A token signed by a key not in the provider's JWKS — or any
mismatch — is **rejected** (401).

## Whose login it is

A valid login still has to belong to somebody you provisioned through
[SCIM](./SCIM.md). EP compares what the provider says about the account with
the users of your tenant:

| What the provider says | What EP compares it with |
|---|---|
| OIDC `sub` | `externalId` (exactly as provisioned) and `userName` |
| OIDC `email` | `userName`, only if the ID token also says `"email_verified": true` |
| SAML `NameID` | `externalId` (exactly as provisioned) and `userName` |
| SAML e-mail attribute | nothing |

An e-mail address that nobody verified does not say who somebody is, because
people can often change it in their own profile. `email_verified` must be the
JSON value `true`; the text `"true"` does not count.

Exactly one user must match, and that user must be active. A login that matches
nobody, or two different users, gets `403 sso_identity_not_provisioned`. The
session names an e-mail address only when it was verified (OIDC) or is the
user's own `userName` (SAML).

Set up your provider so that one of these matches:

- **OIDC with Okta, Google, Auth0, or Keycloak:** these can state
  `email_verified` when the `email` scope is requested, which EP does.
  Provision the e-mail address as `userName`, or the ID the provider sends as
  `sub` as `externalId`.
- **Microsoft Entra ID:** connect it through SAML. Entra ID normally sends no
  `email_verified`, and its OIDC `sub` differs for every application, so it
  cannot be provisioned. With SAML, its default `NameID` is the user principal
  name, which its default SCIM mapping also sends as `userName`.
- **SAML with any provider:** send the provisioned `userName` or `externalId` as
  `NameID`. A transient `NameID` changes at every login and never matches.

## Session + secret handling

- **Session.** A successful SAML ACS or OIDC callback mints a signed EP session
  (HS256 JWT, `ep_session` httpOnly cookie, 8h). `GET /api/sso/session` returns
  the verified identity + the SCIM-directory verdict; `DELETE /api/sso/session`
  logs out. The session asserts *who authenticated*; Class-A signoff still
  requires the approver's passkey ceremony per action.
- **Client secret at rest.** A tenant's `oidc_client_secret` is sealed with
  AES-256-GCM (`lib/crypto/secret-box`) before storage and decrypted only at
  token-exchange time. The stored format is versioned (`epenc:v1:`) so moving
  the key into a dedicated KMS is a rolling re-encryption, not a migration.

## Conformance

The security-critical validation is unit-tested against fixture IdPs (no live
provider needed):

- `tests/sso-oidc.test.ts` — signs real ID tokens with a fixture key and
  proves accept-valid / reject wrong-aud / wrong-iss / expired / bad-nonce /
  key-not-in-JWKS, plus PKCE (RFC 7636 vector), discovery, token exchange.
- `tests/sso-directory-identity.test.ts` — runs both login routes and proves
  which directory user a login belongs to, and that an unverified address or a
  SAML e-mail attribute never decides it.
- `tests/sso-saml.test.ts` — SP metadata + AuthnRequest structure, rejects
  unsigned/garbage/wrong-target messages, and (where openssl is present) signs
  a real Response and Assertion and proves the ACS accepts only the configured
  endpoint and trusted signing key.
- `tests/sso-state.test.ts` (5) — the HMAC state token: tamper + expiry + wrong-secret rejection.
- `tests/sso-session.test.ts` (6) — EP session mint/verify, tamper + wrong-secret + cookie parsing.
- `tests/secret-box.test.ts` (7) — AES-256-GCM round-trip, tamper rejection, plaintext-passthrough rollout.

> **Live IdP round-trip:** the validators are exercised against fixture
> providers here; connecting a specific Okta/Entra tenant (its real signing
> cert / client credentials) is part of onboarding. The connector settings above
> are everything that tenant needs.
