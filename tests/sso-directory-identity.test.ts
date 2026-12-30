// SPDX-License-Identifier: Apache-2.0
//
// Which directory user a login belongs to, tested through both login routes.
//
// The provider's own name for the account decides: OIDC `sub`, SAML `NameID`.
// An e-mail address decides only when an OpenID provider states that it verified
// it. Otherwise a person could sign in as somebody else by typing that person's
// address into the own profile. Tokens here are really signed and validated;
// only the network and the database are replaced.

import * as jose from 'jose';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';

const ISSUER = 'https://idp.bank.example';
const CLIENT_ID = 'ep-client-of-this-tenant';
const ORIGIN = 'https://login.emiliaprotocol.ai';
const ACS_URL = `${ORIGIN}/api/sso/saml/acs`;

type DirectoryRow = { id: string; tenant_id: string; user_name: string; external_id: string | null; active: boolean };
const PEOPLE: DirectoryRow[] = [
  { id: 'user-ada', tenant_id: 'tenant_1', user_name: 'ada@bank.example', external_id: 'idp-ada-1', active: true },
  { id: 'user-cfo', tenant_id: 'tenant_1', user_name: 'cfo@bank.example', external_id: 'idp-cfo-1', active: true },
  { id: 'user-left', tenant_id: 'tenant_1', user_name: 'left@bank.example', external_id: 'idp-left-1', active: false },
  { id: 'user-twin-1', tenant_id: 'tenant_1', user_name: 'twin1@bank.example', external_id: 'idp-twin', active: true },
  { id: 'user-twin-2', tenant_id: 'tenant_1', user_name: 'twin2@bank.example', external_id: 'idp-twin', active: true },
  { id: 'user-elsewhere', tenant_id: 'tenant_2', user_name: 'eve@other.example', external_id: 'idp-eve-1', active: true },
];

const world = vi.hoisted(() => ({
  idToken: '',
  jwks: { keys: [] as unknown[] },
  samlProfile: {} as Record<string, unknown>,
  directoryDown: false,
}));

/** The two tables a login touches, with the answers the real client gives. */
vi.mock('@/lib/write-guard', () => ({
  getGuardedClient: () => ({
    from(table: string) {
      const wanted: Array<[string, unknown]> = [];
      const query = {
        insert: async () => ({ error: null }),
        select: () => query,
        eq(column: string, value: unknown) { wanted.push([column, value]); return query; },
        async maybeSingle() {
          if (table !== 'scim_users') throw new Error(`unexpected table ${table}`);
          if (world.directoryDown) return { data: null, error: { code: '08006', message: 'connection failure' } };
          const rows = PEOPLE.filter((row) => wanted.every(([column, value]) => row[column as keyof DirectoryRow] === value));
          return rows.length > 1
            ? { data: null, error: { code: 'PGRST116', message: 'Results contain 2 rows' } }
            : { data: rows[0] || null, error: null };
        },
      };
      return query;
    },
  }),
}));
vi.mock('@/lib/sso/config', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/sso/config.js')>()),
  loadConnection: async () => ({
    connection: {
      oidc_issuer: ISSUER, oidc_client_id: CLIENT_ID, oidc_client_secret: 'secret',
      saml_idp_entry_point: `${ISSUER}/sso`, saml_idp_cert: 'fixture-cert',
    },
  }),
}));
vi.mock('@/lib/sso/url-policy', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/sso/url-policy.js')>()),
  validateSsoProviderUrl: async (url: string) => ({ valid: true, url }),
}));
vi.mock('../lib/sso/pinned-fetch.js', () => ({
  safePinnedFetch: async () => Response.json(world.jwks),
}));
vi.mock('@/lib/sso/oidc', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/sso/oidc.js')>()),
  discover: async () => ({ issuer: ISSUER, token_endpoint: `${ISSUER}/token`, jwks_uri: `${ISSUER}/jwks` }),
  assertSafeDiscoveryEndpoints: async () => ({ valid: true }),
  exchangeCode: async () => ({ id_token: world.idToken }),
}));
vi.mock('@/lib/sso/saml', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/sso/saml.js')>()),
  // The signature check has its own tests; this is what it hands on.
  buildSamlSp: () => ({ validatePostResponseAsync: async () => ({ profile: world.samlProfile }) }),
}));
vi.mock('@/lib/logger.js', () => ({
  logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

import { GET as oidcCallback } from '../app/api/sso/oidc/callback/route.js';
import { POST as samlAcs } from '../app/api/sso/saml/acs/route.js';
import { signState } from '../lib/sso/state.js';

let signingKey: CryptoKey;

beforeAll(async () => {
  const pair = await jose.generateKeyPair('RS256');
  signingKey = pair.privateKey as CryptoKey;
  world.jwks = { keys: [{ ...(await jose.exportJWK(pair.publicKey)), kid: 'idp-key', alg: 'RS256', use: 'sig' }] };
});

beforeEach(() => {
  world.directoryDown = false;
  vi.stubEnv('EP_PUBLIC_BASE_URL', '');
  vi.stubEnv('NEXT_PUBLIC_SITE_URL', '');
  vi.stubEnv('NEXT_PUBLIC_APP_URL', ORIGIN);
  vi.stubEnv('SSO_SESSION_SECRET', 'session-secret-of-this-test');
  vi.stubEnv('SSO_STATE_SECRET', 'state-secret-of-this-test');
});

afterEach(() => {
  vi.clearAllMocks();
  vi.unstubAllEnvs();
});

type Login = { status: number; body: any; session: jose.JWTPayload | null };

async function outcome(response: Response): Promise<Login> {
  const cookie = /ep_session=([^;]+)/.exec(response.headers.get('set-cookie') || '')?.[1];
  return { status: response.status, body: await response.json(), session: cookie ? jose.decodeJwt(cookie) : null };
}

async function oidcLogin(sub: string, claims: Record<string, unknown> = {}): Promise<Login> {
  world.idToken = await new jose.SignJWT({ nonce: 'nonce-1', ...claims })
    .setProtectedHeader({ alg: 'RS256', kid: 'idp-key' })
    .setIssuer(ISSUER).setAudience(CLIENT_ID).setSubject(sub).setIssuedAt().setExpirationTime('5m')
    .sign(signingKey);
  const cookie = signState({
    state: 'state-1', nonce: 'nonce-1', tenant: 'tenant_1', codeVerifier: 'verifier',
    redirectUri: `${ORIGIN}/api/sso/oidc/callback`,
  });
  return outcome(await oidcCallback(new NextRequest(
    `${ORIGIN}/api/sso/oidc/callback?code=code-1&state=state-1`,
    { headers: { cookie: `ep_sso_state=${cookie}` } },
  )));
}

async function samlLogin(profile: Record<string, unknown>): Promise<Login> {
  world.samlProfile = { issuer: ISSUER, ...profile };
  const relayState = signState({ tenant: 'tenant_1' });
  const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="${ACS_URL}">`
    + '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Subject>'
    + '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
    + `<saml:SubjectConfirmationData Recipient="${ACS_URL}"/></saml:SubjectConfirmation></saml:Subject></saml:Assertion></samlp:Response>`;
  return outcome(await samlAcs(new NextRequest(ACS_URL, {
    method: 'POST',
    headers: { cookie: `ep_saml_state=${relayState}`, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ SAMLResponse: Buffer.from(xml).toString('base64'), RelayState: relayState }).toString(),
  })));
}

function expectNotProvisioned(login: Login): void {
  expect(login.status).toBe(403);
  expect(login.body.type).toContain('sso_identity_not_provisioned');
  expect(login.session).toBeNull();
}

function expectUser(login: Login, userId: string): void {
  expect(login.status).toBe(200);
  expect(login.body.directory).toEqual({ matched: true, active: true, user_id: userId });
  expect(login.session?.directory).toEqual({ matched: true, active: true, user_id: userId });
}

describe('OpenID Connect: whose login is it', () => {
  it.each([
    ['says false', { email_verified: false }],
    ['says nothing', {}],
    ['says "true" as text', { email_verified: 'true' }],
    ['says 1', { email_verified: 1 }],
    ['says null', { email_verified: null }],
  ])('does not sign anybody in by address when the provider %s about it', async (_label, claims) => {
    expectNotProvisioned(await oidcLogin('idp-mallory-1', { email: 'cfo@bank.example', ...claims }));
  });

  it('keeps a known account its own user, whatever unverified address it names', async () => {
    const login = await oidcLogin('idp-ada-1', { email: 'cfo@bank.example', email_verified: false });
    expectUser(login, 'user-ada');
    // The address is not passed on as if it were known to be Ada's.
    expect(login.body.identity).toEqual({ subject: 'idp-ada-1' });
    expect(login.session).not.toHaveProperty('email');
  });

  it('signs in by an address the provider verified', async () => {
    const login = await oidcLogin('idp-not-in-the-directory', { email: 'Ada@Bank.example', email_verified: true });
    expectUser(login, 'user-ada');
    expect(login.body.identity).toEqual({ subject: 'idp-not-in-the-directory', email: 'Ada@Bank.example' });
    expect(login.session?.email).toBe('Ada@Bank.example');
  });

  it('signs in by the subject: the provisioned externalId or the userName', async () => {
    expectUser(await oidcLogin('idp-ada-1'), 'user-ada');
    expectUser(await oidcLogin('ada@bank.example'), 'user-ada');
    expectUser(await oidcLogin('idp-ada-1', { email: 'ada@bank.example', email_verified: true }), 'user-ada');
  });

  it('refuses a login whose subject and verified address are two different people', async () => {
    expectNotProvisioned(await oidcLogin('idp-ada-1', { email: 'cfo@bank.example', email_verified: true }));
  });

  it('refuses a subject that is not exactly one user of this tenant', async () => {
    expectNotProvisioned(await oidcLogin('idp-twin'));
    expectNotProvisioned(await oidcLogin('IDP-ADA-1'));
    expectNotProvisioned(await oidcLogin('idp-eve-1'));
    expectNotProvisioned(await oidcLogin('eve@other.example', { email: 'eve@other.example', email_verified: true }));
  });

  it('refuses a deactivated user however the login names them', async () => {
    expectNotProvisioned(await oidcLogin('idp-left-1'));
    expectNotProvisioned(await oidcLogin('left@bank.example'));
    expectNotProvisioned(await oidcLogin('idp-x', { email: 'left@bank.example', email_verified: true }));
  });

  it('refuses everybody while the directory cannot be read', async () => {
    world.directoryDown = true;
    expectNotProvisioned(await oidcLogin('idp-ada-1', { email: 'ada@bank.example', email_verified: true }));
  });
});

describe('SAML: whose login is it', () => {
  it('does not sign anybody in by the e-mail attribute', async () => {
    expectNotProvisioned(await samlLogin({ nameID: 'idp-mallory-1', email: 'cfo@bank.example' }));
    expectNotProvisioned(await samlLogin({ email: 'cfo@bank.example' }));
  });

  it('keeps a known account its own user, whatever address the attribute names', async () => {
    for (const nameID of ['idp-ada-1', 'ada@bank.example']) {
      const login = await samlLogin({ nameID, email: 'cfo@bank.example' });
      expectUser(login, 'user-ada');
      expect(login.body.identity).toEqual({ nameID });
      expect(login.session).not.toHaveProperty('email');
    }
  });

  it('signs in by the NameID: the userName or the provisioned externalId', async () => {
    const byName = await samlLogin({ nameID: 'Ada@Bank.example' });
    expectUser(byName, 'user-ada');
    expect(byName.session).toMatchObject({ sub: 'Ada@Bank.example', email: 'Ada@Bank.example' });
    const byId = await samlLogin({ nameID: 'idp-ada-1', email: 'ada@bank.example' });
    expectUser(byId, 'user-ada');
    expect(byId.session).toMatchObject({ sub: 'idp-ada-1', email: 'ada@bank.example' });
  });

  it('refuses a deactivated user, an ambiguous id, and an unreadable directory', async () => {
    expectNotProvisioned(await samlLogin({ nameID: 'left@bank.example' }));
    expectNotProvisioned(await samlLogin({ nameID: 'idp-left-1', email: 'ada@bank.example' }));
    expectNotProvisioned(await samlLogin({ nameID: 'idp-twin' }));
    world.directoryDown = true;
    expectNotProvisioned(await samlLogin({ nameID: 'ada@bank.example' }));
  });
});
