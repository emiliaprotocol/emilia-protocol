// SPDX-License-Identifier: Apache-2.0
/**
 * Stand-ins for Okta and Microsoft Entra ID. They check a client the way the
 * vendors document it: they fetch the public key from the address they were
 * given at setup, and verify the signature, issuer, subject, audience and
 * lifetime. They are not the real services. What the Okta one says about DPoP,
 * a missing permission and an unknown user was copied from a real Okta account.
 */
import crypto from 'node:crypto';
import { EmbeddedJWK, calculateJwkThumbprint, createLocalJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify } from 'jose';

export interface PretendPerson { id: string; login: string; name: string; status: string }
interface OktaApp { keyAddress: string; scopes: string[]; role: boolean; dpop: boolean }
interface EntraApp { issuer: string; subject: string; audience: string; consented: boolean }

export function pretendDirectories(getPublic: (url: string) => Promise<Response>) {
  const okta = new Map<string, { apps: Map<string, OktaApp>; people: PretendPerson[] }>();
  const entra = new Map<string, { apps: Map<string, EntraApp>; people: PretendPerson[] }>();
  const tokens = new Map<string, { at: string; allowed: boolean; key?: string }>();
  const seen = new Set<string>();
  const asked: string[] = [];
  const state = { fail: null as null | { match: RegExp; status: number; body?: unknown }, nonce: 'nonce-1' };

  const reply = (status: number, body: unknown, headers: Record<string, string> = {}) => ({
    ok: status >= 200 && status < 300, status, header: (name: string) => headers[name.toLowerCase()] ?? null, json: async () => structuredClone(body), text: async () => JSON.stringify(body),
  });
  const issue = (at: string, allowed: boolean, key?: string) => {
    const token = `tok_${tokens.size}`;
    tokens.set(token, { at, allowed, key });
    return reply(200, { token_type: key ? 'DPoP' : 'Bearer', expires_in: 3600, access_token: token });
  };
  /** Checks a DPoP proof as Okta does, and returns the thumbprint of its key. Okta wants the characters that may stand in a path as they are. */
  async function proven(proof: string, method: string, url: URL, more: Record<string, string>): Promise<string> {
    const { payload } = await jwtVerify(proof, EmbeddedJWK, { typ: 'dpop+jwt', algorithms: ['ES256'], maxTokenAge: '5m', requiredClaims: ['jti'] });
    const { jwk } = decodeProtectedHeader(proof);
    const expected = { htm: method, htu: `${url.origin}${url.pathname.replace(/%(40|2B|24|26|3D)/g, decodeURIComponent)}`, ...more };
    if ('d' in jwk! || seen.has(payload.jti as string) || Object.entries(expected).some(([name, value]) => payload[name] !== value)) throw new Error('bad proof');
    seen.add(payload.jti as string);
    return calculateJwkThumbprint(jwk!);
  }
  async function check(assertion: string, keyAddress: string, expected: { issuer: string; subject: string; audience: string }) {
    const keys = await (await getPublic(keyAddress)).json();
    if (keys.keys.some((key: any) => key.d)) throw new Error('a private key was published');
    const { payload } = await jwtVerify(assertion, createLocalJWKSet(keys), { ...expected, algorithms: ['RS256'], requiredClaims: ['exp', 'jti'] });
    if ((payload.exp as number) > Date.now() / 1000 + 3600 || seen.has(payload.jti as string)) throw new Error('bad lifetime or replay');
    seen.add(payload.jti as string);
  }

  async function fetch(input: string | URL, init: any = {}): Promise<any> {
    const url = new URL(String(input));
    asked.push(`${init.method ?? 'GET'} ${url.host}${url.pathname}`);
    if (state.fail?.match.test(url.href)) return reply(state.fail.status, state.fail.body ?? { error: 'x' });
    const form = new URLSearchParams(init.body ?? '');
    const token = tokens.get(String(init.headers?.authorization ?? '').replace(/^(Bearer|DPoP) /, ''));

    const company = okta.get(url.host);
    if (company && url.pathname === '/oauth2/v1/token') {
      const app = company.apps.get(form.get('client_id') ?? '');
      if (!app) return reply(401, { error: 'invalid_client', error_description: 'no such app' });
      const proof = init.headers?.dpop;
      if (app.dpop && !proof) return reply(400, { error: 'invalid_dpop_proof', error_description: 'The DPoP proof JWT header is missing.' });
      try {
        await check(form.get('client_assertion') ?? '', app.keyAddress, { issuer: form.get('client_id')!, subject: form.get('client_id')!, audience: url.href });
      } catch { return reply(401, { error: 'invalid_client', error_description: 'The client_assertion signature is invalid.' }); }
      let key: string | undefined;
      if (proof) {
        if ((decodeJwt(proof) as any).nonce !== state.nonce) return reply(400, { error: 'use_dpop_nonce', error_description: 'Authorization server requires nonce in DPoP proof.' }, { 'dpop-nonce': state.nonce });
        try { key = await proven(proof, 'POST', url, {}); } catch { return reply(400, { error: 'invalid_dpop_proof', error_description: 'bad' }); }
      }
      if (!app.scopes.includes(form.get('scope') ?? '')) return reply(400, { error: 'consent_required', error_description: 'You are not allowed any of the requested scopes.' });
      return issue(url.host, app.role, app.dpop ? key : undefined);
    }
    if (company && url.pathname.startsWith('/api/v1/users/')) {
      if (token?.at !== url.host) return reply(401, { errorCode: 'E0000011' });
      if (token.key) {
        const [scheme, value] = String(init.headers.authorization).split(' ');
        const ath = crypto.createHash('sha256').update(value).digest('base64url');
        const key = scheme === 'DPoP' && await proven(init.headers.dpop, 'GET', url, { ath }).catch(() => null);
        if (key !== token.key) return { ...reply(400, null), json: async () => { throw new SyntaxError('empty'); } };
      }
      const who = decodeURIComponent(url.pathname.slice('/api/v1/users/'.length));
      const person = company.people.find((p) => p.id === who || p.login.toLowerCase() === who.toLowerCase());
      if (!person) return reply(404, { errorCode: 'E0000007', errorSummary: `Not found: Resource not found: ${who} (User)` });
      if (!token.allowed) return reply(403, { errorCode: 'E0000006' });
      const [firstName, lastName] = person.name.split(' ');
      return reply(200, { id: person.id, status: person.status, profile: { login: person.login, email: person.login, firstName, lastName } });
    }

    const [, tenantId] = url.pathname.split('/');
    const tenant = url.host === 'login.microsoftonline.com' ? entra.get(tenantId) : undefined;
    if (tenant && url.pathname === `/${tenantId}/oauth2/v2.0/token`) {
      const app = tenant.apps.get(form.get('client_id') ?? '');
      if (!app) return reply(400, { error: 'unauthorized_client', error_description: 'AADSTS700016: Application not found' });
      try {
        const discovery = await (await getPublic(`${app.issuer}/.well-known/openid-configuration`)).json();
        if (discovery.issuer !== app.issuer) throw new Error('issuer mismatch');
        await check(form.get('client_assertion') ?? '', discovery.jwks_uri, { issuer: app.issuer, subject: app.subject, audience: app.audience });
      } catch { return reply(401, { error: 'invalid_client', error_description: 'AADSTS700213: No matching federated identity record found' }); }
      if (form.get('scope') !== 'https://graph.microsoft.com/.default') return reply(400, { error: 'invalid_scope' });
      return issue(tenantId, app.consented);
    }
    if (url.host === 'graph.microsoft.com' && url.pathname.startsWith('/v1.0/users/')) {
      const home = entra.get(token?.at ?? '');
      if (!home) return reply(401, { error: { code: 'InvalidAuthenticationToken' } });
      if (!token!.allowed) return reply(403, { error: { code: 'Authorization_RequestDenied' } });
      const who = decodeURIComponent(url.pathname.slice('/v1.0/users/'.length));
      const person = home.people.find((p) => p.id === who || p.login.toLowerCase() === who.toLowerCase());
      if (!person) return reply(404, { error: { code: 'Request_ResourceNotFound', message: 'does not exist' } });
      const all: Record<string, unknown> = { id: person.id, userPrincipalName: person.login, displayName: person.name,
        accountEnabled: person.status === 'ACTIVE', userType: person.status === 'GUEST' ? 'Guest' : 'Member' };
      if (person.status === 'GUEST') all.accountEnabled = true;
      return reply(200, Object.fromEntries((url.searchParams.get('$select') ?? '').split(',').map((k) => [k, all[k]])));
    }
    throw new Error(`nothing answers at ${url.href}`);
  }
  return { okta, entra, asked, state, fetch };
}
