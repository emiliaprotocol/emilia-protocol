// SPDX-License-Identifier: Apache-2.0
/**
 * Ask a company's own directory about one person: Okta or Microsoft Entra ID.
 *
 * No customer secret is stored. The company's administrator creates a read-only
 * app that trusts a key address belonging to one connection here, and nothing
 * else. We sign a short statement with that connection's key and exchange it for
 * a token, once per question. Removing the app ends our access at once.
 *
 *   Okta    private_key_jwt against the connection's JWKS, scope okta.users.read,
 *           with a DPoP proof, so that the token is no use to anyone else
 *   Entra   federated credential for the connection's issuer, User.Read.All
 *
 * Three outcomes. `enabled: true` and `enabled: false` need an unmistakable
 * statement from the directory. Everything else throws, and means "not known".
 */
import crypto from 'node:crypto';
import { SignJWT, calculateJwkThumbprint } from 'jose';
import { safePinnedFetch } from '../sso/pinned-fetch.js';

export type Provider = 'okta' | 'entra';
export interface DirectoryConnection {
  directory_id: string;
  provider: Provider;
  /** Okta: the company's okta.com host. Entra: the tenant id. */
  host: string;
  client_id: string;
  /** Unsealed PKCS#8 PEM. */
  signingKey: string;
}
export interface DirectoryPerson { id: string; login: string; name: string; enabled: boolean; at: number }
export type DirectoryFetch = typeof safePinnedFetch;

/** A setup mistake that the person connecting the directory can put right. */
export class DirectorySetupError extends Error {
  constructor(public readonly code: string, message: string) { super(message); this.name = 'DirectorySetupError'; }
}

const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const ENTRA_AUDIENCE = 'api://AzureADTokenExchange';
const GRAPH = 'https://graph.microsoft.com';
const GUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
// Okta's own domains only. A custom domain could be served by anyone, and every
// Okta company also has one of these.
const OKTA_HOST = /^[a-z0-9][a-z0-9-]{0,62}\.(okta|oktapreview|okta-emea|okta-gov)\.com$/;
const DEADLINE_MS = 4000; // For all requests together. The asking company waits five seconds.

export function normalizeHost(provider: Provider, value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const host = value.trim().toLowerCase().replace(/^https:\/\//, '').replace(/\/$/, '');
  return (provider === 'okta' ? OKTA_HOST : GUID).test(host) ? host : null;
}
export function normalizeClientId(provider: Provider, value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const id = provider === 'entra' ? value.trim().toLowerCase() : value.trim();
  return (provider === 'okta' ? /^[A-Za-z0-9]{10,64}$/ : GUID).test(id) ? id : null;
}

/** RS256, because it is the one algorithm both directories document. */
export async function newConnectionKey(): Promise<{ signingKey: string; publicJwk: Record<string, unknown> }> {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' }) as Record<string, any>;
  return {
    signingKey: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
    publicJwk: { ...jwk, alg: 'RS256', use: 'sig', kid: await calculateJwkThumbprint(jwk) },
  };
}

/** What the company's administrator types into Okta or Entra. */
export const connectionAddress = (base: string, directoryId: string) => {
  const issuer = `${base}/api/v1/standing/directories/${directoryId}`;
  return { issuer, jwksUri: `${issuer}/jwks`, subject: `directory:${directoryId}`, audience: ENTRA_AUDIENCE };
};

/** Proves, for one method and address, that we hold the key the token is tied to (RFC 9449). */
type Proof = (method: string, address: string, more?: Record<string, string>) => Promise<string>;
function newProof(): Proof {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' }) as any;
  return (method, address, more = {}) => new SignJWT({ htm: method, htu: address, ...more })
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk }).setJti(crypto.randomUUID()).setIssuedAt().sign(privateKey);
}
/**
 * The last nonce each Okta company gave us. Okta refuses a proof without one and
 * writes that refusal in the company's own log, so it is kept for the next question.
 */
const nonces = new Map<string, string>();

async function accessToken(connection: DirectoryConnection, base: string, fetch: DirectoryFetch, signal: AbortSignal, proof: Proof): Promise<{ token: string; type: 'bearer' | 'dpop' }> {
  const { provider, host, client_id: clientId } = connection;
  const okta = provider === 'okta';
  const endpoint = okta ? `https://${host}/oauth2/v1/token` : `https://login.microsoftonline.com/${host}/oauth2/v2.0/token`;
  const address = connectionAddress(base, connection.directory_id);
  const key = crypto.createPrivateKey(connection.signingKey);
  const kid = await calculateJwkThumbprint(crypto.createPublicKey(key).export({ format: 'jwk' }) as any);
  const seconds = Math.floor(Date.now() / 1000);
  const assertion = () => new SignJWT({})
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid })
    .setIssuer(okta ? clientId : address.issuer)
    .setSubject(okta ? clientId : address.subject)
    .setAudience(okta ? endpoint : address.audience)
    .setJti(crypto.randomUUID()).setIssuedAt(seconds).setExpirationTime(seconds + 300)
    .sign(key);
  const ask = async (nonce?: string) => fetch(endpoint, {
    method: 'POST', signal,
    headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded', ...(okta ? { dpop: await proof('POST', endpoint, nonce ? { nonce } : {}) } : {}) },
    body: new URLSearchParams({
      grant_type: 'client_credentials', client_id: clientId,
      scope: okta ? 'okta.users.read' : `${GRAPH}/.default`,
      client_assertion_type: ASSERTION_TYPE, client_assertion: await assertion(),
    }).toString(),
  });
  let response = await ask(nonces.get(host));
  let body = await response.json().catch(() => null);
  if (okta && body?.error === 'use_dpop_nonce') {
    const nonce = response.header('dpop-nonce');
    if (!nonce) throw new Error('directory asked for a nonce and gave none');
    if (nonces.size >= 1000) nonces.clear();
    nonces.set(host, nonce);
    response = await ask(nonce);
    body = await response.json().catch(() => null);
  }
  const type = String(body?.token_type).toLowerCase();
  if (response.status === 200 && typeof body?.access_token === 'string' && (type === 'bearer' || (okta && type === 'dpop'))) {
    return { token: body.access_token, type: type as 'bearer' | 'dpop' };
  }
  throw setupProblem(okta, response.status, body);
}

/** Names the step to redo. Never repeats the directory's own text. */
function setupProblem(okta: boolean, status: number, body: any): Error {
  const error = String(body?.error ?? '');
  const detail = String(body?.error_description ?? '');
  if (status === 429 || status >= 500 || status < 400) return new Error(`directory token request answered ${status}`);
  if (okta) {
    if (/dpop/i.test(error)) return new Error(`directory refused our proof: ${error}`);
    // Okta says the first. The second is what the standard calls it.
    if (error === 'consent_required' || error === 'invalid_scope') return new DirectorySetupError('okta_scope', 'In the Okta app, open "Okta API Scopes" and grant okta.users.read.');
    return new DirectorySetupError('okta_client', 'Okta did not accept the app. Check the client ID, that the app uses the public key address shown here, and that Client authentication is set to Public key / Private key.');
  }
  if (/AADSTS7002\d+|AADSTS700016/.test(detail)) return new DirectorySetupError('entra_credential', 'Microsoft did not accept the app. Check the application ID and that the federated credential matches the three values shown here. A new credential can take a few minutes to work.');
  return new DirectorySetupError('entra_client', 'Microsoft did not accept the app. Check the directory ID and application ID.');
}

/**
 * Look one person up, by email when naming them and by permanent id afterwards.
 * Returns null only when the directory says, in its own error format, that no
 * such person exists.
 */
export async function lookUpPerson(
  connection: DirectoryConnection, who: string, base: string, fetch: DirectoryFetch = safePinnedFetch,
): Promise<DirectoryPerson | null> {
  const signal = AbortSignal.timeout(DEADLINE_MS);
  const proof = newProof();
  const { token, type } = await accessToken(connection, base, fetch, signal, proof);
  const okta = connection.provider === 'okta';
  const at = Date.now(); // Before asking, so the answer is never made to look fresher than it is.
  // Okta refuses a proof whose address says %40 where a path may say @.
  const address = okta
    ? `https://${connection.host}/api/v1/users/${encodeURIComponent(who).replace(/%(40|2B|24|26|3D)/g, decodeURIComponent)}`
    : `${GRAPH}/v1.0/users/${encodeURIComponent(who)}?$select=id,userPrincipalName,displayName,accountEnabled,userType`;
  const response = await fetch(address, { signal, headers: { accept: 'application/json', ...(type === 'dpop'
    ? { authorization: `DPoP ${token}`, dpop: await proof('GET', address, { ath: crypto.createHash('sha256').update(token).digest('base64url') }) }
    : { authorization: `Bearer ${token}` }) } });
  const body = await response.json().catch(() => null);

  const code = okta ? body?.errorCode : body?.error?.code;
  if (response.status === 404 && code === (okta ? 'E0000007' : 'Request_ResourceNotFound')) return null;
  if (response.status === 403 || response.status === 401) {
    throw okta
      ? new DirectorySetupError('okta_role', 'Okta accepted the app but not the question. Give the app the "Read-only Administrator" role.')
      : new DirectorySetupError('entra_permission', 'Microsoft accepted the app but not the question. Add the application permission User.Read.All and grant admin consent.');
  }
  if (response.status !== 200) throw new Error(`directory answered ${response.status}`);

  const [id, login] = okta ? [body?.id, body?.profile?.login] : [body?.id, body?.userPrincipalName];
  if (typeof id !== 'string' || !id || typeof login !== 'string' || !login) throw new Error('directory answer is incomplete');
  return { id, login: login.toLowerCase(), name: okta ? oktaName(body.profile) : text(body.displayName), enabled: okta ? oktaEnabled(body.status) : entraEnabled(body), at };
}

const text = (value: unknown): string => (typeof value === 'string' ? value.trim().slice(0, 200) : '');
const oktaName = (profile: any): string => `${text(profile.firstName)} ${text(profile.lastName)}`.trim();

function oktaEnabled(status: unknown): boolean {
  if (status === 'ACTIVE') return true;
  if (status === 'SUSPENDED' || status === 'DEPROVISIONED') return false;
  // Locked out, resetting a password, not started yet: the person may well
  // still work there, and may well not be the one using the account.
  throw new DirectorySetupError('okta_person_not_ready', 'In Okta, this person has not finished setting up their account, is locked out or needs a new password. Try again once they can sign in.');
}
function entraEnabled(body: any): boolean {
  if (typeof body.accountEnabled !== 'boolean') throw new Error('directory answer is incomplete');
  return body.accountEnabled && body.userType !== 'Guest';
}
