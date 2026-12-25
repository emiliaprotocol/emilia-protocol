// SPDX-License-Identifier: Apache-2.0
/**
 * Standing: may this person, or an agent acting for them, still act for that
 * company right now?
 *
 * An approval shows what somebody agreed to. It cannot show that they still
 * work there. A company on the other side of a deal has no way to find out by
 * itself, so it asks here, at the moment it is about to act.
 *
 * The question is OAuth 2.0 Token Introspection (RFC 7662) and the signed
 * answer is RFC 9701. The "token" is a handle: a random value issued for one
 * asking company, one person or agent and one kind of action. Nobody else can
 * use it, so the service does not reveal who works where.
 *
 * Three outcomes, never two:
 *   active: true   the authority is in force and the directory confirmed it
 *   active: false  it is not, for any reason; the reason is not disclosed
 *   HTTP 503       could not find out; the asking company must not act
 */
import crypto from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import { evaluateAuthorityVerdict, normalizeAuthorityRecord } from './resolver.js';
import type { AuthorityStore } from './store.js';

const MEDIA_TYPE = 'application/token-introspection+jwt';
const JWT_TYPE = 'token-introspection+jwt';
const MAX_CHAIN = 9; // The resolver allows a grant and eight ancestors.
const CLOCK_SKEW_SECONDS = 5;

export interface StandingHandle {
  /** The only company that may ask with this handle. */
  audience: string;
  organization_id: string;
  /** The exact grant this handle stands for. A later grant needs a new handle. */
  authority_id: string;
  action_type: string;
  /** The company it is about, as the asking company knows it. Named in the answer. */
  company?: string;
  /** How the asking company knows the person. Different for each audience. */
  subject: string;
  /** How the asking company knows the agent. Required for an agent's grant. */
  actor?: string | null;
  revoked_at?: string | null;
}

export interface HandleStore {
  /** Looked up by SHA-256, so a leaked table does not leak working handles. */
  find(handleHash: string): Promise<StandingHandle | null>;
}

export interface CompanyDirectory {
  /**
   * What the company's own directory says about one person. `at` is when the
   * directory itself last said so, in milliseconds, not when a copy was read.
   * Throw if there is no answer.
   */
  confirm(organizationId: string, subjectRef: string): Promise<{ enabled: boolean; at: number }>;
}

export type StandingAnswer =
  | { outcome: 'active'; claims: Record<string, unknown> }
  | { outcome: 'inactive' }
  | { outcome: 'unavailable' };

const INACTIVE = Object.freeze({ outcome: 'inactive' as const });
const UNAVAILABLE = Object.freeze({ outcome: 'unavailable' as const });

export function newStandingHandle(): { handle: string; handleHash: string } {
  const handle = crypto.randomBytes(32).toString('base64url');
  return { handle, handleHash: standingHandleHash(handle) };
}

export function standingHandleHash(handle: string): string {
  return `sha256:${crypto.createHash('sha256').update(handle, 'utf8').digest('hex')}`;
}

type Registry =
  | { ok: true; people: string[]; validTo: number | null }
  | { ok: false; answer: StandingAnswer };

/** The registry half: is the grant in force, and which people does it rest on? */
async function readRegistry(handle: StandingHandle, store: AuthorityStore, at: number): Promise<Registry> {
  const no = (answer: StandingAnswer): Registry => ({ ok: false, answer });
  let context;
  try {
    context = await store.resolveContext({ organization_id: handle.organization_id });
  } catch {
    return no(UNAVAILABLE);
  }
  if (context.unavailable || !context.snapshot || !context.resolveParent) return no(UNAVAILABLE);

  const record = normalizeAuthorityRecord(context.resolveParent(handle.authority_id));
  if (!record) return no(UNAVAILABLE); // A handle always points at a grant, so something was not read.
  const verdict = evaluateAuthorityVerdict({ ...context, record }, {
    organization_id: handle.organization_id,
    principal_id: record.subject_ref,
    action_type: handle.action_type,
    issued_at: new Date(at).toISOString(),
  });
  if (verdict.verdict === 'registry_unavailable') return no(UNAVAILABLE);
  if (verdict.authorized !== true) return no(INACTIVE);
  // The resolver reads a missing scope as "any action". Another company is
  // relying on this answer, so here the grant has to name the action.
  if (!Array.isArray(record.action_scopes)) return no(INACTIVE);

  // Everyone the grant rests on, nearest first. An agent has no work account of
  // its own, so it has standing only while the people behind it do.
  const people: string[] = [];
  let validTo: number | null = null;
  let current = record;
  for (let depth = 0; current && depth < MAX_CHAIN; depth += 1) {
    if (current.subject_type === 'human_approver') people.push(current.subject_ref);
    if (current.valid_to) validTo = Math.min(validTo ?? Infinity, Date.parse(current.valid_to));
    current = current.delegation_parent
      ? normalizeAuthorityRecord(context.resolveParent(current.delegation_parent))
      : null;
  }
  const isAgent = record.subject_type !== 'human_approver';
  if (people.length === 0 || isAgent !== Boolean(handle.actor)) return no(INACTIVE);
  return { ok: true, people, validTo };
}

export interface AnswerStandingInput {
  handle: string;
  /** The authenticated company that is asking. */
  clientId: string;
  handles: HandleStore;
  store: AuthorityStore;
  directory: CompanyDirectory;
  issuer: string;
  now?: () => number;
  ttlSeconds?: number;
}

export async function answerStanding({
  handle, clientId, handles, store, directory, issuer, now = Date.now, ttlSeconds = 30,
}: AnswerStandingInput): Promise<StandingAnswer> {
  const handleHash = standingHandleHash(handle);
  const lookup = async (): Promise<StandingHandle | null> => {
    const found = await handles.find(handleHash);
    return found && found.audience === clientId && !found.revoked_at ? found : null;
  };
  try {
    const known = await lookup();
    if (!known) return INACTIVE;
    const before = await readRegistry(known, store, now());
    if (!before.ok) return before.answer;

    const confirmations = await Promise.all(
      before.people.map((person) => directory.confirm(known.organization_id, person)),
    );
    if (confirmations.some((c) => typeof c?.enabled !== 'boolean' || !Number.isFinite(c.at))) return UNAVAILABLE;
    if (confirmations.some((c) => !c.enabled)) return INACTIVE;

    // Authority can end while the directory is being asked, so read it again.
    if (!(await lookup())) return INACTIVE;
    const at = now();
    const after = await readRegistry(known, store, at);
    if (!after.ok) return after.answer;
    if (after.people.some((person) => !before.people.includes(person))) return UNAVAILABLE;

    const iat = Math.floor(at / 1000);
    const expiry = Math.min(iat + ttlSeconds, after.validTo === null ? Infinity : Math.floor(after.validTo / 1000));
    return {
      outcome: 'active',
      claims: {
        active: true,
        iss: issuer,
        aud: clientId,
        sub: known.subject,
        ...(known.company ? { company: known.company } : {}),
        // `iss` says whose name for the agent this is (draft-ietf-oauth-actor-profile, Section 3.4).
        ...(known.actor ? { act: { iss: issuer, sub: known.actor } } : {}),
        scope: known.action_type,
        iat,
        exp: expiry,
        // When the company itself last confirmed this, not when we were asked.
        confirmed_at: Math.floor(Math.min(at, ...confirmations.map((c) => c.at)) / 1000),
      },
    };
  } catch {
    return UNAVAILABLE;
  }
}

export interface StandingSigner {
  issuer: string;
  key: crypto.KeyObject;
  kid: string;
  alg: 'ES256' | 'EdDSA';
}

export interface StandingEndpoint extends Omit<AnswerStandingInput, 'handle' | 'clientId' | 'issuer'> {
  signer: StandingSigner;
  /** RFC 7662 requires the caller to be authenticated. Return its id, or null. */
  authenticate(request: Request): Promise<string | null>;
}

const reply = (status: number, body: string, type: string): Response => new Response(body, {
  status, headers: { 'content-type': type, 'cache-control': 'no-store' },
});
const problem = (status: number, error: string): Response => reply(status, JSON.stringify({ error }), 'application/json');

/** The introspection endpoint, on Web Request and Response so any host can mount it. */
export async function handleStandingRequest(request: Request, endpoint: StandingEndpoint): Promise<Response> {
  if (request.method !== 'POST') return problem(405, 'method_not_allowed');
  const clientId = await endpoint.authenticate(request).catch(() => null);
  if (!clientId) return problem(401, 'invalid_client');
  if (!(request.headers.get('content-type') ?? '').startsWith('application/x-www-form-urlencoded')) {
    return problem(400, 'invalid_request');
  }
  const tokens = new URLSearchParams(await request.text()).getAll('token');
  if (tokens.length !== 1 || tokens[0].length === 0 || tokens[0].length > 256) return problem(400, 'invalid_request');

  const { signer } = endpoint;
  const answer = await answerStanding({ ...endpoint, handle: tokens[0], clientId, issuer: signer.issuer });
  if (answer.outcome === 'unavailable') return problem(503, 'temporarily_unavailable');
  const introspection = answer.outcome === 'active' ? answer.claims : { active: false };
  const jwt = await new SignJWT({ token_introspection: introspection })
    .setProtectedHeader({ typ: JWT_TYPE, alg: signer.alg, kid: signer.kid })
    .setIssuer(signer.issuer)
    .setAudience(clientId)
    .setIssuedAt(Math.floor((endpoint.now ?? Date.now)() / 1000))
    .sign(signer.key);
  return reply(200, jwt, MEDIA_TYPE);
}

export type Standing = 'may_act' | 'may_not_act' | 'unknown';

export interface AskStandingInput {
  /** Pinned when the counterparty was enrolled. Never taken from the answer. */
  endpoint: string;
  issuer: string;
  key: crypto.KeyObject;
  alg: 'ES256' | 'EdDSA';
  clientId: string;
  handle: string;
  /** Give `company` from your own supplier record, so a handle filed under the wrong supplier is refused. */
  expected: { company?: string; subject: string; actor?: string | null; action_type: string };
  /** How old the company's own confirmation may be for this kind of action. */
  maxAgeSeconds: number;
  authorization: string;
  fetch?: typeof globalThis.fetch;
  now?: () => number;
  timeoutMs?: number;
}

/**
 * The asking company's side. `may_act` needs a valid signed answer about the
 * expected person or agent that is recent enough. Everything that is not a
 * definite answer is `unknown`, and `unknown` never permits the action.
 */
export async function askStanding({
  endpoint, issuer, key, alg, clientId, handle, expected, maxAgeSeconds, authorization,
  fetch = globalThis.fetch, now = Date.now, timeoutMs = 5000,
}: AskStandingInput): Promise<{ standing: Standing; evidence: string | null }> {
  const unknown = { standing: 'unknown' as const, evidence: null };
  try {
    const askedAt = Math.floor(now() / 1000);
    const response = await fetch(endpoint, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { authorization, accept: MEDIA_TYPE, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: handle }).toString(),
    });
    if (response.status !== 200 || response.headers.get('content-type')?.split(';')[0].trim() !== MEDIA_TYPE) return unknown;
    const evidence = await response.text();
    const { payload } = await jwtVerify(evidence, key, {
      issuer, audience: clientId, typ: JWT_TYPE, algorithms: [alg],
      currentDate: new Date(now()), clockTolerance: CLOCK_SKEW_SECONDS, requiredClaims: ['iat'],
    });
    if ((payload.iat as number) < askedAt - CLOCK_SKEW_SECONDS) return unknown; // An old answer, replayed.
    const said = payload.token_introspection as Record<string, any> | undefined;
    if (said?.active === false) return { standing: 'may_not_act', evidence };
    if (said?.active !== true) return unknown;

    const at = Math.floor(now() / 1000);
    const matches = said.iss === issuer && said.aud === clientId
      && (expected.company === undefined || said.company === expected.company)
      && said.sub === expected.subject
      // Any sign of an agent we did not expect is a mismatch, even an empty one.
      && (expected.actor ? said.act?.sub === expected.actor && said.act.iss === issuer : said.act === undefined)
      && said.scope === expected.action_type;
    const recent = Number.isSafeInteger(said.exp) && at < said.exp
      && Number.isSafeInteger(said.confirmed_at)
      && said.confirmed_at <= at + CLOCK_SKEW_SECONDS
      && said.confirmed_at >= askedAt - maxAgeSeconds;
    return matches && recent ? { standing: 'may_act', evidence } : unknown;
  } catch {
    return unknown;
  }
}
