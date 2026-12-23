// SPDX-License-Identifier: Apache-2.0
import crypto from 'node:crypto';
import { SignJWT, decodeJwt, decodeProtectedHeader } from 'jose';
import { beforeEach, describe, expect, it } from 'vitest';
import { snapshotStore } from '../lib/authority/store.js';
import { askStanding, handleStandingRequest, newStandingHandle } from '../lib/authority/standing.js';

const NOW = Date.parse('2027-01-11T09:00:00Z');
const T = NOW / 1000;
const ISSUER = 'https://authority.example';
const BUYER = 'https://acme.example';
const ACTION = 'supplier.bank_account.change';
const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

let registry: any;
let directory: Record<string, { enabled: boolean; at: number }>;
let handles: Map<string, any>;
let handle: string;
let reads: number;

function issue(over: Record<string, unknown> = {}): string {
  const made = newStandingHandle();
  handles.set(made.handleHash, { audience: BUYER, organization_id: 'northwind', authority_id: 'dana', action_type: ACTION, subject: 'approver-1', ...over });
  return made.handle;
}
const endpoint = () => ({
  signer: { issuer: ISSUER, key: privateKey, kid: 'k1', alg: 'ES256' as const }, now: () => NOW,
  authenticate: async (r: Request) => ({ 'Bearer acme': BUYER, 'Bearer other': 'https://other.example' } as Record<string, string>)[r.headers.get('authorization') ?? ''] ?? null,
  handles: { find: async (hash: string) => handles.get(hash) ?? null },
  store: { resolveContext: async (input: any) => { reads += 1; return snapshotStore(registry).resolveContext(input); } },
  directory: { confirm: async (_org: string, person: string) => { if (!directory[person]) throw new Error('unknown'); return directory[person]; } },
});
const post = (token: string | null, { as = 'Bearer acme', method = 'POST', type = 'application/x-www-form-urlencoded', body = undefined as string | undefined } = {}) => (
  handleStandingRequest(new Request(`${ISSUER}/introspect`, { method, headers: { authorization: as, 'content-type': type },
    ...(method === 'POST' ? { body: body ?? new URLSearchParams({ token: token ?? '' }).toString() } : {}) }), endpoint() as any));
const answerOf = async (response: Response) => decodeJwt(await response.text()).token_introspection as any;

const grant = (id: string, over: Record<string, unknown> = {}) => ({ authority_id: id, organization_id: 'northwind', subject_type: 'human_approver',
  subject_ref: `${id}@northwind.example`, role: 'controller', assurance_class: 'A', status: 'active', valid_from: '2026-01-01T00:00:00Z', action_scopes: [ACTION], ...over });

beforeEach(() => {
  reads = 0;
  handles = new Map();
  registry = { epoch: 1, entries: [grant('dana'), grant('agent', { subject_type: 'agent', subject_ref: 'agent-7', delegation_parent: 'dana' })] };
  directory = { 'dana@northwind.example': { enabled: true, at: NOW } };
  handle = issue();
});

describe('the answer', () => {
  it('is a signed RFC 9701 response with only what the asking company needs', async () => {
    const response = await post(handle);
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toBe('application/token-introspection+jwt');
    expect(response.headers.get('cache-control')).toBe('no-store');
    const jwt = await response.text();
    expect(decodeProtectedHeader(jwt)).toEqual({ typ: 'token-introspection+jwt', alg: 'ES256', kid: 'k1' });
    expect(decodeJwt(jwt)).toEqual({ iss: ISSUER, aud: BUYER, iat: T, token_introspection: {
      active: true, iss: ISSUER, aud: BUYER, sub: 'approver-1', scope: ACTION, iat: T, exp: T + 30, confirmed_at: T } });
    expect(jwt.includes('northwind')).toBe(false);
  });

  it('names the agent and the person it acts for', async () => {
    const answer = await answerOf(await post(issue({ authority_id: 'agent', actor: 'agent-7' })));
    expect(answer).toMatchObject({ active: true, sub: 'approver-1', act: { iss: ISSUER, sub: 'agent-7' } });
  });

  it('gives the same bare no for every reason', async () => {
    const no = async (h: string, as?: string) => expect(await answerOf(await post(h, { as }))).toEqual({ active: false });
    await no(newStandingHandle().handle); // never issued
    await no(handle, 'Bearer other'); // issued to another company
    await no(issue({ revoked_at: '2027-01-01T00:00:00Z' }));
    await no(issue({ action_type: 'supplier.delete' }));
    await no(issue({ organization_id: 'elsewhere' }));
    await no(issue({ authority_id: 'agent' })); // an agent must be named as one
    await no(issue({ actor: 'agent-7' })); // and a person must not
    directory['dana@northwind.example'].enabled = false;
    await no(handle);
    await no(issue({ authority_id: 'agent', actor: 'agent-7' }));
  });

  it('refuses ended, expired, unscoped and person-less grants', async () => {
    for (const over of [{ status: 'revoked', revoked_at: '2027-01-02T00:00:00Z' }, { valid_to: '2027-01-02T00:00:00Z' }, { action_scopes: null }]) {
      registry.entries[0] = grant('dana', over);
      expect(await answerOf(await post(handle))).toEqual({ active: false });
    }
    registry.entries = [grant('bot', { subject_type: 'agent', subject_ref: 'agent-9' })];
    expect(await answerOf(await post(issue({ authority_id: 'bot', actor: 'agent-9' })))).toEqual({ active: false });
  });

  it('does not outlive the grant, and reports the oldest confirmation in the chain', async () => {
    registry.entries[0] = grant('dana', { valid_to: new Date(NOW + 10_000).toISOString(), delegation_parent: 'sam' });
    registry.entries.push(grant('sam'));
    directory['sam@northwind.example'] = { enabled: true, at: NOW - 40_000 };
    expect(await answerOf(await post(handle))).toMatchObject({ active: true, exp: T + 10, confirmed_at: T - 40 });
    directory['sam@northwind.example'].enabled = false;
    expect(await answerOf(await post(handle))).toEqual({ active: false });
  });

  it('reads the registry again after asking the directory', async () => {
    await post(handle);
    expect(reads).toBe(2);
  });

  it('notices a handle withdrawn while the directory is being asked', async () => {
    const ask = endpoint();
    ask.directory.confirm = async () => { for (const h of handles.values()) h.revoked_at = 'now'; return { enabled: true, at: NOW }; };
    const response = await handleStandingRequest(new Request(`${ISSUER}/introspect`, { method: 'POST',
      headers: { authorization: 'Bearer acme', 'content-type': 'application/x-www-form-urlencoded' }, body: `token=${handle}` }), ask as any);
    expect(await answerOf(response)).toEqual({ active: false });
  });

  it('says 503 when it cannot find out', async () => {
    directory = {};
    expect((await post(handle)).status).toBe(503);
    directory = { 'dana@northwind.example': { enabled: 'yes' as any, at: NOW } };
    expect((await post(handle)).status).toBe(503);
    directory = { 'dana@northwind.example': { enabled: true, at: Number.NaN } };
    expect((await post(handle)).status).toBe(503);
  });

  it('says 503, not no, when the grant behind a handle was not read', async () => {
    registry.entries = registry.entries.filter((entry: any) => entry.authority_id !== 'dana');
    expect((await post(handle)).status).toBe(503);
  });

  it('names the company only when the handle does', async () => {
    expect(await answerOf(await post(issue({ company: 'northwind.example' })))).toMatchObject({ active: true, company: 'northwind.example' });
  });

  it('rejects malformed and unauthenticated questions', async () => {
    expect((await post(handle, { as: 'Bearer nobody' })).status).toBe(401);
    expect((await post(handle, { method: 'GET' })).status).toBe(405);
    expect((await post(handle, { type: 'application/json' })).status).toBe(400);
    expect((await post(handle, { body: '' })).status).toBe(400);
    expect((await post(handle, { body: `token=${handle}&token=${handle}` })).status).toBe(400);
  });
});

describe('the asking company', () => {
  const claims = (over = {}) => ({ active: true, iss: ISSUER, aud: BUYER, sub: 'approver-1', scope: ACTION, iat: T, exp: T + 30, confirmed_at: T, ...over });
  const signed = (inner: unknown, { iss = ISSUER, aud = BUYER, iat = T, typ = 'token-introspection+jwt', key = privateKey } = {}) => (
    new SignJWT({ token_introspection: inner } as any).setProtectedHeader({ alg: 'ES256', typ, kid: 'k1' }).setIssuer(iss).setAudience(aud).setIssuedAt(iat).sign(key));
  const ask = async (body: string | Promise<string>, over: Record<string, unknown> = {}, { status = 200, type = 'application/token-introspection+jwt' } = {}) => {
    const text = await body;
    return (await askStanding({ endpoint: `${ISSUER}/introspect`, issuer: ISSUER, key: publicKey, alg: 'ES256', clientId: BUYER, handle: 'h',
      expected: { subject: 'approver-1', action_type: ACTION }, maxAgeSeconds: 60, authorization: 'Bearer acme', now: () => NOW,
      fetch: (async () => new Response(text, { status, headers: { 'content-type': type } })) as any, ...over })).standing;
  };

  const agentExpected = { subject: 'approver-1', actor: 'agent-7', action_type: ACTION };

  it('acts on a good answer and stops on a no', async () => {
    expect(await ask(signed(claims()))).toBe('may_act');
    expect(await ask(signed(claims({ confirmed_at: T - 60 })))).toBe('may_act');
    expect(await ask(signed({ active: false }))).toBe('may_not_act');
    expect(await ask(signed(claims({ act: { iss: ISSUER, sub: 'agent-7' } })), { expected: agentExpected })).toBe('may_act');
  });

  it('treats everything else as unknown', async () => {
    const stranger = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    const bad: [string, Promise<string> | string, any?, any?][] = [
      ['wrong key', signed(claims(), { key: stranger })],
      ['a no from the wrong key', signed({ active: false }, { key: stranger })],
      ['wrong issuer', signed(claims(), { iss: 'https://evil.example' })],
      ['for another company', signed(claims(), { aud: 'https://other.example' })],
      ['wrong type', signed(claims(), { typ: 'JWT' })],
      ['old answer replayed', signed(claims(), { iat: T - 6 })],
      ['another person', signed(claims({ sub: 'approver-2' }))],
      ['an agent we did not expect', signed(claims({ act: { iss: ISSUER, sub: 'agent-7' } }))],
      ['an empty agent marker', signed(claims({ act: {} }))],
      ['a null agent marker', signed(claims({ act: null }))],
      ['no agent where one was expected', signed(claims()), { expected: agentExpected }],
      ['another agent', signed(claims({ act: { iss: ISSUER, sub: 'agent-8' } })), { expected: agentExpected }],
      ['an agent named by nobody', signed(claims({ act: { sub: 'agent-7' } })), { expected: agentExpected }],
      ['an agent named by somebody else', signed(claims({ act: { iss: 'https://other.example', sub: 'agent-7' } })), { expected: agentExpected }],
      ['another action', signed(claims({ scope: 'supplier.delete' }))],
      ['inner answer for another company', signed(claims({ aud: 'https://other.example' }))],
      ['expired', signed(claims({ exp: T }))],
      ['stale confirmation', signed(claims({ confirmed_at: T - 61 }))],
      ['confirmation from the future', signed(claims({ confirmed_at: T + 6 }))],
      ['no confirmation time', signed(claims({ confirmed_at: undefined }))],
      ['text instead of true', signed(claims({ active: 'true' }))],
      ['no answer inside', signed(undefined)],
      ['unsigned JSON', JSON.stringify(claims()), {}, { type: 'application/json' }],
      ['error status', signed(claims()), {}, { status: 503 }],
    ];
    for (const [name, body, over, response] of bad) expect(await ask(body, over, response), name).toBe('unknown');
    expect(await ask('', { fetch: async () => { throw new Error('down'); } })).toBe('unknown');
  });
});
