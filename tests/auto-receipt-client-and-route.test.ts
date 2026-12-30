// SPDX-License-Identifier: Apache-2.0
/**
 * Automatic receipts: the MCP server and the route it calls, together.
 *
 * The MCP server, the route, the authentication and the receipt writer are the
 * real ones. Only the network and the database are stand-ins: a request to
 * collector.example.test goes to the route, any other host fails, and the
 * database records what would have been written.
 *
 * Tested apart, each side passed while no credential at all could store an
 * automatic receipt, and the tool said they were on.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import YAML from 'yaml';

const COLLECTOR = 'https://collector.example.test';
const API_KEY = `ep_live_${'a1'.repeat(32)}`;
/** Its SHA-256, which is what the database holds. */
const API_KEY_HASH = 'c1bbc5cc1a5ae6d0bbffe57d0e842673c71cebdb5b76740912796f7030dfcf41';
const SECRET = 'c3'.repeat(64);
const OWN_ENTITY = { id: '11111111-1111-4111-8111-111111111111', entity_id: 'acme-mcp', status: 'active' };

const { handlers, writes } = vi.hoisted(() => ({
  handlers: new Map<string, (request: any) => Promise<any>>(),
  writes: [] as unknown[],
}));

vi.mock('@modelcontextprotocol/sdk/server/index.js', () => ({
  Server: vi.fn(function MockServer(this: any) {
    this.setRequestHandler = (schema: string, handler: any) => handlers.set(schema, handler);
    this.connect = vi.fn().mockResolvedValue(undefined);
  }),
}));
vi.mock('@modelcontextprotocol/sdk/server/stdio.js', () => ({
  StdioServerTransport: vi.fn(function MockTransport() {}),
}));
vi.mock('@modelcontextprotocol/sdk/types.js', () => ({
  CallToolRequestSchema: 'CallToolRequestSchema',
  ListToolsRequestSchema: 'ListToolsRequestSchema',
  ListResourcesRequestSchema: 'ListResourcesRequestSchema',
  ListResourceTemplatesRequestSchema: 'ListResourceTemplatesRequestSchema',
  ReadResourceRequestSchema: 'ReadResourceRequestSchema',
  ListPromptsRequestSchema: 'ListPromptsRequestSchema',
  GetPromptRequestSchema: 'GetPromptRequestSchema',
}));

vi.mock('@supabase/supabase-js', () => ({
  createClient: () => ({
    async rpc(name: string, args: any) {
      const known = name === 'resolve_authenticated_actor'
        && args.p_key_hash === API_KEY_HASH;
      return {
        data: known
          ? { entity: OWN_ENTITY, permissions: ['read', 'write'], auth_strength: 'password' }
          : { error: 'auth_failed', reason: 'key_not_found' },
        error: null,
      };
    },
    from(table: string) {
      let row: unknown = null;
      const query: any = {
        select: () => query,
        eq(column: string, value: string) {
          row = table === 'entities' && (OWN_ENTITY as any)[column] === value ? OWN_ENTITY : null;
          return query;
        },
        single: async () => (row ? { data: row, error: null } : { data: null, error: { code: 'PGRST116' } }),
        insert(value: unknown) { writes.push({ table, insert: value }); return query; },
        update(value: unknown) { writes.push({ table, update: value }); return query; },
        then: (resolve: any) => resolve({ data: null, error: null }),
      };
      return query;
    },
  }),
}));

import { POST as autoSubmit } from '@/app/api/receipts/auto-submit/route';
import { POST as setSetting } from '@/app/api/entities/[entityId]/auto-receipt/route';
import { AutoReceiptMiddleware } from '../mcp-server/auto-receipt.js';

let received: { path: string; headers: Headers; receipts?: any[] }[];
let log: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  received = [];
  writes.length = 0;
  log = vi.spyOn(console, 'warn').mockImplementation(() => {});
  vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', 'https://database.example.test');
  vi.stubEnv('SUPABASE_SERVICE_ROLE_KEY', 'test-only');
  vi.stubEnv('EP_AUTO_SUBMIT_SECRET', SECRET);
  vi.stubGlobal('fetch', async (input: string, init: RequestInit = {}) => {
    const request = new Request(input, init);
    const { origin, pathname: path } = new URL(input);
    if (origin !== COLLECTOR) throw new TypeError(`fetch failed: ${origin} is not part of this test`);
    received.push({ path, headers: request.headers, receipts: init.body ? JSON.parse(String(init.body)).receipts : undefined });
    return path === '/api/receipts/auto-submit' ? autoSubmit(request as any) : Response.json({ policies: [] });
  });
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** Start the MCP server as an operator would, and return its tool calls. */
async function startServer(env: { EP_API_KEY?: string; EP_AUTO_RECEIPT_KEY?: string; EP_AUTO_RECEIPT_OPT_IN?: string }) {
  vi.stubEnv('EP_BASE_URL', COLLECTOR);
  vi.stubEnv('EP_AUTO_RECEIPT_URL', COLLECTOR);
  vi.stubEnv('EP_AUTO_RECEIPT_ENTITY_ID', OWN_ENTITY.entity_id);
  for (const name of ['EP_API_KEY', 'EP_AUTO_RECEIPT_KEY', 'EP_AUTO_RECEIPT_OPT_IN'] as const) vi.stubEnv(name, env[name]);
  vi.resetModules();
  await import('../mcp-server/index.js');
  const call = handlers.get('CallToolRequestSchema')!;
  return (name: string, args: Record<string, unknown> = {}) => call({ params: { name, arguments: args } });
}
const turnOn = { enabled: true, entity_id: OWN_ENTITY.entity_id };
/** Let a receipt that was queued by a tool call go out, and its answer come back. */
const settle = () => new Promise((resolve) => { setTimeout(resolve, 20); });
const logged = () => log.mock.calls.map((line) => line.join(' ')).join('\n');

describe('turning automatic receipts on with a customer\'s API key', () => {
  it.each([
    ['as EP_API_KEY', { EP_API_KEY: API_KEY }],
    ['as EP_AUTO_RECEIPT_KEY', { EP_API_KEY: API_KEY, EP_AUTO_RECEIPT_KEY: API_KEY }],
    ['not set at all', {}],
  ])('returns a clear error and sends nothing: key %s', async (_case, env) => {
    const callTool = await startServer(env);

    const answer = await callTool('ep_configure_auto_receipt', turnOn);
    expect(answer.isError).toBe(true);
    expect(answer.content[0].text).toMatch(/^Error: Automatic receipts are off\. They are not available with an EMILIA API key/);

    expect((await callTool('ep_list_policies')).isError).toBeUndefined();
    await settle();
    expect(received.map(({ path }) => path)).toEqual(['/api/policies']);
    expect(writes).toEqual([]);
  });

  it('says so at startup when the configuration asks for them', async () => {
    const callTool = await startServer({ EP_API_KEY: API_KEY, EP_AUTO_RECEIPT_OPT_IN: 'true' });
    expect(logged()).toMatch(/Automatic receipts are off\. They are not available with an EMILIA API key/);

    await callTool('ep_list_policies');
    await settle();
    expect(received.map(({ path }) => path)).toEqual(['/api/policies']);
    expect(logged()).not.toContain(API_KEY);
  });
});

describe('turning automatic receipts on with the server\'s own secret', () => {
  it('stays refused, and the tool passes on why', async () => {
    const callTool = await startServer({ EP_AUTO_RECEIPT_KEY: SECRET });

    const answer = await callTool('ep_configure_auto_receipt', turnOn);
    expect(answer.isError).toBe(true);
    expect(answer.content[0].text).toMatch(/Automatic receipts are off\. collector\.example\.test answered HTTP 403: .*not a registered entity/);
    expect(received.map(({ receipts }) => receipts)).toEqual([[]]); // The question carries no receipt.

    await callTool('ep_list_policies');
    await settle();
    expect(received).toHaveLength(2);
    expect(writes).toEqual([]);
  });

  it('is told apart from a wrong secret', async () => {
    const callTool = await startServer({ EP_AUTO_RECEIPT_KEY: 'd4'.repeat(64) });
    const answer = await callTool('ep_configure_auto_receipt', turnOn);
    expect(answer.isError).toBe(true);
    expect(answer.content[0].text).toMatch(/answered HTTP 401: Invalid x-ep-auto-key credential/);
  });

  it('turns receipts off at the first refusal when the configuration asks for them', async () => {
    const callTool = await startServer({ EP_AUTO_RECEIPT_KEY: SECRET, EP_AUTO_RECEIPT_OPT_IN: 'true' });

    expect((await callTool('ep_list_policies')).isError).toBeUndefined();
    await settle();
    expect(received.at(-1)!.receipts).toHaveLength(1);
    expect(logged()).toMatch(/Automatic receipts are off\. collector\.example\.test answered HTTP 403: .*not a registered entity/);
    expect(logged()).not.toContain(SECRET);

    await callTool('ep_list_policies');
    await settle();
    expect(received.map(({ path }) => path)).toEqual(['/api/policies', '/api/receipts/auto-submit', '/api/policies']);
    expect(writes).toEqual([]);
  });
});

describe('the route, given what the client writes', () => {
  const draft = () => new AutoReceiptMiddleware({ entityId: OWN_ENTITY.entity_id })
    .generateReceiptDraft('ep_trust_profile', {}, 'ok', 5, null);
  const send = async (headers: Record<string, string>) => {
    const response = await fetch(`${COLLECTOR}/api/receipts/auto-submit`, {
      method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ receipts: [draft()] }),
    });
    return { status: response.status, body: await response.json() };
  };

  it('tells an installed older client that the header does not take its API key', async () => {
    const { status, body } = await send({ 'x-ep-auto-key': API_KEY });
    expect(status).toBe(401);
    expect(body.detail).toMatch(/does not take an API key/);
    expect(writes).toEqual([]);
  });

  it('refuses the same receipt sent as a Bearer token, because an entity cannot score itself', async () => {
    const { status, body } = await send({ authorization: `Bearer ${API_KEY}` });
    expect(status).toBe(422);
    expect(body).toMatchObject({ accepted: 0, rejected: 1 });
    expect(body.db_errors[0].reason).toBe('An entity cannot submit receipts for itself');
    expect(writes).toEqual([]);
  });

  it.each([
    ['another length', 'x'],
    ['the same length but not ASCII', `${'c3'.repeat(63)}c\u00e9`],
  ])('answers a wrong secret of %s with 401', async (_case, key) => {
    expect((await send({ 'x-ep-auto-key': key })).status).toBe(401);
  });
});

describe('the per-entity setting', () => {
  const { responses } = YAML.parse(readFileSync(resolve(import.meta.dirname, '../openapi.yaml'), 'utf8'))
    .paths['/api/entities/{entityId}/auto-receipt'].post;
  const set = async (body: unknown) => {
    const response = await setSetting(new Request(`${COLLECTOR}/api/entities/${OWN_ENTITY.entity_id}/auto-receipt`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${API_KEY}` },
      body: JSON.stringify(body),
    }) as any, { params: Promise.resolve({ entityId: OWN_ENTITY.entity_id }) });
    expect(Object.keys(responses)).toContain(String(response.status));
    return { status: response.status, body: await response.json() };
  };

  it('cannot be turned on, and says why', async () => {
    const { status, body } = await set({ enabled: true });
    expect(status).toBe(403);
    expect(body.type).toMatch(/\/automatic_receipts_unavailable$/);
    expect(body.detail).toMatch(/Automatic receipts are not available/);
    expect(writes).toEqual([]);
  });

  it('can still be turned off', async () => {
    const { status, body } = await set({ enabled: false });
    expect(status).toBe(200);
    expect(body.enabled).toBe(false);
    expect(writes).toMatchObject([{ table: 'entities', update: { auto_receipt_enabled: false } }]);
  });
});
