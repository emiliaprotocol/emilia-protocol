// SPDX-License-Identifier: Apache-2.0
//
// The published examples that name the hosted approval flow, run as they are written: a
// service answers 428, the agent hands that answer to the REAL hosted route, a person
// approves with a passkey, and the receipt opens the route. Only the database is stood in
// for. The fields these examples ask for are compared with what the hosted service signs,
// so that neither side can change alone.

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { cpSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createMemoryDatabase, decideWithPasskey, enrollApprover, type Approver, type MemoryDatabase,
} from './helpers/guard-approval-world.js';
import { block, read, ROOT, runExample, snippet } from './helpers/published-examples.js';

const world = vi.hoisted(() => ({ db: null as any }));
vi.mock('@/lib/write-guard', () => ({ getGuardedClient: () => world.db.client }));
vi.mock('@/lib/supabase', () => ({
  getServiceClient: () => world.db.client,
  authenticateRequest: async (request: Request) => {
    const key = request.headers.get('authorization')?.replace('Bearer ', '');
    const entity = world.db.table('entities').find((row: any) => row.key === key);
    return entity ? { entity, permissions: ['read', 'write'] } : { error: 'unknown key', status: 401 };
  },
}));
vi.mock('@/lib/rate-limit', () => ({ checkRateLimit: async () => ({ allowed: true }), getClientIP: () => '203.0.113.7' }));
vi.mock('@/lib/logger.js', () => ({ logger: { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() } }));

import { POST as askForApproval } from '../app/api/v1/approvals/route.js';
import { GET as pollApproval } from '../app/api/v1/approvals/[requestId]/route.js';
import { POST as options } from '../app/api/v1/signoffs/[signoffId]/webauthn-options/route.js';
import { POST as decide } from '../app/api/v1/signoffs/[signoffId]/approve-webauthn/route.js';
import { POST as createReceipt } from '../app/api/v1/trust-receipts/route.js';
import { POST as requestSignoff } from '../app/api/v1/signoffs/request/route.js';
import { POST as consume } from '../app/api/v1/trust-receipts/[receiptId]/consume/route.js';
import { APPROVAL_REQUIRED_FIELDS, buildPaymentReleaseActionIdentity } from '../lib/approval-acquisition/contract.js';
import { getEvidenceSigningKeypair } from '../lib/guard-evidence-receipt.js';
import * as requireReceipt from '../packages/require-receipt/index.js';
import * as gatePackage from '../packages/gate/index.js';
import * as caid from '../caid/impl/js/caid.mjs';
import * as caidRegistry from '../caid/registry/enum-snapshots.mjs';
import gateway from '../examples/receipt-required-gateways/cloudflare/worker.js';
import * as mcpGuard from '../packages/mcp-guard/index.js';
import { requireReceiptForOpenAITool } from '../packages/openai-guard/index.js';
import { requireReceiptForOpenAIAgent } from '../packages/openai-agents/index.js';
import { requireReceiptForLangChainTool } from '../packages/langchain/index.js';
import { createLangGraphApprovalAdapter } from '../packages/langgraph/index.js';
import { createGrpcReceiptGuard } from '../packages/grpc-guard/index.mjs';
import { createExternalAuthorizer } from '../packages/gateway-authz/index.mjs';
import { dispatch } from '../receipt-required-pr-kit/example-dangerous-action.js';
import * as sdk from '../sdks/typescript/src/client.ts';

// --- where the examples are published ---

const REQUIRE_RECEIPT = 'packages/require-receipt/README.md';
const PROFILE = 'docs/RECEIPT-REQUIRED.md';
const GUIDE = 'app/guides/require-receipt/page.tsx';
const AGENT_GUARD = 'app/agent-guard/page.tsx';
const GATEWAY_SETTINGS = 'examples/receipt-required-gateways/cloudflare/wrangler.toml.example';
const MCP_GUIDE = 'docs/guides/RECEIPT-REQUIRED-MCP.md';

const MODULES: Record<string, unknown> = {
  '@emilia-protocol/require-receipt': requireReceipt,
  '@emilia-protocol/gate': gatePackage,
  '@emilia-protocol/mcp-guard': mcpGuard,
  '@emilia-protocol/sdk': sdk,
  './caid/impl/js/caid.mjs': caid,
  './caid/registry/enum-snapshots.mjs': caidRegistry,
};
const run = (code: string, standIns: Record<string, unknown>, keep?: string[]) => runExample(code, MODULES, standIns, keep);

/** Enough of Express for the examples: handlers in order, and one JSON answer. */
function expressStandIn() {
  let handlers: any[] = [];
  const app = { post(_path: string, ...given: any[]) { handlers = given; } };
  async function request(headers: Record<string, string> = {}, body: unknown = {}) {
    const answer: { status: number; body?: any } = { status: 200 };
    const response = {
      setHeader() {},
      status(code: number) { answer.status = code; return response; },
      json(body: unknown) { answer.body = JSON.parse(JSON.stringify(body)); return response; },
    };
    const req = { headers, body };
    for (const handler of handlers) {
      let next = false;
      await handler(req, response, () => { next = true; });
      if (!next) break;
    }
    return answer;
  }
  return { app, request };
}

// --- the hosted service: its real routes, at the address the examples name ---

const HOST = 'https://approve.example.com';
const ENDPOINT = `${HOST}/api/v1/approvals`;
const PINNED = { authorization_endpoint: ENDPOINT, flow: 'EP-APPROVAL-v1' };
const AUDIENCE = 'ep:org:org_acme:production';
let db: MemoryDatabase;
let approver: Approver;
/** How many times the agent asks before the approver has decided. */
let unanswered: number;

/** What `fetch` reaches. The approver decides while the agent waits, before one of its polls. */
async function hosted(url: string, init: any): Promise<Response> {
  const request = new Request(url, init) as any;
  if (init.method === 'POST' && url === ENDPOINT) return askForApproval(request);
  const requestId = url.startsWith(`${ENDPOINT}/`) ? url.slice(ENDPOINT.length + 1) : '';
  if (init.method !== 'GET' || !requestId) throw new Error(`the example asked for ${init.method} ${url}`);
  if (unanswered > 0) {
    unanswered -= 1;
  } else {
    const [asked] = db.events('guard.signoff.requested').slice(-1);
    const decision = await decideWithPasskey(db, { options, decide } as any, approver, asked.after_state.signoff_id);
    expect(decision.status, JSON.stringify(decision.body)).toBe(200);
  }
  return pollApproval(request, { params: Promise.resolve({ requestId }) });
}

const environment = () => ({
  env: {
    EMILIA_ISSUER_PUBKEY: getEvidenceSigningKeypair()!.publicKeySpkiB64u,
    EMILIA_AUDIENCE: AUDIENCE,
    EMILIA_API_KEY: 'ept_live_acme',
  },
});

beforeEach(() => {
  vi.stubEnv('EP_AUTHORITY_ENFORCEMENT', 'shadow'); // who may start a payment is tested elsewhere
  vi.stubEnv('EP_APPROVAL_TOKEN_ENCRYPTION_ACTIVE_KEY_ID', '2026-07-v1');
  vi.stubEnv('EP_APPROVAL_TOKEN_ENCRYPTION_KEYRING', JSON.stringify({ '2026-07-v1': Buffer.alloc(32, 11).toString('base64') }));
  vi.stubEnv('EP_APPROVAL_PUBLIC_ORIGIN', HOST);
  vi.stubGlobal('fetch', hosted);
  unanswered = 0;
  db = createMemoryDatabase();
  world.db = db;
  approver = enrollApprover(db, 'org_acme', 'approver@example.com');
  db.insert('tenants', { tenant_id: 'org_acme', status: 'active' });
  db.insert('tenant_api_keys', {
    key_id: 'key_acme',
    key_hash: crypto.createHash('sha256').update('ept_live_acme').digest('hex'),
    tenant_id: 'org_acme',
    environment: 'production',
    permissions: ['approval_request'],
    revoked_at: null,
  });
});
afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

/** The README's own action. The hosted route takes no other shape. */
const readmeAction = async () => (
  await run(block(REQUIRE_RECEIPT, 'const exactSystemOfRecordAction = {'), {}, ['exactSystemOfRecordAction'])
).exactSystemOfRecordAction;

/** The README's client, from the answer 428 to the receipt. */
async function readmeClient(challenge: any): Promise<any> {
  const { pending, result } = await run(block(REQUIRE_RECEIPT, 'beginReceiptApproval({', 'pollReceiptApproval({'), {
    challenge, process: environment(), exactSystemOfRecordAction: await readmeAction(),
  }, ['pending', 'result']);
  expect(pending.status).toBe('pending');
  expect(result.status, JSON.stringify(result)).toBe('approved');
  return result.receipt;
}

/** The client of the guide. It hands the receipt to `retryOriginalCall`. */
async function guideClient(challenge: any): Promise<any> {
  let receipt: any;
  let address = '';
  const waits: number[] = [];
  unanswered = 2; // people take their time
  await run(snippet(GUIDE, 'ACQUIRE'), {
    challenge,
    process: environment(),
    configuredApprovalEndpoint: PINNED,
    exactSystemOfRecordAction: await readmeAction(),
    sendToApprover: async (url: string) => { expect(waits).toEqual([]); address = url; },
    setTimeout: (resolve: () => void, delay: number) => { waits.push(delay); resolve(); },
    retryOriginalCall: (retry: any) => { receipt = retry.receipt; },
  });
  expect(address, 'the approver is told where to decide').toMatch(/^https:\/\/approve\.example\.com\/signoff\/sig_/);
  expect(waits, 'it asks again until the approver has answered').toEqual([5000, 5000, 5000]);
  return receipt;
}

/** A text without its line breaks and markup, as somebody reads it. */
const words = (path: string) => read(path).replace(/<[^>]*>|\{' '\}|\*\*|&apos;/g, '').replace(/\s+/g, ' ');

describe('a hosted approval, from the refused call to the call that runs', () => {
  const routes: [string, () => string, (challenge: any) => Promise<any>][] = [
    ['the README of require-receipt', () => block(REQUIRE_RECEIPT, "app.post(", 'requireEmiliaReceipt({'), readmeClient],
    ['the guide', () => snippet(GUIDE, 'HTTP'), guideClient],
    ['the Agent Guard page', () => snippet(AGENT_GUARD, 'REQUIRE_SNIPPET'), readmeClient],
  ];

  it('the middleware compares no payment and takes an approval again, and each text that shows it says so', async () => {
    const receipt = await hostedApproval();
    for (const [path, example] of [
      [REQUIRE_RECEIPT, routes[0][1]()], [GUIDE, routes[1][1]()], [AGENT_GUARD, routes[2][1]()],
      [MCP_GUIDE, block(MCP_GUIDE, 'app.post(', 'requireEmiliaReceipt({')],
    ]) {
      const { app, request } = expressStandIn();
      await run(example, { app, process: environment(), handler: (_req: unknown, res: any) => res.json({ released: true }) });
      const carrier = { 'x-emilia-receipt': Buffer.from(JSON.stringify(receipt)).toString('base64') };
      for (let time = 0; time < 2; time += 1) {
        expect((await request(carrier, { ...receipt.payload.claim.canonical_action, amount_usd: 999_999 })).status, path).toBe(200);
      }
      expect(words(path), path).toMatch(/does not compare (?:them with the payment you make|amount or payee with the request, and it takes the same approval again)/);
      expect(read(path).includes(path === REQUIRE_RECEIPT ? '### Run a payment on a hosted approval' : '#run-a-payment-on-a-hosted-approval'), path).toBe(true);
    }
  });

  it.each(routes)('%s', async (_name, example, client) => {
    const { app, request } = expressStandIn();
    let opened = 0;
    await run(example(), {
      app,
      process: environment(),
      handler: (_req: unknown, res: any) => { opened += 1; res.json({ released: true }); },
    });

    const refused = await request();
    expect(refused.status).toBe(428);
    expect(refused.body.required.required_fields).toEqual([...APPROVAL_REQUIRED_FIELDS]);
    expect(opened).toBe(0);

    const receipt = await client(refused.body);
    // What the example asks for is what the hosted service signed.
    expect(Object.keys(receipt.payload.claim.canonical_action)).toEqual(expect.arrayContaining(refused.body.required.required_fields));
    expect(receipt.payload.claim.canonical_action).toEqual(await readmeAction());

    const carrier = Buffer.from(JSON.stringify(receipt)).toString('base64');
    const answered = await request({ 'x-emilia-receipt': carrier });
    expect(answered, JSON.stringify(answered.body?.rejected)).toMatchObject({ status: 200, body: { released: true } });
  });

  it('the Cloudflare gateway with its example settings', async () => {
    const settings = Object.fromEntries([...read(GATEWAY_SETTINGS).matchAll(/^(\w+) = ("(?:[^"\\]|\\.)*")$/gm)]
      .map(([, name, value]) => [name, JSON.parse(value)]));
    const { env } = environment();
    const upstream: string[] = [];
    // The Workers runtime streams a body without the `duplex` member that Node insists on.
    const NodeRequest = globalThis.Request;
    vi.stubGlobal('Request', class extends NodeRequest {
      constructor(input: any, init?: any) { super(input, init?.body ? { ...init, duplex: 'half' } : init); }
    });
    vi.stubGlobal('fetch', async (target: any, init: any) => {
      if (typeof target === 'string') return hosted(target, init);
      upstream.push(target.url);
      return Response.json({ released: true });
    });
    const ask = async (body: unknown, headers: Record<string, string> = {}) => {
      const answer = await gateway.fetch(new Request('https://edge.example.com/v1/payments/release', {
        method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body),
      }), {
        ...settings,
        // What the reader replaces: the approval service, the pinned key and the own value.
        EP_AUTHORIZATION_ENDPOINT: ENDPOINT,
        EP_TRUSTED_KEYS: JSON.stringify([env.EMILIA_ISSUER_PUBKEY]),
        EP_RECEIPT_AUDIENCE: JSON.stringify([env.EMILIA_AUDIENCE]),
        RECEIPT_CONSUMPTION: { idFromName: () => 'id', get: () => ({ fetch: async () => Response.json({ consumed: true }) }) },
      } as any);
      return { status: answer.status, body: await answer.json() as any };
    };

    const payment = await readmeAction();
    const refused = await ask(payment);
    expect(refused.status).toBe(428);
    const carrier = Buffer.from(JSON.stringify(await readmeClient(refused.body))).toString('base64');
    expect(await ask({ ...payment, amount_usd: 201 }, { 'x-emilia-receipt': carrier }))
      .toMatchObject({ status: 428, body: { rejected: { reason: 'action_hash_mismatch' } } });
    expect(upstream).toEqual([]);
    expect(await ask(payment, { 'x-emilia-receipt': carrier })).toEqual({ status: 200, body: { released: true } });
    expect(upstream).toEqual([`${settings.UPSTREAM_ORIGIN}/v1/payments/release`]);
  });
});

/** A payment approval of the hosted service, asked for the way the README does it. */
async function hostedApproval(): Promise<any> {
  const { app, request } = expressStandIn();
  await run(block(REQUIRE_RECEIPT, 'app.post(', 'requireEmiliaReceipt({'), { app, process: environment() });
  return readmeClient((await request()).body);
}

/** One store for all instances, as the examples ask for. */
function sharedStore() {
  const ids = new Set<string>();
  return {
    durable: true,
    reserve: async (id: string) => !ids.has(id) && Boolean(ids.add(id)),
    commit: async () => true,
    release: async (id: string) => ids.delete(id),
  };
}
const mustNotRun = async () => { throw new Error('the tool ran'); };

describe('a payment on a hosted approval, with makeReceiptGate as the README shows it', () => {
  const example = () => block(REQUIRE_RECEIPT, 'makeReceiptGate({');

  it('runs the approved payment once, and no other', async () => {
    const payment = await readmeAction();
    const paid: unknown[] = [];
    const standIns = {
      receipt: await hostedApproval(),
      observedAction: payment,
      process: environment(),
      durableReceiptStore: sharedStore(),
      releasePayment: (action: unknown) => { paid.push(action); },
    };
    for (const other of [{ amount_usd: 201 }, { beneficiary_account_hash: `sha256:${'b'.repeat(64)}` }, { payment_instruction_id: 'payment:bike:0002' }]) {
      await expect(run(example(), { ...standIns, observedAction: { ...payment, ...other } })).rejects.toThrow('action_hash_mismatch');
    }
    const targeted = example().replace('{ observedAction }', '{ target: observedAction.payment_instruction_id, observedAction }');
    await expect(run(targeted, standIns)).rejects.toThrow('action_mismatch');
    // Nobody has asked for an approval yet, so there is no reason to read, only the demand.
    await expect(run(example(), { ...standIns, receipt: undefined })).rejects.toThrow('payment refused: This action requires');
    expect(paid).toEqual([]);

    await run(example(), standIns);
    expect(paid).toEqual([payment]);
    await expect(run(example(), standIns)).rejects.toThrow('replay_refused');
    expect(paid).toHaveLength(1);
  });

  it('demands the approver\'s own signature when it asks for Class A', async () => {
    const paid: unknown[] = [];
    const ask = async (credential: string) => run(
      example().replace("action: 'payment.release',", "action: 'payment.release', assuranceClass: 'class_a', ...approverPins,"),
      {
        receipt: await hostedApproval(),
        observedAction: await readmeAction(),
        process: environment(),
        durableReceiptStore: sharedStore(),
        releasePayment: (action: unknown) => { paid.push(action); },
        approverPins: {
          approverKeys: { [credential]: { approver_id: approver.approverId, key_class: 'A', public_key: approver.credential.public_key_spki } },
          rpId: 'emiliaprotocol.ai',
          allowedOrigins: ['https://www.emiliaprotocol.ai'],
        },
      },
    );
    await expect(ask('another-key')).rejects.toThrow('assurance_proof_required');
    expect(paid).toEqual([]);
    await ask(approver.credential.credential_id);
    expect(paid).toHaveLength(1);
  });
});

describe('a hosted payment approval at the guards that bind one call', () => {
  const call = { amount_usd: 200, currency: 'USD', payment_instruction_id: 'payment:bike:0001' };
  const carrier = (receipt: unknown) => Buffer.from(JSON.stringify(receipt)).toString('base64');
  const thrown = async (attempt: Promise<unknown>) => attempt.then(() => 'the tool ran', (error: any) => error.emilia?.reason ?? error.message);

  /** Each guard with its answer. Its README names the same reason. */
  const guards: [string, string, (receipt: any, trust: any) => Promise<string>][] = [
    ['packages/mcp-guard', 'action_mismatch', async (receipt, trust) => (await mcpGuard.withMcpGuard(mustNotRun, {
      annotations: { release_payment: { irreversible: true, action: 'payment.release' } },
      allowEphemeralLedger: true,
      verifyOpts: { ...trust, assuranceClass: 'software' },
    })('release_payment', { ...call, __ep: { receipt } })).rejected.reason],
    ['packages/openai-guard', 'action_mismatch', async (receipt, trust) => thrown(
      requireReceiptForOpenAITool(mustNotRun, { toolName: 'release_payment', action: 'payment.release', ...trust })({ ...call, __ep: { receipt } }),
    )],
    ['packages/openai-agents', 'action_mismatch', async (receipt, trust) => (await requireReceiptForOpenAIAgent({ action: 'payment.release', ...trust }).decide({
      type: 'tool_approval_item', name: 'release_payment', arguments: JSON.stringify(call),
      rawItem: { callId: 'call-1', name: 'release_payment', arguments: JSON.stringify(call) },
    }, receipt)).reason],
    ['packages/langchain', 'action_mismatch', async (receipt, trust) => thrown(
      requireReceiptForLangChainTool({ name: 'release_payment', invoke: mustNotRun }, { action: 'payment.release', ...trust })
        .invoke(call, { configurable: { emiliaReceipt: receipt } }),
    )],
    ['packages/langgraph', 'action_mismatch', async (receipt, trust) => (await createLangGraphApprovalAdapter(trust).resolve({
      action_request: { action: 'payment.release', args: call },
      config: { allow_ignore: true, allow_respond: true, allow_edit: true, allow_accept: true },
    }, [{ type: 'accept', args: null }], receipt, { threadId: 'thread-1', interruptId: 'interrupt-1' })).reason],
    ['packages/grpc-guard', 'metadata_value_invalid', async (receipt, trust) => (await createGrpcReceiptGuard({
      baseAction: 'payment.release', target: 'payments.example:443', ...trust,
    }).authorize({ methodPath: '/pay.Payments/Release', requestBytes: new Uint8Array([1]), metadata: { 'x-emilia-receipt': carrier(receipt) } })).reason],
    ['packages/gateway-authz', 'header_value_invalid', async (receipt, trust) => (await createExternalAuthorizer({
      baseAction: 'payment.release', target: 'payments.example', ...trust,
    }).authorize({ method: 'POST', path: '/v1/payments', bodyBytes: Buffer.from('{}'), headers: { 'x-emilia-receipt': carrier(receipt) } })).reason],
    ['receipt-required-pr-kit', 'action_mismatch', async (receipt, trust) => {
      vi.stubEnv('NODE_ENV', 'production');
      vi.stubEnv('EMILIA_TRUSTED_KEYS', trust.trustedKeys[0]);
      vi.stubEnv('EMILIA_AUDIENCE', trust.audience);
      vi.stubEnv('EMILIA_APPROVER_KEYS_JSON', JSON.stringify({ controller: { approver_id: approver.approverId, key_class: 'A', public_key: approver.credential.public_key_spki } }));
      vi.stubEnv('EMILIA_RP_ID', 'emiliaprotocol.ai');
      vi.stubEnv('EMILIA_ALLOWED_ORIGINS', 'https://www.emiliaprotocol.ai');
      return (await dispatch('delete_all_records', { table: 'customers' }, receipt)).body.rejected.reason;
    }],
  ];

  it.each(guards)('%s refuses it: %s', async (folder, reason, present) => {
    const trust = { trustedKeys: [environment().env.EMILIA_ISSUER_PUBKEY], audience: AUDIENCE };
    expect(await present(await hostedApproval(), trust)).toBe(reason);
    expect(read(`${folder}/README.md`)).toContain(`\`${reason}\``);
  });

  it('demandReceipt of the MCP guard compares only the name of the action', async () => {
    const trust = { trustedKeys: [environment().env.EMILIA_ISSUER_PUBKEY], audience: AUDIENCE };
    const args = { ...call, amount_usd: 999_999, __ep: { receipt: await hostedApproval() } };
    expect(mcpGuard.demandReceipt({ action: 'payment.release', args, verifyOpts: trust }).ok).toBe(true);
    expect(mcpGuard.demandReceipt({ action: 'record.delete', args, verifyOpts: trust }).refusal.rejected.reason).toBe('action_mismatch');
  });

  it('every one of these texts names the gate that takes it', () => {
    for (const path of [...guards.map(([folder]) => `${folder}/README.md`), 'packages/crewai/README.md', 'packages/smolagents/README.md']) {
      const text = read(path).replace(/\s+/g, ' ');
      const [, rest = ''] = text.split(/A payment approval of the EMILIA hosted service is for `payment\.release`/);
      for (const part of ['makeReceiptGate', 'without `target`', '`requiredFields`', '`observedAction`']) {
        expect(rest.slice(0, 900), `${path}: ${part}`).toContain(part);
      }
    }
  });
});

describe('a hosted approval at the dispatchers of the two guides', () => {
  /** What the guides call the reader's own: his settings, his records and his tool. */
  function reader(records: Record<string, unknown>, handleTool: (...args: any[]) => unknown) {
    const { env } = environment();
    return {
      process: { env: {
        ...env,
        EMILIA_APPROVER_KEYS_JSON: JSON.stringify({
          [approver.credential.credential_id]: { approver_id: approver.approverId, key_class: 'A', public_key: approver.credential.public_key_spki },
        }),
        EMILIA_ALLOWED_ORIGINS: 'https://www.emiliaprotocol.ai',
        EMILIA_RP_ID: 'emiliaprotocol.ai',
      } },
      productionReceiptStore: Object.assign(new gatePackage.MemoryConsumptionStore(), { durable: true, ownershipFenced: true, permanentConsumption: true }),
      PINNED_QUORUM_POLICIES: {},
      readExactActionFromSystemOfRecord: async (_type: string, args: any) => records[args.payment_id], // a database takes a moment
      handleTool,
    };
  }
  const dispatcher = async (code: string, manifest: unknown, standIns: object) => {
    vi.stubGlobal('fetch', async () => Response.json(manifest));
    return (await run(code.replace('export async function', 'async function'), standIns as any, ['guardedCallTool'])).guardedCallTool;
  };
  const guides: [string, () => string, () => any][] = [
    ['the MCP guide', () => block(MCP_GUIDE, 'makeReceiptGate({'), () => JSON.parse(read(MCP_GUIDE).match(/```json\n([\s\S]*?)```/)![1])],
    ['the guide on the site', () => snippet(GUIDE, 'MCP_GATE'), () => JSON.parse(snippet(GUIDE, 'MANIFEST'))],
  ];

  it.each(guides)('%s runs exactly the approved payment, once, and hands the tool what was compared', async (_name, code, manifest) => {
    const receipt = await hostedApproval();
    const payment = await readmeAction();
    const { amount_usd, currency, payment_instruction_id, beneficiary_account_hash, action_type } = payment;
    const ran: any[] = [];
    const records: Record<string, unknown> = {
      approved: payment,
      'another amount': { ...payment, amount_usd: 201 },
      'another payee': { ...payment, beneficiary_account_hash: `sha256:${'b'.repeat(64)}` },
      'another name': { ...payment, counterparty_name: 'Mallory Ltd' },
      'the five listed fields': { action_type, amount_usd, currency, payment_instruction_id, beneficiary_account_hash },
    };
    const callTool = await dispatcher(code(), manifest(), reader(records, async (_tool, args, extra) => {
      ran.push([args, extra.observedAction, extra.request]);
      return { content: 'paid' };
    }));
    const ask = (payment_id: string, proof: unknown = receipt) => callTool('release_payment', { payment_id, emilia_receipt: proof }, { request: 7 });

    for (const other of [...Object.keys(records).slice(1), 'nothing in the records']) expect((await ask(other)).status, other).toBe(428);
    expect((await ask('approved', null)).status, 'no receipt').toBe(428);
    expect((await callTool('drop_table', {})).status, 'a tool that is not listed').toBe(403);
    expect(ran).toEqual([]);
    expect(await ask('approved')).toEqual({ content: 'paid' });
    expect(ran).toEqual([[{ payment_id: 'approved' }, payment, 7]]);
    expect((await ask('approved')).status, 'the same approval again').toBe(428);
    expect(ran).toHaveLength(1);
  });

  it('the MCP guide names the answers its gate gives', async () => {
    const payment = await readmeAction();
    const [, code, manifest] = guides[0];
    const callTool = await dispatcher(code(), manifest(), reader({ other: { ...payment, amount_usd: 201 } }, mustNotRun));
    const receipt = await (async () => { vi.stubGlobal('fetch', hosted); return hostedApproval(); })();
    const text = words(MCP_GUIDE);
    for (const [payment_id, reason] of [['other', 'action_hash_mismatch'], ['unknown', 'observed_action_required']]) {
      expect((await callTool('release_payment', { payment_id, emilia_receipt: receipt })).rejected.reason).toBe(reason);
      expect(text).toContain(`\`${reason}\``);
    }
  });

  it('the guide on the site installs the package that its dispatcher imports', () => {
    const page = read(GUIDE);
    const step = page.slice(page.indexOf('STEP 2'), page.indexOf('STEP 3'));
    expect(step).toContain(`>${/from '(@emilia-protocol\/[\w-]+)'/.exec(snippet(GUIDE, 'MCP_GATE'))![1]}<`);
  });
});

describe('the live guard, which asks the hosted service itself', () => {
  it.each([
    ['the guide', () => snippet(GUIDE, 'LIVE_GUARD')],
    ['the MCP guide', () => block(MCP_GUIDE, 'withMcpReceiptGuard(')],
    ['the README of mcp-guard', () => block('packages/mcp-guard/README.md', 'withMcpReceiptGuard(').split('// One-line dispatch swap')[0]],
  ])('%s names an action the service knows, and runs the tool after the approval', async (_name, example) => {
    db.insert('entities', { key: 'ep_live_acme', entity_id: 'agent:acme', organization_id: 'org_acme' });
    const controller = enrollApprover(db, 'org_acme', 'ap_controller_jane');
    const reported: any[] = [];
    vi.stubGlobal('fetch', async (url: string, init: any) => {
      const [, , , resource, receiptId, step] = new URL(url).pathname.split('/');
      const request = new Request(url, init) as any;
      if (resource === 'signoffs') return requestSignoff(request);
      if (step === 'execution') { reported.push(JSON.parse(init.body).observed_action); return Response.json({ status: 'executed' }); }
      return step === 'consume' ? consume(request, { params: Promise.resolve({ receiptId }) } as any) : createReceipt(request);
    });
    const ran: unknown[] = [];
    const standIns = {
      apiKey: 'ep_live_acme',
      process: { env: { EP_API_KEY: 'ep_live_acme', EP_BASE_URL: 'https://www.emiliaprotocol.ai' } },
      handleTool: async (tool: string, args: any) => { ran.push([tool, args.payment_id]); return { ok: true }; },
      waitForApprovedSignoff: async (signoffId: string) => {
        expect((await decideWithPasskey(db, { options, decide } as any, controller, signoffId)).status).toBe(200);
        return true;
      },
    };
    const release = async (code: string, payment_id: string) => (
      (await run(code, standIns, ['guardedHandleTool'])).guardedHandleTool('release_payment', { payment_id, amount: 200, currency: 'USD' }));
    expect(await release(example(), 'pi_1')).toEqual({ ok: true });
    expect(ran).toEqual([['release_payment', 'pi_1']]);
    // The texts say that the example reports no execution, and which option does.
    expect(reported).toEqual([]);
    await release(example().replace('client: ep,', 'client: ep, receiptParams: { observedAction: ({ result }) => ({ amount: 200, ...result }) },'), 'pi_2');
    expect(reported).toEqual([{ amount: 200, ok: true }]);
  });

  it.each([GUIDE, MCP_GUIDE, 'packages/mcp-guard/README.md'])('%s says when the execution is reported', (path) => {
    expect(words(path)).toMatch(/only when you say what really happened/);
    expect(words(path)).toMatch(/This example does not\.|The example below does not\./);
    expect(read(path)).toContain('receiptParams');
  });
});

describe('the action the examples ask an approval for', () => {
  it('names the payment by the identifier that the hosted service computes', async () => {
    const { action_caid, ...material } = await readmeAction();
    expect(buildPaymentReleaseActionIdentity(material)).toMatchObject({ ok: true, actionCaid: action_caid });
  });

  it('gets that identifier from the example in the Receipt Required profile', async () => {
    const { actionCaid } = await run(block(PROFILE, 'computeCaid({'), {}, ['actionCaid']);
    expect(actionCaid).toBe((await readmeAction()).action_caid);
  });

  it('gets it without a checkout, too, from the files that the profile lists', async () => {
    const files = [...read(PROFILE).matchAll(/^- `(caid\/[^`]+)`/gm)].map(([, path]) => path);
    const place = mkdtempSync(join(tmpdir(), 'ep-caid-copy-'));
    try {
      for (const path of files) cpSync(resolve(ROOT, path), join(place, path), { recursive: true });
      writeFileSync(join(place, 'example.mjs'), `${block(PROFILE, 'computeCaid({')}\nconsole.log(actionCaid);\n`);
      const printed = execFileSync(process.execPath, ['example.mjs'], { cwd: place, encoding: 'utf8' }).trim();
      expect(printed).toBe((await readmeAction()).action_caid);
    } finally {
      rmSync(place, { recursive: true, force: true });
    }
  });

  it('is taken by the real route within the limits that the profile names, and not beyond them', async () => {
    const payment = await readmeAction();
    const ask = async (change: object) => {
      const { action_caid: _caid, ...material } = { ...payment, ...change };
      const identity = buildPaymentReleaseActionIdentity(material);
      const action = { ...material, action_caid: identity.ok ? identity.actionCaid : payment.action_caid };
      const answer = await askForApproval(new Request(ENDPOINT, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer ept_live_acme' },
        body: JSON.stringify({
          flow: 'EP-APPROVAL-v1',
          challenge: { action: 'payment.release', action_hash: requireReceipt.approvalActionHash(action), required_fields: [...APPROVAL_REQUIRED_FIELDS] },
          action, approver_id: approver.approverId, idempotency_key: crypto.randomUUID(),
        }),
      }) as any);
      return { status: answer.status, code: (await answer.json()).code };
    };
    for (const change of [{ amount_usd: 1 }, { amount_usd: 999_999 }, { counterparty_name: 'n'.repeat(160) }]) {
      expect((await ask(change)).status, JSON.stringify(change).slice(0, 60)).toBe(201);
    }
    for (const change of [
      { amount_usd: 0 }, { amount_usd: 19.99 }, { amount_usd: 200.5 },
      { counterparty_name: 'n'.repeat(161) }, { counterparty_name: ' Bicycle Shop' }, { counterparty_name: 'Bicycle Shop ' },
    ]) {
      // With cents the request can also fail where the service signs. Nobody is ever asked.
      expect(await ask(change).then(({ status }) => status, () => 'failed'), JSON.stringify(change).slice(0, 60)).not.toBe(201);
    }
    expect(await ask({ amount_usd: 1_000_000 })).toEqual({ status: 422, code: 'second_approver_required' });
    const limits = words(PROFILE);
    for (const text of [
      'a whole number from 1 to 999999', 'From 1000000 on a payment needs two people', '`second_approver_required`',
      'at most 160 characters and no space at either end',
    ]) expect(limits).toContain(text);
  });
});

describe('what the README tells a customer of the hosted service to fill in', () => {
  const table = () => read(REQUIRE_RECEIPT).split('### With the EMILIA hosted service')[1].split('\n### ')[0];
  const ask = async (key: string, approver_id = approver.approverId) => requireReceipt.beginReceiptApproval({
    authorization: PINNED, trustedAuthorization: PINNED, action: await readmeAction(), approver_id, idempotency_key: crypto.randomUUID(),
    challenge: { action: 'payment.release', required_fields: [...APPROVAL_REQUIRED_FIELDS] }, requesterAuthorization: `Bearer ${key}`,
  });

  it('a Cloud key with approval_request, and why another key is refused', async () => {
    db.insert('entities', { key: 'ep_live_acme', entity_id: 'agent:acme', organization_id: 'org_acme' });
    db.insert('tenant_api_keys', {
      ...db.table('tenant_api_keys')[0], key_id: 'key_other', permissions: ['policy_rollout'],
      key_hash: crypto.createHash('sha256').update('ept_live_other').digest('hex'),
    });
    expect((await ask('ept_live_acme')).status).toBe('pending');
    await expect(ask('ep_live_acme')).rejects.toThrow('approval_request_failed:401:unauthorized');
    await expect(ask('ept_live_other')).rejects.toThrow('approval_request_failed:403:approval_request_permission_required');
    expect(table()).toMatch(/`ept_live_\.\.\.`.*`approval_request`.*`ep_live_\.\.\.` key is answered with 401.*without the permission with 403/);
    expect(read(REQUIRE_RECEIPT)).toContain('`approval_request_failed:403:approval_request_permission_required`');
  });

  it('an approver who has enrolled: the request alone does not tell', async () => {
    const { approval_url } = await ask('ept_live_acme', 'nobody@example.com');
    const page = await options(new Request(`${HOST}/`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ approver_id: 'nobody@example.com', decision: 'approved' }),
    }) as any, { params: Promise.resolve({ signoffId: approval_url.split('/').at(-1)! }) });
    expect(await page.json()).toMatchObject({ status: 404, type: expect.stringContaining('approver_not_enrolled') });
    expect(table()).toContain('only an enrolled person can approve it');
  });

  it('an excerpt of a manifest, and where a complete one is', () => {
    const excerpt = JSON.parse(/```json\n([\s\S]*?)```/.exec(read(REQUIRE_RECEIPT).split('## Action Control Manifest v0.2')[1])![1]);
    const start = (manifest: unknown) => gatePackage.createGate({ manifest, allowEphemeralStore: true } as any);
    expect(() => start(excerpt)).toThrow('invalid action-control manifest');
    expect(read(REQUIRE_RECEIPT)).toContain('An excerpt,');
    expect(() => start(JSON.parse(snippet(GUIDE, 'MANIFEST')))).not.toThrow();
    expect(() => start(JSON.parse(read('public/.well-known/agent-action-control.json')))).not.toThrow();
  });

  // These texts are public before the packages are.
  it.each([
    ['packages/require-receipt/README.md', 'needs version 0.10.0 or later. Versions up to 0.9.2 ignore it'],
    [MCP_GUIDE, 'needs version 0.10.0 or later. Versions up to 0.9.2 ignore it'],
    ['packages/gate/README.md', 'needs a version after 0.30.3. Versions up to 0.30.3 ignore it'],
    [GUIDE, 'a version after 0.30.3: up to 0.30.3 it ignores audience'],
  ])('%s says from which version on audience counts, before the first example with it', (path, note) => {
    const text = words(path);
    expect(text).toContain(note);
    if (path.endsWith('.md')) expect(read(path).indexOf('Versions up to')).toBeLessThan(read(path).search(/^\s+audience: /m));
  });
});

describe('every published example that names the hosted flow', () => {
  /** Texts a reader copies from. Generated context, drafts and tests are none. */
  function texts(folder: string, found: string[] = []): string[] {
    for (const entry of readdirSync(resolve(ROOT, folder), { withFileTypes: true })) {
      const path = `${folder}/${entry.name}`;
      if (entry.isDirectory()) {
        if (!['node_modules', 'dist', '.next', 'archive'].includes(entry.name)) texts(path, found);
      } else if (/\.(?:md|mdx|tsx|example|ipynb)$/.test(entry.name) && !entry.name.includes('.test.')) {
        found.push(path);
      }
    }
    return found;
  }

  /** The pieces of a text that are copied as one: a fenced block, a snippet constant, or a whole settings file. */
  function pieces(path: string): string[] {
    const text = read(path);
    if (path.endsWith('.tsx')) return [...text.matchAll(/`((?:[^`\\]|\\[\s\S])*)`/g)].map(([, code]) => code);
    if (path.endsWith('.md') || path.endsWith('.mdx')) return [...text.matchAll(/```[^\n]*\n([\s\S]*?)```/g)].map(([, code]) => code);
    return [text];
  }

  const FIELD_LIST = /(?:requiredFields|required_fields|REQUIRED_FIELDS)["'\\]*\s*[:=]\s*["'\\]*\[([^\]]*)\]/g;
  const lists = ['README.md', ...['app', 'docs', 'examples', 'integrations', 'packages', 'cookbook', 'content', 'mcp-server'].flatMap((folder) => texts(folder))]
    .flatMap((path) => pieces(path)
      .filter((piece) => /EP-APPROVAL-v1|AUTHORIZATION_ENDPOINT/.test(piece) && piece.includes('payment.release'))
      .flatMap((piece) => [...piece.matchAll(FIELD_LIST)].map(([, list]) => [path, list.match(/\w+/g) ?? []] as [string, string[]])));

  it('is found by this search', () => {
    expect(lists.map(([path]) => path)).toEqual(expect.arrayContaining([
      REQUIRE_RECEIPT, PROFILE, GUIDE, AGENT_GUARD,
      'examples/receipt-required-gateways/README.md', GATEWAY_SETTINGS,
    ]));
  });

  // The route refuses every other list (required_fields_mismatch), `action_caid` in it too:
  // that member is named with the CAID selector.
  it.each(lists)('%s asks for exactly the fields that a hosted approval signs: %j', (_path, fields) => {
    expect([...fields].sort()).toEqual([...APPROVAL_REQUIRED_FIELDS].sort());
  });
});
