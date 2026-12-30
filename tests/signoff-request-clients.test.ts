// SPDX-License-Identifier: Apache-2.0
/**
 * The clients that ask the hosted service for a human signoff, against its real route
 * handlers.
 *
 * Their own tests put a stub in the place of the service. So nobody noticed when the
 * service began to require approver_id and these clients could no longer get a signoff.
 * Here each client runs as it ships, over HTTP, until a named approver has decided with
 * a passkey. The approver knows only the link that the client has shown. A change on one
 * side that the other side does not know fails this file.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { describe, expect, it, type TestContext } from 'vitest';
import { signUp, startService } from './helpers/trust-receipt-service.js';
import { APPROVER_ID_PATTERN } from '../lib/webauthn.js';
import { approveSignoff, mintReceipt, rejectSignoff, requestSignoff } from '../packages/openai-guard/receipt.js';

const root = path.resolve(import.meta.dirname, '..');
const APPROVER = 'ep:approver:jchen-controller';

// ── The clients ─────────────────────────────────────────────────────────────

/** The settings a client starts with. It gets no others from this machine. */
type Settings = Record<string, string>;
/** The arguments of the guarded call. */
type Call = Record<string, unknown>;
/** Somebody passes the link that a client has shown on to the approver, who decides. */
type PassOn = (link: string) => Promise<void>;
const LINK = /https?:\/\/\S+\/signoff\/sig_[0-9a-f]{32}/;

/** Runs a program to its end. A link that it logs is passed on while it still runs. */
async function run(command: string, args: string[], settings: Settings, input: unknown, passOn?: PassOn): Promise<string> {
  const child = spawn(command, args, { cwd: root, env: { PATH: process.env.PATH!, ...settings } });
  child.stdin.end(JSON.stringify(input));
  let output = '';
  let log = '';
  let decided: Promise<void> | undefined;
  child.stdout.setEncoding('utf8').on('data', (text) => { output += text; });
  child.stderr.setEncoding('utf8').on('data', (text) => {
    log += text;
    const link = LINK.exec(log)?.[0];
    if (!link || !passOn || decided) return;
    decided = passOn(link);
    decided.catch(() => child.kill()); // It would wait in vain.
  });
  const code = await new Promise((resolve, reject) => { child.on('close', resolve).on('error', reject); });
  await decided;
  if (code !== 0) throw new Error(`${command} ended with ${code}: ${log}`);
  return output;
}

/** The text of a page, as a person reads it. */
const readPage = async (link: string) => (await (await fetch(link)).text()).replace(/<[^>]+>/g, ' ');

const python = (program: string) => ['-B', '-c', program];
const preToolUse = (call: Call) => ({ hook_event_name: 'PreToolUse', tool_name: 'mcp__payments__pay', tool_input: call });

const AGENT_SDK_APPLICATION = `
import asyncio, json, sys
sys.path.insert(0, "integrations/claude-agent-sdk")
from guard_hook import emilia_pretooluse
print(json.dumps(asyncio.run(emilia_pretooluse(json.load(sys.stdin), None, None))))
`;

const LANGCHAIN_APPLICATION = `
import json, sys, types
# LangChain need not be installed for this. The guard takes only these two names from it.
tools = types.ModuleType("langchain_core.tools")
tools.BaseTool = type("BaseTool", (), {"__init__": lambda self, **fields: self.__dict__.update(fields)})
tools.ToolException = type("ToolException", (Exception,), {})
sys.modules.update({"langchain_core": types.ModuleType("langchain_core"), "langchain_core.tools": tools})
sys.path.insert(0, "integrations/langchain-emilia")
from langchain_emilia import EmiliaGateClient, EmiliaGuard, wrap_tool

class TransferFunds:
    name, description, args_schema = "transfer_funds", "", None
    def run(self, payload, callbacks=None):
        return "the tool ran"

guard = EmiliaGuard(client=EmiliaGateClient(signoff_timeout_s=20, poll_interval_s=0.05))
try:
    print(wrap_tool(TransferFunds(), guard)._run(**json.load(sys.stdin)))
except tools.ToolException as held:
    print(held)
print(*[record["event"] for record in guard.records])
`;

/** An agent that asks for approval, passes on the link and then polls, as the tool tells it to. */
async function mcpAgent(settings: Settings, call: Call, passOn?: PassOn): Promise<string> {
  const agent = new Client({ name: 'test-agent', version: '1' });
  await agent.connect(new StdioClientTransport({ command: process.execPath, args: ['mcp-server/bundle.js'], cwd: root, env: { PATH: process.env.PATH!, ...settings } }));
  const use = async (name: string, input: Call) => ((await agent.callTool({ name, arguments: input })) as any).content[0].text as string;
  try {
    let text = await use('ep_guard_action', {
      organization_id: settings.EP_ORG_ID, action_type: 'ai_agent_payment_action', target_resource_id: 'invoice-1', ...call,
    });
    const receipt_id = /^receipt_id: (.+)$/m.exec(text)?.[1];
    if (receipt_id) await passOn!(/^approve_at: (.+)$/m.exec(text)![1]);
    for (let state = 'PENDING'; receipt_id && state.startsWith('PENDING'); await sleep(50)) {
      state = await use('ep_check_signoff', { receipt_id });
      text += `\n${state}`;
    }
    return text;
  } finally {
    await agent.close();
  }
}

/** The plugin's guard answers at once. Its user passes on the link, and later looks there. */
async function claudeCodeUser(settings: Settings, call: Call, passOn?: PassOn): Promise<string> {
  const answer = await run(process.execPath, ['integrations/claude-code-plugin/hooks/guard.mjs'], settings, preToolUse(call));
  const link = LINK.exec(answer)?.[0];
  if (!link) return answer;
  await passOn!(link);
  return `${answer}\n${await readPage(link)}`;
}

/** How to put a call to each client, and how one learns there what became of the call. */
const clients: Record<string, { put: (settings: Settings, call: Call, passOn?: PassOn) => Promise<string>; approved: RegExp; rejected: RegExp; held: RegExp }> = {
  'Agent SDK guard': {
    put: (settings, call, passOn) => run('python3', python(AGENT_SDK_APPLICATION), { EP_SIGNOFF_TIMEOUT_S: '20', ...settings }, preToolUse(call), passOn),
    approved: /"allow".*APPROVED by a named human/,
    rejected: /"deny".*a named human REJECTED/,
    held: /"ask".*EMILIA was not asked.*Set EP_APPROVER_ID/,
  },
  'Claude Code plugin guard': {
    put: claudeCodeUser,
    approved: /"ask".*ep:approver:jchen-controller has to approve mcp__payments__pay[^]*This signoff has been approved/,
    rejected: /"ask".*ep:approver:jchen-controller has to approve mcp__payments__pay[^]*This signoff was rejected/,
    held: /"ask".*EMILIA was not asked.*Set EP_APPROVER_ID/,
  },
  // This one also consumes the receipt before the tool runs, and attests the execution after it.
  'LangChain guard': {
    put: (settings, call, passOn) => run('python3', python(LANGCHAIN_APPLICATION), settings, call, passOn),
    approved: /^the tool ran\nsignoff_opened allowed executed$/m,
    rejected: /BLOCKED: rejected by the named approver\. transfer_funds was NOT executed/,
    held: /Set EP_APPROVER_ID.*transfer_funds was NOT executed/,
  },
  'MCP server': {
    put: mcpAgent,
    approved: /^APPROVED_PENDING_CONSUME/m,
    rejected: /^DENIED/m,
    held: /^BLOCKED — EMILIA was not asked.*\nSet EP_APPROVER_ID/,
  },
};

// ── The tests ───────────────────────────────────────────────────────────────

/** A running service, and an organization on it with an agent and an approver. */
async function setting({ onTestFinished }: TestContext) {
  const organization = await signUp(APPROVER);
  const service = await startService();
  onTestFinished(service.stop);
  const settings = { EP_BASE_URL: service.url, EP_API_KEY: organization.apiKey, EP_ORG_ID: organization.organizationId };
  const asked = () => service.exchanges.find(({ request }) => request === 'POST /api/v1/signoffs/request');
  const refused = () => service.exchanges.filter(({ status }) => status >= 400);
  return { ...service, organization, settings, asked, refused };
}

describe.concurrent.each(Object.entries(clients))('%s', { timeout: 60_000 }, (_, client) => {
  it('gets its signoff approved by the named approver', async (test) => {
    const { organization, settings, exchanges, asked, refused } = await setting(test);
    const outcome = await client.put({ ...settings, EP_APPROVER_ID: APPROVER }, { amount: 82000 }, (link) => organization.decide(link, 'approved'));

    expect(refused()).toEqual([]);
    expect(exchanges[0]).toMatchObject({ request: 'POST /api/v1/trust-receipts', sent: { amount: 82000 }, answer: { required_assurance: 'A' } });
    expect(asked()).toMatchObject({ sent: { approver_id: APPROVER }, status: 201 });
    expect(outcome).toMatch(client.approved);
  });

  it('hears a rejection, for a call without an amount', async (test) => {
    const { organization, settings, exchanges, refused } = await setting(test);
    const outcome = await client.put({ ...settings, EP_APPROVER_ID: APPROVER }, {}, (link) => organization.decide(link, 'rejected'));

    expect(refused()).toEqual([]);
    expect(exchanges[0].sent).not.toHaveProperty('amount');
    expect(outcome).toMatch(client.rejected);
  });

  it.for(['', 'Jane Chen'])('holds the call and does not contact the service when EP_APPROVER_ID is %j', async (approver, test) => {
    const { settings, exchanges } = await setting(test);
    const outcome = await client.put({ ...settings, EP_APPROVER_ID: approver }, { amount: 82000 });

    expect(exchanges).toEqual([]);
    expect(outcome).toMatch(client.held);
  });
});

// With EP_SIGNOFF_TIMEOUT_S the plugin's guard waits first. Nobody sees the link meanwhile,
// so this approver has learned of the signoff in another way.
describe.concurrent('Claude Code plugin guard, told to wait for the decision', { timeout: 60_000 }, () => {
  it.for([
    { decision: 'approved', answer: /"ask".*received a named-human approval/ },
    { decision: 'rejected', answer: /"deny".*a named human REJECTED/ },
  ] as const)('hears that it is $decision', async ({ decision, answer }, test) => {
    const { url, organization, settings, asked, refused } = await setting(test);
    const outcome = clients['Claude Code plugin guard'].put({ ...settings, EP_APPROVER_ID: APPROVER, EP_SIGNOFF_TIMEOUT_S: '20' }, { amount: 82000 });
    await expect.poll(asked, { timeout: 10_000 }).toBeDefined();
    await organization.decide(`${url}/signoff/${asked()!.answer.signoff_id}`, decision);

    expect(await outcome).toMatch(answer);
    expect(refused()).toEqual([]);
  });
});

describe.concurrent('MCP server, on who names the approver', { timeout: 60_000 }, () => {
  it('takes the agent\'s approver_id where EP_APPROVER_ID is not set', async (test) => {
    const { organization, settings, asked } = await setting(test);
    const outcome = await mcpAgent(settings, { approver_id: APPROVER }, (link) => organization.decide(link, 'approved'));

    expect(asked()).toMatchObject({ sent: { approver_id: APPROVER }, status: 201 });
    expect(outcome).toMatch(clients['MCP server'].approved);
  });

  it('does not let the agent choose another approver than EP_APPROVER_ID', async (test) => {
    const { organization, settings, asked } = await setting(test);
    await mcpAgent({ ...settings, EP_APPROVER_ID: APPROVER }, { approver_id: 'ep:approver:somebody-else' }, (link) => organization.decide(link, 'approved'));

    expect(asked()).toMatchObject({ sent: { approver_id: APPROVER }, status: 201 });
  });

  it('passes on why the service refused', async (test) => {
    const { settings } = await setting(test);
    const outcome = await mcpAgent({ ...settings, EP_APPROVER_ID: APPROVER }, { action_type: 'no_such_action' });

    expect(outcome).toMatch(/^Error: action_type must be one of/);
  });
});

describe('openai-guard/receipt', () => {
  const invoice = { action_type: 'large_payment_release', target_resource_id: 'invoice_4421', amount: 84000 };
  /** Needs no signoff by policy, so an API key may decide on the seats of its quorum. */
  const nameChange = { action_type: 'benefit_address_change', target_resource_id: 'case_7', target_changed_fields: ['display_name'] };

  it('gets its signoff approved by the named approver', async (test) => {
    const { url: base, organization, refused } = await setting(test);
    const { apiKey, organizationId } = organization;
    const { receipt_id } = await mintReceipt({ apiKey, base, organization_id: organizationId, ...invoice });
    const { signoff_id } = await requestSignoff({ apiKey, base, receipt_id, approver_id: APPROVER });
    await organization.decide(`${base}/signoff/${signoff_id}`, 'approved');

    const response = await fetch(`${base}/api/v1/trust-receipts/${receipt_id}`, { headers: { authorization: `Bearer ${apiKey}` } });
    expect(await response.json()).toMatchObject({ receipt_status: 'approved_pending_consume', signoff_key_class: 'A' });
    expect(refused()).toEqual([]);
  });

  it('says that approver_id is missing', async (test) => {
    const { url: base, organization: { apiKey, organizationId } } = await setting(test);
    const { receipt_id } = await mintReceipt({ apiKey, base, organization_id: organizationId, ...invoice });
    await expect(requestSignoff({ apiKey, base, receipt_id })).rejects.toThrow('approver_id is required');
  });

  it('cannot use the approver\'s API key in place of the device where Class A is required', async (test) => {
    const { url: base, organization } = await setting(test);
    const { apiKey, organizationId } = organization;
    const { receipt_id, action_hash } = await mintReceipt({ apiKey, base, organization_id: organizationId, ...invoice });
    const { signoff_id } = await requestSignoff({ apiKey, base, receipt_id, approver_id: APPROVER });

    const byKey = { apiKey: organization.approverApiKey(), base, signoff_id, approved_action_hash: action_hash };
    await expect(approveSignoff(byKey)).rejects.toMatchObject({ status: 403, message: expect.stringContaining('requires a Class-A') });
    await expect(rejectSignoff(byKey)).rejects.toMatchObject({ status: 403, message: expect.stringContaining('requires a Class-A') });
  });

  it.for([
    { decide: approveSignoff, decision: 'approved' },
    { decide: rejectSignoff, decision: 'rejected' },
  ])('takes the approver\'s API key where it is not: $decision', async ({ decide, decision }, test) => {
    const { url: base, organization, refused } = await setting(test);
    const { apiKey, organizationId } = organization;
    const quorum_policy = { mode: 'threshold', required: 1, approvers: [{ role: 'lead', approver: APPROVER }] };
    const { receipt_id, action_hash } = await mintReceipt({ apiKey, base, organization_id: organizationId, ...nameChange, quorum_policy });
    // The quorum names the approvers, so the request does not.
    const { signoffs: [{ signoff_id }] } = await requestSignoff({ apiKey, base, receipt_id });

    await expect(decide({ apiKey: organization.approverApiKey(), base, signoff_id, approved_action_hash: action_hash }))
      .resolves.toMatchObject({ decision, approver_id: APPROVER });
    expect(refused()).toEqual([]);
  });
});

// Each client checks the ID before it contacts the service. The two must not disagree.
it.each([
  'integrations/claude-agent-sdk/guard_hook.py',
  'integrations/claude-code-plugin/hooks/guard.mts',
  'integrations/langchain-emilia/langchain_emilia/client.py',
  'mcp-server/index.ts',
])('%s accepts the approver IDs that the service accepts', (file) => {
  expect(readFileSync(path.join(root, file), 'utf8')).toContain(APPROVER_ID_PATTERN.source.slice(1, -1));
});
