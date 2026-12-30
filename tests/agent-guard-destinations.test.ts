// SPDX-License-Identifier: Apache-2.0
/**
 * A tool that changes where money goes, or who may do what, waits for a person in
 * every agent guard.
 *
 * One table of tool names is put to the Claude Code plugin's hook and to the Agent
 * SDK guard, both run the way they are shipped. langchain-emilia's own tests read
 * the same table. It stands in that folder because CI runs those tests from a copy
 * of that folder alone.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const root = process.cwd();
const plugin = path.join(root, 'integrations/claude-code-plugin/hooks/guard.mjs');
const agentSdk = path.join(root, 'integrations/claude-agent-sdk/guard_hook.py');
const langchain = path.join(root, 'integrations/langchain-emilia/langchain_emilia/guard.py');
const { holds, acts, asks, passes }: { holds: string[]; acts: string[]; asks: string[]; passes: string[] } = JSON.parse(
  readFileSync(path.join(root, 'integrations/langchain-emilia/tests/destination_tools.json'), 'utf8'),
);

// Loads the guard file as it is and puts every name on stdin to it, one after the other.
const ASK_AGENT_SDK = `
import asyncio, importlib.util, json, sys
spec = importlib.util.spec_from_file_location("guard_hook", sys.argv[1])
guard = importlib.util.module_from_spec(spec); spec.loader.exec_module(guard)
ask = lambda name: asyncio.run(guard.emilia_pretooluse({"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": {}}, None, None))
print(json.dumps([ask(name).get("hookSpecificOutput", {}).get("permissionDecision", "passes") for name in json.load(sys.stdin)]))
`;

function run(command: string, args: string[], input: string, env: Record<string, string> = {}): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: root, env: { ...process.env, EP_API_KEY: '', EP_ORG_ID: '', EP_GUARD_PATTERNS: '', ...env } });
    let out = ''; let err = '';
    child.stdout.on('data', (part) => { out += part; });
    child.stderr.on('data', (part) => { err += part; });
    child.on('error', reject);
    child.on('close', (code) => (code === 0 ? resolve(out) : reject(new Error(`${path.basename(command)} ended with ${code}: ${err}`))));
    child.stdin.end(input);
  });
}

async function askPlugin(name: string, env?: Record<string, string>): Promise<string> {
  const said = await run(process.execPath, [plugin], JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: name, tool_input: {} }), env);
  return said === '' ? 'passes' : JSON.parse(said).hookSpecificOutput.permissionDecision;
}
const askAgentSdk = async (names: string[], env?: Record<string, string>): Promise<string[]> =>
  JSON.parse(await run('python3', ['-B', '-c', ASK_AGENT_SDK, agentSdk], JSON.stringify(names), env));

/** The plugin's hook is one process for each call. Eight at a time. */
async function askPluginAll(names: string[]): Promise<string[]> {
  const said: string[] = [];
  for (let at = 0; at < names.length; at += 8) said.push(...await Promise.all(names.slice(at, at + 8).map((name) => askPlugin(name))));
  return said;
}
const answers = (names: string[], said: string[]) => Object.fromEntries(names.map((name, index) => [name, said[index]]));
const all = (names: string[], decision: string) => Object.fromEntries(names.map((name) => [name, decision]));

describe('a tool that changes where money goes, or who may do what', () => {
  it('waits for a person in the Claude Code plugin, and a tool that only reads does not', async () => {
    expect(answers(holds, await askPluginAll(holds))).toEqual(all(holds, 'ask'));
    expect(answers(acts, await askPluginAll(acts))).toEqual(all(acts, 'ask'));
    expect(answers(asks, await askPluginAll(asks))).toEqual(all(asks, 'ask'));
    expect(answers(passes, await askPluginAll(passes))).toEqual(all(passes, 'passes'));
  }, 60_000);

  it('waits for a person in the Agent SDK guard, and a tool that only reads does not', async () => {
    const names = [...holds, ...acts, ...asks, ...passes];
    expect(answers(names, await askAgentSdk(names))).toEqual({ ...all([...holds, ...acts, ...asks], 'ask'), ...all(passes, 'passes') });
  }, 60_000);

  it('waits in the plugin for a word of your own, even if it only reads', async () => {
    expect(await askPlugin('mcp__postgres__list_tables', { EP_GUARD_PATTERNS: 'postgres' })).toBe('ask');
    expect(await askPlugin('mcp__postgres__list_tables', { EP_GUARD_PATTERNS: 'netsuite' })).toBe('passes');
  });

  it('is recognized by the same words in all three guards', () => {
    const source = readFileSync(plugin.replace(/\.mjs$/, '.mts'), 'utf8');
    const words = Object.fromEntries([...source.matchAll(/^const (DESTINATION|SOUND_ALIKES|READS|CHANGES|CONTROL|CONTROL_PAIRS|COMMITS|MORE_CHANGES|LOOKS|WRITES_ABOUT|READS_FIRST|READS_LATER|ACTS_TOO|SPENDS|BOOKS|TRADES|PAYS|NO_SHOP|LOOKS_AHEAD|SORTS) = \/(.+)\/g?;$/gm)].map(([, name, pattern]) => [name, pattern]));
    expect(Object.keys(words)).toHaveLength(20);
    for (const guard of [agentSdk, langchain]) {
      const text = readFileSync(guard, 'utf8');
      const written = (name: string) => {
        const [, parts] = new RegExp(`^_${name} = re\\.compile\\(((?:\\s*r"[^"]+")+)\\)$`, 'm').exec(text) ?? [];
        return [...(parts ?? '').matchAll(/r"([^"]+)"/g)].map(([, part]) => part).join('');
      };
      expect(Object.fromEntries(Object.keys(words).map((name) => [name, written(name)])), path.basename(path.dirname(guard))).toEqual(words);
    }
  });

  describe('with EMILIA connected', () => {
    let server: http.Server; let env: Record<string, string>; const minted: any[] = [];
    beforeAll(async () => {
      server = http.createServer((request, response) => {
        let text = '';
        request.on('data', (part) => { text += part; });
        request.on('end', () => {
          minted.push(JSON.parse(text));
          response.setHeader('content-type', 'application/json');
          response.end(JSON.stringify({ decision: 'deny', reasons: ['test'], receipt_id: 'tr_test' }));
        });
      });
      await new Promise<void>((ready) => { server.listen(0, '127.0.0.1', ready); });
      env = { EP_BASE_URL: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, EP_API_KEY: 'ep_test', EP_ORG_ID: 'org_test', EP_APPROVER_ID: 'ep:approver:test' };
    });
    afterAll(() => new Promise((done) => { server.close(done); }));

    const guards: [string, (name: string) => Promise<string>][] = [
      ['the Claude Code plugin', (name) => askPlugin(name, env)],
      ['the Agent SDK guard', async (name) => (await askAgentSdk([name], env))[0]],
    ];

    it.each(guards)('is reported by %s as a vendor bank change that names its field', async (_guard, ask) => {
      minted.length = 0;
      expect(await ask('mcp__netsuite__update_vendor')).toBe('deny');
      expect(await ask('mcp__bank__wire_funds')).toBe('deny');
      expect(await ask('mcp__crypto__set_wallet_address')).toBe('deny');
      expect(await ask('mcp__stripe__create_refund')).toBe('deny');
      expect(await ask('mcp__postgres__execute_sql')).toBe('deny');
      expect(await ask('mcp__shop__checkout')).toBe('deny');
      expect(await ask('mcp__telco__top_up_account')).toBe('deny');
      expect(minted.map(({ action_type: type, target_changed_fields: fields }) => ({ type, fields }))).toEqual([
        { type: 'vendor_bank_account_change', fields: ['bank_account'] },
        { type: 'vendor_bank_account_change', fields: ['bank_account'] },
        { type: 'vendor_bank_account_change', fields: ['bank_account'] },
        { type: 'ai_agent_payment_action', fields: undefined },
        { type: 'ai_agent_payment_action', fields: undefined },
        { type: 'ai_agent_payment_action', fields: undefined },
        { type: 'ai_agent_payment_action', fields: undefined },
      ]);
    }, 60_000);

    // Each has a word that the guards look for, two of them in the server's name: "post" in postgres and "pay" in paypal.
    it.each(guards)('is not reported by %s if it only reads or checks out a branch', async (_guard, ask) => {
      minted.length = 0;
      for (const name of ['postgres__list_tables', 'paypal__list_transactions', 'erp__get_invoice', 'gmail__read_email', 'git__checkout', 'exchange__grid_get_orders']) {
        expect(await ask(`mcp__${name}`), name).toBe('passes');
      }
      expect(minted).toEqual([]);
    }, 60_000);

    // The policy has no action type for these, and the service answers 400 to one it does not know.
    it.each(guards)('is asked about by %s alone if it makes a commitment or changes rights, limits, keys or routing', async (_guard, ask) => {
      minted.length = 0;
      for (const name of ['admin__make_admin', 'shop__update_shipping_address', 'finance__raise_credit_limit', 'auth__create_api_key', 'net__update_webhook_url', 'esign__sign_contract', 'billing__create_subscription']) {
        expect(await ask(`mcp__${name}`), name).toBe('ask');
      }
      expect(minted).toEqual([]);
    }, 60_000);
  });
});
