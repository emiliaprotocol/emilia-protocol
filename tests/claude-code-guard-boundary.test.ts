// SPDX-License-Identifier: Apache-2.0
import fs from 'node:fs';
import path from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { startRedirectingHost } from './helpers/production-hosts.mjs';

const root = process.cwd();
const sourcePath = path.join(root, 'integrations/claude-code-plugin/hooks/guard.mts');
const runtimePath = path.join(root, 'integrations/claude-code-plugin/hooks/guard.mjs');
const readmePath = path.join(root, 'integrations/claude-code-plugin/README.md');
// One table for both guards, so that their lists cannot drift apart.
const table: {
  asks: string[];
  passes: string[];
  long: { start: string; repeat: string; times: number; close?: string }[];
} = JSON.parse(fs.readFileSync(path.join(root, 'tests/fixtures/guard-commands.json'), 'utf8'));

function runHook(event: object | string): string {
  const result = spawnSync(process.execPath, [runtimePath], {
    cwd: root,
    input: typeof event === 'string' ? event : JSON.stringify(event),
    encoding: 'utf8',
    env: {
      ...process.env,
      EP_API_KEY: '',
      EP_ORG_ID: '',
      EP_GUARD_PATTERNS: '',
    },
    // A pattern whose cost grows with the square of the length needs a minute or
    // more for the long commands below. It is killed instead, and the status is null.
    timeout: 20_000,
  });
  expect(result.status).toBe(0);
  return result.stdout;
}

function decisionOn(command: string): string {
  const output = runHook({ tool_name: 'Bash', tool_input: { command } });
  return output === '' ? 'passes' : JSON.parse(output).hookSpecificOutput.permissionDecision;
}

/** Run the hook connected to this address, on a call it sends to the policy engine. */
async function runConnectedHook(baseUrl: string): Promise<{ permissionDecision: string; permissionDecisionReason: string }> {
  const run = promisify(execFile)(process.execPath, [runtimePath], {
    cwd: root,
    env: {
      ...process.env, EP_BASE_URL: baseUrl, EP_API_KEY: 'secret', EP_ORG_ID: 'org', EP_GUARD_PATTERNS: '',
      EP_APPROVER_ID: 'approver-1', EP_SIGNOFF_TIMEOUT_S: '10',
    },
  });
  run.child.stdin!.end(JSON.stringify({ tool_name: 'mcp__payments__create_wire_transfer', tool_input: { amount: 82000 } }));
  return JSON.parse((await run).stdout).hookSpecificOutput;
}

describe('Claude Code heuristic guard boundary', () => {
  it('never emits allow and caps the blocking window', () => {
    const source = fs.readFileSync(sourcePath, 'utf8');
    expect(source).not.toMatch(/emit\(\s*['"]allow['"]/u);
    expect(source).toMatch(/requestedTimeout\s*:\s*0/u);
    expect(source).toMatch(/,\s*60,\s*\)/u);
  });

  it('holds an obvious destructive command but does not pretend to catch an encoded equivalent', () => {
    const direct = runHook({ tool_name: 'Bash', tool_input: { command: 'rm -rf ./build-output' } });
    expect(JSON.parse(direct).hookSpecificOutput.permissionDecision).toBe('ask');

    const encoded = runHook({
      tool_name: 'Bash',
      tool_input: { command: "printf 'cm0gLXJmIC4vYnVpbGQtb3V0cHV0' | base64 -d | sh" },
    });
    expect(encoded).toBe('');
  });

  it('REGRESSION: holds a call that it cannot read instead of letting it pass', () => {
    const unreadable = [
      '{"tool_name":"Bash","tool_input":', '', '[]', 'null', '{}', { tool_name: 7 }, { tool_input: { command: 'rm -rf /' } },
      { tool_name: 'Bash' }, { tool_name: 'Bash', tool_input: null }, { tool_name: 'Bash', tool_input: { command: ['rm', '-rf', '/'] } },
    ];
    for (const event of unreadable) {
      const { hookSpecificOutput } = JSON.parse(runHook(event));
      expect(hookSpecificOutput.permissionDecision).toBe('ask');
      expect(hookSpecificOutput.permissionDecisionReason).toContain('could not read this tool call');
    }
    expect(runHook({ tool_name: 'Bash', tool_input: { command: 'ls' } })).toBe('');
  });

  it('refuses a redirect: its target gets nothing and decides nothing', async () => {
    const reply = {
      receipt_id: 'tr_1', decision: 'allow_with_signoff', signoff_required: true, signoff_id: 'sig_1', receipt_status: 'approved',
    };
    const redirectOnlyReads = ({ method }: { method: string }) => method === 'GET';
    for (const [status, redirects, methods] of [
      ...[301, 302, 303, 307, 308].map((code) => [code, undefined, ['POST']] as const),
      // The poll for the approval, after the hook minted and asked for it.
      [302, redirectOnlyReads, ['POST', 'POST', 'GET']],
    ] as const) {
      const hosts = await startRedirectingHost({ status, reply, redirects });
      try {
        const { permissionDecision, permissionDecisionReason } = await runConnectedHook(hosts.origin);
        expect(permissionDecision).toBe('ask');
        expect(permissionDecisionReason).toContain(`redirected to ${hosts.target}; set EP_BASE_URL`);
        expect(hosts.received.map(({ method, headers }) => [method, headers.authorization]))
          .toEqual(methods.map((method) => [method, 'Bearer secret']));
        expect(hosts.elsewhere).toEqual([]);
      } finally {
        await hosts.close();
      }
    }
  }, 30_000);

  it('documents exact enforcement at the credential-owning boundary', () => {
    const readme = fs.readFileSync(readmePath, 'utf8');
    expect(readme).toContain('The hook therefore never emits `allow`');
    expect(readme).toContain('credential-owning execution boundary');
    expect(readme).toContain('Unmatched calls pass back to');
  });
});

describe('which shell commands a person has to confirm', { timeout: 60_000 }, () => {
  it.each(table.asks)('asks about %j', (command) => {
    expect(decisionOn(command)).toBe('ask');
  });

  it.each(table.passes)('passes %j', (command) => {
    expect(decisionOn(command)).toBe('passes');
  });

  // The Agent SDK guard asks about rm -f, and about git rm -r. Here -f alone is not
  // enough, and git rm -r is not rm -r: git keeps uncommitted changes.
  it.each([
    'rm -f build.log',
    'rm -f build.log && grep -r TODO src',
    'rm -f $(grep -rl stale out)',
    'find . -name "*.orig" -exec rm -f {} + -print',
    'git push origin main && rm -f push.log',
    'git rm -r --cached node_modules',
    'pnpm rm -r --filter ./apps lodash',
  ])('passes %j', (command) => {
    expect(decisionOn(command)).toBe('passes');
  });

  it.each(table.long)('decides on a long command without delay: %j', ({ start, repeat, times, close = '' }) => {
    expect(decisionOn(start + repeat.repeat(times) + close.repeat(times))).toBe('passes');
  });

  // integrations/claude-agent-sdk/tests runs the same table through guard_hook.py.
  it('gets the same answers from the Agent SDK guard', () => {
    const result = spawnSync('python3', ['-B', '-m', 'unittest', 'discover', '-s', 'integrations/claude-agent-sdk/tests'], {
      cwd: root,
      encoding: 'utf8',
    });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toMatch(/^Ran [1-9]\d* tests/mu);
  });
});
