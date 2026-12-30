import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const script = join(root, 'scripts', 'emilia-gate.mjs');
// scripts/emilia-gate.mjs (and its imports) are being migrated .js -> .ts with
// specifiers left as .js (see scripts/ts-loader/README.md); plain `node` needs
// the resolution loader to follow that, unlike webpack/vite which do it natively.
const tsLoader = join(root, 'scripts', 'ts-loader', 'register.mjs');

function hook(input, env = {}) {
  return spawnSync(process.execPath, ['--import', tsLoader, script, '--hook'], {
    cwd: root,
    input,
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
}

function action(input: object) {
  return spawnSync(process.execPath, ['--import', tsLoader, script, '--action', JSON.stringify(input), '--json'], { cwd: root, encoding: 'utf8' });
}

describe('scripts/emilia-gate.mjs --action', () => {
  it.each(['vendor_bank_acount_change', 'credit_limit_change', '', undefined])('refuses the action type %j and names the ones it knows', (actionType) => {
    const r = action({ actionType, targetChangedFields: ['display_name'] });
    expect(r.status).toBe(2);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain(`no action type ${JSON.stringify(actionType ?? null)}`);
    for (const known of ['vendor_bank_account_change', 'large_payment_release', 'policy_rollout']) expect(r.stderr).toContain(known);
  });

  it('decides the ones it knows', () => {
    const held = action({ actionType: 'vendor_bank_account_change' });
    expect([held.status, JSON.parse(held.stdout).verdict.decision]).toEqual([2, 'allow_with_signoff']);
    const passed = action({ actionType: 'benefit_address_change', targetChangedFields: ['display_name'] });
    expect([passed.status, JSON.parse(passed.stdout).verdict.decision]).toEqual([0, 'allow']);
  });
});

describe('scripts/emilia-gate.mjs hook fail-closed behavior', () => {
  it('holds on malformed hook JSON', () => {
    const r = hook('{not-json');
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('Could not parse');
  });

  it('holds when EMILIA_GATE=off is attempted', () => {
    const r = hook(JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'ls' } }), { EMILIA_GATE: 'off' });
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('fail-closed');
  });

  it('allows explicitly read-only shell commands', () => {
    const r = hook(JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'git status --short' } }));
    expect(r.status).toBe(0);
  });

  it('holds unclassified shell commands by default', () => {
    const r = hook(JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'node deploy.js' } }));
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('unclassified shell command');
  });
});
