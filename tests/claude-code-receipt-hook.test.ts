// SPDX-License-Identifier: Apache-2.0
//
// End-to-end checks for examples/claude-code. Each test runs the shipped mint
// script and the shipped PreToolUse hook as child processes inside an empty
// scratch directory, the way the example's README runs them.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const root = process.cwd();
const hookPath = path.join(root, 'examples/claude-code/receipt-hook.mjs');
const mintPath = path.join(root, 'examples/claude-code/mint-poc-receipt.mjs');
const readmePath = path.join(root, 'examples/claude-code/README.md');
const snippetPath = path.join(root, 'examples/claude-code/settings.snippet.json');

const COMMAND = 'rm -rf ./build';
const OTHER_COMMAND = 'git push --force origin main';

type Json = Record<string, any>;
interface HookResult {
  status: number | null;
  stderr: string;
}

let scratch = '';
let trustedKey = '';

beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'emilia-receipt-hook-'));
  trustedKey = '';
});

afterEach(() => {
  fs.rmSync(scratch, { recursive: true, force: true });
});

const receiptPath = () => path.join(scratch, '.emilia', 'receipt.json');
const ledgerPath = () => path.join(scratch, '.emilia', 'consumed.json');
const sha256Hex = (text: string) => crypto.createHash('sha256').update(text, 'utf8').digest('hex');
const actionFor = (command: string) => `claude-code.bash:${sha256Hex(command)}`;

/** The caller's environment without any EMILIA_* setting, plus `extra`. */
function environment(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const name of Object.keys(env)) {
    if (name.startsWith('EMILIA_')) delete env[name];
  }
  return { ...env, ...extra };
}

/** Approve one exact command with the POC approver and pin its key. */
function mint(command = COMMAND): Json {
  const result = spawnSync(process.execPath, [mintPath, command], {
    cwd: scratch,
    encoding: 'utf8',
    env: environment(),
  });
  expect(result.status, result.stderr).toBe(0);
  trustedKey = /EMILIA_TRUSTED_KEYS=(\S+)/.exec(result.stdout)?.[1] ?? '';
  expect(trustedKey).not.toBe('');
  return readReceipt();
}

/** Hand the hook the PreToolUse event Claude Code sends for a Bash command. */
function runHook(command = COMMAND, extra: Record<string, string> = {}, cwd = scratch): HookResult {
  const result = spawnSync(process.execPath, [hookPath], {
    cwd,
    input: JSON.stringify({ tool_name: 'Bash', tool_input: { command } }),
    encoding: 'utf8',
    env: environment({ EMILIA_TRUSTED_KEYS: trustedKey, ...extra }),
    timeout: 20_000,
  });
  return { status: result.status, stderr: result.stderr };
}

function readReceipt(): Json {
  return JSON.parse(fs.readFileSync(receiptPath(), 'utf8'));
}

function writeReceipt(doc: unknown): void {
  fs.writeFileSync(receiptPath(), JSON.stringify(doc, null, 2));
}

function readLedger(file = ledgerPath()): unknown {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

// The mint script's canonical form: I-JSON with sorted keys.
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  const record = value as Json;
  return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${canonicalize(record[key])}`).join(',')}}`;
}

/**
 * Have the POC approver sign a variant of the minted payload and make it the
 * receipt on disk. This is a genuine approval from the pinned key: only the
 * signed content differs from what the mint script wrote.
 */
function reissue(change: (payload: Json) => void): Json {
  const payload: Json = structuredClone(readReceipt().payload);
  change(payload);
  const saved = JSON.parse(fs.readFileSync(path.join(scratch, '.emilia', 'poc-key.json'), 'utf8'));
  const key = crypto.createPrivateKey({ key: Buffer.from(saved.pkcs8, 'base64'), format: 'der', type: 'pkcs8' });
  const doc = {
    '@version': 'EP-RECEIPT-v1',
    payload,
    signature: {
      algorithm: 'Ed25519',
      value: crypto.sign(null, Buffer.from(canonicalize(payload), 'utf8'), key).toString('base64url'),
    },
  };
  writeReceipt(doc);
  return doc;
}

function expectAllowed(result: HookResult): void {
  expect(result.status, result.stderr).toBe(0);
  expect(result.stderr).toContain('EMILIA: allowed');
}

function expectBlocked(result: HookResult, reason: string): void {
  expect(result.status, result.stderr).toBe(2);
  expect(result.stderr).toContain('EMILIA: blocked');
  expect(result.stderr).toContain(reason);
}

const REPLAY_REFUSED = 'already consumed (replay refused)';
const reversed = (record: Json): Json => Object.fromEntries(Object.entries(record).reverse());

// Every entry rewrites bytes the Ed25519 signature does not cover. The signed
// payload, and so the approval, is the same one each time.
const UNSIGNED_REWRITES: Array<[string, (doc: Json) => Json]> = [
  ['the algorithm label in lower case', (doc) => ({ ...doc, signature: { ...doc.signature, algorithm: 'ed25519' } })],
  ['the algorithm label in upper case', (doc) => ({ ...doc, signature: { ...doc.signature, algorithm: 'ED25519' } })],
  ['an extra top-level member', (doc) => ({ ...doc, x: 1 })],
  ['an extra member inside signature', (doc) => ({ ...doc, signature: { ...doc.signature, note: 'unsigned' } })],
  ['re-ordered top-level keys', (doc) => ({ signature: doc.signature, payload: doc.payload, '@version': doc['@version'] })],
  ['re-ordered payload keys', (doc) => ({ ...doc, payload: reversed(doc.payload) })],
  ['re-ordered claim keys', (doc) => ({ ...doc, payload: { ...doc.payload, claim: reversed(doc.payload.claim) } })],
];

describe('Claude Code receipt hook', { timeout: 60_000 }, () => {
  describe('one signed approval is spent once', () => {
    it('allows the approved command once and refuses the same receipt again', () => {
      const minted = mint();
      expectAllowed(runHook());
      expect(readLedger()).toEqual([minted.payload.receipt_id]);

      expectBlocked(runHook(), REPLAY_REFUSED);
      expect(readLedger()).toEqual([minted.payload.receipt_id]);
    });

    it.each(UNSIGNED_REWRITES)('still refuses a spent receipt presented with %s', (_label, rewrite) => {
      const minted = mint();
      expectAllowed(runHook());

      const rewritten = rewrite(structuredClone(minted));
      expect(JSON.stringify(rewritten)).not.toBe(JSON.stringify(minted));
      expect(canonicalize(rewritten.payload)).toBe(canonicalize(minted.payload));
      writeReceipt(rewritten);

      // The refusal is the replay refusal: the rewritten file still verifies
      // under the pinned key, so only the consumption record stands in its way.
      expectBlocked(runHook(), REPLAY_REFUSED);
      expect(readLedger()).toEqual([minted.payload.receipt_id]);
    });

    it('refuses every rewrite in turn and records the approval exactly once', () => {
      const minted = mint();
      expectAllowed(runHook());

      for (const [, rewrite] of UNSIGNED_REWRITES) {
        writeReceipt(rewrite(structuredClone(minted)));
        expectBlocked(runHook(), REPLAY_REFUSED);
      }
      expect(readLedger()).toEqual([minted.payload.receipt_id]);
    });

    it('keeps every spent receipt on record, not only the latest', () => {
      fs.mkdirSync(path.dirname(ledgerPath()), { recursive: true });
      fs.writeFileSync(ledgerPath(), JSON.stringify(['an-earlier-receipt']));

      const first = mint();
      expectAllowed(runHook());
      const second = mint();
      expect(second.payload.receipt_id).not.toBe(first.payload.receipt_id);
      expectAllowed(runHook());
      expect(readLedger()).toEqual(['an-earlier-receipt', first.payload.receipt_id, second.payload.receipt_id]);

      writeReceipt(first);
      expectBlocked(runHook(), REPLAY_REFUSED);
      writeReceipt(second);
      expectBlocked(runHook(), REPLAY_REFUSED);
      expect(fs.readdirSync(path.dirname(ledgerPath())).sort()).toEqual(['consumed.json', 'poc-key.json', 'receipt.json']);
    });

    it('spends the approval when a rewritten copy is presented first', () => {
      const minted = mint();
      writeReceipt({ x: 1, signature: { ...minted.signature, algorithm: 'ed25519' }, payload: reversed(minted.payload), '@version': minted['@version'] });
      expectAllowed(runHook());

      writeReceipt(minted);
      expectBlocked(runHook(), REPLAY_REFUSED);
      expect(readLedger()).toEqual([minted.payload.receipt_id]);
    });

    it.each([
      ['is missing', (payload: Json) => { delete payload.receipt_id; }],
      ['is empty', (payload: Json) => { payload.receipt_id = ''; }],
      ['is blank', (payload: Json) => { payload.receipt_id = '   '; }],
      ['is not a string', (payload: Json) => { payload.receipt_id = 7; }],
    ])('refuses a signed receipt whose receipt_id %s', (_label, change) => {
      mint();
      reissue(change);

      expectBlocked(runHook(), 'receipt rejected (missing_receipt_id)');
      expectBlocked(runHook(), 'receipt rejected (missing_receipt_id)');
      expect(fs.existsSync(ledgerPath())).toBe(false);
    });
  });

  describe('the approval binds the whole command', () => {
    it('mints an action id that carries the full SHA-256 of the command', () => {
      const minted = mint();
      expect(minted.payload.claim.action_type).toBe(actionFor(COMMAND));
      expect(minted.payload.claim.action_type).toMatch(/^claude-code\.bash:[0-9a-f]{64}$/u);
      expect(minted.payload.claim.command).toBe(COMMAND);
    });

    it('refuses another command and leaves the receipt unspent', () => {
      mint();
      expectBlocked(runHook(OTHER_COMMAND), 'receipt rejected (action_mismatch');
      expect(fs.existsSync(ledgerPath())).toBe(false);

      expectAllowed(runHook());
    });

    it('refuses an action id that carries only a prefix of the command digest', () => {
      mint();
      reissue((payload) => { payload.claim.action_type = `claude-code.bash:${sha256Hex(COMMAND).slice(0, 16)}`; });

      expectBlocked(runHook(), 'receipt rejected (action_mismatch');
      expect(fs.existsSync(ledgerPath())).toBe(false);
    });

    it.each([
      ['a different command', (payload: Json) => { payload.claim.command = 'rm -rf ~'; }],
      ['no command', (payload: Json) => { delete payload.claim.command; }],
    ])('refuses a receipt whose signed claim states %s', (_label, change) => {
      mint();
      reissue(change);

      expectBlocked(runHook(), 'receipt rejected (command_mismatch');
      expect(fs.existsSync(ledgerPath())).toBe(false);
    });
  });

  describe('nothing but a verified receipt lets a dangerous command through', () => {
    it('passes a command it does not classify as dangerous without keys or a receipt', () => {
      const result = runHook('ls -la');
      expect(result.status, result.stderr).toBe(0);
      expect(result.stderr).not.toContain('EMILIA');
      expect(fs.existsSync(path.join(scratch, '.emilia'))).toBe(false);
    });

    it('blocks when no approver key is pinned', () => {
      mint();
      expectBlocked(runHook(COMMAND, { EMILIA_TRUSTED_KEYS: '' }), 'no trusted approver keys configured');
    });

    it('blocks when there is no receipt and names the full action id to bring', () => {
      trustedKey = 'unused';
      const result = runHook();
      expectBlocked(result, 'no authorization receipt');

      const challenge = JSON.parse(result.stderr.trim().split('\n').at(-1) ?? '');
      expect(challenge['@version']).toBe('AE-CHALLENGE-v1');
      expect(challenge.required_evidence).toEqual([
        { type: 'authorization_receipt', action_type: actionFor(COMMAND), max_age_sec: 900 },
      ]);
    });

    it('blocks a receipt signed by a key that is not pinned', () => {
      mint();
      const { publicKey } = crypto.generateKeyPairSync('ed25519');
      const otherKey = publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');

      expectBlocked(runHook(COMMAND, { EMILIA_TRUSTED_KEYS: otherKey }), 'receipt rejected (untrusted_or_invalid_signature)');
    });

    it('blocks a receipt whose signed content was edited', () => {
      const minted = mint();
      minted.payload.created_at = new Date(Date.now() + 1000).toISOString();
      writeReceipt(minted);

      expectBlocked(runHook(), 'receipt rejected (untrusted_or_invalid_signature)');
    });

    it('blocks a receipt older than fifteen minutes', () => {
      mint();
      reissue((payload) => { payload.created_at = new Date(Date.now() - 16 * 60 * 1000).toISOString(); });

      expectBlocked(runHook(), 'receipt rejected (receipt_expired)');
    });

    it.each([
      ['a number', () => 7],
      ['an object', () => ({ length: 64 })],
      ['the signature as an array of bytes', (value: string) => [...Buffer.from(value, 'base64url')]],
    ])('blocks a receipt whose signature value is %s rather than a string', (_label, replace) => {
      const minted = mint();
      minted.signature.value = replace(minted.signature.value);
      writeReceipt(minted);

      expectBlocked(runHook(), 'receipt rejected (malformed_receipt)');
      expect(fs.existsSync(ledgerPath())).toBe(false);
    });
  });

  // Claude Code passes a hook's command to `sh -c` in the session's current
  // directory, with CLAUDE_PROJECT_DIR set, and by default only exit code 2
  // blocks the call (https://code.claude.com/docs/en/hooks). `node` exits 1 when
  // it cannot find the script.
  describe('the wiring in settings.snippet.json', () => {
    const [entry] = JSON.parse(fs.readFileSync(snippetPath, 'utf8')).hooks.PreToolUse;
    const [wired] = entry.hooks;

    it.skipIf(process.platform === 'win32')('still blocks after the session changes directory', () => {
      mint();
      const elsewhere = path.join(scratch, 'sub');
      fs.mkdirSync(elsewhere);

      const result = spawnSync('sh', ['-c', wired.command], {
        cwd: elsewhere,
        input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: COMMAND } }),
        encoding: 'utf8',
        env: environment({ EMILIA_TRUSTED_KEYS: trustedKey, CLAUDE_PROJECT_DIR: root }),
        timeout: 20_000,
      });
      expectBlocked({ status: result.status, stderr: result.stderr }, 'no authorization receipt');
    });

    it('gates Bash and blocks when the hook itself fails', () => {
      expect(entry.matcher).toBe('Bash');
      expect(wired).toMatchObject({ type: 'command', onFailure: 'block' });
    });
  });

  describe('the consumption ledger', () => {
    it.each([
      ['is cut short', '["1f0e'],
      ['holds an object', '{}'],
      ['holds null', 'null'],
    ])('blocks rather than start over when the ledger %s', (_label, content) => {
      mint();
      fs.writeFileSync(ledgerPath(), content);

      expectBlocked(runHook(), 'consumption ledger');
      expect(fs.readFileSync(ledgerPath(), 'utf8')).toBe(content);
    });

    it('blocks when the ledger path is not a readable file', () => {
      mint();
      fs.mkdirSync(ledgerPath());

      expectBlocked(runHook(), 'could not be read');
    });

    // A dangling link reads as "no ledger yet" and then cannot be written, which
    // reaches the write failure as any user, root included.
    it.skipIf(process.platform === 'win32')('blocks when the consumption record cannot be written', () => {
      mint();
      fs.symlinkSync(path.join(scratch, 'missing', 'consumed.json'), ledgerPath());

      expectBlocked(runHook(), 'could not record one-time consumption');
      expect(fs.existsSync(path.join(scratch, 'missing'))).toBe(false);
    });

    it.skipIf(process.platform === 'win32')('records the use in the ledger a link points to', () => {
      const minted = mint();
      const shared = path.join(scratch, 'shared-ledger.json');
      fs.writeFileSync(shared, '[]');
      fs.symlinkSync(shared, ledgerPath());

      expectAllowed(runHook());
      expect(readLedger(shared)).toEqual([minted.payload.receipt_id]);
      expect(fs.lstatSync(ledgerPath()).isSymbolicLink()).toBe(true);
    });

    it('keeps the ledger where EMILIA_CONSUMED_LEDGER points', () => {
      const elsewhere = fs.mkdtempSync(path.join(os.tmpdir(), 'emilia-ledger-'));
      try {
        const ledger = path.join(elsewhere, 'state', 'consumed.json');
        const minted = mint();

        expectAllowed(runHook(COMMAND, { EMILIA_CONSUMED_LEDGER: ledger }));
        expect(readLedger(ledger)).toEqual([minted.payload.receipt_id]);
        expect(fs.existsSync(ledgerPath())).toBe(false);

        expectBlocked(runHook(COMMAND, { EMILIA_CONSUMED_LEDGER: ledger }), REPLAY_REFUSED);
      } finally {
        fs.rmSync(elsewhere, { recursive: true, force: true });
      }
    });

    // The next two tests pin limits the README states, so the two cannot drift
    // apart: whoever can delete the ledger resets one-time use, and the default
    // ledger path follows the directory the hook runs in.
    it('cannot tell a deleted ledger from a first run, and says so', () => {
      mint();
      expectAllowed(runHook());
      expectBlocked(runHook(), REPLAY_REFUSED);

      fs.rmSync(ledgerPath());
      expectAllowed(runHook());

      const readme = fs.readFileSync(readmePath, 'utf8').replace(/\s+/gu, ' ');
      expect(readme).toContain('a missing ledger looks the same as a first run');
    });

    it('keeps one ledger across directories only when its path is absolute, and says so', () => {
      const minted = mint();
      expectAllowed(runHook());

      const elsewhere = path.join(scratch, 'sub');
      fs.mkdirSync(path.join(elsewhere, '.emilia'), { recursive: true });
      fs.copyFileSync(receiptPath(), path.join(elsewhere, '.emilia', 'receipt.json'));

      expectBlocked(runHook(COMMAND, { EMILIA_CONSUMED_LEDGER: ledgerPath() }, elsewhere), REPLAY_REFUSED);
      expectAllowed(runHook(COMMAND, {}, elsewhere));
      expect(readLedger(path.join(elsewhere, '.emilia', 'consumed.json'))).toEqual([minted.payload.receipt_id]);

      const readme = fs.readFileSync(readmePath, 'utf8').replace(/\s+/gu, ' ');
      expect(readme).toContain('Its default path is relative to the directory the hook runs in.');
      expect(readme).toContain('Setting `EMILIA_CONSUMED_LEDGER` to an absolute path');
    });
  });
});
