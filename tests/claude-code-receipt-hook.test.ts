// SPDX-License-Identifier: Apache-2.0
//
// End-to-end checks for examples/claude-code. Each test runs the shipped mint
// script and the shipped PreToolUse hook as child processes inside an empty
// scratch directory, the way the example's README runs them.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const root = process.cwd();
const hookPath = path.join(root, 'examples/claude-code/receipt-hook.mjs');
const mintPath = path.join(root, 'examples/claude-code/mint-poc-receipt.mjs');
const snippetPath = path.join(root, 'examples/claude-code/settings.snippet.json');
const readmePath = path.join(root, 'examples/claude-code/README.md');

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
  // Resolved, because Claude Code reports resolved directories and os.tmpdir()
  // is a symlink on some systems.
  scratch = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'emilia-receipt-hook-')));
  trustedKey = '';
});

afterEach(() => {
  fs.rmSync(scratch, { recursive: true, force: true });
});

const receiptPath = (dir = scratch) => path.join(dir, '.emilia', 'receipt.json');
const ledgerPath = (dir = scratch) => path.join(dir, '.emilia', 'consumed');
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

/** A directory other than the one the approval is for. */
function subdirectory(name = 'sub'): string {
  const dir = path.join(scratch, name);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

/** Approve one exact command with the POC approver and pin its key. */
function mint(command = COMMAND, options: string[] = []): Json {
  const result = spawnSync(process.execPath, [mintPath, ...options, command], {
    cwd: scratch,
    encoding: 'utf8',
    env: environment(),
  });
  expect(result.status, result.stderr).toBe(0);
  trustedKey = /EMILIA_TRUSTED_KEYS=(\S+)/.exec(result.stdout)?.[1] ?? '';
  expect(trustedKey).not.toBe('');
  return readReceipt(options[0] === '--cwd' ? path.resolve(scratch, options[1]) : scratch);
}

/** The PreToolUse event Claude Code sends for a Bash command about to run in `cwd`. */
const bashEvent = (command: unknown, cwd: unknown = scratch) => JSON.stringify({
  hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command }, cwd,
});

/** Run the hook in the directory `cwd` with exactly `input` on stdin. */
function runHookWith(input: string, extra: Record<string, string> = {}, cwd = scratch, script = hookPath): HookResult {
  const result = spawnSync(process.execPath, [script], {
    cwd,
    input,
    encoding: 'utf8',
    env: environment({ EMILIA_TRUSTED_KEYS: trustedKey, ...extra }),
    // A hook that hangs is killed and reports no status, which fails the test.
    timeout: 20_000,
  });
  return { status: result.status, stderr: result.stderr };
}

/** Claude Code runs a hook in the directory it names in the event. */
const runHook = (command = COMMAND, extra: Record<string, string> = {}, cwd = scratch): HookResult => (
  runHookWith(bashEvent(command, cwd), extra, cwd)
);

function readReceipt(dir = scratch): Json {
  return JSON.parse(fs.readFileSync(receiptPath(dir), 'utf8'));
}

function writeReceipt(doc: unknown, dir = scratch): void {
  fs.mkdirSync(path.dirname(receiptPath(dir)), { recursive: true });
  fs.writeFileSync(receiptPath(dir), JSON.stringify(doc, null, 2));
}

/** The receipt ids on record in a ledger directory, sorted. */
function spentIn(ledger = ledgerPath()): string[] {
  return fs.readdirSync(ledger)
    .map((name) => JSON.parse(fs.readFileSync(path.join(ledger, name), 'utf8')).receipt_id)
    .sort();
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
      expect(spentIn()).toEqual([minted.payload.receipt_id]);

      expectBlocked(runHook(), REPLAY_REFUSED);
      expect(spentIn()).toEqual([minted.payload.receipt_id]);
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
      expect(spentIn()).toEqual([minted.payload.receipt_id]);
    });

    it('refuses every rewrite in turn and records the approval exactly once', () => {
      const minted = mint();
      expectAllowed(runHook());

      for (const [, rewrite] of UNSIGNED_REWRITES) {
        writeReceipt(rewrite(structuredClone(minted)));
        expectBlocked(runHook(), REPLAY_REFUSED);
      }
      expect(spentIn()).toEqual([minted.payload.receipt_id]);
    });

    it('keeps every spent receipt on record, not only the latest', () => {
      const first = mint();
      expectAllowed(runHook());
      const second = mint();
      expect(second.payload.receipt_id).not.toBe(first.payload.receipt_id);
      expectAllowed(runHook());
      expect(spentIn()).toEqual([first.payload.receipt_id, second.payload.receipt_id].sort());

      writeReceipt(first);
      expectBlocked(runHook(), REPLAY_REFUSED);
      writeReceipt(second);
      expectBlocked(runHook(), REPLAY_REFUSED);
      expect(fs.readdirSync(path.dirname(ledgerPath())).sort()).toEqual(['consumed', 'poc-key.json', 'receipt.json']);
    });

    // Preloaded into every run: stop between preparing the ledger directory and
    // creating the marker until all the runs have got that far. A hook that
    // looks for the marker before writing it then lets several runs through.
    it('allows exactly one of many simultaneous runs', async () => {
      const RUNS = 8;
      const rendezvous = path.join(scratch, 'rendezvous.mjs');
      fs.writeFileSync(rendezvous, `
        import fs from 'node:fs';
        const { mkdirSync } = fs;
        fs.mkdirSync = (...args) => {
          const made = mkdirSync(...args);
          fs.writeFileSync(process.env.ARRIVALS + '/' + process.pid, '');
          while (fs.readdirSync(process.env.ARRIVALS).length < ${RUNS});
          return made;
        };
      `);
      for (let round = 0; round < 5; round += 1) {
        const minted = mint();
        const arrivals = subdirectory(`arrivals-${round}`);
        const statuses = await Promise.all(Array.from({ length: RUNS }, () => new Promise((resolve) => {
          const run = spawn(process.execPath, ['--import', pathToFileURL(rendezvous).href, hookPath], {
            cwd: scratch,
            env: environment({ EMILIA_TRUSTED_KEYS: trustedKey, ARRIVALS: arrivals }),
            stdio: ['pipe', 'ignore', 'ignore'],
            timeout: 20_000,
          });
          run.on('close', resolve);
          run.stdin.end(bashEvent(COMMAND));
        })));

        expect(fs.readdirSync(arrivals)).toHaveLength(RUNS);
        expect(statuses.sort()).toEqual([0, ...Array(RUNS - 1).fill(2)]);
        expect(spentIn()).toContain(minted.payload.receipt_id);
      }
    });

    it('spends the approval when a rewritten copy is presented first', () => {
      const minted = mint();
      writeReceipt({ x: 1, signature: { ...minted.signature, algorithm: 'ed25519' }, payload: reversed(minted.payload), '@version': minted['@version'] });
      expectAllowed(runHook());

      writeReceipt(minted);
      expectBlocked(runHook(), REPLAY_REFUSED);
      expect(spentIn()).toEqual([minted.payload.receipt_id]);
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

  describe('the approval binds the directory', () => {
    it('signs the resolved directory the command was approved for', () => {
      expect(mint().payload.claim.cwd).toBe(scratch);
    });

    it('refuses a copy of the receipt in another directory, spent or not', () => {
      const minted = mint();
      const elsewhere = subdirectory();
      writeReceipt(minted, elsewhere);

      expectBlocked(runHook(COMMAND, {}, elsewhere), 'receipt rejected (directory_mismatch');
      expect(fs.existsSync(ledgerPath(elsewhere))).toBe(false);

      expectAllowed(runHook());
      expectBlocked(runHook(COMMAND, {}, elsewhere), 'receipt rejected (directory_mismatch');
      expectBlocked(runHook(COMMAND, { EMILIA_RECEIPT: receiptPath() }, elsewhere), 'receipt rejected (directory_mismatch');
    });

    // The directory is the one Claude Code names in the event. Where the hook
    // process runs and where the session started change neither the check nor
    // the ledger, so they cannot be used to spend a receipt twice.
    it('keeps one ledger however the hook is started', () => {
      const minted = mint();
      const elsewhere = subdirectory();
      expectAllowed(runHookWith(bashEvent(COMMAND), { CLAUDE_PROJECT_DIR: elsewhere }, elsewhere));
      expect(spentIn()).toEqual([minted.payload.receipt_id]);

      expectBlocked(runHook(), REPLAY_REFUSED);
      expectBlocked(runHookWith(bashEvent(COMMAND), {}, root), REPLAY_REFUSED);
    });

    it.skipIf(process.platform === 'win32')('treats two spellings of one directory as the same directory', () => {
      const minted = mint();
      const alias = path.join(scratch, 'alias');
      fs.symlinkSync(scratch, alias);

      expectAllowed(runHook(COMMAND, {}, alias));
      expectBlocked(runHook(), REPLAY_REFUSED);
      expect(spentIn()).toEqual([minted.payload.receipt_id]);
    });

    it.each([
      ['another directory', (payload: Json) => { payload.claim.cwd = path.dirname(scratch); }],
      ['no directory', (payload: Json) => { delete payload.claim.cwd; }],
    ])('refuses a receipt whose signed claim names %s', (_label, change) => {
      mint();
      reissue(change);

      expectBlocked(runHook(), 'receipt rejected (directory_mismatch');
      expect(fs.existsSync(ledgerPath())).toBe(false);
    });

    it('approves a command for another directory with --cwd, under the same approver key', () => {
      mint();
      const firstKey = trustedKey;
      const elsewhere = subdirectory();
      const minted = mint(COMMAND, ['--cwd', 'sub']);
      expect(trustedKey).toBe(firstKey);
      expect(minted.payload.claim.cwd).toBe(elsewhere);
      expect(fs.readdirSync(path.join(elsewhere, '.emilia'))).toEqual(['receipt.json']);

      expectAllowed(runHook(COMMAND, {}, elsewhere));
      expectBlocked(runHook(COMMAND, {}, elsewhere), REPLAY_REFUSED);
      expectAllowed(runHook());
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
      expect(challenge.cwd).toBe(scratch);
    });

    // allow_with_signoff says a human signoff is still to be verified. The hook
    // verifies none, so it must not take that outcome for an approval.
    it.each(['allow_with_signoff', 'deny', undefined])('blocks a signed receipt whose outcome is %s', (outcome) => {
      mint();
      reissue((payload) => {
        if (outcome === undefined) delete payload.claim.outcome;
        else payload.claim.outcome = outcome;
      });

      expectBlocked(runHook(), 'receipt rejected (outcome_not_accepted');
      expect(fs.existsSync(ledgerPath())).toBe(false);
    });

    // A pinned key can sign for many people. The receipt names the one it means.
    it.each([
      ['for somebody else', 'ep:org:mallory:production', 'ep:org:acme:production', 'audience_mismatch'],
      ['for somebody, while the hook does not know who it is', 'ep:org:acme:production', '', 'audience_unpinned'],
      ['for nobody, while the hook says who it is', undefined, 'ep:org:acme:production', 'audience_missing'],
      ['under a setting that names nobody', 'ep:org:acme:production', ',', 'audience_option_invalid'],
    ])('blocks a signed receipt %s', (_what, audience, setting, reason) => {
      mint();
      reissue((payload) => { if (audience) payload.audience = audience; });

      expectBlocked(runHook(COMMAND, { EMILIA_AUDIENCE: setting }), `receipt rejected (${reason}`);
      expect(fs.existsSync(ledgerPath())).toBe(false);
    });

    it('allows a signed receipt that names one of the values in EMILIA_AUDIENCE', () => {
      mint();
      reissue((payload) => { payload.audience = 'ep:org:acme:production'; });

      expectAllowed(runHook(COMMAND, { EMILIA_AUDIENCE: 'ep:org:acme:staging, ep:org:acme:production' }));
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

  // Claude Code blocks on exit 2 only. Any other failure of the hook lets the
  // command run, so an error must come out as exit 2 like every refusal.
  describe('an error in the hook blocks', () => {
    it.each([
      ['is not JSON', () => 'not json'],
      ['is empty', () => ''],
      ['is null', () => 'null'],
      ['names no tool', () => JSON.stringify({ tool_input: { command: COMMAND }, cwd: scratch })],
      ['carries a command that is not a string', () => bashEvent(['rm', '-rf', './build'])],
      ['names a directory that does not exist', () => bashEvent(COMMAND, path.join(scratch, 'missing'))],
      ['names no directory', () => bashEvent(COMMAND, null)],
    ])('when its input %s', (_label, input) => {
      mint();
      expectBlocked(runHookWith(input()), '');
      expect(fs.existsSync(ledgerPath())).toBe(false);
    });

    it('when EMILIA_HOOK_PATTERNS is not a valid expression, whatever the command', () => {
      expectBlocked(runHook('ls -la', { EMILIA_HOOK_PATTERNS: 'docker||(' }), 'EMILIA_HOOK_PATTERNS cannot be used');
      expect(runHook('ls -la', { EMILIA_HOOK_PATTERNS: 'docker' }).status).toBe(0);
      expectBlocked(runHook('docker ps', { EMILIA_HOOK_PATTERNS: 'docker' }), 'no trusted approver keys configured');
    });

    it('when the verifier cannot be loaded', () => {
      mint();
      const alone = path.join(subdirectory('examples/claude-code'), 'receipt-hook.mjs');
      fs.copyFileSync(hookPath, alone);

      expectBlocked(runHookWith(bashEvent(COMMAND), {}, scratch, alone), 'failed before it could decide');
      expect(runHookWith(bashEvent('ls -la'), {}, scratch, alone).status).toBe(0);
    });

    it('when the receipt is too large to be one', () => {
      mint();
      fs.truncateSync(receiptPath(), 8 * 1024 * 1024 + 1);
      expectBlocked(runHook(), 'could not be read (larger than 8388608 bytes)');
    });

    it.skipIf(process.platform === 'win32')('when the receipt is a FIFO, without waiting for a writer', () => {
      mint();
      fs.rmSync(receiptPath());
      expect(spawnSync('mkfifo', [receiptPath()]).status).toBe(0);
      expectBlocked(runHook(), 'could not be read (not a regular file)');
    });

    // Patterns from EMILIA_HOOK_PATTERNS are tried after the built-in ones. A
    // built-in pattern that takes minutes over this text would run into the time
    // limit Claude Code gives a hook before the operator's pattern is reached.
    it('without delay when a long command is written to keep the patterns busy', () => {
      const padded = `docker system prune # ${'curl -X POST '.repeat(10_000)}`;
      expectBlocked(runHook(padded, { EMILIA_HOOK_PATTERNS: 'docker system prune' }), 'no trusted approver keys configured');
    });
  });

  describe('which commands need a receipt', () => {
    it.each([
      // rm: the flags together or apart, in either order, before or after a path
      ['rm -r -f ./build', 2],
      ['rm -f -r ./build', 2],
      ['rm --recursive --force ./build', 2],
      ['rm --force --recursive ./build', 2],
      ['rm -R --force ./build', 2],
      ['rm ./build -rf', 2],
      ['rm -v ./build "my dist" -f -r', 2],
      ['cd app && sudo rm -r -f build', 2],
      ['rm \\\n  -r -f ./build', 2],
      ['# a comment ends with its line\\\nrm -r ./build', 2],
      ['gsutil rm -raf gs://bucket/dir', 2],
      ['git rm -r -f src', 2],
      ['git rm src -r --force', 2],
      ['rm build.log', 0],
      ['rm -f build.log', 0],
      ['rm -f build.log && grep -r TODO src', 0],
      ['rm -f build.log; ls -r', 0],
      ['rm -f build.log\ngrep -r TODO src', 0],
      ['rm -- -rf', 0],
      ['rm -f $(grep -rl stale out)', 0],
      ['find . -name "*.orig" -exec rm -f {} + -print', 0],
      ['docker run --rm -v "$PWD":/w alpine cp -rf a b', 0],

      // A flag in $( ) or ` ` is for the command in there. One after it is for rm.
      ['rm -f $(sort -r list | head -1)', 0],
      ['rm -f `ls -r` $(grep -l "$(cat pattern)" -r src)', 0],
      ['rm $(git ls-files -o | head -n 20) -r', 2],
      ['rm `cat more` "$(dirname "$(node -p "require.resolve(\'x\')" | tail -1)")" -r', 2],
      ['log=$(cd app && rm `cat name` -r)', 2],
      ['log=`cd app && rm $(cat name) -r`', 2],
      ['log=$(rm -v \\\n  -r build)', 2],
      ["rm 'notes $(' -r", 2],

      // rm -r deletes what rm -rf deletes when there is no terminal to ask on.
      // As a subcommand of git or pnpm it is something else.
      ['rm -r ./build', 2],
      ['rm ./build --recursive', 2],
      ['find . -name dist -prune -exec rm -r {} +', 2],
      ['docker run --rm alpine rm -r /data', 2],
      ['git --version\nrm -r build', 2],
      ['git --version\nsudo rm -r build', 2],
      ['npm -v\nrm -r node_modules', 2],
      ['pnpm -r exec rm -r dist', 2],
      ['git rm -r --cached node_modules', 0],
      ['git -C web rm -r --cached dist', 0],
      ['pnpm rm -r --filter ./apps lodash', 0],
      ['npm rm -r lodash', 0],

      ['git push -f origin main', 2],
      ['git push origin main -f', 2],
      ['git push -uf origin main', 2],
      ['git push origin +main', 2],
      ["git push origin main '+refs/heads/dev:refs/heads/dev'", 2],
      ['git push --mirror backup', 2],
      ['git -C app push --force', 2],
      ['git -c user.name="A B" -C my\\ app push origin main -f', 2],
      ['git push origin main \\\n  --force-with-lease', 2],
      ['git push origin $(git branch --show-current | head -n 1) --force', 2],
      ['git push -u origin HEAD', 0],
      ['git push --follow-tags origin feature/a+b-f', 0],
      ['git push origin main && rm -f push.log', 0],
      ['git push origin main 2>&1 | tail -f', 0],
      ['git push origin main; echo +1', 0],
      ['git push origin main\nrm -f push.log', 0],
      ['git fetch origin +main:main', 0],

      ['psql -c "drop table users"', 2],
      ['psql -c "TRUNCATE users, orders CASCADE"', 2],
      ["mysql -e 'TRUNCATE `users`'", 2],
      ['truncate -s 0 app.log', 0],
      ['grep -rn TRUNCATE src', 0],
      ['git commit -m "truncate titles"', 0],
      ['git commit -m "TRUNCATE is faster"', 0],

      ['terraform -chdir=infra apply', 2],
      ['terraform -chdir="$ROOT/my infra" destroy', 2],
      ['terraform -chdir=infra plan -out=apply.tfplan', 0],

      ['kubectl -n prod delete pod web', 2],
      ['kubectl \\\n  --context "my prod" --namespace=web \\\n  delete pod api', 2],
      ['kubectl -n prod auth can-i delete pods', 0],
      ['kubectl --context prod get pod delete-me', 0],

      ['aws --profile prod ec2 terminate-instances --instance-ids i-1', 2],
      ['aws ec2 --region us-east-1 terminate-instances --instance-ids i-1', 2],
      ['aws s3 rm s3://bucket/key', 2],
      ['aws --profile prod s3 --region us-east-1 rb s3://bucket', 2],
      // Only aws s3 has rm and rb: these delete one ordinary file.
      ['cd infra/aws && rm -f plan.out', 0],
      ['git checkout -b feature/aws && rm old.tf', 0],
      ['ls ~/.aws 2>/dev/null; rm -f /tmp/x', 0],
      // The exception for git rm and pnpm rm ends with the line and the option.
      ['npm install -g pnpm\nrm -r build', 2],
      ['pnpm -r exec rm -r dist/assets', 2],
      ['git rm -r old-docs', 0],
      ['pnpm rm -r left-pad/dist', 0],
      ['aws ecr batch-delete-image --repository-name app', 2],
      ['aws --profile prod s3 cp delete-me.txt s3://bucket', 0],
      ['aws cloudformation wait stack-delete-complete --stack-name app', 0],

      ['stripe refunds create --charge ch_1', 2],
      ['cat wire.json | bank send', 2],
      ['bank payouts create --amount 100', 2],
      ['curl https://api.stripe.com/v1/payouts -u "$KEY:" -d amount=1100', 2],
      ['curl https://api.stripe.com/v1/balance -u "$KEY:"', 0],
      ['git add app/transfers/create.tsx', 0],

      ['curl -X POST https://prod.example.com/v1', 2],
      ['curl -s -XDELETE "https://api.prod.example.com/v1"', 2],
      ['curl -X GET https://a.example && curl -X PUT -d @f https://prod.example.com', 2],
      ['curl -X POST -H "A: $(curl -s https://auth.example.com)" https://prod.example.com/v1', 2],
      ['curl -sX POST https://prod.example.com/v1', 2],
      ["curl -X 'DELETE' 'https://prod.example.com/v1'", 2],
      ['curl --request PATCH prod-api:8080/v1', 2],
      ['curl "https://prod.example.com/v1?a=1&b=2" -X DELETE', 2],
      ['curl -d @body.json https://prod.example.com/v1', 2],
      ['curl https://prod.example.com/v1 --json "{}"', 2],
      ['curl -sT app.zip "$PROD_URL/upload"', 2],
      ['curl -G --request POST -d a=1 "https://$API_PROD_HOST/v1"', 2],
      ['curl -X POST \\\n  -H "A: b" \\\n  https://prod.example.com/v1', 2],
      ['curl -X POST https://staging.example.com/v1', 0],
      ['curl -X GET https://prod.example.com/v1', 0],
      ['curl -X POST https://staging.example.com\necho prod', 0],
      ['curl -fsSL -D - -uadmin:pw https://prod.example.com/health', 0],
      ['curl -s https://prod.example.com/items | cut -d, -f1', 0],
      ['curl -G https://prod.example.com/search -d q=x', 0],
      ["curl -X GET https://prod.example.com/_search -d '{}'", 0],
      ['curl https://prod.example.com/health && curl -d @f http://localhost:3000', 0],
      ['curl --request POST https://staging.example.com/products', 0],
      ['curl -d \'{"text":"Okta production"}\' https://hooks.example.com', 0],
    ])('%s exits %i', (command, status) => {
      const result = runHook(command);
      expect(result.status, result.stderr).toBe(status);
      // Exit 2 also stands for an error in the hook. This one is the refusal of
      // a command on the list.
      if (status === 2) expect(result.stderr).toContain('classified dangerous');
    });

    it('shows a pattern from EMILIA_HOOK_PATTERNS the lines that a backslash joins', () => {
      const patterns = { EMILIA_HOOK_PATTERNS: 'docker\\s+system\\s+prune' };
      expectBlocked(runHook('docker system \\\n  prune', patterns), 'no trusted approver keys configured');
      expect(runHook('docker system df', patterns).status).toBe(0);
    });

    // None of these is on the list, so the hook passes one only after every
    // built-in pattern has read all of it. A pattern whose cost grows with the
    // square of the length needs most of a minute here, and the run is killed
    // before that.
    it.each([
      ['rm with a long group of flags', `rm -${'f'.repeat(300_000)}`],
      ['rm', 'rm -f '.repeat(100_000)],
      ['git push', 'git push '.repeat(100_000)],
      ['git push and spaces', `git push${' '.repeat(300_000)}`],
      ['options without a subcommand', 'git -a kubectl -a aws -a '.repeat(40_000)],
      ['$( without an end', 'rm $( '.repeat(100_000)],
      ['payments', 'wire '.repeat(100_000)],
      ['curl', 'curl -d https://a://b=prod '.repeat(40_000)],
    ])('decides on a long command without delay: %s', (_label, command) => {
      expect(runHook(command).status).toBe(0);
    });

    // The next two pin limits the README states: the list is a heuristic over
    // the command text, and the hook gates the Bash tool only.
    it('holds a harmless command that matches and misses a dangerous one that does not, and says so', () => {
      expectBlocked(runHook('cat docs/payout-create.md'), 'no trusted approver keys configured');
      const encoded = Buffer.from(COMMAND).toString('base64');
      expect(runHook(`printf %s ${encoded} | base64 -d | sh`).status).toBe(0);

      const readme = fs.readFileSync(readmePath, 'utf8').replace(/\s+/gu, ' ');
      expect(readme).toContain('It misses a command hidden in a script or an encoded string');
      expect(readme).toContain('such as `cat docs/payout-create.md`');
    });

    it('passes a call to any other tool, and says so', () => {
      const event = JSON.stringify({ tool_name: 'PowerShell', tool_input: { command: COMMAND }, cwd: scratch });
      expect(runHookWith(event).status).toBe(0);

      const readme = fs.readFileSync(readmePath, 'utf8').replace(/\s+/gu, ' ');
      expect(readme).toContain('does not see the PowerShell tool');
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
      const elsewhere = subdirectory();
      // The project path has a space in it, so a path that lost its quotes shows.
      const project = path.join(scratch, 'my project');
      fs.symlinkSync(root, project);

      const result = spawnSync('sh', ['-c', wired.command], {
        cwd: elsewhere,
        input: bashEvent(COMMAND, elsewhere),
        encoding: 'utf8',
        env: environment({ EMILIA_TRUSTED_KEYS: trustedKey, CLAUDE_PROJECT_DIR: project }),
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
    // The marker counts by existing. A run that died right after creating it
    // leaves an empty one, and that receipt stays spent.
    it('refuses a receipt whose marker is there, whatever the marker holds', () => {
      mint();
      expectAllowed(runHook());
      const [marker] = fs.readdirSync(ledgerPath());
      fs.truncateSync(path.join(ledgerPath(), marker), 0);

      expectBlocked(runHook(), REPLAY_REFUSED);
    });

    it('names a marker after the digest of the receipt id, which may hold any text', () => {
      mint();
      const { payload } = reissue((change) => { change.receipt_id = '../../escape\u0000/..'; });
      expectAllowed(runHook());
      expect(fs.readdirSync(ledgerPath())).toEqual([`${sha256Hex(payload.receipt_id)}.json`]);
      expectBlocked(runHook(), REPLAY_REFUSED);
    });

    it('blocks when EMILIA_CONSUMED_LEDGER still names a consumed.json file', () => {
      mint();
      const file = path.join(scratch, 'consumed.json');
      fs.writeFileSync(file, '["an-earlier-receipt"]');

      expectBlocked(runHook(COMMAND, { EMILIA_CONSUMED_LEDGER: file }), 'could not record one-time consumption in the ledger directory');
      expect(fs.readFileSync(file, 'utf8')).toBe('["an-earlier-receipt"]');
    });

    // A dangling link is not a directory and cannot be made one, which reaches
    // the write failure as any user, root included.
    it.skipIf(process.platform === 'win32')('blocks when the consumption record cannot be written', () => {
      mint();
      fs.symlinkSync(path.join(scratch, 'missing', 'consumed'), ledgerPath());

      expectBlocked(runHook(), 'could not record one-time consumption');
      expect(fs.existsSync(path.join(scratch, 'missing'))).toBe(false);
    });

    it.skipIf(process.platform === 'win32')('records the use in the ledger a link points to', () => {
      const minted = mint();
      const shared = subdirectory('shared-ledger');
      fs.symlinkSync(shared, ledgerPath());

      expectAllowed(runHook());
      expect(spentIn(shared)).toEqual([minted.payload.receipt_id]);
      expect(fs.lstatSync(ledgerPath()).isSymbolicLink()).toBe(true);
      expectBlocked(runHook(), REPLAY_REFUSED);
    });

    it('keeps the ledger where EMILIA_CONSUMED_LEDGER points', () => {
      const elsewhere = fs.mkdtempSync(path.join(os.tmpdir(), 'emilia-ledger-'));
      try {
        const ledger = path.join(elsewhere, 'state', 'consumed');
        const minted = mint();

        expectAllowed(runHook(COMMAND, { EMILIA_CONSUMED_LEDGER: ledger }));
        expect(spentIn(ledger)).toEqual([minted.payload.receipt_id]);
        expect(fs.existsSync(ledgerPath())).toBe(false);

        expectBlocked(runHook(COMMAND, { EMILIA_CONSUMED_LEDGER: ledger }), REPLAY_REFUSED);
      } finally {
        fs.rmSync(elsewhere, { recursive: true, force: true });
      }
    });

    // This pins a limit the README states, so the two cannot drift apart:
    // whoever can delete the ledger resets one-time use.
    it('cannot tell a deleted ledger from a first run, and says so', () => {
      mint();
      expectAllowed(runHook());
      expectBlocked(runHook(), REPLAY_REFUSED);

      fs.rmSync(ledgerPath(), { recursive: true });
      expectAllowed(runHook());

      const readme = fs.readFileSync(readmePath, 'utf8').replace(/\s+/gu, ' ');
      expect(readme).toContain('a missing ledger looks the same as a first run');
    });
  });
});
