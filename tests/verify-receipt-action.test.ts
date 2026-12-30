/**
 * actions/verify-receipt — the CI action, run as CI runs it: a Node process that
 * fetches the operator's key set and checks one receipt file against it.
 *
 * A key the operator marks as compromised or revoked verifies nothing, and a
 * retired key verifies only receipts issued up to its retirement.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { canonicalize } from '../packages/verify/index.js';

const ACTION = resolve(__dirname, '..', 'actions', 'verify-receipt', 'verify.mjs');
const RETIRED_AT = '2026-07-01T00:00:00Z';

function signingKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, spki: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url') };
}
const oldKey = signingKey();
const newKey = signingKey();

let dir: string;
let server: Server;
let keySet: unknown;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ep-verify-action-'));
  server = createServer((_req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(keySet)); });
  await new Promise<void>((done) => { server.listen(0, '127.0.0.1', done); });
});
afterAll(async () => {
  await new Promise((done) => { server.close(done); });
  rmSync(dir, { recursive: true, force: true });
});

function runAction({ key, issuedAt, keys, publicKey = '', members = {}, audience = '' }: {
  key: ReturnType<typeof signingKey>; issuedAt?: string; keys?: unknown; publicKey?: string; members?: object; audience?: string;
}) {
  const payload = { receipt_id: 'r-1', ...(issuedAt ? { issued_at: issuedAt } : {}), claim: { action_type: 'x', outcome: 'allow' }, ...members };
  const file = join(dir, 'receipt.json');
  writeFileSync(file, JSON.stringify({
    '@version': 'EP-RECEIPT-v1',
    payload,
    signature: { algorithm: 'Ed25519', signer: 'acme', value: crypto.sign(null, Buffer.from(canonicalize(payload)), key.privateKey).toString('base64url') },
  }));
  keySet = keys;
  const { port } = server.address() as AddressInfo;
  return new Promise<{ code: number; output: string }>((done) => {
    execFile(process.execPath, [ACTION], {
      env: { ...process.env, EP_RECEIPT: file, EP_PUBLIC_KEY: publicKey, EP_KEYS_URL: `http://127.0.0.1:${port}/ep-keys.json`, EP_AUDIENCE: audience, NO_PROXY: '127.0.0.1' },
    }, (error, stdout, stderr) => done({ code: error ? Number(error.code) : 0, output: stdout + stderr }));
  });
}

const keySetWith = (retiredEntry: object) => ({
  operator_id: 'acme',
  keys: { acme: { public_key: newKey.spki, algorithm: 'Ed25519' } },
  historical_keys: { acme: [{ public_key: oldKey.spki, algorithm: 'Ed25519', ...retiredEntry }] },
});

describe('verify-receipt action', () => {
  it('passes only a receipt for the audience it is given, and says whom a receipt is for when it is given none', async () => {
    const OURS = 'ep:org:acme:production';
    const run = (members: object, audience: string) => runAction({ key: newKey, publicKey: newKey.spki, members, audience });
    expect(await run({ audience: OURS }, OURS)).toMatchObject({ code: 0 });
    expect(await run({ audience: OURS }, `ep:org:acme:staging, ${OURS}`)).toMatchObject({ code: 0 });
    for (const named of ['ep:org:mallory:production', `${OURS} `, [OURS], null]) {
      expect(await run({ audience: named }, OURS)).toMatchObject({ code: 1, output: expect.stringContaining('audience_mismatch') });
    }
    expect(await run({}, OURS)).toMatchObject({ code: 1, output: expect.stringContaining('audience_missing') });
    expect(await run({ audience: OURS }, ',')).toMatchObject({ code: 2 });
    // The signature is asked first: an edited audience is a broken receipt.
    expect(await runAction({ key: oldKey, publicKey: newKey.spki, members: { audience: OURS }, audience: OURS }))
      .toMatchObject({ code: 1, output: expect.not.stringContaining('audience_') });

    const unasked = await run({ audience: 'ep:org:mallory:production' }, '');
    expect(unasked).toMatchObject({ code: 0, output: expect.stringContaining('::notice::This receipt is for "ep:org:mallory:production"') });
    expect((await run({}, '')).output).not.toContain('::notice::');
  });

  it('verifies a receipt under a current key, and an old receipt under a rotated key', async () => {
    const keys = keySetWith({ retired_at: RETIRED_AT });
    expect(await runAction({ key: newKey, issuedAt: '2026-08-01T00:00:00Z', keys })).toMatchObject({ code: 0 });
    expect(await runAction({ key: newKey, keys })).toMatchObject({ code: 0 });
    expect(await runAction({ key: oldKey, issuedAt: '2026-06-15T10:00:00Z', keys })).toMatchObject({ code: 0 });
  });

  it.each([
    ['compromised_at', { retired_at: RETIRED_AT, compromised_at: '2026-06-30T00:00:00Z' }],
    ['malformed compromised_at', { retired_at: RETIRED_AT, compromised_at: 'yesterday' }],
    ['revoked_at', { retired_at: RETIRED_AT, revoked_at: RETIRED_AT }],
    ['status compromised', { status: 'compromised', revoked_at: RETIRED_AT }],
    ['unknown status', { retired_at: RETIRED_AT, status: 'suspended' }],
  ])('refuses a receipt under a key marked with %s, whatever date it claims', async (_name, entry) => {
    const run = await runAction({ key: oldKey, issuedAt: '2026-06-15T10:00:00Z', keys: keySetWith(entry) });
    expect(run.code).toBe(1);
    expect(run.output).toContain('operator_key_compromised');
  });

  it('applies a marker to every copy of the key', async () => {
    const keys = keySetWith({ retired_at: RETIRED_AT });
    keys.historical_keys.acme.push({ public_key: oldKey.spki, algorithm: 'Ed25519', status: 'revoked' } as any);
    expect((await runAction({ key: oldKey, issuedAt: '2026-06-15T10:00:00Z', keys })).code).toBe(1);
  });

  it('refuses a receipt that a retired key signed after its retirement, or without a date', async () => {
    const keys = keySetWith({ retired_at: RETIRED_AT });
    for (const issuedAt of ['2026-07-02T00:00:00Z', undefined]) {
      const run = await runAction({ key: oldKey, issuedAt, keys });
      expect(run.code).toBe(1);
      expect(run.output).toContain('retired_key');
    }
    // A historical entry without a retirement date verifies nothing.
    expect((await runAction({ key: oldKey, issuedAt: '2026-06-15T10:00:00Z', keys: keySetWith({}) })).code).toBe(1);
  });

  it('uses a public key the workflow pins without asking the key set', async () => {
    expect(await runAction({ key: oldKey, publicKey: oldKey.spki, keys: {} })).toMatchObject({ code: 0 });
    expect(await runAction({ key: oldKey, publicKey: newKey.spki, keys: {} })).toMatchObject({ code: 1 });
  });
});
