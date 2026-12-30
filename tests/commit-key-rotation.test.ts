// SPDX-License-Identifier: Apache-2.0
//
// Replacing EP_COMMIT_SIGNING_KEY. The steps are the ones in
// docs/operations/KEY_MANAGEMENT.md, and the labels and the key derivation
// command are read from that document, so it cannot drift from the code.

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// One database for every deployment in a test. Like Postgres, it returns a
// timestamptz as "+00:00" and does not keep the key order of a jsonb value.
const db = vi.hoisted(() => ({ commits: new Map<string, any>(), revoked: new Map<string, string>(), revocationsDown: false }));

vi.mock('../lib/supabase.js', () => {
  const stored = (value: any): any => {
    if (typeof value === 'string' && /^\d{4}-.*\.\d{3}Z$/.test(value)) return value.replace('Z', '+00:00');
    if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
    return Object.fromEntries(Object.entries(value).reverse().map(([k, v]) => [k, stored(v)]));
  };
  const from = (table: string) => {
    const where: Record<string, string> = {};
    const rows = () => (table === 'commits'
      ? [...db.commits.values()].filter((row) => !where.commit_id || row.commit_id === where.commit_id)
      : [...db.revoked].map(([kid, revoked_at]) => ({ kid, revoked_at })).filter((row) => !where.kid || row.kid === where.kid));
    const chain: any = {
      select: () => chain,
      eq: (column: string, value: string) => { where[column] = value; return chain; },
      neq: () => chain,
      in: async (_column: string, values: string[]) => (db.revocationsDown
        ? { data: null, error: { message: 'down' } }
        : { data: rows().filter((row) => values.includes(row.kid)), error: null }),
      limit: async () => ({ data: [], error: null }),
      order: () => chain,
      maybeSingle: async () => (db.revocationsDown && table === 'revoked_commit_keys'
        ? { data: null, error: { message: 'down' } }
        : { data: rows()[0] ?? null, error: null }),
      insert: async (row: any) => { db.commits.set(row.commit_id, stored(row)); return { error: null }; },
    };
    return chain;
  };
  return { getServiceClient: () => ({ from }) };
});
vi.mock('../lib/canonical-evaluator.js', () => ({
  canonicalEvaluate: async () => ({ score: 0.9, confidence: 0.9, policyResult: { pass: true, failures: [], warnings: [] } }),
}));
vi.mock('../lib/logger.js', () => ({ logger: { info() {}, warn() {}, error() {} } }));

import { _resetForTesting as restartCommits, issueCommit, verifyCommit } from '../lib/commit.js';
import {
  _resetForTesting as restartReceipts,
  getEvidenceSigningKeypair,
  signEvidenceReceipt,
} from '../lib/guard-evidence-receipt.js';
import { _internals as approvals } from '../lib/approval-acquisition/evidence.js';
import { GET as commitKeys } from '../app/api/commit/keys/route.js';
import { GET as keyDocument } from '../app/api/discovery/keys/route.js';
import { verifyReceipt } from '../packages/verify/index.js';

const KEY_MANAGEMENT = readFileSync(resolve(import.meta.dirname, '../docs/operations/KEY_MANAGEMENT.md'), 'utf8');
const VARIABLES = ['EP_COMMIT_SIGNING_KEY', 'EP_COMMIT_SIGNING_KEY_ID', 'EP_COMMIT_SIGNING_KEYS'] as const;

/** Starts a new process with exactly these variables, as a deployment does. */
function deploy(variables: Partial<Record<(typeof VARIABLES)[number], string>>) {
  for (const name of VARIABLES) vi.stubEnv(name, variables[name] ?? '');
  restartCommits();
  restartReceipts();
}

const seed = () => crypto.randomBytes(32).toString('base64');

/** Runs the command that the document gives for deriving a public key. */
function publicKeyOf(privateSeed: string): string {
  const script = KEY_MANAGEMENT.match(/^node -e '\n([^']*createPublicKey[^']*)'$/m)?.[1];
  expect(script, 'KEY_MANAGEMENT.md gives a command that derives the public key').toBeTruthy();
  return execFileSync(process.execPath, ['-e', script!], { input: `${privateSeed}\n`, encoding: 'utf8' }).trim();
}

const issue = () => issueCommit({ entity_id: 'ent-1', action_type: 'install', scope: { zeta: 1, alpha: { b: 1, a: 2 } } });
const verdict = async (commit: { commit_id: string }) => {
  const { valid, reasons } = await verifyCommit(commit.commit_id);
  return valid ? 'valid' : reasons.join();
};
const listedKeys = async () => Object.fromEntries(
  (await (await commitKeys()).json()).keys.map((key: any) => [key.kid, key.public_key_base64]),
);
const listedStatuses = async () => Object.fromEntries(
  (await (await commitKeys()).json()).keys.map((key: any) => [key.kid, key.status]),
);
const keysInDocument = async () => (await (await keyDocument()).json()).operator_signing_keys;

function exportReceipt() {
  const at = (minutes: number) => new Date(Date.now() + minutes * 60_000).toISOString();
  return signEvidenceReceipt({
    receiptId: 'tr_1',
    base: {
      organization_id: 'org_1', audience: 'ep:org:org_1:production',
      action_type: 'vendor_bank_account_change', decision: 'allow', enforcement_mode: 'enforce', signoff_required: false,
      action_hash: 'sha256:aaa', policy_id: 'p1', policy_hash: 'sha256:bbb',
      canonical_action: { action_type: 'vendor_bank_account_change', nonce: 'n' }, expires_at: at(10),
    },
    approved: null, rejected: null, consumed: null, issuedAt: at(-1),
  } as any)!.document as any;
}
/** What a relying party does: look the key up by the receipt's label, then verify. */
const receiptVerifies = async (document: any) => {
  const entry = (await keysInDocument())[document.signature.key_id];
  return Boolean(entry) && !entry.status && verifyReceipt(document, entry.public_key).valid === true;
};

beforeEach(() => { db.commits.clear(); db.revoked.clear(); db.revocationsDown = false; });
afterEach(() => { vi.unstubAllEnvs(); restartCommits(); restartReceipts(); });

describe('the documented key rotation', () => {
  // Step 2 of the document: the map with the current and the new label.
  const example = JSON.parse(KEY_MANAGEMENT.match(/```json\n(\s*\{[^`]*ep-signing-key-1[^`]*\})\s*```/)![1]);
  const [currentLabel, newLabel] = Object.keys(example);

  it('keeps every unexpired commit and every exported receipt verifiable, step by step', async () => {
    const oldSeed = seed();
    deploy({ EP_COMMIT_SIGNING_KEY: oldSeed });
    const before = await issue();
    const receiptBefore = exportReceipt();
    expect(before.kid).toBe(currentLabel);

    // Steps 1 and 2: a new seed; the current key as GET /api/commit/keys shows it.
    const newSeed = seed();
    const map = JSON.stringify({ [currentLabel]: (await listedKeys())[currentLabel], [newLabel]: publicKeyOf(newSeed) });

    // Step 3: the first deployment. It still signs with the old key.
    const first = { EP_COMMIT_SIGNING_KEY: oldSeed, EP_COMMIT_SIGNING_KEYS: map };
    deploy(first);
    expect(await listedKeys()).toEqual(JSON.parse(map));
    const between = await issue();
    expect(between.kid).toBe(currentLabel);
    expect(await verdict(before)).toBe('valid');
    expect(await verdict(between)).toBe('valid');

    // Step 4: the second deployment signs with the new key, under the new label.
    deploy({ EP_COMMIT_SIGNING_KEY: newSeed, EP_COMMIT_SIGNING_KEY_ID: newLabel, EP_COMMIT_SIGNING_KEYS: map });
    const after = await issue();
    const receiptAfter = exportReceipt();
    expect(after.kid).toBe(newLabel);
    expect(receiptAfter.signature.key_id).toBe(newLabel);
    for (const commit of [before, between, after]) expect(await verdict(commit)).toBe('valid');
    for (const receipt of [receiptBefore, receiptAfter]) expect(await receiptVerifies(receipt)).toBe(true);

    // An instance that still runs the first deployment accepts the new key too.
    deploy(first);
    expect(await verdict(after)).toBe('valid');
    expect(await receiptVerifies(receiptAfter)).toBe(true);

    // Step 6: with the old entry gone, only what the new key signed verifies.
    deploy({ EP_COMMIT_SIGNING_KEY: newSeed, EP_COMMIT_SIGNING_KEY_ID: newLabel, EP_COMMIT_SIGNING_KEYS: JSON.stringify({ [newLabel]: publicKeyOf(newSeed) }) });
    expect(await verdict(after)).toBe('valid');
    expect(await verdict(before)).toBe('unknown_kid');
  });

  it('both key lists show the same keys under the same labels', async () => {
    const newSeed = seed();
    deploy({
      EP_COMMIT_SIGNING_KEY: newSeed,
      EP_COMMIT_SIGNING_KEY_ID: newLabel,
      EP_COMMIT_SIGNING_KEYS: JSON.stringify({ [currentLabel]: publicKeyOf(seed()) }),
    });
    const document = await keysInDocument();
    const raw = Object.fromEntries(Object.entries<any>(document).map(([label, entry]) => [
      label, Buffer.from(entry.public_key, 'base64url').subarray(-32).toString('base64'),
    ]));
    expect(raw).toEqual(await listedKeys());
    expect(raw[newLabel]).toBe(publicKeyOf(newSeed));
    for (const [label, entry] of Object.entries<any>(document)) expect(entry.key_id).toBe(label);
  });
});

describe('revoking the label of a replaced key', () => {
  it('refuses what the old key signed and leaves the new key alone', async () => {
    const oldSeed = seed();
    deploy({ EP_COMMIT_SIGNING_KEY: oldSeed });
    const old = await issue();
    const oldReceipt = exportReceipt();
    db.revoked.set('ep-signing-key-1', '2026-12-30T00:00:00+00:00');

    const newSeed = seed();
    deploy({ EP_COMMIT_SIGNING_KEY: newSeed, EP_COMMIT_SIGNING_KEY_ID: 'commit-key-2027' });
    expect(await verdict(await issue())).toBe('valid');
    expect(await receiptVerifies(exportReceipt())).toBe(true);
    expect(await verdict(old)).toBe('unknown_kid');

    // The same while the old public key is still in the map.
    deploy({
      EP_COMMIT_SIGNING_KEY: newSeed,
      EP_COMMIT_SIGNING_KEY_ID: 'commit-key-2027',
      EP_COMMIT_SIGNING_KEYS: JSON.stringify({ 'ep-signing-key-1': publicKeyOf(oldSeed) }),
    });
    expect(await verdict(await issue())).toBe('valid');
    expect(await verdict(old)).toBe('kid_revoked');
    expect(await receiptVerifies(oldReceipt)).toBe(false);
    expect((await keysInDocument())['ep-signing-key-1']).toMatchObject({ status: 'compromised', revoked_at: '2026-12-30T00:00:00+00:00' });
    expect(await listedStatuses()).toEqual({ 'ep-signing-key-1': 'revoked', 'commit-key-2027': 'active' });
  });

  it('is visible in both key lists at once, while the revoked key is still the current one', async () => {
    deploy({ EP_COMMIT_SIGNING_KEY: seed() });
    const commit = await issue();
    expect(await listedStatuses()).toEqual({ 'ep-signing-key-1': 'active' });

    db.revoked.set('ep-signing-key-1', '2026-12-30T00:00:00+00:00');
    expect(await listedStatuses()).toEqual({ 'ep-signing-key-1': 'revoked' });
    expect((await keysInDocument())['ep-signing-key-1'].status).toBe('compromised');
    expect(await verdict(commit)).toBe('kid_revoked');
  });

  it('stops commits under it at once, until a key with a new label is deployed', async () => {
    const oldSeed = seed();
    deploy({ EP_COMMIT_SIGNING_KEY: oldSeed });
    await issue();
    db.revoked.set('ep-signing-key-1', '2026-12-30T00:00:00+00:00');

    await expect(issue()).rejects.toMatchObject({ code: 'COMMIT_SIGNING_KEY_REVOKED', status: 503 });
    expect(db.commits.size).toBe(1);

    // A new key under the revoked label does not help. A new label does.
    deploy({ EP_COMMIT_SIGNING_KEY: seed() });
    await expect(issue()).rejects.toMatchObject({ code: 'COMMIT_SIGNING_KEY_REVOKED' });
    deploy({ EP_COMMIT_SIGNING_KEY: seed(), EP_COMMIT_SIGNING_KEY_ID: 'commit-key-2027' });
    expect(await verdict(await issue())).toBe('valid');
  });

  it('counts as revoked for the signer while the revocations cannot be read', async () => {
    deploy({ EP_COMMIT_SIGNING_KEY: seed() });
    db.revocationsDown = true;
    await expect(issue()).rejects.toMatchObject({ code: 'COMMIT_KEY_REVOCATION_CHECK_FAILED', status: 503 });
    expect(db.commits.size).toBe(0);
  });
});

describe('a new key without a new label', () => {
  it('signs nothing, and commits of the listed key still verify', async () => {
    const oldSeed = seed();
    deploy({ EP_COMMIT_SIGNING_KEY: oldSeed });
    const old = await issue();

    const newSeed = seed();
    deploy({
      EP_COMMIT_SIGNING_KEY: newSeed,
      EP_COMMIT_SIGNING_KEYS: JSON.stringify({ 'ep-signing-key-1': publicKeyOf(oldSeed), 'ep-signing-key-2': publicKeyOf(newSeed) }),
    });
    await expect(issue()).rejects.toThrow(/different public key under "ep-signing-key-1".*EP_COMMIT_SIGNING_KEY_ID/s);
    expect(() => getEvidenceSigningKeypair()).toThrow(/different public key under "ep-signing-key-1"/);
    expect(db.commits.size).toBe(1);
    expect(await verdict(old)).toBe('valid');
    expect(Object.keys(await keysInDocument())).toEqual(['ep-signing-key-1', 'ep-signing-key-2']);
  });

  it('is no conflict when the map lists the current key itself, in either base64 alphabet', async () => {
    const current = seed();
    const listed = publicKeyOf(current);
    for (const spelling of [listed, Buffer.from(listed, 'base64').toString('base64url')]) {
      deploy({ EP_COMMIT_SIGNING_KEY: current, EP_COMMIT_SIGNING_KEYS: JSON.stringify({ 'ep-signing-key-1': spelling }) });
      expect(await verdict(await issue())).toBe('valid');
    }
  });
});

describe('the label', () => {
  it('stays ep-signing-key-1 on commits and both receipt types when none is configured', async () => {
    deploy({ EP_COMMIT_SIGNING_KEY: seed() });
    expect((await issue()).kid).toBe('ep-signing-key-1');
    expect(exportReceipt().signature.key_id).toBe('ep-signing-key-1');
    expect(approvals.signApprovalReceipt({ issuer: 'ep_operator_emilia_primary' })!.signature.key_id).toBe('ep-signing-key-1');
    expect(Object.keys(await keysInDocument())).toEqual(['ep-signing-key-1']);
  });

  it('is on commits and both receipt types when one is configured', async () => {
    deploy({ EP_COMMIT_SIGNING_KEY: seed(), EP_COMMIT_SIGNING_KEY_ID: 'commit-key-2027' });
    expect((await issue()).kid).toBe('commit-key-2027');
    expect(exportReceipt().signature.key_id).toBe('commit-key-2027');
    expect(approvals.signApprovalReceipt({ issuer: 'ep_operator_emilia_primary' })!.signature.key_id).toBe('commit-key-2027');
  });

  // The revocation route trims the label it receives, so ' key' or 'key ' could never be revoked.
  it.each([' key', 'key ', 'two words', 'constructor', 'prototype', 'schlüssel', `k${'a'.repeat(64)}`])(
    'refuses %j', async (label) => {
      deploy({ EP_COMMIT_SIGNING_KEY: seed(), EP_COMMIT_SIGNING_KEY_ID: label });
      await expect(issue()).rejects.toThrow('EP_COMMIT_SIGNING_KEY_ID must be');
      expect(() => getEvidenceSigningKeypair()).toThrow('EP_COMMIT_SIGNING_KEY_ID must be');
      expect(await keysInDocument()).toEqual({});
    },
  );

  it('in the map may be the long id of a KMS or HSM key', async () => {
    const arn = 'arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab';
    const kmsKey = publicKeyOf(seed());
    deploy({ EP_COMMIT_SIGNING_KEY: seed(), EP_COMMIT_SIGNING_KEYS: JSON.stringify({ [arn]: kmsKey }) });
    expect((await listedKeys())[arn]).toBe(kmsKey);
  });
});
