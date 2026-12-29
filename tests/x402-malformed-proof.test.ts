// SPDX-License-Identifier: Apache-2.0
//
// POST /api/demo/x402 is public and hands a caller's proof to one of several
// verifiers. Whatever a member of that proof holds, the route must answer with
// a refusal, and at a cost the caller does not choose.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { POST } from '../app/api/demo/x402/route.js';
import { buildEyeSet } from '../lib/eye/eye-set.js';
import { buildExecutionIntegrity } from '../lib/execution/integrity.js';
import { buildRevocation } from '../lib/revocation/revocation.js';
import { buildDisplayAttestation } from '../lib/wysiwys/render.js';

type Json = Record<string, any>;

const pair = crypto.generateKeyPairSync('ed25519');
const key = {
  privateKey: pair.privateKey,
  publicKeyB64u: pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
};
const actionHash = `sha256:${'a'.repeat(64)}`;
const action = { action_type: 'payment.release', amount: '10', currency: 'USD', target: { id: '1' } };

/** A genuine detached signature, so the checks behind it are reached. */
function detachedProof(): Json {
  const signed = Buffer.from('signed bytes');
  return {
    algorithm: 'Ed25519',
    signed_payload_b64u: signed.toString('base64url'),
    signature_b64u: crypto.sign(null, signed, key.privateKey).toString('base64url'),
    public_key: key.publicKeyB64u,
  };
}

function delegation(index: number, scope: unknown = ['payment.release']): Json {
  return {
    sequence: index,
    delegation_id: `d${index}`,
    delegator: `p${index}`,
    delegatee: `p${index + 1}`,
    parent_ref: index === 0 ? null : `p${index}`,
    scope,
    max_value_usd: 5,
    expires_at: '2099-01-01T00:00:00Z',
    constraints: { region: 'us' },
    proof: detachedProof(),
  };
}

function provenance(chain: Json[]): Json {
  const receipt = {
    action: { action_type: 'payment.release' },
    action_hash: actionHash,
    contexts: [{ approver: 'p0', expires_at: '2099-01-01T00:00:00Z' }],
    signoffs: [{ key_class: 'A', approver_key_id: 'p0' }],
    consumption: { committed_at: '2026-01-01T00:00:00Z' },
  };
  return {
    '@version': 'EP-PROVENANCE-CHAIN-v1',
    root_signoff: { receipt, verification: { approver_keys: {} }, human_key_classes: ['A'] },
    delegation_chain: chain,
    execution: { action_hash: actionHash, irreversible: true },
    action_approval: { receipt, verification: { approver_keys: {} } },
    agent_identity: { agent_id: 'agent', claimed_by: 'org', attestation: detachedProof() },
    liability: { owner: 'org', owner_name: 'Org', attestation: detachedProof() },
  };
}

function executionIntegrity(): Json {
  return buildExecutionIntegrity({
    approvedActionHash: actionHash,
    executedAction: action,
    executor: { executor_key_id: 'executor', ...key },
    executionId: 'e1',
    executedAt: new Date().toISOString(),
  } as any);
}

function flatExecutionIntegrity(): Json {
  const { proof, ...rest } = executionIntegrity();
  return { ...rest, executor_public_key: key.publicKeyB64u, signature_b64u: proof.signature_b64u };
}

const resolutionVectors = JSON.parse(
  fs.readFileSync(path.join(process.cwd(), 'conformance/vectors/resolution.v1.json'), 'utf8'),
).vectors;

const PROOFS: Array<[string, string, () => Json]> = [
  ['provenance-chain', 'urn:ep:profile:provenance-chain:v1', () => provenance([delegation(0), delegation(1)])],
  ['revocation', 'urn:ep:profile:revocation:v1', () => buildRevocation({
    target: { target_type: 'receipt', target_id: 't1', action_hash: actionHash }, revoker_id: 'r1', reason: 'x', signer: key,
  } as any)],
  ['execution-integrity', 'urn:ep:profile:execution-integrity:v1', executionIntegrity],
  ['execution-integrity, signature at the top level', 'urn:ep:profile:execution-integrity:v1', flatExecutionIntegrity],
  ['execution-integrity, nested attestation', 'urn:ep:profile:execution-integrity:v1', () => ({
    approvedActionHash: actionHash, attestation: executionIntegrity(), execution: { irreversible: false },
  })],
  ['wysiwys', 'urn:ep:profile:wysiwys:v1', () => buildDisplayAttestation({
    action, signer: { signer_key_id: 's1', ...key },
  } as any)],
  ['eye-set', 'urn:ep:profile:eye-set:v1', () => ({
    set: buildEyeSet({
      status: 'caution', scope_binding_hash: actionHash, reason_codes: ['x'], recommended_policy_action: 'y',
      advisory_hash: actionHash, expires_at: '2099-01-01T00:00:00Z',
    }, { signer: { kid: 'k', privateKey: key.privateKey }, audience: 'a' } as any),
  })],
  ['resolution', 'urn:ep:profile:resolution:v1', () => resolutionVectors
    .find((vector: any) => vector.expect?.valid === true).resolution_receipt],
];

const envelope = (profile: string, payload: Json): Json => ({
  ep: 'EP-ENVELOPE-v1',
  profile,
  payload,
  binding: { action_hash: actionHash },
  proofs: [{ algorithm: 'Ed25519', kid: 'k', signature: 'AA' }],
});

const post = (proof: unknown): Promise<Response> => POST(new NextRequest('http://localhost/api/demo/x402', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ emilia_receipt: proof }),
})) as Promise<Response>;

/** The path of every member of `value`, containers included. */
function memberPaths(value: unknown, prefix: string[] = []): string[][] {
  if (value === null || typeof value !== 'object') return [];
  return Object.entries(value).flatMap(([name, child]) => [
    [...prefix, name], ...memberPaths(child, [...prefix, name]),
  ]);
}

function withMember(source: Json, at: string[], value: unknown): Json {
  const copy = structuredClone(source);
  let parent: Json = copy;
  for (const name of at.slice(0, -1)) parent = parent[name];
  parent[at[at.length - 1]] = value;
  return copy;
}

const HOSTILE: Array<[string, unknown]> = [
  ['an array-like object', { length: 64 }],
  ['an object that cannot become text', { toString: 1, valueOf: 1 }],
];

afterEach(() => { vi.restoreAllMocks(); });

describe('x402 demo route with malformed proofs', { timeout: 30_000 }, () => {
  it.each(PROOFS)('refuses a %s proof whichever member has the wrong type', async (_label, profile, build) => {
    const proof = envelope(profile, build());
    const decode = vi.spyOn(Buffer, 'from') as any;
    // `ep` selects the envelope path; every other member is the caller's to break.
    const paths = memberPaths(proof).filter((at) => at.join('.') !== 'ep');
    expect(paths.length).toBeGreaterThan(8);

    const unsafe: string[] = [];
    for (const at of paths) {
      for (const [kind, value] of HOSTILE) {
        decode.mockClear();
        let status: number | string;
        try {
          status = (await post(withMember(proof, at, value))).status;
        } catch (error) {
          status = `threw ${(error as Error).name}`;
        }
        if (status !== 402) unsafe.push(`${at.join('.')} as ${kind}: ${status}`);
        // A plain object given to Buffer.from() costs whatever its `length` says.
        if (decode.mock.calls.some(([input]: [any]) => input?.constructor === Object)) {
          unsafe.push(`${at.join('.')} as ${kind}: reached the decoder`);
        }
      }
    }
    expect(unsafe).toEqual([]);
  });

  const scope = (prefix: string, length: number) => Array.from({ length }, (_, index) => `${prefix}${index}`);

  it.each([
    ['long scopes', () => [delegation(0, scope('a', 1_000)), delegation(1, scope('b', 1_000))], 'more than 100 tokens'],
    ['scopes that do not fit', () => [delegation(0, scope('a', 100)), delegation(1, scope('b', 100))], '95 more child scope tokens are not contained'],
    ['many links', () => Array.from({ length: 5_000 }, () => ({})), 'delegation'],
  ])('answers a provenance chain with %s briefly', async (_label, chain, explanation) => {
    const response = await post(envelope('urn:ep:profile:provenance-chain:v1', provenance(chain())));

    expect(response.status).toBe(402);
    const text = await response.text();
    expect(text).toContain(explanation);
    expect(text.length).toBeLessThan(10_000);
  });
});
