// SPDX-License-Identifier: Apache-2.0
//
// A provenance document is written by whoever presents it. Whatever they put in
// a member, the verifiers answer with a verdict and a message of bounded length:
// they do not throw, and they never call the value's own toString.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { verifyProvenanceOffline as hosted } from '../lib/provenance/chain.js';
import {
  PROVENANCE_V2_VERSION, verifyProvenanceOffline as published, verifyProvenanceOfflineV2,
} from '../packages/verify/provenance.js';

const { vectors } = JSON.parse(readFileSync(new URL('../conformance/vectors/provenance.exec.v1.json', import.meta.url), 'utf8'));
const VECTOR = vectors.find((v: any) => v.expect.valid && v.provenance_chain.delegation_chain.length === 2);
const OPTS = {
  delegationKeys: VECTOR.delegation_keys, rootVerification: VECTOR.root_verification,
  actionVerification: VECTOR.action_verification, now: VECTOR.now_ms,
};
const NO_TEXT = { toString: 1, valueOf: 1 };
const HOSTILE = [NO_TEXT, [NO_TEXT], { attestation: NO_TEXT, agent_id: NO_TEXT }, null, 'x'.repeat(5_000)];

const VERIFIERS: Array<[string, (doc: any) => any]> = [
  ['hosted', (doc) => hosted(doc, OPTS)],
  ['published', (doc) => published(doc, OPTS)],
  ['published v2', (doc) => verifyProvenanceOfflineV2({ ...doc, '@version': PROVENANCE_V2_VERSION }, OPTS)],
];

/** Every member of the document, by path, and the members a link may add. */
function paths(value: any, prefix: string[] = []): string[][] {
  if (value === null || typeof value !== 'object') return [];
  return Object.keys(value).flatMap((key) => [[...prefix, key], ...paths(value[key], [...prefix, key])]);
}
const PATHS = [
  // Both receipts go through one verifier, so the second is tried at its top only.
  ...paths(VECTOR.provenance_chain).filter((path) => path[0] !== 'action_approval' || path.length < 5),
  ['agent_identity'], ['liability'],
  ...['constraints', 'max_value_usd', 'parent_ref', 'proof_set', 'sequence'].map((key) => ['delegation_chain', '1', key]),
  ...['initiator_attestation', 'decision'].map((key) => ['root_signoff', 'receipt', 'contexts', '0', key]),
];

function withValue(path: string[], value: unknown): any {
  const doc = structuredClone(VECTOR.provenance_chain);
  let target = doc;
  for (const key of path.slice(0, -1)) target = target[key];
  target[path.at(-1)!] = value;
  return doc;
}

describe.each(VERIFIERS)('%s provenance verifier', (_name, verify) => {
  it('answers every misplaced value with a verdict and a bounded message', async () => {
    for (const path of PATHS) {
      for (const value of HOSTILE) {
        const { valid, errors } = await verify(withValue(path, value));
        expect(typeof valid, path.join('.')).toBe('boolean');
        for (const error of errors) {
          expect(error.length, `${path.join('.')}: ${error.slice(0, 80)}`).toBeLessThan(1_200);
          expect(error).not.toContain('[object ');
        }
      }
    }
  }, 30_000);

  it('quotes a scope entry that has no text as JSON', async () => {
    const { valid, checks, errors } = await verify(withValue(['delegation_chain', '1', 'scope'], [{ toString: 1 }]));
    expect([valid, checks.scope_containment, checks.leaf_permits_action]).toEqual([false, false, false]);
    expect(errors.join('\n')).toContain('child scope token "{"toString":1}" is malformed');
    expect(errors.join('\n')).toContain('leaf delegation scope [{"toString":1}] does not permit executed action');
  });

  it('cuts a long quote between characters', async () => {
    const id = `${'x'.repeat(199)}\u{1F600}y`;
    const { errors } = await verify({ ...withValue(['delegation_chain', '0', 'delegation_id'], id) });
    expect(errors.some((error: string) => error.includes(`delegation ${'x'.repeat(199)}… `))).toBe(true);
  });

  it.each([
    ['a missing link', (chain: any[]) => [chain[0], null]],
    ['a list as a link', (chain: any[]) => [chain[0], []]],
    ['a chain that is not a list', (chain: any[]) => ({ ...chain })],
    ['a chain of text', () => 'none'],
    ['an order that is not a number', (chain: any[]) => [chain[0], { ...chain[1], sequence: '1' }]],
  ])('names %s', async (_case, chain) => {
    const doc = withValue(['delegation_chain'], chain(structuredClone(VECTOR.provenance_chain.delegation_chain)));
    const { valid, checks, errors } = await verify(doc);
    expect([valid, checks.chain_links_bound]).toEqual([false, false]);
    expect(errors.at(-1)).toBe('delegation_chain is not a list of delegation objects in numeric sequence');
  });

  it.each([
    ['a name every object inherits', { constructor: 5 }, {}],
    ['constraints replaced by text', { max: 5 }, 'max'],
    ['a constraint that is only text', 'eu-only', 'anywhere'],
  ])('sees a constraint dropped: %s', async (_case, parent, child) => {
    const doc = withValue(['delegation_chain', '0', 'constraints'], parent);
    doc.delegation_chain[1].constraints = child;
    expect((await verify(doc)).links[1].issues).toContain('constraints_relaxed');
  });
});
