// SPDX-License-Identifier: Apache-2.0
//
// Both provenance verifiers index a scope instead of testing every child token
// against every parent token. This checks them against the definition, written
// out token by token, on generated scopes.
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { verifyProvenanceOffline as hosted } from '../lib/provenance/chain.js';
import { verifyProvenanceOffline as published } from '../packages/verify/provenance.js';

const ACTION_TYPE = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/;
const base = (token: string) => (token.endsWith('.*') ? token.slice(0, -2) : token);
const wellFormed = (token: unknown): token is string => typeof token === 'string'
  && (token === '*' || ACTION_TYPE.test(base(token)));

function permits(scope: unknown[], actionType: string): boolean {
  return ACTION_TYPE.test(actionType) && scope.some((grant) => wellFormed(grant) && (
    grant === '*' || grant === actionType
    || (grant.endsWith('.*') && (actionType === base(grant) || actionType.startsWith(`${base(grant)}.`)))));
}

const contained = (parent: unknown[], child: unknown[]) => child.every((token) => wellFormed(token)
  && (token === '*' ? parent.includes('*') : permits(parent, base(token))));

function link(index: number, scope: unknown) {
  return {
    sequence: index, delegation_id: `d${index}`, delegator: `p${index}`, delegatee: `p${index + 1}`,
    parent_ref: `p${index}`, scope, expires_at: '2099-01-01T00:00:00Z',
  };
}

/** What a verifier says about `child` delegated from `parent`. */
function scopeIssues(verify: typeof hosted, parent: unknown, child: unknown): string[] {
  const receipt = { action: { action_type: 'a' }, contexts: [], signoffs: [] };
  const result: any = verify({
    '@version': 'EP-PROVENANCE-CHAIN-v1',
    root_signoff: { receipt, verification: { approver_keys: {} } },
    delegation_chain: [link(0, parent), link(1, child)],
    execution: { action_hash: `sha256:${'a'.repeat(64)}`, irreversible: false },
  } as any, {});
  expect(result.links).toHaveLength(2);
  return result.links[1].issues.filter((issue: string) => issue.includes('child scope'));
}

const segment = fc.constantFrom('a', 'b', 'ab', 'a-b', 'c_1');
const path = fc.array(segment, { minLength: 1, maxLength: 4 }).map((parts) => parts.join('.'));
const token = fc.oneof(
  { weight: 5, arbitrary: path },
  { weight: 4, arbitrary: path.map((text) => `${text}.*`) },
  { weight: 1, arbitrary: fc.constantFrom<unknown>('*', '', '.*', 'a..b', '.a', 'a.', 'a*', 'a.*.b', 7, null) },
);
const scope = fc.array(token, { maxLength: 6 });

describe.each([['hosted', hosted], ['published', published as typeof hosted]])('%s provenance scope containment', (_name, verify) => {
  it('agrees with the definition', async () => {
    await fc.assert(fc.property(scope, scope, (parent, child) => {
      expect(scopeIssues(verify, parent, child).length === 0).toBe(contained(parent, child));
    }), { numRuns: 2_000 });
  });

  it('reports the first few tokens that do not fit, and how many more there are', () => {
    const issues = scopeIssues(verify, ['x'.repeat(5_000)], Array.from({ length: 50 }, (_, index) => `y${index}`));
    expect(issues).toHaveLength(6);
    expect(issues[0]).toMatch(/^child scope "y0" exceeds parent scope \[x{200}…\]$/u);
    expect(issues[5]).toBe('45 more child scope tokens are not contained');
  });

  it.each([[{ length: 3 }], ['a'], [7]])('refuses a child scope that is not a list: %j', (child) => {
    expect(scopeIssues(verify, ['*'], child)).toEqual(['child scope is not a list of tokens']);
  });
});
