// SPDX-License-Identifier: Apache-2.0
//
// The decision callers act on must cover every check. The evaluator is given;
// the route and buildTrustDecision() are real.

import { expect, it, vi } from 'vitest';

const policyResult = vi.hoisted(() => ({ current: null as object | null }));

vi.mock('@/lib/supabase', () => ({ authenticateRequest: async () => ({ entity: { entity_id: 'caller' } }) }));
vi.mock('@/lib/canonical-evaluator', () => ({
  canonicalEvaluate: async () => ({ entity_id: 'app', confidence: 'confident', effectiveEvidence: 80, policyResult: policyResult.current }),
}));

/** What canonicalEvaluate() reports: `pass` needs the trust policy and the software checks. */
const result = (trustPass: boolean, failed: string[] | null) => ({
  pass: trustPass && !failed?.length,
  trustPass,
  softwarePass: failed && failed.length === 0,
  policyName: 'github_private_repo_safe_v1',
  failures: trustPass ? [] : ['confidence "insufficient" < min "provisional"'],
  warnings: [],
  softwareChecks: failed && { passed: [], failed },
});

it.each([
  ['allows when everything passes', result(true, []), 'allow'],
  ['allows when the policy has no software checks', result(true, null), 'allow'],
  ['denies an unverified publisher', result(true, ['publisher_not_verified']), 'deny'],
  ['denies open disputes', result(true, ['active_disputes: 3 exceeds max 0']), 'deny'],
  ['denies a failed trust policy', result(false, []), 'deny'],
  ['denies a failed trust policy without software checks', result(false, null), 'deny'],
  ['denies when both fail', result(false, ['publisher_not_verified']), 'deny'],
  ['denies when no policy was evaluated', null, 'deny'],
])('install-preflight %s', async (_label, evaluated, decision) => {
  policyResult.current = evaluated;
  const { POST } = await import('@/app/api/trust/install-preflight/route');

  const response = await POST(new Request('https://ep.test/api/trust/install-preflight', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ entity_id: 'app' }),
  }) as any);

  expect(response.status).toBe(200);
  expect((await response.json()).decision).toBe(decision);
});
